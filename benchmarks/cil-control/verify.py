# Modified by APIzero for ZDA. See NOTICE.
"""Compare CIL v5 with later readers, lexical transfers, two independent stores and .NET evidence."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
from threading import Timer

from fixtures import HERE, SUFFIX, digest, generate

sys.path.insert(0, str(HERE.parent / "dex-compat"))
from check import invoke
sys.path.insert(0, str(HERE.parent / "scorecard"))
from mcpclient import Mcp

# The structural reader checks exception blocks and destinations. Only
# the renderer knows the method's propagated evaluation-stack depths.
STACK_ONLY = {"AllocationWithExtraStack", "NonemptyTryEntry", "FilterExtraStack"}


class Compare:
    def __init__(self, root, args, server):
        self.version = args.version
        self.old = args.before
        self.exe = args.bin_dir / ("zda" + SUFFIX)
        self.cli_store = root / "cli"
        self.server = server
        self.counts = Counter()

    def cli(self, *args, previous=False):
        self.counts["old_cli" if previous else "new_cli"] += 1
        return invoke(self.old if previous else self.exe, *args, store=self.cli_store)

    def mcp(self, tool, **args):
        data, _, _, error = self.server.poll(tool, **args)
        assert not error, (tool, error)
        data.pop("untrusted_text", None)
        self.counts[tool] += 1
        return data

    def image(self, file):
        key = self.cli("import", file, previous=True)["binary_id"]
        other = self.mcp("inspect_artifact", path=file.name)
        assert key == other["binary_id"] == digest(file)
        return key

    def sweep(self, key, size, *, mixed=False):
        old = self.cli("cil-sweep-prepare", key, previous=True)
        first = self.cli("cil-sweep-run", key, old["sweep_id"], "--max-methods", 1, previous=True)
        assert first["pending"] == size - 1 and first["processed_this_call"] == 1
        current = self.cli("cil-sweep-prepare", key)
        assert current == self.mcp("prepare_cil_sweep", binary_id=key)
        assert current["sweep_id"] != old["sweep_id"]
        plans = []
        for plan in (old, current):
            sweep = plan["sweep_id"]
            ids = dict(binary_id=key, sweep_id=sweep)
            pending = size - int(plan is old)
            while pending:
                done = self.cli("cil-sweep-run", key, sweep, "--max-methods", 8)
                if plan is current:
                    assert done == self.mcp("run_cil_sweep_slice", **ids, max_methods=8)
                assert 0 < done["processed_this_call"] <= 8
                pending -= done["processed_this_call"]
                assert 0 <= pending == done["pending"]
            again = self.cli("cil-sweep-run", key, sweep, "--max-methods", 8)
            assert again["processed_this_call"] == again["pending"] == 0
            if plan is current:
                assert self.cli("cil-sweep-progress", key, sweep) == self.mcp("cil_sweep_progress", **ids)
            rows = []
            while len(rows) < size:
                page = self.cli("cil-sweep-page", key, sweep, "--offset", len(rows), "--limit", 5)
                if plan is current:
                    assert page == self.mcp("read_cil_sweep", **ids, offset=len(rows), limit=5)
                assert page["offset"] == len(rows) and page["entries"]
                rows.extend(page["entries"])
                assert page["next_offset"] == (None if len(rows) == size else len(rows))
            assert len(rows) == size
            statuses = Counter(e["result"]["status"] for e in rows)
            for status in ("complete", "partial", "failed", "unsupported"):
                assert done[status] == statuses[status] + (statuses["absent"] if status == "unsupported" else 0)
            assert mixed or done["complete"] + done["failed"] == size
            plans.append((sweep, rows))
        return plans

    def read(self, method, *, old=False, flow=False):
        command, tool, field = (("cil-read", "read_cil_artifact", "edges") if flow else
                                ("cil-read-decompilation", "read_cil_decompilation", "lines"))
        result = []
        key, token, pin = method["binary_id"], hex(method["token"]), method["artifact_id"]
        size = method["edge_count" if flow else "line_count"]
        while True:
            cli = self.cli(command, key, token, pin, "--offset", len(result), "--limit", 4)
            if not old:
                other = self.mcp(tool, binary_id=key, token=token, artifact_id=pin,
                                 offset=len(result), limit=4)
                assert cli == other
            assert cli["artifact"] == method and cli["offset"] == len(result)
            result.extend(cli[field])
            if cli["next_offset"] is None:
                break
            assert cli[field] and cli["next_offset"] == len(result) < size
        assert len(result) == size
        return result

    def one(self, raw, key, row, valid, legacy, fresh):
        name = row["name"]
        token = hex(row["token"])
        ids = dict(binary_id=key, token=token)
        assert fresh["token"] == legacy["token"] == row["token"]
        previous = self.cli("cil-decompile", key, token, previous=True)
        first = self.cli("cil-persist", key, token, previous=True)
        method = self.cli("cil-decompile", key, token)
        flow = self.cli("cil-persist", key, token)
        assert method == self.mcp("decompile_cil_method", **ids)
        assert flow == self.mcp("persist_cil_control_flow", **ids)
        assert previous["artifact_id"] == legacy["result"]["artifact_id"] != method["artifact_id"]
        assert method["artifact_id"] == fresh["result"]["artifact_id"]
        assert first["artifact_id"] != flow["artifact_id"]
        assert previous["schema_version"] == 5 and method["schema_version"] == self.version
        assert first["schema_version"] == 1 and flow["schema_version"] == self.version - 4
        assert first["status"] == previous["status"] == legacy["result"]["status"] == "complete"
        assert method["status"] == fresh["result"]["status"] == ("complete" if valid else "failed"), name
        expected = "complete" if valid or name in STACK_ONLY else "failed"
        assert flow["status"] == expected and flow["edge_rows_complete"], name
        if not valid:
            assert method["diagnostics"] and method["diagnostics"][0].startswith("IL_")
        if expected == "failed":
            assert flow["error"] == method["diagnostics"][0]
        # A global placement violation must also be visible on a one-edge page.
        for limit in (1, 16):
            direct = self.cli("cil-control-flow", key, token, "--limit", limit)
            remote = self.mcp("read_cil_control_flow", **ids, limit=limit)
            assert remote.pop("binary_id") == key and remote == direct
            assert direct["status"] == direct["page"]["status"] == expected
            assert direct["page"]["exception_boundaries"] == flow["exception_boundaries"]
            assert direct["page"]["error"] == flow["error"]
        edges = self.read(flow, flow=True)
        assert direct["page"]["edges"] == edges and not direct["page"]["next"]
        old_edges = self.read(first, old=True, flow=True)
        assert len(edges) == len(old_edges)
        for a, b in zip(old_edges, edges):
            assert {**a, "target_status": b["target_status"]} == b
        body = flow["method"]["body"]
        assert flow["method"]["name"] == name
        for a, b in zip(body["exception_regions"], row["regions"], strict=True):
            assert a["kind"] == b["kind"]
            assert a["try_il_offset"] == b["start"] and a["try_length"] == b["length"]
            assert a["handler_il_offset"] == b["handler"] and a["handler_length"] == b["size"]
            assert a["filter_il_offset"] == (b["filter"] if b["kind"] == "filter" else None)
            assert a["catch_type_token"] == (b["exception"] or None)
        lines = self.read(method)
        old_lines = self.read(previous, old=True)
        start = body["code_file_offset"]
        pc = 0
        for a, b in zip(old_lines, lines, strict=True):
            assert a["il_offset"] == b["il_offset"] == pc and a["size"] == b["size"]
            assert a["file_offset"] == b["file_offset"] == start + pc
            assert a["mnemonic"] == b["mnemonic"] and a["opcode"] == b["opcode"]
            assert a["bytes_hex"] == b["bytes_hex"] == raw[start + pc:start + pc + b["size"]].hex()
            pc += b["size"]
        assert pc == method["decoded_bytes"] == flow["decoded_bytes"] == body["code_size"]
        assert raw[start:start + pc].hex() == row["hex"]
        return {"name": name, "token": token, "v5": previous["status"], f"v{self.version}": method["status"],
                "v5_id": previous["artifact_id"], f"v{self.version}_id": method["artifact_id"],
                "transfers_v1": first["status"], f"transfers_v{self.version-4}": flow["status"],
                "diagnostics": method["diagnostics"], "instructions": len(lines),
                "bytes": pc, "edges": len(edges), "regions": len(row["regions"])}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "bin_dir", "report"):
        p.add_argument(name, type=lambda x: Path(x).resolve())
    p.add_argument("--samples", type=lambda x: Path(x).resolve(),
                   help="Reuse Windows .NET fixtures and oracle JSON on a second host")
    p.add_argument("--version", type=int, choices=(6, 7), default=7)
    args = p.parse_args()
    assert __debug__ and not args.report.exists()
    with TemporaryDirectory(prefix="cil-flow-") as tmp:
        root = Path(tmp)
        if args.samples is None:
            oracle = generate(root)
            samples = root / "samples"
        else:
            samples = args.samples
            oracle = {n: json.loads((samples / (n + ".json")).read_text(encoding="utf8"))
                      for n in ("Controls", "Violations")}
        server = args.bin_dir / ("zda-mcp" + SUFFIX)
        mcp = Mcp(server, root / "ipc", samples, tools="core,bytecode",
                  extra=("--no-local-session",), client="cil-control-check")
        deadline = Timer(1200, mcp.p.kill)
        deadline.start()
        try:
            check = Compare(root, args, mcp)
            report = {"host": platform.platform(), "before": digest(args.before),
                      "exe": digest(check.exe), "server": digest(server),
                      "fixture": digest(HERE / "Fixture.cs"), "cases": {},
                      "controls_executed_here": args.samples is None}
            for name, rows in oracle.items():
                file = samples / (name + ".dll")
                raw = file.read_bytes()
                key = check.image(file)
                (old, a), (new, b) = check.sweep(key, len(rows))
                selected = [check.one(raw, key, row, name == "Controls", x, y)
                            for row, x, y in zip(rows, a, b, strict=True)]
                summary = {k: sum(d[k] for d in selected) for k in ("instructions", "bytes", "edges", "regions")}
                summary.update({k: dict(Counter(d[k] for d in selected))
                                for k in ("v5", f"v{args.version}", "transfers_v1", f"transfers_v{args.version-4}")})
                print(name, summary)
                report["cases"][name] = {"sha256": key, "methods": selected, "v5_plan": old,
                                          f"v{args.version}_plan": new, "summary": summary}
            report["calls"] = dict(check.counts)
        finally:
            deadline.cancel()
            mcp.close()
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()
