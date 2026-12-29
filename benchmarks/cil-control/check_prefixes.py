# Modified by apizero for ZDA. See NOTICE.
"""Cross-check CIL v6/v7 prefixes, transfer v2/v3, and executed .NET results."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from threading import Timer

from fixtures import HERE, SUFFIX, digest, generate_prefixes
from check_runtime import run_cli
from replay_prefixes import replay
from verify import Compare, Mcp

# A structural transfer graph does not resolve method attributes or stack heights.
NON_STRUCTURAL = {"NonVirtualTarget", "NonVirtualPointer", "ReadUnderflow", "CopyUnderflow"}


def compare_method(test, file, key, meta, old, new, programs):
    owner, name, body = meta["type"], meta["name"], meta["body"]
    token = hex(meta["token"])
    ids = dict(binary_id=key, token=token)
    before = test.cli("cil-decompile", key, token, previous=True)
    method = test.cli("cil-decompile", key, token)
    assert method == test.mcp("decompile_cil_method", **ids)
    assert before["schema_version"] == 6 and method["schema_version"] == 7
    assert before["artifact_id"] == old["result"]["artifact_id"] != method["artifact_id"]
    assert method["artifact_id"] == new["result"]["artifact_id"]
    assert before["status"] == old["result"]["status"]
    assert method["status"] == new["result"]["status"]
    lines = test.read(method)
    legacy = test.read(before, old=True)
    ops = body["instructions"] if body else []
    for a, b, ref in zip(legacy, lines, ops, strict=True):
        assert a["il_offset"] == b["il_offset"] == ref["offset"]
        assert a["mnemonic"] == b["mnemonic"] == ref["opcode"]
        assert a["bytes_hex"] == b["bytes_hex"] == ref["bytes"]
        assert a["file_offset"] == b["file_offset"] == body["code_file_offset"] + b["il_offset"]
        assert a["size"] == b["size"] == len(ref["bytes"]) // 2
    invalid = file.stem == "PrefixViolations"
    required = "failed" if invalid else ("absent" if not body else "complete")
    assert method["status"] == required, (owner, name, method["diagnostics"])
    if invalid:
        assert method["diagnostics"]
    else:
        assert all(r["stack_before"] is not None and r["stack_after"] is not None for r in lines)
        if file.stem == "PrefixCases":
            assert (owner, name) not in programs
            programs[owner, name] = lines
    flow = test.cli("cil-persist", key, token)
    prior = test.cli("cil-persist", key, token, previous=True)
    assert flow == test.mcp("persist_cil_control_flow", **ids)
    assert prior["schema_version"] == 2 and flow["schema_version"] == 3
    assert prior["artifact_id"] != flow["artifact_id"]
    edges = test.read(flow, flow=True)
    assert test.read(prior, old=True, flow=True) == edges
    expected_flow = "complete" if name in NON_STRUCTURAL else required
    assert flow["status"] == expected_flow, (owner, name, flow)
    if body:
        for offset in {0, max(0, len(edges) - 1)}:
            first = test.cli("cil-control-flow", key, token, "--limit", 1, "--offset", offset)
            remote = test.mcp("read_cil_control_flow", **ids, limit=1, offset=offset)
            assert remote.pop("binary_id") == key and first == remote
            assert first["status"] == first["page"]["status"] == expected_flow
            assert first["page"]["error"] == flow["error"]
            assert first["page"]["edges"] == edges[offset:offset + 1]
    if file.stem == "MemoryControls":
        for i, line in enumerate(lines):
            if line["mnemonic"].endswith("."):
                assert line["stack_before"] == line["stack_after"]
                continue
            if line["mnemonic"] not in ("cpblk", "initblk", "ldind.i4", "stind.i4"):
                continue
            assert (".volatile." in line["text"]) == (name != "OnlyUnaligned")
            assert (".unaligned." in line["text"]) == (name != "OnlyVolatile")
            prefix = i
            while prefix and lines[prefix - 1]["mnemonic"].endswith("."):
                prefix -= 1
            for p in lines[prefix:i]:
                if p["mnemonic"] == "unaligned.":
                    alignment = int(p["bytes_hex"][-2:], 16)
                    assert f"({alignment}, " in line["text"]
    return dict(name=owner + "." + name, token=token, instructions=len(lines),
                code_bytes=method["decoded_bytes"], edges=len(edges),
                v6=before["status"], v7=method["status"], transfers_v2=prior["status"],
                transfers_v3=flow["status"], errors=method["diagnostics"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "bin_dir", "report"):
        ap.add_argument(name, type=lambda p: Path(p).resolve())
    ap.add_argument("--samples", type=lambda p: Path(p).resolve())
    ap.set_defaults(version=7)
    args = ap.parse_args()
    assert __debug__ and not args.report.exists()
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        samples = args.samples or generate_prefixes(root)
        server = args.bin_dir / ("zda-mcp" + SUFFIX)
        mcp = Mcp(server, root / "ipc", samples, tools="core,bytecode",
                  extra=("--no-local-session",), client="cil-prefix-check")
        deadline = Timer(1800, mcp.p.kill)
        deadline.start()
        try:
            test = Compare(root, args, mcp)
            programs = {}
            report = dict(host=platform.platform(), before=digest(args.before), exe=digest(test.exe),
                          server=digest(server), controls_executed_here=args.samples is None,
                          fixtures={f: digest(HERE / f) for f in ("Fixture.cs", "PrefixCases.cs")},
                          runtime_csv=digest(samples / "runtime.csv"), cases={})
            for file in sorted(samples.glob("*.dll")):
                key = test.image(file)
                data = json.loads((samples / "oracle" / (key + ".json")).read_bytes())
                assert data["input_sha256"] == key
                refs = data["methods"]
                (old, a), (new, b) = test.sweep(key, len(refs), mixed=True)
                for sweep, rows in ((old, a), (new, b)):
                    done, streamed, _, _ = run_cli(test.exe, test.cli_store, key, sweep, len(refs), 4)
                    assert done["processed_this_call"] == 0 and streamed == rows
                checks = [compare_method(test, file, key, ref, x, y, programs)
                          for ref, x, y in zip(refs, a, b, strict=True)]
                summary = {k: dict(Counter(r[k] for r in checks)) for k in
                           ("v6", "v7", "transfers_v2", "transfers_v3")}
                summary.update({k: sum(r[k] for r in checks) for k in ("instructions", "code_bytes", "edges")})
                print(file.name, summary)
                report["cases"][file.name] = dict(binary_id=key, before_plan=old, plan=new,
                                                   summary=summary, methods=checks)
            assert len(report["cases"]) == 3
            report["observations"] = replay(programs, samples / "runtime.csv")
            report["calls"] = dict(test.counts)
            print("runtime comparisons", report["observations"])
        finally:
            deadline.cancel()
            mcp.close()
    with args.report.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
