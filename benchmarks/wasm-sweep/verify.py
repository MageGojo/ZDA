# Modified by apizero for ZDA. See NOTICE.
"""Compare old CLI slices, current JSONL sweeps, MCP and the V8 return oracle."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Timer

HERE = Path(__file__).resolve().parent
SUFFIX = ".exe" if sys.platform == "win32" else ""
sys.path.insert(0, str(HERE.parent / "dex-compat"))
from check import invoke
sys.path.insert(0, str(HERE.parent / "scorecard"))
from mcpclient import Mcp


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def fingerprint(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def execute(lines, x):
    """Only the generated i32 subset. Unknown, reordered and missing effects are errors."""
    stack = []
    mask = 0xffffffff
    for i, text in enumerate(lines):
        if text == "push(local[0]);":
            stack.append(x & mask)
        elif m := re.fullmatch(r"push\(u32\(0x([0-9a-fA-F]{8})\)\);", text):
            stack.append(int(m[1], 16))
        elif text == "replace(2, i32_add(top(1), top(0)));":
            right = stack.pop()
            stack[-1] = (stack[-1] + right) & mask
        elif text == "replace(2, i32_xor(top(1), top(0)));":
            right = stack.pop()
            stack[-1] ^= right
        elif text == "call(f_0, 1, 1);":
            # The same import contract is supplied to the JS runtime.
            stack[-1] ^= 0x15a27c18
        elif text == "return_values(1);":
            assert len(stack) == 1 and i == len(lines) - 1
            return stack[0] - (1 << 32) if stack[0] >> 31 else stack[0]
        else:
            raise AssertionError((i, text))
    raise AssertionError("missing return")


class Compare:
    def __init__(self, root, args, mcp):
        self.cli = args.bin_dir / ("zda" + SUFFIX)
        self.before = args.before
        self.store = root / "cli"
        self.server = mcp
        self.calls = Counter()

    def command(self, *args, previous=False):
        self.calls["old_cli" if previous else "cli"] += 1
        return invoke(self.before if previous else self.cli, *args, store=self.store)

    def tool(self, tool, **params):
        self.calls[tool] += 1
        body, _, _, error = self.server.poll(tool, **params)
        assert not error, (tool, error)
        body.pop("untrusted_text", None)
        return body

    def inspect(self, path, key):
        offset, pages = 0, 0
        rows = {name: [] for name in ("functions", "imports", "exports")}
        while True:
            cli = invoke(self.cli, "inspect", path, "--offset", offset, "--limit", 24)["wasm"]
            self.calls["cli"] += 1
            by = {"binary_id": key} if pages else {"path": path.name}
            mcp = self.tool("inspect_artifact", **by, offset=offset, limit=24)
            assert mcp["binary_id"] == key
            info = mcp["observed"]["wasm"]
            cli.pop("path", None)
            info.pop("path", None)
            assert cli == info and info["offset"] == offset
            assert info["function_bodies_validated"] is False
            for table, items in rows.items():
                total = info[table[:-1] + "_count"]
                assert len(info[table]) == min(24, max(0, total - offset))
                items.extend(info[table])
            pages += 1
            if info["next_offset"] is None:
                break
            offset += 24
            assert info["next_offset"] == offset
        assert [row["index"] for row in rows["functions"]] == list(range(info["function_count"]))
        return info["status"], pages, rows

    def all_pages(self, key, pin, workers):
        self.calls["cli"] += 1
        data = subprocess.run([self.cli, "wasm-sweep-run", key, pin, "--all", "--workers", str(workers),
                               "--result-pages", "--store", self.store], check=True,
                              capture_output=True, timeout=120).stdout
        progress, *pages = [json.loads(row) for row in data.splitlines()]
        return progress, pages

    def sweep(self, key, n):
        # Continue a persisted pre-batch CLI plan in the new CLI. The MCP
        # process has an independent object store and advances in slices.
        plan = self.command("wasm-sweep-prepare", key, previous=True)
        assert plan == self.tool("prepare_wasm_sweep", binary_id=key)
        pin = plan["sweep_id"]
        ids = {"binary_id": key, "sweep_id": pin}
        assert plan["function_count"] == n
        first = self.command("wasm-sweep-run", key, pin, "--max-functions", 1, previous=True)
        assert first == self.tool("run_wasm_sweep_slice", **ids, max_functions=1)
        pending = first["pending"]
        assert pending == max(0, plan["pending"] - 1)
        assert first["processed_this_call"] == plan["pending"] - pending
        full, pages = self.all_pages(key, pin, 4)
        assert full.pop("processed_this_call") == pending
        assert full["pending"] == 0
        while pending:
            done = self.tool("run_wasm_sweep_slice", **ids, max_functions=32)
            assert done["processed_this_call"] == min(32, pending)
            pending -= done["processed_this_call"]
            assert pending == done["pending"]
        progress = self.tool("wasm_sweep_progress", **ids)
        assert full == progress == self.command("wasm-sweep-progress", key, pin)
        assert self.command("wasm-sweep-prepare", key) == full
        again, replay = self.all_pages(key, pin, 1)
        assert again.pop("processed_this_call") == 0
        assert again == full and replay == pages
        rows = []
        assert len(pages) == max(1, (n + 127) // 128)
        for page in pages:
            offset = len(rows)
            check_page = self.tool("read_wasm_sweep", **ids, offset=offset, limit=128,
                                   max_reply_bytes=262144)
            assert page == check_page
            assert page == self.command("wasm-sweep-page", key, pin, "--offset", offset, "--limit", 128)
            assert page["offset"] == offset
            rows.extend(page["entries"])
            assert page["next_offset"] == (len(rows) if len(rows) < n else None)
        assert len(rows) == n
        counts = Counter(row["result"]["status"] for row in rows)
        for field in ("complete", "partial", "failed", "unsupported"):
            assert full[field] == counts[field]
        # Default MCP reply budgets can cut a 128-row page short. Continue
        # from each actual cursor and compare all rows in the original order.
        observed, sizes = [], []
        while True:
            page = self.tool("read_wasm_sweep", **ids, offset=len(observed), limit=128)
            assert all(page[k] == value for k, value in ids.items())
            assert page["offset"] == len(observed)
            sizes.append(len(page["entries"]))
            observed.extend(page["entries"])
            if page["next_offset"] is None:
                break
            assert sizes[-1] > 0 and page["next_offset"] == len(observed) < n
        assert observed == rows
        return full, rows, sizes

    def function(self, key, index, raw, expected_pin):
        if raw:
            make, save, read, load, field = ("wasm-persist", "persist_wasm_function",
                                             "wasm-read", "read_wasm_function", "operators")
        else:
            make, save, read, load, field = ("wasm-decompile", "decompile_wasm_function",
                                             "wasm-read-decompilation", "read_wasm_decompilation", "lines")
        ids = dict(binary_id=key, index=index)
        artifact = self.tool(save, **ids)
        assert artifact == self.command(make, key, index)
        assert artifact["index"] == index and artifact["binary_id"] == key
        pin = artifact["artifact_id"]
        if expected_pin is not None:
            assert expected_pin == pin
        seen = []
        while True:
            start = len(seen)
            page = self.tool(load, **ids, artifact_id=pin, offset=start, limit=24,
                             max_reply_bytes=262144)
            assert page == self.command(read, key, index, pin, "--limit", 24, "--offset", start)
            assert page["artifact"] == artifact and page["offset"] == start
            seen.extend(page[field])
            if page["next_offset"] is None:
                break
            assert len(seen) > start and page["next_offset"] == len(seen)
        assert len(seen) == artifact["operator_count"]
        return artifact, seen

    def component(self, key):
        result = subprocess.run([self.cli, "wasm-sweep-prepare", key, "--store", self.store],
                                capture_output=True, timeout=60)
        self.calls["cli"] += 1
        assert result.returncode != 0
        assert b"component" in (result.stdout + result.stderr).lower()
        # The shared client's error summary is truncated to 200 chars.
        # Inspect the complete structured error on long Windows store paths.
        body, _, _, err = self.server.poll("prepare_wasm_sweep", binary_id=key)
        self.calls["prepare_wasm_sweep"] += 1
        assert err and "component" in json.dumps(body).lower(), err

    def case(self, path, truth, inputs):
        name = path.stem
        key = self.command("import", path, previous=True)["binary_id"]
        assert key == truth["binary_id"] == digest(path)
        status, pages, inventory = self.inspect(path, key)
        functions = inventory["functions"]
        result = {"binary_id": key, "node_valid_core": truth["validCore"], "inventory": status,
                  "directory_pages": pages, "functions": len(functions),
                  "imports": len(inventory["imports"]), "exports": len(inventory["exports"])}
        if name == "Component":
            assert not functions and not truth["validCore"] and status == "unsupported"
            self.component(key)
            return result
        assert status == "complete"
        assert truth["validCore"] == (name != "Broken")
        assert len(functions) == len(truth["ops"]) + int(name != "Empty")
        if functions:
            imp, = inventory["imports"]
            assert (imp["module"], imp["name"], imp["kind"], imp["function_index"]) == ("env", "adjust", "func", 0)
            assert imp == functions[0]["import"]
        if truth["ops"]:
            n = len(truth["ops"])
            expected = [(f"f{i}", i+1) for i in range(n)] + [(f"alias{i}", 1 + i % n) for i in range(41)]
            assert [(e["name"], e["index"]) for e in inventory["exports"]] == expected
        full, rows, sizes = self.sweep(key, len(functions))
        result["default_mcp_page_sizes"] = sizes
        expected = {"Empty": "complete", "Imports": "unsupported", "Module": "partial", "Broken": "partial"}
        assert full["status"] == expected[name]
        module = path.read_bytes()
        replayed, operators, byte_count, call_indices = 0, 0, 0, 0
        pins = set()
        for index, row in enumerate(rows):
            assert row["function_index"] == index and row["imported"] == (index == 0)
            output = row["result"]
            failed = name == "Broken" and index == 2
            want = "unsupported" if not index else "failed" if failed else "complete"
            assert output["status"] == want
            assert bool(output["artifact_id"]) == bool(index)
            pseudo, lines = self.function(key, index, False, output["artifact_id"])
            raw, ops = self.function(key, index, True, None)
            assert raw["status"] == pseudo["status"] == want
            assert raw["function"] == pseudo["function"] == functions[index]
            for artifact in (pseudo, raw):
                assert artifact["function_body_validated"] == (want == "complete")
                assert artifact["artifact_id"] not in pins
                pins.add(artifact["artifact_id"])
            if want != "complete":
                assert not lines and not ops and pseudo["diagnostic"] and raw["diagnostic"]
                continue
            encoding = truth["ops"][index-1]
            assert len(ops) == len(lines) == len(encoding) and pseudo["unmodeled_operator_count"] == 0
            body = functions[index]["body"]
            start = body["byte_offset"]
            assert module[start] == 0  # these generated functions declare no locals
            cursor = start + 1
            for ordinal, (raw_op, line, hex_bytes) in enumerate(zip(ops, lines, encoding, strict=True)):
                assert raw_op["index"] == line["operator_index"] == ordinal
                assert raw_op["source"] == line["source"]
                end = cursor + line["source"]["byte_size"]
                assert line["source"]["byte_offset"] == cursor and end > cursor
                assert module[cursor:end].hex() == line["bytes"] == hex_bytes
                assert line["modeled"] is True
                assert raw_op["direct_function_index"] == (0 if hex_bytes == "1000" else None)
                if hex_bytes == "1000":
                    call_indices += 1
                byte_count += end - cursor
                operators += 1
                cursor = end
            assert cursor == start + body["byte_size"]
            if truth["validCore"]:
                texts = [line["text"] for line in lines]
                assert [execute(texts, x) for x in inputs] == truth["results"][index-1]
                replayed += len(inputs)
        assert call_indices == full["complete"]
        assert replayed == len(truth["results"]) * len(inputs)
        result.update(sweep=full, sweep_rows_sha256=fingerprint(rows), pins=len(pins),
                      operators=operators, operator_bytes=byte_count,
                      checked_direct_calls=call_indices, matched_i32_returns=replayed)
        return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("before", type=Path, help="CLI supporting bounded Wasm slices")
    ap.add_argument("bin_dir", type=Path)
    ap.add_argument("report", type=Path)
    ap.add_argument("--samples", type=Path, help="reuse modules and V8 results from modules.mjs")
    args = ap.parse_args()
    assert __debug__ and not args.report.exists()
    server = args.bin_dir / ("zda-mcp" + SUFFIX)
    with TemporaryDirectory(prefix="wasm-sweep-") as temp:
        root = Path(temp)
        sample = args.samples or root / "samples"
        if not args.samples:
            subprocess.run(["node", HERE / "modules.mjs", sample], check=True, timeout=30)
        truth = json.loads((sample / "oracle.json").read_text(encoding="utf8"))
        assert set(truth["cases"]) == {"Empty", "Imports", "Component", "Broken", "Module"}
        assert len(truth["inputs"]) == 69
        mcp = Mcp(server, root / "ipc", sample, tools="core,bytecode",
                  extra=("--no-local-session",), client="wasm-sweep-test")
        deadline = Timer(1200, mcp.p.kill)
        deadline.start()
        try:
            check = Compare(root, args, mcp)
            report = dict(platform=platform.platform(), before=digest(args.before),
                          exe=digest(check.cli), server=digest(server),
                          generator=digest(HERE / "modules.mjs"), node=truth["node"], v8=truth["v8"],
                          generated_here=args.samples is None, cases={})
            for name in ("Empty", "Imports", "Component", "Broken", "Module"):
                data = check.case(sample / (name + ".wasm"), truth["cases"][name], truth["inputs"])
                report["cases"][name] = data
                print(name, data["inventory"], data.get("sweep", {}).get("status"), data.get("matched_i32_returns"))
            report["calls"] = dict(check.calls)
        finally:
            deadline.cancel()
            mcp.close()
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()
