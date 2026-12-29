# Modified by APIzero for ZDA. See NOTICE.
"""Check class, archive, CLI, MCP and saved JVM answers using local JDK tools."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
from threading import Timer

from fixtures import (HERE, SUFFIX, SOURCES, archive, digest, disassembly, local_errors,
                      run, source_builds)
from compare import Method, compare

sys.path.insert(0, str(HERE.parent / "scorecard"))
from mcpclient import Mcp
sys.path.insert(0, str(HERE.parent / "dex-compat"))
from check import invoke

STATES = ("complete", "partial", "unsupported", "failed", "absent")


def counts(values):
    summary = Counter(values)
    assert set(summary) <= set(STATES)
    return {k: summary[k] for k in STATES}


class Answers:
    def __init__(self, root, store, args, server):
        self.root = root
        self.store = store
        self.exe = args.bin_dir / ("zda" + SUFFIX)
        self.old = args.before
        self.current_version = args.current_version
        self.server = server
        self.calls = Counter()
        self.methods = {}

    def cli(self, *args):
        return invoke(self.exe, *args, store=self.store)

    def mcp(self, tool, **args):
        body, _, _, error = self.server.poll(tool, **args)
        assert not error, (tool, error)
        body.pop("untrusted_text", None)
        return body

    def image(self, path):
        key = digest(path)
        first = invoke(self.old, "import", path, store=self.store)
        second = self.mcp("inspect_artifact", path=path.relative_to(self.root).as_posix())
        assert key == first["binary_id"] == second["binary_id"]
        self.calls["image_pairs"] += 1
        return key

    def pinned(self, key, index, pin, compare_mcp):
        lines = []
        while True:
            args = ("jvm-read-decompilation", key, index, pin, "--offset", len(lines), "--limit", 8)
            cli = self.cli(*args)
            if compare_mcp:
                mcp = self.mcp("read_jvm_decompilation", binary_id=key, method_index=index,
                               artifact_id=pin, offset=len(lines), limit=8)
                assert cli == mcp
                self.calls["page_pairs"] += 1
            assert cli["offset"] == len(lines)
            lines.extend(cli["lines"])
            if cli["next_offset"] is None:
                break
            assert cli["lines"] and cli["next_offset"] == len(lines) <= 65535
        artifact = cli["artifact"]
        assert artifact["artifact_id"] == pin and artifact["line_count"] == len(lines)
        return artifact, lines

    def sweep(self, key, prior_version=2):
        # Start an older plan using its CLI. Finish both versions under the
        # current binary, including the older plan's remaining artifacts.
        previous = invoke(self.old, "jvm-sweep-prepare", key, store=self.store)
        old_id = previous["sweep_id"]
        first = invoke(self.old, "jvm-sweep-run", key, old_id, "--max-methods", 1,
                       store=self.store)
        assert first["processed_this_call"] == 1 and first["pending"] > 0
        current = self.cli("jvm-sweep-prepare", key)
        assert current == self.mcp("prepare_jvm_sweep", binary_id=key)
        assert previous["method_count"] == current["method_count"]
        assert current["sweep_id"] != old_id
        rows = []
        for plan in (previous, current):
            fresh = plan is current
            sweep = plan["sweep_id"]
            page_args = {"binary_id": key, "sweep_id": sweep}
            done = None
            for _ in range(plan["method_count"]):
                done = self.cli("jvm-sweep-run", key, sweep, "--max-methods", 16)
                if fresh:
                    assert done == self.mcp("run_jvm_sweep_slice", **page_args, max_methods=16)
                if done["pending"] == 0:
                    break
                assert done["processed_this_call"] > 0
            assert done and not done["pending"]
            entries = []
            while True:
                data = self.cli("jvm-sweep-page", key, sweep, "--offset", len(entries), "--limit", 16)
                if fresh:
                    assert data == self.mcp("read_jvm_sweep", **page_args, offset=len(entries), limit=16)
                    self.calls["sweep_page_pairs"] += 1
                entries.extend(data["entries"])
                if data["next_offset"] is None:
                    break
                assert data["entries"] and data["next_offset"] == len(entries) < 128
            assert len(entries) == plan["method_count"]
            summary = counts(e["result"]["status"] for e in entries)
            assert summary["absent"] + summary["unsupported"] == done["unsupported"]
            for state in ("complete", "failed", "partial"):
                assert summary[state] == done[state]
            rows.append(entries)
        self.calls[f"v{prior_version}_rows_resumed"] += first["pending"]
        self.calls["sweep_pairs"] += 1
        return rows

    def check_class(self, path, listing, bad=None):
        key = self.image(path)
        before, after = self.sweep(key)
        assert len(after) == len(listing)
        code = path.read_bytes()
        report = {"sha256": key, "bytes": len(code), "methods": len(listing), "instructions": 0}
        methods = {}
        for index, ((descriptor, ops), old, new) in enumerate(zip(listing, before, after)):
            assert old["method_index"] == new["method_index"] == index
            old_pin, pin = (entry["result"]["artifact_id"] for entry in (old, new))
            assert old_pin and pin and old_pin != pin
            historical, original = self.pinned(key, index, old_pin, False)
            fresh = self.cli("jvm-decompile", key, index)
            assert fresh == self.mcp("decompile_jvm_method", binary_id=key, method_index=index)
            self.calls["method_pairs"] += 1
            actual, lines = self.pinned(key, index, pin, True)
            assert historical["schema_version"] == 2 and actual["schema_version"] == self.current_version
            assert fresh == actual
            assert actual["status"] == new["result"]["status"]
            assert historical["status"] == old["result"]["status"]
            assert descriptor == actual["method"]["descriptor"]["value"]
            assert [(r["offset"], r["mnemonic"]) for r in lines] == ops, (path.name, index, ops)
            for r in lines:
                start = r["file_offset"]
                assert r["bytes_hex"] == code[start:start + r["byte_length"]].hex()
                assert start == r["offset"] + actual["method"]["code"]["file_offset"]
            report["instructions"] += len(lines)
            if index == bad:
                assert historical["status"] == "complete" and actual["status"] == "failed"
                assert any("local " in d for d in actual["diagnostics"])
                assert any(r["text"].startswith("opaque ") for r in lines)
                report["diagnostic"] = actual["diagnostics"][0]
            else:
                assert historical["status"] == actual["status"] and lines == original
                if not ops:
                    assert actual["status"] == "absent"
                elif actual["status"] != "complete":
                    raise AssertionError((path.name, index, actual["status"], actual["diagnostics"]))
            if path.name == "LocalPaths.class" and index != 0:
                methods[actual["method"]["name"]["value"]] = Method(actual, lines)
            self.methods[key, index] = (old, new)
        report["before"] = counts(e["result"]["status"] for e in before)
        report["after"] = counts(e["result"]["status"] for e in after)
        return report, methods

    def check_archive(self, path):
        key = self.image(path)
        results = self.sweep(key)
        for version, rows in enumerate(results):
            for row in rows:
                direct = self.methods[row["class_binary_id"], row["method_index"]]
                assert row["result"] == direct[version]["result"]
        assert len({r["class_ordinal"] for r in results[1]}) == 6
        return {"sha256": key, "class_variants": 6, "matching_rows": len(results[1]),
                "after": counts(e["result"]["status"] for e in results[1])}


def verify(args):
    java, javap = (args.jdk_bin / (name + SUFFIX) for name in ("java", "javap"))
    cli, mcp = (args.bin_dir / (name + SUFFIX) for name in ("zda", "zda-mcp"))
    report = {"system": platform.platform(), "architecture": platform.machine(),
              "logical_processors": os.cpu_count(), "javac": run(args.jdk_bin / ("javac" + SUFFIX),
              "-version").strip(), "javap": run(javap, "-version").strip(),
              "java": run(java, "--version").strip().splitlines()[0],
              "zda": run(cli, "--version").strip(), "before_sha256": digest(args.before),
              "cli_sha256": digest(cli), "mcp_sha256": digest(mcp),
              "sources": {s: digest(HERE / (s + ".java")) for s in SOURCES},
              "classes": {}, "controls": {}, "execution": {}}
    with TemporaryDirectory(prefix="jvm-slots-") as directory:
        directory = Path(directory)
        root = directory / "samples"
        builds = source_builds(root, args.jdk_bin)
        server = Mcp(mcp, directory / "ipc", root, tools="core,bytecode",
                     extra=("--no-local-session",), client="jvm-coverage")
        timeout = Timer(900, server.p.kill)
        timeout.start()
        try:
            check = Answers(root, directory / "cli", args, server)
            for build, (stage, flags) in builds.items():
                for cls in SOURCES[:3]:
                    path = stage / (cls + ".class")
                    key = build + "/" + cls
                    row, functions = check.check_class(path, disassembly(javap, path))
                    report["classes"][key] = dict(row, flags=flags)
                    if cls == "LocalPaths":
                        report["execution"][build] = compare(java, stage, functions)
                    print(key, row["after"], flush=True)
            report["archive"] = check.check_archive(archive(root, builds))
            for name, path, index, truth in local_errors(root, builds["java17-plain"][0], java):
                if truth["java_accepts"]:
                    row = report["classes"]["java17-plain/LocalProbe"]
                    assert digest(path) == row["sha256"]
                else:
                    row, _ = check.check_class(path, disassembly(javap, path), index)
                report["controls"][name] = dict(truth, index=index, sha256=row["sha256"],
                                                  observed=row["after"], before=row["before"],
                                                  diagnostic=row.get("diagnostic"))
            report["comparisons"] = dict(check.calls)
        finally:
            timeout.cancel()
            server.close()
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "bin_dir", "report"):
        p.add_argument(name, type=Path)
    p.add_argument("--current-version", type=int, choices=(3, 4, 5, 6), default=6)
    args = p.parse_args()
    if not __debug__:
        raise SystemExit("Run the verifier with assertions enabled")
    args.jdk_bin, args.before, args.bin_dir = (q.resolve() for q in
                                               (args.jdk_bin, args.before, args.bin_dir))
    assert not args.report.exists()
    data = verify(args)
    with args.report.open("x", encoding="utf8") as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write("\n")
    print(data["comparisons"])


if __name__ == "__main__":
    main()
