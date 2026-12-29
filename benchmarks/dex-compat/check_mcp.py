#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Check real stdio calls against independently generated CLI pins on Linux."""
import argparse
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from threading import Timer

from check import invoke, pages

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scorecard"))
from mcpclient import Mcp  # noqa: E402


def run(exe, server, corpus, work, compare_search):
    samples = work / "samples"
    shutil.copytree(corpus, samples)
    client = Mcp(server, work / "mcp", samples, tools="core,bytecode",
                 extra=("--no-local-session",), client="dex-compat")
    timer = Timer(120, client.p.kill)
    timer.start()

    def call(tool, **args):
        body, _, _, error = client.call(tool, **args)
        assert not error, (tool, error)
        body.pop("untrusted_text", None)
        return body

    def cli(*args):
        return invoke(exe, *args, store=work / "cli")

    checked = 0
    try:
        for sample in ["041", "041-split"]:
            file = f"{sample}/classes.dex"
            bid = cli("import", samples / file)["binary_id"]
            inspected = call("inspect_artifact", path=file, limit=1)
            assert inspected["binary_id"] == bid
            first = inspected["observed"]["dex"]["classes"]
            assert first["total"] == 2 and first["next_start"] == 1
            second = call("inspect_artifact", binary_id=bid, offset=1, limit=1)
            assert second["observed"]["dex"]["classes"]["items"][0]["index"] == 1
            sweep = call("prepare_dex_sweep", binary_id=bid)
            args = dict(binary_id=bid, sweep_id=sweep["sweep_id"])
            progress = call("run_dex_sweep_slice", **args, max_methods=3)
            assert progress["pending"] == 13
            progress = call("run_dex_sweep_slice", **args, max_methods=32)
            assert [progress[k] for k in ("pending", "complete", "partial", "failed", "unsupported")] == [0, 15, 0, 0, 1]
            entries = []
            while True:
                batch = call("read_dex_sweep", **args, offset=len(entries), limit=3)
                entries.extend(batch["entries"])
                if batch["next_offset"] is None:
                    break
                assert len(entries) == batch["next_offset"] < 16
            assert len(entries) == 16
            for entry in entries:
                ci, mi = entry["class_index"], entry["method_index"]
                select = dict(binary_id=bid, class_index=ci, method_index=mi)
                expected = cli("dex-decompile", bid, ci, mi)
                actual = call("decompile_dex_method", **select)
                pin = actual["artifact_id"]
                assert actual == expected and pin == entry["result"]["artifact_id"]
                matched = []
                while True:
                    chunk = call("read_dex_decompilation", **select, artifact_id=pin, offset=len(matched), limit=3)
                    matched.extend(chunk["lines"])
                    if chunk["next_offset"] is None:
                        break
                    assert len(matched) == chunk["next_offset"] < 1024
                assert matched == pages(cli, "lines", "dex-read-decompilation", bid, ci, mi, pin)
                checked += 1
            result = call("find_dex_methods", path=file, name="mix", limit=1)
            assert result["next_offset"] == 1
            if compare_search:
                assert result == cli("dex-find", "mix", "--binary-id", bid, "--limit", 1)
        apk = samples / "members.apk"
        parent = cli("import", apk)["binary_id"]
        rows = []
        for offset in range(4):
            source = {"path": apk.name} if not offset else {"binary_id": parent}
            result = call("find_dex_methods", **source, name="mix", offset=offset, limit=1)
            stats = result["apk_search"]
            assert result["status"] == "partial" and result["total"] == 4
            assert [stats[k] for k in ("members_total", "members_searched", "members_skipped")] == [3, 2, 1]
            assert stats["issues"][0]["name"] == "classes2.dex"
            assert stats["container_binary_id"] == parent
            assert result["next_offset"] == (offset + 1 if offset < 3 else None)
            if compare_search:
                cli_source = ("--binary-id", parent) if offset else ("--path", apk)
                actual = cli("dex-find", "mix", *cli_source, "--offset", offset, "--limit", 1)
                assert actual == result, (actual, result)
            row = result["methods"][0]
            assert row["member"]["origin_id"]
            selected = {k: row[k] for k in ("binary_id", "class_index", "method_index")}
            assert call("decompile_dex_method", **selected)["status"] == "complete"
            rows.append(row["member"]["name"])
        assert rows == ["classes.dex"] * 2 + ["classes3.dex"] * 2
        one = call("find_dex_methods", binary_id=parent, image="classes3.dex",
                   name="mix", class_descriptor="LPeer;")
        assert one["total"] == 1 and one["methods"][0]["class_index"] == 1
        assert checked == 32 and len(rows) == 4
        print("Matched", checked, "CLI, MCP and sweep pins, with", len(rows), "paged APK matches.")
    finally:
        timer.cancel()
        client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--before-cli-search", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="zda-dex-mcp-") as temp:
        run(args.exe.resolve(), args.server.resolve(), args.corpus, Path(temp), not args.before_cli_search)
