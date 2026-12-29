#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""End-to-end check using exclusively self-generated DEX files and a ZIP."""
import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from threading import Timer

from synthetic import MIB, catch_table, generate, package, shared_switch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scorecard"))
from mcpclient import Mcp  # noqa: E402


class CLI:
    def __init__(self, exe, store, stats=None):
        self.exe = exe
        self.store = store
        self.stats = stats

    def __call__(self, *args):
        command = [self.exe, *map(str, args)]
        if args[0] != "inspect":
            command.extend(["--store", self.store])
        timed = (self.stats is not None and sys.platform == "linux"
                 and Path("/usr/bin/time").is_file())
        if timed:
            command = ["/usr/bin/time", "-f", "max_rss_kib=%M", *command]
        start = time.monotonic()
        p = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, timeout=300)
        assert not p.returncode, (args[0], p.returncode, p.stderr[-512:])
        if self.stats is not None:
            self.stats[args[0]] = stat = {"seconds": round(time.monotonic() - start, 3)}
            if timed:
                stat["max_rss_kib"] = int(p.stderr.rsplit("max_rss_kib=", 1)[1].strip())
        if args[0] == "apk-analyze" and "--all" in args:
            return json.loads(p.stdout.splitlines()[-1])["summary"]
        return json.loads(p.stdout)


def prior(exe, store, large, small):
    before = CLI(exe, store)
    result = {}
    for path in [small, large]:
        bid = before("import", path)["binary_id"]
        pin = before("dex-decompile", bid, 0, 0)
        layout = before("dex-persist", bid, 0, 0)
        result[path.name] = {
            "status": pin["status"], "lines": pin["line_count"],
            "layout_rows": layout["instruction_count"], "pin": pin["artifact_id"],
            "layout_pin": layout["artifact_id"],
        }
    return result


def verify_line(line, offset, info):
    expected = "1210" if offset == 0 else "0e00" if offset == info["rows"] - 1 else "b000"
    assert (line["file_offset"], line["unit_offset"], line["bytes_hex"]) == (
        info["first"] + offset * 2, offset, expected)
    assert line["reachable"] and not line["text"].startswith(("opaque", "invalid"))
    if offset == info["rows"] - 1:
        assert line["text"] == "return;"


def check_mcp(server, root, source, bid, pin, layout_pin, info, exhaustive):
    client = Mcp(server, root / "local", source.parent, tools="core,bytecode",
                 extra=("--no-local-session",), client="dex-stream")
    timer = Timer(600 + (info["rows"] // 8000 if exhaustive else 0), client.p.kill)
    timer.start()

    def call(name_, **kwargs):
        body, _, _, error = client.call(name_, **kwargs)
        assert not error, (name_, error)
        return body

    try:
        inspected = call("inspect_artifact", path=source.name, limit=1)
        assert inspected["binary_id"] == bid
        assert inspected["observed"]["dex"]["classes"]["total"] == 1
        assert call("find_dex_methods", binary_id=bid, name="work")["total"] == 1
        selector = dict(binary_id=bid, class_index=0, method_index=0)
        tail = call("read_dex_method_instructions", **selector, offset=info["rows"]-1, limit=1)
        assert tail["instructions"]["items"][0]["file_offset"] == info["last"]
        pinned = call("persist_dex_method", **selector)
        assert pinned["artifact_id"] == layout_pin
        assert pinned["instruction_array_decoded"] and pinned["instruction_count"] == info["rows"]
        raw_offset = 0 if exhaustive else info["rows"] - 1
        raw_pages = raw_count = 0
        while raw_offset is not None:
            raw = call("read_dex_method_artifact", **selector, artifact_id=layout_pin,
                       offset=raw_offset, limit=64)
            rows = raw["instructions"]
            assert raw["offset"] == raw_offset and 1 <= len(rows) <= 64
            for i, item in enumerate(rows, raw_offset):
                word = 0x1012 if i == 0 else 0x000e if i == info["rows"] - 1 else 0x00b0
                assert (item["unit_offset"], item["file_offset"], item["opcode_unit"],
                        item["code_units"]) == (i, info["first"] + i * 2, word, 1)
            raw_count += len(rows)
            raw_pages += 1
            end = raw_offset + len(rows)
            raw_offset = raw["next_offset"]
            assert raw_offset == (None if end == info["rows"] else end)
        assert raw_count == (info["rows"] if exhaustive else 1)
        plan = call("prepare_dex_sweep", binary_id=bid)
        sweep = dict(binary_id=bid, sweep_id=plan["sweep_id"])
        assert call("run_dex_sweep_slice", **sweep, max_methods=2)["complete"] == 1
        saved = call("read_dex_sweep", **sweep)["entries"][0]["result"]
        assert saved["artifact_id"] == pin
        assert call("decompile_dex_method", **selector)["artifact_id"] == pin
        offset, pages, verified = (0 if exhaustive else info["rows"]-1), 0, 0
        while offset is not None:
            page = call("read_dex_decompilation", **selector, artifact_id=pin,
                        offset=offset, limit=64)
            pages += 1
            assert page["offset"] == offset and 1 <= len(page["lines"]) <= 64
            for i, line in enumerate(page["lines"]):
                verify_line(line, offset + i, info)
                verified += 1
            end = offset + len(page["lines"])
            offset = page["next_offset"]
            assert offset == (None if end == info["rows"] else end)
        assert verified == (info["rows"] if exhaustive else 1)
        return {"pages": pages, "verified_lines": verified, "pin_matches_cli": True,
                "layout_pages": raw_pages, "verified_instructions": raw_count}
    finally:
        timer.cancel()
        client.close()


def check_archive(exe, root, file, tiny, size):
    archive = root / "generated.zip"
    package(archive, [file, tiny])
    run = CLI(exe, root / "archive")
    result = run("dex-find", "work", "--path", archive)
    search_count, searches = 0, 0
    while True:
        searches += 1
        search_count += result["total"]
        assert not result["apk_search"]["members_skipped"]
        cursor = result["next_member_offset"]
        if cursor is None:
            break
        assert cursor > result["apk_search"]["member_offset"]
        result = run("dex-find", "work", "--path", archive, "--member-offset", cursor)
    assert search_count == 2
    offset, members, pages = 0, [], 0
    while offset is not None:
        win = run("apk-analyze", "--path", archive, "--offset", offset, "--max-methods", 1)
        pages += 1
        members.extend(win["members"])
        assert win["next_offset"] is None or win["next_offset"] > offset
        offset = win["next_offset"]
    assert [m["index"] for m in members] == [0, 1, 2]
    assert members[1]["status"] == "complete", members[1].get("message")
    if size > 256*MIB:
        assert searches == 2 and pages == 3
        assert members[1]["size"] == size
    full = run("apk-analyze", "--path", archive, "--all", "--workers", 2)
    assert full["dex_methods"]["complete"] == 2 and full["budget_exclusions"] == 0, full
    limited = run("apk-analyze", "--path", archive, "--all", "--max-expanded-bytes", MIB)
    assert limited["budget_exclusions"] == 1 and limited["admitted_bytes"] <= MIB, limited
    return {"member_pages": pages, "search_pages": searches, "matches": search_count,
            "complete_methods": full["dex_methods"]["complete"],
            "excluded_with_1_mib_budget": limited["budget_exclusions"]}


def check_catches(exe, server, root, source, before):
    """Compare every catch entry with its type, address and raw LEB128 bytes."""
    path = source / "catches.dex"
    info = catch_table(path)
    data = path.read_bytes()
    run = CLI(exe, root / "handlers")
    bid = run("import", path)["binary_id"]
    key = (bid, 0, 0)
    if before:
        old = CLI(before, root / "old-handlers")
        assert old("import", path)["binary_id"] == bid
        info["before_status"] = old("dex-decompile", *key)["status"]
    result = run("dex-decompile", *key)
    assert result["status"] == "complete" and not result["diagnostics"], result["diagnostics"]
    assert result["line_count"] == info["rows"] and result["decoded_code_units"] == info["rows"]
    pin = result["artifact_id"]
    read = ("dex-read-decompilation", *key, pin)
    for i in [0, info["short"]-1, info["short"], info["regions"]-1]:
        row = run(*read, "--offset", i, "--limit", 1)["lines"][0]
        region = row["exception_region"]
        assert (region["start_unit"], region["end_unit_exclusive"]) == (i, i+1)
        if i < info["short"]:
            assert region["targets"][0]["kind"] == "catch_all"
            assert region["targets"][0]["target_unit"] == info["regions"]+1+2*i
            continue
        assert region["handler_file_offset"] == info["handler_file_offset"]
        assert region["handler_bytes_hex"] == data[info["handler_file_offset"]:info["body"]].hex()
        assert region["target_pages"] == dict(first_page=0, page_count=result["handler_page_count"],
                                               target_count=info["typed"]+1)
    last = run(*read, "--offset", info["rows"]-2, "--limit", 2)
    assert last["next_offset"] is None and len(last["lines"]) == 2
    assert all(row["handler_reachable"] and not row["reachable"] for row in last["lines"])
    assert "caught_exception" in last["lines"][0]["text"]

    def verify(get):
        offset, idx, at = 0, 0, info["body"]
        while offset is not None:
            body = get(offset)
            assert body["handler_pages"] and body["offset"] == offset and body["lines"]
            for page in body["lines"]:
                assert page["handler_file_offset"] == info["handler_file_offset"]
                assert page["first_page"] == 0 and page["first_target"] == idx
                assert page["target_count"] == info["typed"]+1
                assert page["file_offset"] == at
                payload = bytes.fromhex(page["bytes_hex"])
                assert payload == data[at:at+len(payload)]
                at += len(payload)
                for target in page["targets"]:
                    assert target["target_unit"] == info["first"]+2*idx
                    if idx < info["typed"]:
                        assert target["kind"] == "typed" and target["type_index"] == idx
                        assert target["descriptor_preview"] == f"LCatch{idx:05d};"
                    else:
                        assert idx == info["typed"] and target["kind"] == "catch_all"
                    idx += 1
            end = offset + len(body["lines"])
            offset = body["next_offset"]
            assert offset == (None if end == result["handler_page_count"] else end)
        assert at == info["end"] and idx == info["typed"]+1
        return idx

    info["pages"] = result["handler_page_count"]
    info["cli_targets"] = verify(lambda off: run(*read, "--handler-pages", "--offset", off, "--limit", 64))
    if server:
        client = Mcp(server, root / "catch-session", source, tools="core,bytecode",
                     extra=("--no-local-session",), client="dex-catches")
        watchdog = Timer(180, client.p.kill)
        watchdog.start()
        try:
            def call(tool, **kwargs):
                body, _, _, error = client.call(tool, **kwargs)
                assert not error, (tool, error)
                return body
            assert call("inspect_artifact", path=path.name, limit=1)["binary_id"] == bid
            selector = dict(binary_id=bid, class_index=0, method_index=0)
            assert call("decompile_dex_method", **selector)["artifact_id"] == pin
            persisted = dict(**selector, artifact_id=pin)
            info["mcp_targets"] = verify(lambda off: call("read_dex_decompilation", **persisted,
                                          offset=off, handler_pages=True, limit=64, max_reply_bytes=8192))
            assert call("read_dex_decompilation", **persisted, offset=0, limit=1)["lines"][0]["unit_offset"] == 0
        finally:
            watchdog.cancel()
            client.close()
    return info


def check_switches(exe, server, root, source, before):
    """Check distinct destinations for each user and every original table key."""
    result = {}
    for sparse in [False, True]:
        name = "sparse" if sparse else "packed"
        path = source / f"{name}.dex"
        info = shared_switch(path, sparse=sparse)
        expected = path.read_bytes()
        run = CLI(exe, root / name)
        bid = run("import", path)["binary_id"]
        key = (bid, 0, 0)
        if before:
            old = CLI(before, root / name)
            prior = old("dex-decompile", *key)
            info["before"] = prior["status"]
        current = run("dex-decompile", *key)
        assert current["status"] == "complete" and not current["diagnostics"], current["diagnostics"]
        assert current["decoded_code_units"] == info["units"]
        pin = current["artifact_id"]
        if before:
            old_page = run("dex-read-decompilation", *key, prior["artifact_id"], "--limit", 1)
            assert old_page["artifact"]["status"] == info["before"]
        read = ("dex-read-decompilation", *key, pin)
        info["after"] = current["status"]
        info["profile"] = current["schema_version"]

        def verify(fetch):
            offset = unit = users = cases = returns = pages = 0
            while offset is not None:
                body = fetch(offset)
                assert body["offset"] == offset and body["lines"]
                pages += 1
                for line in body["lines"]:
                    assert line["unit_offset"] == unit
                    at = info["first"] + unit * 2
                    raw = bytes.fromhex(line["bytes_hex"])
                    assert line["file_offset"] == at and len(raw) == 2 * line["code_units"]
                    assert raw == expected[at:at+len(raw)]
                    text = line["text"]
                    if unit < info["table"]:
                        assert line["reachable"]
                        if unit == 1 + users * 5 and users < info["uses"]:
                            assert text == (f"switch_table(v0, L{info['table']}, "
                                            f"base=L{unit}, default=L{unit+3});")
                            users += 1
                        if text == "return;":
                            returns += 1
                    else:
                        assert not line["reachable"]
                        if ".cases[" in text:
                            assert text.startswith(f"L{info['table']}.cases[{cases}..]")
                            for k, d in re.findall(r"case (-?\d+): goto base([+-]\d+);", text):
                                assert int(k) == info["first_key"] + cases * (2 if sparse else 1)
                                assert int(d) == (4 if cases + 1 == info["cases"] else 3)
                                cases += 1
                    unit += line["code_units"]
                end = offset + len(body["lines"])
                offset = body["next_offset"]
                assert offset == (None if end == current["line_count"] else end)
            assert (unit, users, cases) == (info["units"], info["uses"], info["cases"])
            assert returns == users + 1
            return dict(pages=pages, uses=users, returns=returns, cases=cases)

        info["cli"] = verify(lambda off: run(*read, "--offset", off, "--limit", 64))
        if server:
            client = Mcp(server, root / f"{name}-session", source, tools="core,bytecode",
                         extra=("--no-local-session",), client=f"dex-{name}")
            watchdog = Timer(180, client.p.kill)
            watchdog.start()
            try:
                def call(tool, **kwargs):
                    body, _, _, error = client.call(tool, **kwargs)
                    assert not error, (tool, error)
                    return body
                assert call("inspect_artifact", path=path.name, limit=1)["binary_id"] == bid
                selector = dict(binary_id=bid, class_index=0, method_index=0)
                plan = call("prepare_dex_sweep", binary_id=bid)
                sweep = dict(binary_id=bid, sweep_id=plan["sweep_id"])
                assert call("run_dex_sweep_slice", **sweep, max_methods=2)["complete"] == 1
                saved = call("read_dex_sweep", **sweep)["entries"][0]["result"]
                assert saved["artifact_id"] == pin
                info["mcp"] = verify(lambda off: call("read_dex_decompilation", **selector,
                                     artifact_id=pin, offset=off, limit=64))
            finally:
                watchdog.cancel()
                client.close()
        result[name] = info
    return result


def run(args, root):
    source = root / "input"
    source.mkdir()
    large, small, tiny = [source / f"{name}.dex" for name in ("large", "small", "tiny")]
    info = generate(large, args.mib * MIB, args.rows)
    generate(small, 32, args.rows)
    generate(tiny, 32, 7)
    assert info["first"] > 64 * MIB
    store = root / "store"
    report = {"fixture": info, "catches": check_catches(args.exe, args.server, root, source, args.before),
              "switches": check_switches(args.exe, args.server, root, source, args.before)}
    if args.before:
        report["before"] = prior(args.before, store, large, small)
    report["processes"] = stats = {}
    cli = CLI(args.exe, store, stats)
    assert cli("inspect", large)["dex"]["classes"]["total"] == 1
    bid = cli("import", large)["binary_id"]
    assert cli("dex-find", "work", "--binary-id", bid)["total"] == 1
    select = (bid, 0, 0)
    tail = cli("dex-method-instructions", *select, "--offset", args.rows-1, "--limit", 1)
    assert tail["instructions"]["items"][0]["file_offset"] == info["last"]
    layout = cli("dex-persist", *select)
    assert layout["instruction_array_decoded"] and layout["instruction_count"] == args.rows
    saved = cli("dex-read", *select, layout["artifact_id"], "--offset", args.rows-1)
    assert saved["instructions"][0]["file_offset"] == info["last"]
    result = cli("dex-decompile", *select)
    assert result["status"] == "complete" and result["line_count"] == args.rows, result
    assert result["decoded_code_units"] == args.rows and not result["diagnostics"]
    pin = result["artifact_id"]
    report["after"] = {"status": result["status"], "lines": result["line_count"],
                       "layout_rows": layout["instruction_count"], "pin": pin}
    parts = sorted(store.rglob(f"dex-pages-{pin}-*.seg"),
                   key=lambda p: int(p.stem.rsplit("-", 1)[1], 16))
    sizes = [part.stat().st_size for part in parts]
    if parts:
        assert [p.name for p in parts] == [f"dex-pages-{pin}-{i:x}.seg" for i in range(len(parts))]
        assert all(n == 32 * MIB for n in sizes[:-1]) and 0 < sizes[-1] <= 32 * MIB
    if args.require_gib:
        assert len(parts) > 32 and sum(sizes) > 1024 * MIB, "increase --rows to cross 1 GiB"
    report["after"].update(segments=len(parts), segmented_bytes=sum(sizes))
    for start in [0, 63, 4095, 8191, 16383, 65535, 262143, 999999, 1048575, args.rows-1]:
        if start >= args.rows:
            continue
        sliced = cli("dex-read", *select, layout["artifact_id"], "--offset", start, "--limit", 4)
        assert len(sliced["instructions"]) == min(args.rows-start, 4)
        for i, row in enumerate(sliced["instructions"], start):
            assert row["file_offset"] == info["first"] + 2*i and row["unit_offset"] == i
        page = cli("dex-read-decompilation", *select, pin, "--offset", start, "--limit", 4)
        assert len(page["lines"]) == min(args.rows-start, 4)
        for i, line in enumerate(page["lines"]):
            verify_line(line, start+i, info)
    if len(parts) >= 2:
        # A missing page segment is an error, never an empty page or a prefix success.
        # Touch only a temporary fixture, and restore it before checking pin reuse.
        missing = parts[0].with_suffix(".hold")
        parts[0].rename(missing)
        try:
            read = subprocess.run([args.exe, "dex-read-decompilation", bid, "0", "0", pin,
                                   "--limit", "1", "--store", store], capture_output=True, timeout=30)
            assert read.returncode > 0, read.returncode
            error = json.loads(read.stdout)
            assert error["status"] == "error" and error["message"] and "lines" not in error
        finally:
            missing.rename(parts[0])
        first = cli("dex-read-decompilation", *select, pin, "--limit", 1)
        verify_line(first["lines"][0], 0, info)
        report["missing_segment_rejected"] = True
    other = CLI(args.exe, store)
    for path in [small, large]:
        bid2 = other("import", path)["binary_id"]
        current = other("dex-decompile", bid2, 0, 0)
        assert current["status"] == "complete" and current["line_count"] == args.rows
        if args.before:
            old = report["before"][path.name]
            assert current["artifact_id"] != old["pin"]
            page = other("dex-read-decompilation", bid2, 0, 0, old["pin"], "--limit", 1)
            assert page["artifact"]["line_count"] == old["lines"]
            old_layout = other("dex-read", bid2, 0, 0, old["layout_pin"], "--limit", 1)
            assert old_layout["artifact"]["instruction_count"] == old["layout_rows"]
    batch = CLI(args.exe, root / "batch")
    assert batch("import", large)["binary_id"] == bid
    sid = batch("dex-sweep-prepare", bid)["sweep_id"]
    assert batch("dex-sweep-run", bid, sid, "--all", "--workers", 2)["complete"] == 1
    assert batch("dex-sweep-page", bid, sid)["entries"][0]["result"]["artifact_id"] == pin
    report["sweep_matches_targeted"] = True
    if args.server:
        report["mcp"] = check_mcp(args.server, root, large, bid, pin, layout["artifact_id"],
                                  info, args.all_pages)
    report["archive"] = check_archive(args.exe, root, large, tiny, info["size"])
    return report


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("checks require assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--server", type=Path)
    parser.add_argument("--rows", type=int, default=100003)
    parser.add_argument("--mib", type=int, default=65)
    parser.add_argument("--require-gib", action="store_true",
                        help="Require and verify >1 GiB of segmented pseudocode for one method")
    parser.add_argument("--all-pages", action="store_true", help="Read and verify every saved line over MCP")
    args = parser.parse_args()
    if args.rows <= 65536 or args.mib < 64 or args.mib*MIB + 2*args.rows + 4096 >= 2**32:
        parser.error("use >65536 rows and >=64 MiB padding within a single 32-bit DEX extent")
    assert not args.all_pages or args.server
    with tempfile.TemporaryDirectory(prefix="zda-synthetic-dex-") as temp:
        print(json.dumps(run(args, Path(temp)), indent=2, sort_keys=True))
