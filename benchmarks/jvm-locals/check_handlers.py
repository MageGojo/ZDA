# Modified by apizero for ZDA. See NOTICE.
"""Compare ordered JVM exception evidence to javap and executable source."""
import argparse
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Timer

from check_v4 import method_pair
from compare import Method
from fixtures import SUFFIX, digest, run
from verify import Answers, Mcp, invoke

HANDLERS = 132


def fixture(jdk, directory):
    source = directory / "ManyHandlers.java"
    with source.open("x", encoding="ascii", newline="\n") as out:
        out.write("public final class ManyHandlers {\n")
        out.write("  static int fold(int x) {\n    int sum = 0;\n")
        for i in range(HANDLERS):
            out.write(f"    try {{ sum += {1000 + 7 * i} / (x - {i}); }}\n")
            out.write(f"    catch (ArithmeticException ex) {{ sum += {i + 2}; }}\n")
        out.write("    return sum;\n  }\n")
        out.write("""  public static void main(String[] args) {
    for (int i = -160; i <= 352; i++) System.out.println(fold(i));
  }
}
""")
    run(jdk / ("javac" + SUFFIX), "--release", "17", "-g:none", "-d", directory, source)
    return directory / "ManyHandlers.class"


def table(jdk, path):
    text = run(jdk / ("javap" + SUFFIX), "-J-Duser.language=en", "-J-Duser.country=US",
               "-J-Dfile.encoding=UTF-8", "-c", "-p", path)
    triples = re.findall(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+Class java/lang/ArithmeticException\s*$",
                         text, re.MULTILINE)
    assert len(triples) == HANDLERS
    return [tuple(map(int, row)) for row in triples]


def pages(check, method, handlers, *, mcp, budget=None):
    key = method["binary_id"]
    pin = method["artifact_id"]
    field = "entries" if handlers else "lines"
    items = []
    count = 0
    while True:
        offset = len(items)
        if mcp:
            params = {"handler_offset" if handlers else "offset": offset}
            if budget is not None:
                params["max_reply_bytes"] = budget
            page, size, _, error = check.server.poll(
                "read_jvm_decompilation", binary_id=key, method_index=1,
                artifact_id=pin, limit=64, **params)
            assert not error and size <= (budget or 16384), (error, size, offset)
            check.calls["mcp_" + field] += 1
        else:
            page = check.cli("jvm-read-decompilation", key, 1, pin,
                             "--handler-offset" if handlers else "--offset", offset,
                             "--limit", 64)
            check.calls["cli_" + field] += 1
        count += 1
        if handlers:
            for name in ("binary_id", "artifact_id", "method_index", "schema_version", "status"):
                assert page[name] == method[name]
            code = method["method"]["code"]
            assert page["code_length"] == code["byte_length"]
            assert page["table_file_offset"] == code["exception_table_offset"]
            assert page["declared_count"] == code["exception_table_count"] == HANDLERS
            total = 64 if method["schema_version"] == 5 else HANDLERS
            assert page["available_count"] == total
        else:
            total = method["line_count"]
            assert page["artifact"] == method
        assert page["offset"] == offset
        assert 0 < len(page[field]) <= 64
        items.extend(page[field])
        if page["next_offset"] is None:
            assert len(items) == total
            return items, count
        assert page["next_offset"] == len(items) < total


def compare_pages(check, method, handlers):
    expected, cli = pages(check, method, handlers, mcp=False)
    other, mcp = pages(check, method, handlers, mcp=True)
    assert expected == other
    counts = {"cli": cli, "mcp": mcp}
    if handlers:
        small, counts["mcp_2048"] = pages(check, method, handlers, mcp=True, budget=2048)
        assert small == expected and counts["mcp_2048"] > cli
    return expected, counts


def reject_cursors(check, method):
    key = method["binary_id"]
    pin = method["artifact_id"]
    for offset, extra in [(0, {"offset": 0}), (HANDLERS + 1, {})]:
        args = ["--handler-offset", str(offset)] + (["--offset", "0"] if extra else [])
        bad = subprocess.run([check.exe, "jvm-read-decompilation", key, "1", pin,
                              *args, "--store", check.store], capture_output=True, timeout=60)
        assert bad.returncode != 0
        body, _, _, error = check.server.poll(
            "read_jvm_decompilation", binary_id=key, method_index=1, artifact_id=pin,
            handler_offset=offset, **extra)
        assert error and body["status"] == "failed"
        assert ("mutually exclusive" if extra else "exceeds") in body["message"]
        check.calls["invalid_cursor_pairs"] += 1


def check_one(check, path, jdk, damaged):
    raw = path.read_bytes()
    triples = table(jdk, path)
    key = check.image(path)
    before, after = check.sweep(key, prior_version=5)
    old_pin, pin, method = method_pair(check, key, 1, before[1], after[1])
    assert before[1]["result"]["status"] == "partial"
    assert method["status"] == after[1]["result"]["status"] == ("failed" if damaged else "complete")
    # Independent store. Also ask the old producer to create its own artifact
    # there so the MCP reader has to use both versions under the same ID.
    historical = invoke(check.old, "jvm-decompile", key, 1, store=check.store.parent / "ipc/store")
    assert historical["artifact_id"] == old_pin and historical["schema_version"] == 5
    old_rows, old_pages = compare_pages(check, historical, True)
    assert historical["status"] == "partial" and historical["exception_table"] == old_rows
    assert check.cli("jvm-read-decompilation", key, 1, old_pin, "--limit", 1)["artifact"] == historical
    legacy = check.mcp("read_jvm_decompilation", binary_id=key, method_index=1,
                       artifact_id=old_pin, offset=0, limit=1, max_reply_bytes=262144)
    assert legacy["artifact"] == historical
    rows, handler_pages = compare_pages(check, method, True)
    lines, code_pages = compare_pages(check, method, False)
    assert rows[:64] == old_rows
    inline = len(method["exception_table"])
    assert 0 < inline < 64 and rows[:inline] == method["exception_table"]
    code = method["method"]["code"]
    first = code["file_offset"]
    end = first + code["byte_length"]
    assert code["exception_table_offset"] == end + 2
    assert struct.unpack_from(">H", raw, end)[0] == HANDLERS
    assert method["decoded_bytes"] == code["byte_length"]
    assert b"".join(bytes.fromhex(r["bytes_hex"]) for r in lines) == raw[first:end]
    for n, (entry, triple) in enumerate(zip(rows, triples, strict=True)):
        pos = end + 2 + n * 8
        assert entry["file_offset"] == pos
        actual = tuple(entry[k] for k in ("start_offset", "end_offset", "handler_offset"))
        assert actual == triple
        assert struct.unpack_from(">4H", raw, pos) == (*actual, entry["catch_type_index"])
        name = entry["catch_type"]
        start = name["file_offset"]
        assert raw[start:start + name["byte_length"]].decode() == name["value"]
        assert name["value"] == "java/lang/ArithmeticException" and entry["catch_type_index"] > 0
    result = {"binary_id": key, "v5": historical["status"], "v5_pin": old_pin,
              "v6": method["status"], "v6_pin": pin, "v5_handler_pages": old_pages,
              "code_pages": code_pages, "handler_pages": handler_pages, "handlers": len(rows),
              "v5_handlers": len(old_rows), "inline": inline, "code_bytes": code["byte_length"],
              "instructions": len(lines), "diagnostics": method["diagnostics"]}
    java = [jdk / ("java" + SUFFIX), "-Xverify:all", "-cp", path.parent, path.stem]
    if damaged:
        assert rows[-1]["handler_offset"] == code["byte_length"]
        assert any("not an instruction boundary" in d for d in method["diagnostics"])
        bad = subprocess.run(java, capture_output=True, timeout=60)
        assert bad.returncode and b"ClassFormatError" in bad.stderr, bad.stderr[:200]
        result["jvm"] = "ClassFormatError"
    else:
        reject_cursors(check, method)
        engine = Method({**method, "exception_table": rows}, lines, max_steps=len(lines) + 1)
        expected = list(map(int, run(*java).splitlines()))
        actual = [engine(i, 0) for i in range(-160, 353)]
        assert expected == actual and engine.caught == HANDLERS
        assert engine.visited == engine.code.keys()
        result.update(integer_comparisons=len(actual), caught=engine.caught,
                      visited=len(engine.visited), jvm="accepted")
    return result, code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "bin_dir", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    args = parser.parse_args()
    args.current_version = 6
    assert __debug__ and not args.report.exists()
    with TemporaryDirectory(prefix="jvm-handlers-") as tmp:
        root = Path(tmp)
        samples = root / "samples"
        samples.mkdir()
        path = fixture(args.jdk_bin, samples)
        server = args.bin_dir / ("zda-mcp" + SUFFIX)
        mcp = Mcp(server, root / "ipc", samples, tools="core,bytecode",
                  extra=("--no-local-session",), client="jvm-check-handlers")
        deadline = Timer(1200, mcp.p.kill)
        deadline.start()
        try:
            check = Answers(samples, root / "cli", args, mcp)
            valid, code = check_one(check, path, args.jdk_bin, False)
            print(valid["v5"], "->", valid["v6"], valid["integer_comparisons"], valid["caught"])
            broken = samples / "invalid" / path.name
            broken.parent.mkdir()
            raw = bytearray(path.read_bytes())
            pos = code["exception_table_offset"] + 8 * (HANDLERS - 1) + 4
            struct.pack_into(">H", raw, pos, code["byte_length"])
            broken.write_bytes(raw)
            invalid, _ = check_one(check, broken, args.jdk_bin, True)
            print(invalid["v5"], "->", invalid["v6"], invalid["jvm"])
            report = {"system": platform.platform(), "cli_sha256": digest(check.exe),
                      "before_sha256": digest(check.old), "mcp_sha256": digest(server),
                      "jdk": run(args.jdk_bin / ("javac" + SUFFIX), "-version").strip(),
                      "source_sha256": digest(path.with_suffix(".java")),
                      "comparisons": dict(check.calls), "valid": valid, "invalid": invalid}
        finally:
            deadline.cancel()
            mcp.close()
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()
