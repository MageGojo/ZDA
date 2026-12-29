# Modified by APIzero for ZDA. See NOTICE.
"""Compile local record and long-method fixtures and compare v3 with v4 or newer."""

import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import re
from tempfile import TemporaryDirectory
from threading import Timer

from fixtures import HERE, SUFFIX, digest, disassembly, run
from jdk_corpus import read_method
from verify import Answers, Mcp, counts

RECORD = re.compile(r"\b(record_equals|record_hash_code|record_to_string)"
                    r"\(class=#(\d+), fields=\[([#0-9, ]*)\]\)")
NAMES = {"record_equals": "equals", "record_hash_code": "hashCode", "record_to_string": "toString"}


def method_pair(check, key, index, old, new):
    assert old["method_index"] == new["method_index"] == index
    assert old["class_binary_id"] == new["class_binary_id"] == key
    old_pin, pin = (e["result"]["artifact_id"] for e in [old, new])
    assert old_pin != pin
    current = check.cli("jvm-decompile", key, index)
    assert current == check.mcp("decompile_jvm_method", binary_id=key, method_index=index)
    assert current["artifact_id"] == pin and current["schema_version"] == check.current_version
    check.calls["method_pairs"] += 1
    return old_pin, pin, current


def check_record(check, path, javap, plans):
    listing = disassembly(javap, path)
    raw = path.read_bytes()
    key = check.image(path)
    before, after = check.sweep(key, 3)
    text = run(javap, "-J-Dfile.encoding=UTF-8", "-J-Duser.language=en", "-p", "-v", path)
    declared = re.search(r"this_class:\s+#(\d+)\s+// (\S+)", text)
    class_index, host = declared.groups()
    assert host == path.stem
    # Resolve the returned CP handle indices independently using javap.
    getters = {index: (owner, field) for index, owner, field in re.findall(
        r"#(\d+) = MethodHandle\s+1:#\d+\s+// REF_getField ([^.\s]+)\.([^:\s]+):", text)}
    identified = []
    instructions = 0
    for i, ((descriptor, ops), old, new) in enumerate(zip(listing, before, after, strict=True)):
        old_pin, pin, direct = method_pair(check, key, i, old, new)
        historical, original = check.pinned(key, i, old_pin, False)
        current, lines = check.pinned(key, i, pin, True)
        assert historical["schema_version"] == 3 and direct == current
        assert current["method"]["descriptor"]["value"] == descriptor
        assert [(r["offset"], r["mnemonic"]) for r in lines] == ops
        assert current["status"] == "complete", (host, i, current["diagnostics"])
        instructions += len(lines)
        changed = 0
        for first, last in zip(original, lines, strict=True):
            start = last["file_offset"]
            assert raw[start:start + last["byte_length"]].hex() == last["bytes_hex"]
            if first == last:
                continue
            changed += 1
            assert last["mnemonic"] == "invokedynamic" and "unresolved_bootstrap" in first["text"]
            assert {**first, "text": last["text"]} == last
            match = RECORD.search(last["text"])
            assert match, last["text"]
            operation, cp_index, fields = match.groups()
            assert cp_index == class_index
            assert NAMES[operation] == current["method"]["name"]["value"]
            indices = re.findall(r"#(\d+)", fields)
            assert len(indices) == len(getters) and set(indices) == set(getters)
            assert all(getters[index][0] == host for index in indices)
            ordered = ";".join(getters[index][1] for index in indices)
            plans.append("\t".join([host, operation, ordered]))
            identified.append(operation)
        assert changed <= 1
        assert historical["status"] == ("partial" if changed else "complete")
    expected = set(NAMES)
    if host.endswith("$Custom"):
        expected.remove("record_to_string")
    assert sorted(identified) == sorted(expected)
    return {"sha256": key, "methods": len(listing), "instructions": instructions,
            "before": counts(row["result"]["status"] for row in before),
            "after": counts(row["result"]["status"] for row in after), "recognized": identified}


def long_source(root, increments):
    statements = "\n".join(f"        value += {i};" for i in increments)
    source = root / "LongBody.java"
    source.write_text("""public class LongBody {
    static int compute(int value) {
""" + statements + """
        return value;
    }
    public static void main(String[] args) {
        for (int i = -2048; i < 2048; ++i) {
            int value = i * 0x5ac3441b;
            System.out.println(value + " " + compute(value));
        }
    }
}
""", encoding="ascii")
    return source


def long_check(check, path, java, javap, increments):
    key = check.image(path)
    previous, current = check.sweep(key, 3)
    raw = path.read_bytes()
    listing = disassembly(javap, path)
    assert len(previous) == len(listing) == len(current)
    target = next(i for i, row in enumerate(listing) if row[0] == "(I)I")
    old, new = previous[target], current[target]
    _, pin, direct = method_pair(check, key, target, old, new)
    historical, original = read_method(check.cli, old, raw)
    actual, lines = read_method(check.cli, new, raw)
    assert actual == direct and historical["schema_version"] == 3
    assert historical["status"] == "partial" and actual["status"] == "complete"
    assert len(original) == 16384 and lines[:len(original)] == original
    assert [(line["offset"], line["mnemonic"]) for line in lines] == listing[target][1]
    assert actual["decoded_bytes"] == actual["method"]["code"]["byte_length"]
    assert [r["text"] for r in lines[-2:]] == ["s0 = l0", "return s0"]
    deltas = [int(re.fullmatch(r"l0 = iinc\(l0, (-?\d+)\)", row["text"])[1])
              for row in lines[:-2]]
    assert deltas == increments
    offset, pages = 0, 0
    while offset < len(lines):
        page = check.mcp("read_jvm_decompilation", binary_id=key, method_index=target,
                         artifact_id=pin, offset=offset, limit=64)
        assert page["artifact"] == actual and page["offset"] == offset
        chunk = page["lines"]
        assert chunk and chunk == lines[offset:offset + len(chunk)]
        offset += len(chunk)
        pages += 1
        assert page["next_offset"] == (offset if offset < len(lines) else None)
    output = run(java, "-Xverify:all", "-cp", path.parent, "LongBody").splitlines()
    net = sum(deltas)
    assert len(output) == 4096
    for line in output:
        value, result = map(int, line.split())
        assert (value + net) & 0xffffffff == result & 0xffffffff
    return {"sha256": key, "index": target, "method_count": len(previous),
            "before_instructions": len(original), "after_instructions": len(lines),
            "before_bytes": historical["decoded_bytes"], "after_bytes": actual["decoded_bytes"],
            "mcp_pages": pages, "integer_comparisons": len(output), "net_increment": net}


def samples(args, root, storage):
    javac, java, javap = [args.jdk_bin / (n + SUFFIX) for n in ("javac", "java", "javap")]
    increments = [(i * 73 + 17) % 239 - 119 for i in range(18031)]
    source = long_source(root, increments)
    record = HERE / "RecordCases.java"
    run(javac, "--release", "17", "-encoding", "UTF-8", "-g:none", "-d", root, record, source)
    mcp = args.bin_dir / ("zda-mcp" + SUFFIX)
    server = Mcp(mcp, storage / "ipc", root, tools="core,bytecode",
                 extra=("--no-local-session",), client="jvm-v4-check")
    deadline = Timer(1800, server.p.kill)
    deadline.start()
    try:
        check = Answers(root, storage / "cli", args, server)
        plans = []
        records = {p.stem: check_record(check, p, javap, plans)
                   for p in sorted(root.glob("RecordCases$*.class"))}
        assert len(records) == 6
        model = root / "field-order.tsv"
        model.write_text("\n".join(plans) + "\n", encoding="utf8")
        totals = run(java, "-Xverify:all", "-cp", root, "RecordCases", model).split()
        expected = Counter(line.split("\t")[1] for line in plans)
        assert list(map(int, totals)) == [expected["record_equals"] * 64 * 66,
                                         expected["record_hash_code"] * 64,
                                         expected["record_to_string"] * 64]
        print("checked record operations", len(plans), totals, flush=True)
        long_method = long_check(check, root / "LongBody.class", java, javap, increments)
        return {"system": platform.platform(), "jdk": run(javac, "-version").strip(),
                "cli_sha256": digest(check.exe), "mcp_sha256": digest(mcp),
                "before_sha256": digest(args.before), "source_sha256": digest(record),
                "long_source_sha256": digest(source), "records": records,
                "model_comparisons": dict(zip(NAMES, map(int, totals), strict=True)),
                "comparisons": dict(check.calls), "long_method": long_method}
    finally:
        deadline.cancel()
        server.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "bin_dir", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    parser.add_argument("--current-version", type=int, choices=(4, 5, 6), default=6)
    args = parser.parse_args()
    assert not args.report.exists()
    with TemporaryDirectory(prefix="jvm-v4-") as temp:
        root = Path(temp) / "inputs"
        root.mkdir()
        report = samples(args, root, Path(temp))
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    print(report["long_method"])


if __name__ == "__main__":
    main()
