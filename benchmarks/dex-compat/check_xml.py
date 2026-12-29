#!/usr/bin/env python3
# Modified by apizero for ZDA. See NOTICE.
"""Compare binary XML typed rows with official AAPT2 listings of local SDK members."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import ZipFile

from check import invoke


def digest(data):
    return sha256(data).hexdigest()


def listing(tool, file, name):
    raw = subprocess.check_output(
        [tool, "dump", "xmltree", "--file", name, file], timeout=30).decode("utf-8")
    records = []
    for line in raw.splitlines():
        line = line.lstrip()
        if line.startswith("E: "):
            match = re.fullmatch(r"E: (.+) \(line=(\d+)\)", line)
            assert match, (name, line)
            records.append(["E", match[1], int(match[2])])
        elif line.startswith("A: "):
            attr, sep, value = line[3:].partition("=")
            assert sep, (name, line)
            m = re.fullmatch(r"(.+)\((0x[\da-fA-F]{8})\)", attr)
            field, number = (m[1], int(m[2], 16)) if m else (attr, None)
            # Compare scalar values only where AAPT2's presentation is unambiguous.
            v = value.partition(" (Raw: ")[0]
            simple = v if re.fullmatch(r"(?:true|false|-?\d+|[@?]?0x[0-9a-fA-F]{8})", v) else None
            records.append(["A", field, number, simple])
    assert records and records[0][0] == "E", name
    return records


def members(jar):
    for info in jar.infolist():
        if info.filename.endswith(".xml"):
            data = jar.read(info)
            if data.startswith(b"\x03\x00\x08\x00"):
                yield info.filename, data


def capture(tool, apk, directory):
    # AAPT2 eagerly opens the full framework resource table for each dump.
    # Repack only the original unmodified XML bytes to avoid that unrelated
    # work. Do not store source XML or reference listings in the repository.
    tool_version = subprocess.check_output([tool, "version"], stderr=subprocess.STDOUT).decode().strip()
    ref = {"tool": tool_version, "archive": digest(apk.read_bytes()), "files": {}}
    with ZipFile(apk) as z:
        inputs = {}
        for name, data in members(z):
            assert name not in inputs, name
            inputs[name] = data
    assert inputs
    xml_zip = directory / "xml-only.apk"
    with ZipFile(xml_zip, "x") as z:
        for name, data in inputs.items():
            z.writestr(name, data)
    for i, (name, data) in enumerate(inputs.items()):
        rows = listing(tool, xml_zip, name)
        if i in (0, len(inputs) // 2, len(inputs) - 1):
            assert rows == listing(tool, apk, name)
        ref["files"][name] = [digest(data), rows]
    return ref


def qualified(name):
    local = name["local"]["text"]
    ns = name["namespace"]
    return (ns["text"] + ":" if ns else "") + local


def checked_rows(exe, root, path, content):
    cursor = 0
    rows = []
    while True:
        page = invoke(exe, "android-xml", "--binary-id", digest(content), "--offset", cursor,
                      "--limit", 64, store=root) if cursor else invoke(
            exe, "android-xml", "--path", path, "--limit", 64, store=root)
        assert page["binary_id"] == digest(content) and page["offset"] == cursor
        if not cursor:
            summary = page["summary"]
        assert summary == page["summary"]
        rows.extend(page["rows"])
        cursor = page["next_offset"]
        if cursor is None:
            break
        assert page["rows"] and len(rows) == cursor <= summary["row_count"]
    assert len(rows) == summary["row_count"]
    records = []
    for row in rows:
        at = row["offset"]
        assert 0 <= at < at + row["size"] <= len(content)
        if row["kind"] == "start_element":
            assert struct.unpack_from("<H", content, at)[0] == 0x102
            assert struct.unpack_from("<I", content, at + 8)[0] == row["line"]
            records.append(["E", qualified(row["name"]), row["line"]])
        elif row["kind"] == "attribute":
            v = row["value"]
            assert v["offset"] == at + 12
            assert content[at + 15] == v["value_type"]
            assert struct.unpack_from("<I", content, at + 16)[0] == v["value_data"]
            records.append(["A", qualified(row["name"]), row["resource_id"], v])
    assert len(records) == summary["attribute_count"] + summary["element_count"]
    return summary, records


def verify(exe, apk, ref, directory):
    assert ref["archive"] == digest(apk.read_bytes())
    counts = Counter()
    errors = {}
    results = {"archive": ref["archive"], "tool": ref["tool"], "exe": digest(exe.read_bytes()),
               "total": len(ref["files"]), "counts": counts, "errors": errors}
    path = directory / "sample.xml"
    root = directory / "store"
    seen = set()
    with ZipFile(apk) as z:
        for name, content in members(z):
            assert name not in seen
            seen.add(name)
            expected_hash, expected = ref["files"][name]
            assert digest(content) == expected_hash
            counts["input_bytes"] += len(content)
            counts["expected_elements"] += sum(row[0] == "E" for row in expected)
            counts["expected_attributes"] += sum(row[0] == "A" for row in expected)
            counts["expected_scalars"] += sum(row[0] == "A" and row[-1] is not None for row in expected)
            path.write_bytes(content)
            try:
                summary, actual = checked_rows(exe, root, path, content)
                counts[summary["status"]] += 1
                assert len(actual) == len(expected), (len(actual), len(expected))
                for i, (row, oracle) in enumerate(zip(actual, expected)):
                    assert row[:3] == oracle[:3], (i, row[:3], oracle[:3])
                    counts["matched_elements" if row[0] == "E" else "matched_attributes"] += 1
                    if row[0] == "A" and oracle[3] is not None:
                        ty, data = row[3]["value_type"], row[3]["value_data"]
                        v = oracle[3]
                        if v in ("true", "false"):
                            assert ty == 0x12 and (data != 0) == (v == "true"), (i, ty, data, v)
                        elif ty == 4:
                            # AAPT2 prints integral floats such as 1.0 as "1".
                            # Check the decoded IEEE-754 value against that number.
                            decoded, = struct.unpack("<f", struct.pack("<I", data))
                            assert float(v) == decoded, (i, ty, decoded, v)
                            counts["integral_floats"] += 1
                        else:
                            if v.startswith(("@", "?")):
                                assert ty == (1 if v.startswith("@") else 2), (i, ty, v)
                                v = v[1:]
                            else:
                                assert ty in (0x10, 0x11), (i, ty, v)
                            assert int(v, 0) & 0xffffffff == data, (i, data, v)
                        counts["matched_scalars"] += 1
                counts["matched_files"] += 1
            except (AssertionError, RuntimeError, KeyError, TypeError, ValueError) as exc:
                errors[name] = str(exc)[:300]
    assert seen == ref["files"].keys()
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="platforms/android-35/android.jar or another SDK input")
    parser.add_argument("output", type=Path)
    operations = parser.add_mutually_exclusive_group(required=True)
    operations.add_argument("--capture", type=Path, help="path to aapt2")
    operations.add_argument("--verify", type=Path, help="path to zda")
    parser.add_argument("--reference", type=Path, help="local JSON from --capture, for --verify")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zda-xml-check-") as directory:
        if args.capture:
            result = capture(args.capture.resolve(), args.apk, Path(directory))
            print(result["tool"], len(result["files"]))
        else:
            ref = json.loads(args.reference.read_text(encoding="utf-8"))
            result = verify(args.verify.resolve(), args.apk, ref, Path(directory))
            print(dict(result["counts"]), "errors", len(result["errors"]))
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    raise SystemExit(int(bool(result.get("errors"))))
