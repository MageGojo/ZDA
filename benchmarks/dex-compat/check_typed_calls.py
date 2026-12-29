#!/usr/bin/env python3
# Modified by apizero for ZDA. See NOTICE.
"""Cross-check MethodHandle calls emitted by D8 against the SDK disassembler."""
import argparse
from collections import Counter
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from build_jni import run
from check import invoke, pages


def sweep(exe, store, dex):
    def call(*args):
        return invoke(exe, *args, store=store)

    binary = call("import", dex)["binary_id"]
    plan = call("dex-sweep-prepare", binary)["sweep_id"]
    result = call("dex-sweep-run", binary, plan, "--all", "--workers", 2)
    assert result["method_count"] == 4 and result["pending"] == 0
    pins = {}
    for entry in pages(call, "entries", "dex-sweep-page", binary, plan):
        selector = binary, entry["class_index"], entry["method_index"]
        pin = entry["result"]["artifact_id"]
        rows = pages(call, "lines", "dex-read-decompilation", *selector, pin)
        pins[(*selector, pin)] = rows
    assert len(pins) == 4
    return result, pins


def compare(exe, tools, work, api, version, previous):
    out = work / version
    out.mkdir()
    run("java", "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8",
        "--min-api", api, "--release", "--output", out, work / "zword/calls/TypedCalls.class")
    dex = out / "classes.dex"
    data = dex.read_bytes()
    assert data[:8] == b"dex\n" + version.encode() + b"\0"
    dump = run(tools / ("dexdump.exe" if os.name == "nt" else "dexdump"), "-d", dex)
    instructions = {}
    for line in dump.splitlines():
        if match := re.match(r"([0-9a-f]+):.*\|([0-9a-f]+): (\S+)(.*)", line):
            instructions[int(match[1], 16)] = int(match[2], 16), match[3], match[4]
    store = out / "store"
    if previous:
        baseline, saved = sweep(previous, store, dex)
    report, pins = sweep(exe, store, dex)
    assert report["complete"] == 4
    if previous:
        assert report["sweep_id"] != baseline["sweep_id"]
        for selection, lines in saved.items():
            def read(*args):
                return invoke(exe, *args, store=store)
            assert pages(read, "lines", "dex-read-decompilation", *selection) == lines
        print(version, "baseline complete", baseline["complete"], "legacy pins verified", len(saved))
    calls = Counter()
    for (binary, ci, mi, pin), rows in pins.items():
        direct = invoke(exe, "dex-decompile", binary, ci, mi, store=store)
        assert direct["schema_version"] == 10 and direct["artifact_id"] == pin
        for row in rows:
            start = row["file_offset"]
            unit, mnemonic, operands = instructions.pop(start)
            assert (row["mnemonic"], row["unit_offset"]) == (mnemonic, unit)
            assert row["bytes_hex"] == data[start:start + 2 * row["code_units"]].hex()
            text = row["text"]
            if mnemonic == "invoke-direct":
                assert '="()V"' in text
            elif mnemonic.startswith("invoke-polymorphic"):
                match = re.search(r"\.(invoke(?:Exact)?):\S+, (\S+) // method@(\w+), proto@(\w+)", operands)
                assert match, operands
                name, proto, method_id, proto_id = match.groups()
                assert f'method@{int(method_id, 16)} ' in text and f'name="{name}"' in text
                assert f'proto@{int(proto_id, 16)}="{proto}"' in text
                calls[mnemonic] += 1
                assert "receiver=ref(v0)" in text
                if proto == "(JI)J":
                    assert "wide_le(v1, v2), scalar(v3)" in text
                    assert rows[1]["text"] == "wide_le(v0, v1) = result_L0;"
                elif proto == "(JDLjava/lang/Object;)Ljava/lang/Object;":
                    assert "wide_le(v1, v2), wide_le(v3, v4), ref(v5)" in text
                    assert rows[1]["text"] == "ref(v0) = result_L0;"
                else:
                    assert proto == "(Ljava/lang/String;)V" and "result_L" not in text
                    assert rows[1]["mnemonic"] == "return-void"
    assert not instructions
    assert calls == {"invoke-polymorphic": 2, "invoke-polymorphic/range": 1}
    print(version, "complete", report["complete"], "matched instructions", sum(map(len, pins.values())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("tools", type=Path, help="Android SDK build-tools directory")
    parser.add_argument("--previous", type=Path, help="also check saved pins from an older profile")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="zda-typed-") as temp:
        work = Path(temp)
        run("javac", "--release", "8", "-d", work, Path(__file__).with_name("TypedCalls.java"))
        for api, version in [(26, "038"), (28, "039")]:
            compare(args.exe, args.tools, work, api, version, args.previous)


if __name__ == "__main__":
    main()
