# Modified by APIzero for ZDA. See NOTICE.
"""Compare large JVM switch tables with javap, JVM execution, CLI and MCP."""

import argparse
import json
from pathlib import Path
import platform
import re
import struct
from tempfile import TemporaryDirectory
from threading import Timer

from fixtures import SUFFIX, digest, run
from verify import Answers, Mcp

DENSE = [i for i in range(-128, 129) if i % 7]
SPARSE = [-(2**31), *(i * 1021 for i in range(-64, 65)), 2**31 - 1]


def fixture(jdk, root):
    source = root / "SwitchCases.java"
    with source.open("x", encoding="ascii", newline="\n") as dest:
        print("public final class SwitchCases {", file=dest)
        for name, keys in [("dense", DENSE), ("sparse", SPARSE)]:
            print("    static int " + name + "(int x) {\n        switch (x) {", file=dest)
            for i, value in enumerate(keys):
                print(f"            case {value}: return {1000 + i};", file=dest)
            print("            default: return -30000;\n        }\n    }", file=dest)
        print("""    public static void main(String[] args) throws Exception {
        var in = new java.io.BufferedReader(new java.io.InputStreamReader(System.in));
        for (String s; (s = in.readLine()) != null; ) {
            int x = Integer.parseInt(s);
            System.out.println(x + " " + dense(x) + " " + sparse(x));
        }
    }
}""", file=dest)
    run(jdk / ("javac" + SUFFIX), "--release", "17", "-g:none", "-d", root, source)
    return root / "SwitchCases.class"


def listing(javap, path):
    methods = []
    for line in run(javap, "-p", "-c", "-s", path).splitlines():
        if re.match(r"\s*descriptor: \(", line):
            methods.append({})
        if match := re.match(r"\s*(\d+): (tableswitch|lookupswitch)\s+\{", line):
            methods[-1] = {"pc": int(match[1]), "type": match[2], "cases": []}
        elif match := re.fullmatch(r"\s*(default|-?\d+):\s*(-?\d+)\s*", line):
            if match[1] == "default":
                methods[-1]["default"] = int(match[2])
            else:
                methods[-1]["cases"].append((int(match[1]), int(match[2])))
    return {i: m for i, m in enumerate(methods) if m}


def query(check, key, index, pc, offset=None, limit=64):
    args = ["jvm-method", key, index, "--offset", pc, "--limit", limit]
    rpc = {"binary_id": key, "method_index": index, "offset": pc, "limit": limit}
    if offset is not None:
        args += ["--case-offset", offset]
        rpc["case_offset"] = offset
    cli = check.cli(*args)
    mcp = check.mcp("read_jvm_method_instructions", **rpc)
    assert mcp.pop("binary_id") == key and mcp == cli, (index, pc, offset, mcp.keys(), cli.keys())
    check.calls["switch_query_pairs"] += 1
    return cli


def one(check, key, raw, index, oracle, *, large=True):
    pc = oracle["pc"]
    initial = query(check, key, index, pc, limit=1)["instructions"][0]
    assert initial["mnemonic"] == oracle["type"]
    assert (initial["byte_length"] > 1024) == large
    built = check.cli("jvm-decompile", key, index)
    assert built == check.mcp("decompile_jvm_method", binary_id=key, method_index=index)
    assert built["status"] == ("partial" if large else "complete")
    assert any("preview" in d for d in built["diagnostics"]) == large
    # Let the two transports choose their own reply sizes for the long
    # pseudocode lines, then compare the joined row streams.
    streams = []
    for rpc in (False, True):
        lines = []
        while True:
            pin = built["artifact_id"]
            if rpc:
                page = check.mcp("read_jvm_decompilation", binary_id=key, method_index=index,
                                 artifact_id=pin, offset=len(lines), limit=32)
            else:
                page = check.cli("jvm-read-decompilation", key, index, pin,
                                 "--offset", len(lines), "--limit", 32)
            assert page["artifact"] == built and page["offset"] == len(lines) and page["lines"]
            lines.extend(page["lines"])
            if page["next_offset"] is None:
                break
            assert page["next_offset"] == len(lines) <= 65535
        streams.append(lines)
    assert streams[0] == streams[1]
    by_pc = {line["offset"]: line for line in streams[0]}
    length = min(1024, initial["byte_length"])
    assert len(by_pc[pc]["bytes_hex"]) == 2 * length
    place = initial["file_offset"]
    assert by_pc[pc]["bytes_hex"] == raw[place:place + length].hex()
    table = oracle["type"] == "tableswitch"
    width = 4 if table else 8
    origin = initial["file_offset"]
    default = origin + 1 + (-(pc + 1)) % 4
    start = default + (12 if table else 8)
    found = []
    pages = 0
    while True:
        page = query(check, key, index, pc, len(found))
        pages += 1
        assert page["file_offset"] == origin and page["offset"] == pc
        assert page["method_index"] == index and page["opcode"] == initial["opcode"]
        assert page["byte_length"] == initial["byte_length"]
        assert page["status"] == "partial" and page["error"] is None
        assert page["code_length"] == built["method"]["code"]["byte_length"]
        assert page["case_count"] == len(oracle["cases"]) and page["case_offset"] == len(found)
        assert page["invalid_targets"] == page["unverified_targets"] == 0
        assert page["default_file_offset"] == default
        assert page["default_bytes_hex"] == raw[default:default + 4].hex()
        assert page["default_is_instruction"] and page["default_target_offset"] == oracle["default"]
        assert page["default_target_offset"] == pc + struct.unpack_from(">i", raw, default)[0]
        assert 0 < len(page["cases"]) <= 64
        for entry in page["cases"]:
            i = len(found)
            place = start + width * i
            assert entry["index"] == i and entry["file_offset"] == place
            assert entry["bytes_hex"] == raw[place:place + width].hex()
            assert entry["target_is_instruction"] and entry["target_offset"] in by_pc
            if table:
                assert entry["key"] == struct.unpack_from(">i", raw, default + 4)[0] + i
            else:
                assert entry["key"] == struct.unpack_from(">i", raw, place)[0]
            assert entry["target_offset"] == pc + struct.unpack_from(">i", raw, place + width - 4)[0]
            found.append((entry["key"], entry["target_offset"]))
        if page["next_case_offset"] is None:
            break
        assert page["next_case_offset"] == len(found)
    assert found == oracle["cases"]
    assert start + len(found) * width == origin + initial["byte_length"]
    assert not query(check, key, index, pc, len(found))["cases"]
    for bad_pc, bad_offset in ((pc, len(found) + 1), (pc + 1, 0), (0, 0)):
        assert query(check, key, index, bad_pc, bad_offset)["status"] == "failed"

    def answer(target):
        instruction = by_pc[target]
        literal = int(re.fullmatch(r"s0 = (-?\d+)", instruction["text"])[1])
        assert by_pc[target + instruction["byte_length"]]["text"] == "return s0"
        return literal

    branches = {k: answer(dest) for k, dest in found}
    fallback = answer(page["default_target_offset"])
    summary = {"index": index, "pc": pc, "cases": len(found), "bytes": initial["byte_length"],
               "pages": pages, "distinct_targets": len(set(branches.values())),
               "instructions": len(by_pc), "artifact_id": built["artifact_id"]}
    return summary, lambda value: branches.get(value, fallback)


def compare(args, root):
    inputs = root / "samples"
    inputs.mkdir()
    path = fixture(args.jdk_bin, inputs)
    raw = path.read_bytes()
    exe = args.bin_dir / ("zda" + SUFFIX)
    server = args.bin_dir / ("zda-mcp" + SUFFIX)
    java, javap = (args.jdk_bin / (n + SUFFIX) for n in ("java", "javap"))
    report = {"system": platform.platform(), "java": run(java, "--version").splitlines()[0],
              "cli_sha256": digest(exe), "mcp_sha256": digest(server), "class_sha256": digest(path),
              "source_sha256": digest(path.with_suffix(".java")), "switches": {}}
    mcp = Mcp(server, root / "ipc", inputs, tools="core,bytecode",
              extra=("--no-local-session",), client="jvm-switch")
    deadline = Timer(600, mcp.p.kill)
    deadline.start()
    try:
        args.before = exe
        args.current_version = 4
        check = Answers(inputs, root / "cli", args, mcp)
        key = check.image(path)
        functions = {}
        for index, oracle in listing(javap, path).items():
            name = oracle["type"]
            report["switches"][name], functions[name] = one(check, key, raw, index, oracle)
        assert len(functions) == 2
        report["comparisons"] = dict(check.calls)
        values = sorted({k + j for k in DENSE + SPARSE for j in range(-2, 3)
                         if -(2**31) <= k + j < 2**31})
        output = run(java, "-Xverify:all", "-cp", inputs, "SwitchCases",
                     input="".join(f"{value}\n" for value in values))
        for x, line in zip(values, output.splitlines(), strict=True):
            assert list(map(int, line.split())) == [
                x, functions["tableswitch"](x), functions["lookupswitch"](x)]
        report["integer_comparisons"] = len(values) * 2
    finally:
        deadline.cancel()
        mcp.close()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("jdk_bin", "bin_dir", "report"):
        parser.add_argument(field, type=lambda v: Path(v).resolve())
    args = parser.parse_args()
    assert not args.report.exists()
    with TemporaryDirectory(prefix="jvm-switch-") as directory:
        result = compare(args, Path(directory))
    with args.report.open("x", encoding="utf8") as out:
        json.dump(result, out, indent=2, sort_keys=True)
        out.write("\n")
    print(result["switches"], result["integer_comparisons"])
