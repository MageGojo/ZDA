# Modified by apizero for ZDA. See NOTICE.
"""Replay identical switch bodies on both sides of the Java 7 version boundary."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory
from threading import Timer

from check_switches import listing, one, query
from fixtures import HERE, SUFFIX, digest, run
from verify import Answers, Mcp


def inputs(jdk, root, source):
    javac, javap, java = (jdk / (name + SUFFIX) for name in ["javac", "javap", "java"])
    run(javac, "--release", "8", "-g:none", "-d", root, source)
    path = root / "SwitchPadding.class"
    baseline = path.read_bytes()
    expected = listing(javap, path)
    assert len(expected) == 2 and all(m["pc"] == 1 for m in expected.values())
    offsets = []
    for op in (0xaa, 0xab):
        prefix = bytes([0x1a, op, 0, 0])
        assert baseline.count(prefix) == 1
        offsets.append(baseline.index(prefix) + 2)
    for version in (50, 51, 52, 61):
        for pad in (b"\0\0", b"\xa7\xff"):
            raw = bytearray(baseline)
            raw[6:8] = version.to_bytes(2, "big")
            for start in offsets:
                raw[start:start + 2] = pad
            sample = root / f"class{version}-{pad.hex()}" / path.name
            sample.parent.mkdir()
            sample.write_bytes(raw)
            assert listing(javap, sample) == expected
            result = subprocess.run([java, "-Xverify:all", "-cp", sample.parent, sample.stem],
                                    capture_output=True, timeout=60)
            if result.returncode:
                assert b"java.lang.VerifyError" in result.stderr and not result.stdout
            else:
                assert len(result.stdout.splitlines()) == 1042
            valid = not result.returncode
            assert valid == (version >= 51 or pad == b"\0\0")
            yield sample, expected, valid, result.stdout, pad.hex()


def test(check, sample, expected, valid, output, pad):
    raw = sample.read_bytes()
    key = check.image(sample)
    before, after = check.sweep(key, prior_version=4)
    assert len(before) == len(after) == 4
    example = {"id": key, "verified_by_java": valid, "methods": {}, "integer_comparisons": 0}
    functions = {}
    for index, oracle in expected.items():
        old, new = (entries[index]["result"] for entries in (before, after))
        assert old["status"] == ("complete" if pad == "0000" else "failed")
        assert new["status"] == ("complete" if valid else "failed")
        assert old["artifact_id"] != new["artifact_id"]
        old_artifact, old_lines = check.pinned(key, index, old["artifact_id"], False)
        artifact, lines = check.pinned(key, index, new["artifact_id"], True)
        assert old_artifact["schema_version"] == 4 and artifact["schema_version"] == check.current_version
        for meta, rows, result in [(old_artifact, old_lines, old), (artifact, lines, new)]:
            assert meta["status"] == result["status"]
            assert rows[0]["bytes_hex"] == "1a"
            if result["status"] == "failed":
                assert len(rows) == meta["decoded_bytes"] == 1
                assert "nonzero switch padding" in result["diagnostic"]
            else:
                assert meta["decoded_bytes"] == meta["method"]["code"]["byte_length"]
                assert rows[1]["bytes_hex"][2:6] == pad
        if valid:
            summary, functions[index] = one(check, key, raw, index, oracle, large=False)
            assert summary["artifact_id"] == new["artifact_id"]
        else:
            assert query(check, key, index, oracle["pc"], 0)["status"] == "failed"
            direct = check.cli("jvm-decompile", key, index)
            assert direct == check.mcp("decompile_jvm_method", binary_id=key, method_index=index)
            assert direct == artifact
        example["methods"][oracle["type"]] = {
            "v4": old["status"], f"v{check.current_version}": new["status"], "v4_bytes": old_artifact["decoded_bytes"],
            f"v{check.current_version}_bytes": artifact["decoded_bytes"], "v4_pin": old["artifact_id"],
            f"v{check.current_version}_pin": new["artifact_id"]}
    if valid:
        answers = [functions[i](x) for x in range(-260, 261) for i in sorted(functions)]
        assert answers == list(map(int, output.splitlines()))
        example["integer_comparisons"] = len(answers)
    return example


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "bin_dir", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    parser.add_argument("--current-version", type=int, choices=(5, 6), default=6)
    args = parser.parse_args()
    assert not args.report.exists() and __debug__
    with TemporaryDirectory(prefix="jvm-pad-") as tmp:
        root = Path(tmp)
        samples = root / "samples"
        samples.mkdir()
        server = args.bin_dir / ("zda-mcp" + SUFFIX)
        source = HERE / "SwitchPadding.java"
        mcp = Mcp(server, root / "ipc", samples, tools="core,bytecode",
                  extra=("--no-local-session",), client="jvm-check-padding")
        deadline = Timer(1200, mcp.p.kill)
        deadline.start()
        try:
            check = Answers(samples, root / "cli", args, mcp)
            cases = {}
            for sample, *details in inputs(args.jdk_bin, samples, source):
                cases[sample.parent.name] = test(check, sample, *details)
                print(sample.parent.name, cases[sample.parent.name]["integer_comparisons"])
            report = {"system": platform.platform(), "cli_sha256": digest(check.exe),
                      "jdk": run(args.jdk_bin / ("javac" + SUFFIX), "-version").strip(),
                      "before_sha256": digest(check.old), "mcp_sha256": digest(server),
                      "source_sha256": digest(source), "comparisons": dict(check.calls),
                      "cases": cases}
        finally:
            deadline.cancel()
            mcp.close()
    methods = [m for c in cases.values() for m in c["methods"].values()]
    version = f"v{args.current_version}"
    report["transitions"] = dict(Counter(m["v4"] + " -> " + m[version] for m in methods))
    report["integer_comparisons"] = sum(c["integer_comparisons"] for c in cases.values())
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    print(report["transitions"], report["integer_comparisons"])


if __name__ == "__main__":
    main()
