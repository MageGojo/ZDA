# Modified by apizero for ZDA. See NOTICE.
"""Compare Java verifier decisions with selected calls on self-built classes."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import re
import subprocess
from tempfile import TemporaryDirectory
from threading import Timer

from fixtures import HERE, SUFFIX, digest, disassembly, run
from verify import Answers, Mcp


def variant(raw, start, end):
    assert len(start) == len(end) and raw.count(start) == 1 and start != end
    return raw.replace(start, end)


def variants(root, javap):
    # Indexes refer to declaration order in this small source. Ask javap
    # for the actual pool operands before changing a single call site.
    for name in ("StaticCall", "SpecialCall", "InitializerCall", "DynamicCall"):
        path = root / (name + ".class")
        raw = path.read_bytes()
        assert raw[:8] == bytes.fromhex("cafebabe00000034")
        selected = [0, 2] if name == "InitializerCall" else [1]
        yield path, "control", selected, None
        if name in ("StaticCall", "SpecialCall"):
            assert b"LocalInterface" in raw
            changes = [("major51", [1], raw[:6] + b"\0\x33" + raw[8:], "version 52")]
        elif name == "InitializerCall":
            listing = run(javap, "-c", "-p", path)
            def index(mnemonic, target):
                matches = re.findall(r"\b" + mnemonic + r"\s+#(\d+)\s+// Method " + target, listing)
                assert len(matches) == 1
                return int(matches[0]).to_bytes(2, "big")
            ctor = index("invokespecial", 'java/lang/Object."<init>"')
            target = index("invokestatic", "resetAll:")
            changes = [
                ("virtual-init", [0], variant(raw, b"\xb7" + ctor, b"\xb6" + ctor), "constructor"),
                ("static-init", [2], variant(raw, b"\xb8" + target, b"\xb8" + ctor), "constructor"),
                ("explicit-clinit", [2], variant(raw, b"resetAll", b"<clinit>"), "method name"),
                ("illegal-name", [2], variant(raw, b"resetAll", b"bad<name"), "method name"),
            ]
        else:
            changes = [("dynamic-name", [1], variant(raw, b"getAsInt", b"<clinit>"), "method name")]
        for label, indices, data, message in changes:
            member = root / (name + "-" + label) / path.name
            member.parent.mkdir()
            member.write_bytes(data)
            # The interface is byte-identical in both runs. Never include
            # another directory with a valid copy of the tested class.
            (member.parent / "LocalInterface.class").write_bytes((root / "LocalInterface.class").read_bytes())
            yield member, label, indices, message


def inspect(check, path, label, indexes, reason, java, javap):
    result = subprocess.run([java, "-Xverify:all", "-cp", path.parent, path.stem],
                            capture_output=True, timeout=60)
    if reason is None:
        assert not result.returncode
        output = {"StaticCall": b"42", "SpecialCall": b"8"}.get(path.stem, b"")
        assert result.stdout.strip() == output
        answer = "accepted"
    else:
        assert result.returncode and not result.stdout
        answer = next(k for k in ("VerifyError", "ClassFormatError")
                      if ("java.lang." + k).encode() in result.stderr)
    jdk = disassembly(javap, path)
    key = check.image(path)
    old, new = check.sweep(key, prior_version=4)
    assert len(jdk) == len(old) == len(new)
    raw = path.read_bytes()
    report = {"id": key, "case": path.stem + "-" + label, "verifier": answer, "methods": []}
    for i in indexes:
        before, after = [rows[i]["result"] for rows in (old, new)]
        expected = "failed" if reason is not None else "complete"
        assert before["status"] == "complete" and after["status"] == expected
        assert before["artifact_id"] != after["artifact_id"]
        previous, old_lines = check.pinned(key, i, before["artifact_id"], False)
        current, lines = check.pinned(key, i, after["artifact_id"], True)
        assert current == check.cli("jvm-decompile", key, i)
        assert current == check.mcp("decompile_jvm_method", binary_id=key, method_index=i)
        assert previous["schema_version"] == 4 and current["schema_version"] == check.current_version
        assert previous["status"] == before["status"] and current["status"] == expected
        if reason is not None:
            assert reason in after["diagnostic"] and after["diagnostic"] in current["diagnostics"]
        origin = current["method"]["code"]["file_offset"]
        assert current["decoded_bytes"] == current["method"]["code"]["byte_length"]
        for (pc, mnemonic), a, b in zip(jdk[i][1], old_lines, lines, strict=True):
            assert pc == a["offset"] == b["offset"]
            assert a["mnemonic"] == b["mnemonic"] == mnemonic
            start = origin + pc
            assert start == a["file_offset"] == b["file_offset"]
            assert a["byte_length"] == b["byte_length"]
            end = start + b["byte_length"]
            assert raw[start:end].hex() == a["bytes_hex"] == b["bytes_hex"]
        report["methods"].append({"index": i, "v4": before["status"], f"v{check.current_version}": after["status"],
                                  "instructions": len(lines), "bytes": current["decoded_bytes"],
                                  "diagnostic": after["diagnostic"], "v4_pin": before["artifact_id"],
                                  f"v{check.current_version}_pin": after["artifact_id"]})
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "bin_dir", "report"):
        p.add_argument(name, type=lambda v: Path(v).resolve())
    p.add_argument("--current-version", type=int, choices=(5, 6), default=6)
    args = p.parse_args()
    assert not args.report.exists() and __debug__
    javac, java, javap = (args.jdk_bin / (name + SUFFIX) for name in ("javac", "java", "javap"))
    server = args.bin_dir / ("zda-mcp" + SUFFIX)
    source = HERE / "InvokeCases.java"
    with TemporaryDirectory(prefix="jvm-calls-") as tmp:
        root = Path(tmp)
        samples = root / "inputs"
        samples.mkdir()
        run(javac, "--release", "8", "-g:none", "-d", samples, source)
        mcp = Mcp(server, root / "ipc", samples, tools="core,bytecode",
                  extra=("--no-local-session",), client="jvm-check-invocations")
        deadline = Timer(1200, mcp.p.kill)
        deadline.start()
        try:
            check = Answers(samples, root / "cli", args, mcp)
            examples = []
            for sample in variants(samples, javap):
                case = inspect(check, *sample, java, javap)
                examples.append(case)
                print(case["case"], case["verifier"])
            report = {"system": platform.platform(), "jdk": run(javac, "-version").strip(),
                      "source_sha256": digest(source), "before_sha256": digest(args.before),
                      "cli_sha256": digest(check.exe), "mcp_sha256": digest(server),
                      "cases": examples, "comparisons": dict(check.calls)}
        finally:
            deadline.cancel()
            mcp.close()
    methods = [m for case in examples for m in case["methods"]]
    version = f"v{args.current_version}"
    report["transitions"] = dict(Counter(m["v4"] + " -> " + m[version] for m in methods))
    assert report["transitions"] == {"complete -> failed": 7, "complete -> complete": 5}
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write("\n")
    print(report["transitions"])


if __name__ == "__main__":
    main()
