#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Check AAPCS64 register evidence and measure source-level ambiguity."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from lanes import rust_lld

SOURCE = Path(__file__).with_name("abi-examples.c")


def build(clang, lld, root, level, variant):
    obj = root / "abi.o"
    out = root / f"abi{level}-{variant}.so"
    flags = ["-fno-optimize-sibling-calls", "-fno-vectorize"] if level == 2 else []
    subprocess.run([clang, "--target=aarch64-linux-gnu", f"-O{level}", "-fPIC",
                    "-ffreestanding", *flags, "-D" + variant, "-c", SOURCE, "-o", obj],
                   check=True, timeout=120)
    subprocess.run([lld, "-flavor", "gnu", "-m", "aarch64elf", "-shared", "-Bsymbolic",
                    obj, "-o", out], check=True, timeout=60)
    return out


def measure(binary, root, path):
    def cli(*args):
        result = subprocess.check_output([binary, *map(str, args), "--store", root / "store"],
                                         stderr=subprocess.PIPE, timeout=180)
        return json.loads(result)

    bid = cli("import", path)["binary_id"]
    assert bid == hashlib.sha256(path.read_bytes()).hexdigest()
    sid = cli("sweep-prepare", bid)["sweep_id"]
    cli("sweep-run", bid, sid, "--all", "--workers", 2)
    page = cli("sweep-page", bid, sid, "--limit", 64)
    batch = {r["result"]["address"]: r["result"] for r in page["entries"]}
    names = set(re.findall(r"^ENTRY \w+ (\w+)\(", SOURCE.read_text(encoding="utf-8"), re.M))
    assert len(names) == 16
    counts = Counter()
    decisions = {}
    for name in sorted(names):
        r = cli("decompile", path, name, "--detail", "full", "--max-bytes", 65536)
        assert r["complete_text"], name
        d = r["decompilation"]
        row = batch[int(r["address"], 16)]
        assert row["decompilation_artifact_id"] == d["artifact_id"]
        assert row["status"] == d["status"]
        cov = d["coverage"]
        assert cov["recorded_instructions"] == cov["rendered_instructions"] > 0
        assert not cov["output_limited"]
        counts["matching_ids"] += 1
        counts[d["status"]] += 1
        issues = r.get("partial_reasons", {}).get("decompilation", {}).get("reasons", [])
        order = any(issue.get("code") == "parameter_order" for issue in issues)
        counts["undecided_order"] += order
        text = r["pseudocode"]
        if name in {"first_real", "first_int", "use_first_real", "use_first_int"}:
            assert order and d["status"] == "partial"
            signature = text.split("{", 1)[0]
            assert all(re.search(rf"\b{arg}\b", signature) for arg in ("x0", "v0", "v1"))
            if name.startswith("use_"):
                call = next(line for line in text.splitlines()
                            if re.search(rf"\b{name[4:]}\(", line))
                assert "x0" in call and call.count("/*double*/") == 2, call
                counts["mixed_calls_with_all_values"] += 1
        if name == "via_pointer":
            assert d["status"] == "partial" and order
            assert "/*?*/" in text and "/*double*/" in text
            counts["indirect_with_uncertainty"] += 1
        if name in {"add_bias", "use_bias"}:
            header = text.split("{", 1)[0].splitlines()[-1]
            decisions[name] = {
                "shows_value": not header.startswith("void "),
                "undecided_result": bool(d["confidence"].get("undecided_result")),
                "abi_assumed_calls": d["confidence"]["abi_assumed_calls"],
                "status": d["status"],
            }
    return {"counts": counts, "result_inference": decisions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--clang", default="clang")
    args = parser.parse_args()
    lld = rust_lld()
    report = {"clang": subprocess.check_output([args.clang, "--version"],
                                              text=True).splitlines()[0], "builds": {}}
    with tempfile.TemporaryDirectory(prefix="zda-abi-") as tmp:
        root = Path(tmp)
        for level in (2, 3):
            images = {k: build(args.clang, lld, root, level, k)
                      for k in ("ORIGINAL", "INT_FIRST", "RETURN_POINTER")}
            hashes = {k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in images.items()}
            primary = images["ORIGINAL"].read_bytes()
            run = measure(args.binary.resolve(), root, images["ORIGINAL"])
            run["sha256"] = hashes
            run["identical_after_reordering"] = primary == images["INT_FIRST"].read_bytes()
            run["identical_after_changing_result"] = primary == images["RETURN_POINTER"].read_bytes()
            report["builds"][f"O{level}"] = run
    # The two equality observations depend on the compiler. Record the
    # evidence, without requiring every version of Clang to optimize alike.
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("checks require assertions enabled")
    main()
