#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Build local AArch64 ELFs and check targeted and batch output without executing them."""
import argparse
import json
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from lanes import rust_lld

HERE = Path(__file__).resolve().parent


def builds(clang, root):
    lld = rust_lld()
    variants = {name: ["-O" + name] for name in ("1", "2", "3", "s")}
    for width in (4, 8):
        variants[str(width)] = ["-O3", "-ffast-math", "-mllvm", f"-force-vector-interleave={width}"]
    for source, configs, kind in [
        ("workloads.c", variants, "loops"),
        ("shifts.c", {"2": ["-O2", "-ffreestanding"],
                      "3": ["-O3", "-ffreestanding", "-DUNROLL"]}, "shifts"),
        ("half.c", {"2": ["-O2", "-ffreestanding", "-march=armv8.2-a+fp16"],
                    "3": ["-O3", "-ffreestanding", "-march=armv8.2-a+fp16", "-DUNROLL"]}, "half"),
        ("cleanup.cpp", {"0": ["-O0"], "2": ["-O2"]}, "cleanup"),
    ]:
        src = HERE / source
        names = re.findall(r"^ENTRY \w+ (\w+)\(", src.read_text(encoding="utf-8"), re.M)
        assert len(set(names)) == len(names) == (15 if kind == "loops" else 10)
        for suffix, flags in configs.items():
            obj = root / "temp.o"
            output = root / f"{kind}{suffix}.so"
            extra = [] if kind != "cleanup" else ["-Bsymbolic", "--eh-frame-hdr"]
            subprocess.run([clang, "--target=aarch64-linux-gnu", *flags, "-fPIC",
                            "-c", src, "-o", obj], check=True, timeout=120)
            subprocess.run([lld, "-flavor", "gnu", "-m", "aarch64elf", "-shared",
                            *extra, "-o", output, obj], check=True, timeout=60)
            yield kind, output, names


def measure(exe, store, cases):
    def cli(*args):
        data = subprocess.check_output([exe, *map(str, args), "--store", store],
                                       stderr=subprocess.PIPE, timeout=180)
        return json.loads(data)

    counts = {k: Counter() for k in ("loops", "shifts", "half", "cleanup")}
    errors = []
    for kind, path, names in cases:
        bid = cli("import", path)["binary_id"]
        sid = cli("sweep-prepare", bid)["sweep_id"]
        cli("sweep-run", bid, sid, "--all", "--workers", 2)
        page = cli("sweep-page", bid, sid, "--limit", 64)
        batch = {e["result"]["address"]: e["result"] for e in page["entries"]}
        counter = counts[kind]
        for symbol in names:
            name = f"{path.stem}/{symbol}"
            report = cli("decompile", path, symbol, "--max-bytes", 1048576, "--detail", "full")
            text = report["decompilation"]
            row = batch.get(int(report["address"], 16))
            coverage = text["coverage"]
            confidence = text.get("confidence") or {}
            inferred = confidence.get("abi_result_assumptions", 0)
            counter["inferred_abi_results"] += inferred
            counter["undecided_results"] += bool(confidence.get("undecided_result"))
            n = coverage["recorded_instructions"]
            counter["tested"] += 1
            counter["over_256"] += n > 256
            counter["instructions"] += n
            ok = (report["complete_text"] and report["status"] == "complete"
                  and text["status"] == "complete" and text["unknown_count"] == 0
                  and n > 0 and text["line_count"] > 0)
            if inferred:
                ok &= confidence["min"] != "high" and "AAPCS64" in report["pseudocode"]
            stages = report["graph"]["status"] == text["ir_status"] == text["ssa_status"] == "complete"
            if kind in ("shifts", "half"):
                # These routines contain no calls. Every instruction must
                # survive both the normal and unrolled configurations.
                ok &= (stages and not coverage["output_limited"]
                       and n == coverage["rendered_instructions"] == coverage["rendered_exact"]
                       and confidence["live_unknown_values"] == 0)
            counter["complete"] += ok
            counter["over_256_complete"] += n > 256 and ok
            counter["all_stages"] += ok and stages
            same = (row is not None and row["status"] == text["status"]
                    and row["decompilation_artifact_id"] == text["artifact_id"])
            counter["same_pin"] += same
            if not (same and ok):
                errors.append({"case": name, "complete": ok, "same_pin": same,
                               "unknowns": text["unknown_count"]})
    return {"counts": counts, "differences": errors}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", type=Path)
    ap.add_argument("--before", type=Path)
    ap.add_argument("--clang", default="clang")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="zda-loops-") as d:
        root = Path(d)
        cases = list(builds(args.clang, root))
        report = {"clang": subprocess.check_output([args.clang, "--version"], text=True).splitlines()[0]}
        if args.before:
            report["baseline"] = measure(args.before.resolve(), root / "old", cases)
        report["current"] = measure(args.binary.resolve(), root / "new", cases)
        print(json.dumps(report, sort_keys=True, indent=2))
        return bool(report["current"]["differences"])


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("checks require assertions enabled")
    raise SystemExit(main())
