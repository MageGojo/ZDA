# Modified by apizero for ZDA. See NOTICE.
"""Compare fresh CLI runs and replay of all member sweeps on a Linux host."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dex-compat"))
from measure import digest, timed_process


def host():
    cpu = next(line.split(":", 1)[-1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    return {"cpu": cpu, "logical_cpus": os.cpu_count(), "platform": platform.platform(),
            "mem_total": Path("/proc/meminfo").read_text().splitlines()[0].split(":", 1)[-1].strip()}


def run(exe, workers, ipa, inputs, work, replay):
    store = work / "store"
    stats = {"ms": 0, "cpu_ms": 0, "rss_kib": 0, "calls": 0, "stdout_bytes": 0}

    def call(*command, raw=False, stored=True):
        args = [exe, *command]
        if stored:
            args += ["--store", store]
        result, t = timed_process(args, work / "rss", timeout=300)
        stats["ms"] += t["ms"]
        stats["cpu_ms"] += t["cpu_ms"]
        stats["rss_kib"] = max(stats["rss_kib"], t["rss_kib"])
        stats["calls"] += 1
        stats["stdout_bytes"] += len(result)
        return result if raw else json.loads(result)

    plans, metadata = [], []
    if not workers:
        if not replay:
            listed = call("inspect", ipa, stored=False)
            assert len(listed["archive"]["entries"]) == 8
        # Give the manual client the exact physical positions up front.
        # No timing cost for determining the roles or resolving imports.
        for index, key in inputs:
            if not replay:
                child = call("materialize", ipa, str(index), "--output-dir", work / "objects", stored=False)
                assert child["entry_index"] == index and child["sha256"] == key and child["kind"] == "mach_o"
            md = call("metadata", key if replay else child["path"])
            assert md["binary_id"] == key
            metadata.append(md)
            if not replay:
                plan = call("sweep-prepare", key)
                response = call("sweep-run", key, plan["sweep_id"], "--all", "--workers", "2")
                assert response["published"] == plan["candidate_count"]
                plans.append(response["progress"])
            else:
                plans.append(call("sweep-progress", key, replay[key]))
    else:
        source = ["--binary-id", digest(ipa)] if replay else ["--path", ipa]
        data = call("apple-analyze", *source, "--all", "--workers", str(workers), raw=True)
        stream = [json.loads(line) for line in data.splitlines()]
        assert [r["record"] for r in stream] == ["inventory"] + ["image"] * len(inputs) + ["summary"]
        summary = stream[-1]["summary"]
        assert summary["matched_exports"] == summary["package_candidates"] == 5
        assert summary["unscoped_imports"] == 10 and summary["status"] == "partial"
        for row, (index, key) in zip(stream[1:-1], inputs, strict=True):
            image = row["image"]
            assert image["member"]["zip_index"] == index and image["binary_id"] == key
            assert image["member"]["origin_id"] and image["member"]["member_binary_id"] == key
            if replay:
                assert image["run"] is None
            else:
                assert image["run"]["published"] == image["sweep"]["candidate_count"]
            metadata.append(image["metadata"])
            plans.append(image["sweep"])

    summary = Counter()
    runtime = Counter()
    pins = {}
    for plan, md, (_, key) in zip(plans, metadata, inputs, strict=True):
        assert plan["binary_id"] == key and plan["pending"] == 0 and md["status"] == "complete"
        pins[key] = plan["sweep_id"]
        for field in ("candidate_count", "complete", "partial", "unsupported", "failed", "pending"):
            summary[field] += plan[field]
        runtime["swift_types"] += md["swift"]["types"]
        runtime["objc_classes"] += md["objc"]["classes"]
        runtime["objc_methods"] += md["objc"]["methods"]
    assert len(pins) == len(inputs) == 4 and (not replay or replay == pins)
    assert runtime == {"swift_types": 7, "objc_classes": 1, "objc_methods": 3}
    assert summary["candidate_count"] == 56 and summary["complete"] + summary["partial"] == 56
    assert not summary["unsupported"] and not summary["failed"]
    stats["store_bytes"] = sum(p.stat().st_size for p in store.rglob("*") if p.is_file())
    stats["materialized_bytes"] = sum(p.stat().st_size for p in (work / "objects").rglob("*") if p.is_file())
    return stats, pins, dict(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("samples", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--repetitions", type=int, default=12)
    parser.add_argument("--first-full", type=Path,
                        help="Also measure the first package implementation with two workers.")
    args = parser.parse_args()
    assert not args.report.exists() and args.repetitions > 0
    root = args.samples.resolve()
    ipa = root / "Bearings.ipa"
    manifest = json.loads((root / "manifest.json").read_text())
    assert digest(ipa) == manifest["artifacts"][ipa.name]
    files = manifest["samples"]["ios-arm64-optimized-chained"]["files"]
    with zipfile.ZipFile(ipa) as z:
        inputs = [(i, files[Path(name).name]) for i, name in enumerate(z.namelist())
                  if Path(name).name in files]
    assert len(inputs) == 4
    old, new = args.before.resolve(), args.after.resolve()
    versions = {"before_manual": (old, 0), "after_manual": (new, 0), "full_one": (new, 1),
                "full_two": (new, 2)}
    if args.first_full:
        versions["initial_two"] = (args.first_full.resolve(), 2)
    report = {"machine": host(), "ipa_sha256": digest(ipa), "ipa_size": ipa.stat().st_size,
              "members": inputs, "binaries": {}, "results": {}, "trials": {v: [] for v in versions},
              "median": {}}
    for name, (exe, workers) in versions.items():
        report["binaries"][name] = {"sha256": digest(exe), "workers": workers or 2,
                                    "version": subprocess.check_output([exe, "--version"], text=True).strip()}
    for i in range(args.repetitions):
        order = list(versions)
        order = order[i % len(order):] + order[:i % len(order)]
        for name in order:
            exe, workers = versions[name]
            pair = {}
            with TemporaryDirectory(prefix="zda-apple-trial-") as tmp:
                pins = None
                for phase in ("fresh", "resume"):
                    stats, pins, counts = run(exe, workers, ipa, inputs, Path(tmp), pins)
                    evidence = {"sweeps": pins, "candidates": counts}
                    assert report["results"].setdefault(name, evidence) == evidence
                    pair[phase] = stats
            report["trials"][name].append(pair)
            print(i, name, round(pair["fresh"]["ms"], 3), round(pair["resume"]["ms"], 3), flush=True)
    for name, pairs in report["trials"].items():
        report["median"][name] = {
            phase: {field: median(p[phase][field] for p in pairs) for field in fields}
            for phase, fields in pairs[0].items()
        }
        print(name, report["median"][name], flush=True)
    assert report["results"]["after_manual"] == report["results"]["full_one"] == report["results"]["full_two"]
    if args.first_full:
        assert report["results"]["initial_two"] == report["results"]["full_two"]
    with args.report.open("x", encoding="utf8") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
