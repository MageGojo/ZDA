#!/usr/bin/env python3
# Modified by apizero for ZDA. See NOTICE.
"""Measure an eight-member APK in fresh and completed stores on Linux."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
from statistics import median
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from check_apk import fixture_entry
from measure import digest, timed_process


def sample(main, path, large):
    if large is None:
        shutil.copyfile(main, path)
        return 27
    with ZipFile(main) as apk, ZipFile(path, "x") as out:
        for name in apk.namelist():
            data = large.read_bytes() if name == "classes2.dex" else apk.read(name)
            out.writestr(fixture_entry(name), data)
    return 4171


def trial(exe, workers, apk, method_count, directory, cached):
    store = directory / "store"
    source = ["--binary-id", digest(apk)] if cached else ["--path", apk]
    stats = {"ms": 0, "cpu_ms": 0, "rss_kib": 0, "calls": 0, "output_bytes": 0}
    def execute(command):
        data, timing = timed_process([exe, *command, "--store", store], directory / "rss", timeout=300)
        stats["calls"] += 1
        stats["output_bytes"] += len(data)
        stats["ms"] += timing["ms"]
        stats["cpu_ms"] += timing["cpu_ms"]
        stats["rss_kib"] = max(stats["rss_kib"], timing["rss_kib"])
        return data

    limit = "0" if workers < 0 else "32"
    while True:
        mode = ["--all", "--workers", str(workers)] if workers > 0 else [
            "--max-methods", limit, "--max-functions", limit]
        data = execute(["apk-analyze", *source, *mode])
        if workers > 0:
            stream = [json.loads(x) for x in data.splitlines()]
            assert stream[-1]["record"] == "summary" and stream[-1]["summary"]["static_bindings"] == 36
            members = [r["member"] for r in stream if r["record"] == "member"]
            decls = [r for event in stream if event["record"] == "jni" for r in event["page"]["rows"]]
        else:
            page = json.loads(data)
            assert page["next_offset"] is None and page["jni"]["next_offset"] is None
            members, decls = page["members"], page["jni"]["rows"]
        assert len(members) == 8 and all(r["status"] != "failed" for r in members)
        plans = [m["detail"]["sweep"] for m in members[2:]]
        assert sum(p["method_count"] for p in plans[:2]) == method_count
        assert sum(p["candidate_count"] for p in plans[2:]) == 36
        pending = sum(p["pending"] for p in plans)
        if not pending:
            break
        assert workers <= 0 and not cached and stats["calls"] < 256
        if workers < 0:
            # The bounded coordinator already exposed all six plan IDs.
            # Drain each with the original CLI, then read back the APK page.
            assert stats["calls"] == 1
            for member, plan in zip(members[2:], plans):
                if plan["pending"]:
                    name = "dex-sweep-run" if member["role"] == "dex" else "sweep-run"
                    execute([name, member["binary_id"], plan["sweep_id"], "--all", "--workers", "2"])
        source = ["--binary-id", digest(apk)]
    assert sum(p["failed"] for p in plans) == 0
    assert sum(p["complete"] for p in plans[:2]) == (17 if method_count == 27 else 4162)
    assert sum(p["complete"] for p in plans[2:]) == 34
    assert sum(p["partial"] for p in plans[2:]) == 2
    ids = [c["binding_id"] for r in decls for c in r["candidates"]]
    assert len(ids) == len(set(ids)) == 36
    stats["store_bytes"] = sum(p.stat().st_size for p in store.rglob("*") if p.is_file())
    identity = ([(m["binary_id"], m["origin_id"]) for m in members], [p["sweep_id"] for p in plans], ids)
    return stats, identity


def measure(versions, main, large, repetitions):
    with TemporaryDirectory(prefix="zda-apk-measure-") as work:
        apk = Path(work) / "fixture.apk"
        methods = sample(main, apk, large)
        report = {"bytes": apk.stat().st_size, "sha256": digest(apk), "dex_methods": methods,
                  "native_candidates": 36, "static_bindings": 36, "median": {},
                  "trials": {name: [] for name in versions}}
        reference = None
        for i in range(repetitions):
            order = list(versions)
            order = order[i % len(order):] + order[:i % len(order)]
            for name in order:
                exe, workers = versions[name]
                with TemporaryDirectory(dir=work) as fresh:
                    pair = {}
                    for phase in ("fresh", "resume"):
                        stats, identity = trial(exe, workers, apk, methods, Path(fresh), phase == "resume")
                        pair[phase] = stats
                        if reference is None:
                            reference = identity
                        assert identity == reference, (name, i, phase)
                    report["trials"][name].append(pair)
                print(methods, i, name, round(pair["fresh"]["ms"], 3), flush=True)
        for name, pairs in report["trials"].items():
            report["median"][name] = {
                step: {key: median(pair[step][key] for pair in pairs) for key in columns}
                for step, columns in pairs[0].items()
            }
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, help="CLI with bounded APK analysis")
    parser.add_argument("after", type=Path, help="CLI with both bounded and --all modes")
    parser.add_argument("apk", type=Path, help="build_jni.py main.apk with split 041")
    parser.add_argument("report", type=Path)
    parser.add_argument("--large", type=Path, help="also use the 4160-method 039 classes.dex")
    parser.add_argument("--repetitions", type=int, default=10)
    args = parser.parse_args()
    assert args.repetitions > 0 and not args.report.exists()
    old, new = args.before.resolve(), args.after.resolve()
    versions = {"before_window": (old, 0), "before_manual": (old, -1), "after_window": (new, 0),
                "full_one": (new, 1), "full_two": (new, 2)}
    report = {"before": digest(old), "after": digest(new), "machine": platform.platform(),
              "cpus": os.cpu_count(), "repetitions": args.repetitions,
              "small": measure(versions, args.apk, None, args.repetitions)}
    if args.large:
        report["large"] = measure(versions, args.apk, args.large, args.repetitions)
    with args.report.open("x") as dest:
        json.dump(report, dest, indent=2)
        dest.write("\n")


if __name__ == "__main__":
    main()
