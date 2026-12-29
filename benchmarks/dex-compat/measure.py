#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Alternating release CLI samples with fresh stores, on Linux with GNU time."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import shutil
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter_ns

if not __debug__:
    raise SystemExit("Run measurement with validation enabled, without -O or PYTHONOPTIMIZE")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def timed_process(cmd, usage, timeout=120):
    cmd = ["/usr/bin/time", "-o", usage, "-f", "%M", *cmd]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = perf_counter_ns()
    result = subprocess.run(cmd, capture_output=True, timeout=timeout)
    elapsed = (perf_counter_ns() - start) / 1_000_000
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if result.returncode:
        raise RuntimeError(f"{cmd[6]} exit {result.returncode} {result.stderr[:360]!r}")
    cpu = ((after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)) * 1_000
    return result.stdout, {"ms": elapsed, "cpu_ms": cpu, "rss_kib": int(usage.read_text())}


def trial(exe, sample, root):
    stats = {}
    usage = root / "rss"
    store = root / "store"

    def call(name, *args):
        cmd = [exe, *map(str, args)]
        if args[0] != "inspect":
            cmd.extend(["--store", store])
        data, stats[name] = timed_process(cmd, usage)
        return json.loads(data)

    assert not call("inspect", "inspect", sample, "--limit", 1)["dex"]["issue"]
    binary = call("import", "import", sample)["binary_id"]
    assert binary == digest(sample)
    item = call("first_method", "dex-decompile", binary, 0, 1)
    hit = call("cached_method", "dex-decompile", binary, 0, 1)
    assert item["status"] == "complete" and item["artifact_id"] == hit["artifact_id"]
    plan = call("prepare", "dex-sweep-prepare", binary)
    assert plan["method_count"] == 4160
    sweep = binary, plan["sweep_id"]
    result = call("sweep", "dex-sweep-run", *sweep, "--all", "--workers", 2)
    assert result["complete"] == result["processed_this_call"] == 4160, result
    assert not any(result[k] for k in ("pending", "partial", "failed", "unsupported"))
    progress = call("resume", "dex-sweep-run", *sweep, "--all", "--workers", 2)
    assert progress["processed_this_call"] == 0 and progress["complete"] == 4160
    stats["sweep"]["store_bytes"] = sum(p.stat().st_size for p in store.rglob("*") if p.is_file())
    return stats


def repeat_resume(report, versions, sample, work, pairs):
    """Reopen each completed sweep in alternating fresh processes."""
    invocations = {}
    records = report["resume_pairs"] = {version: [] for version in versions}
    for key, exe in versions.items():
        root = work / key
        root.mkdir()
        trial(exe, sample, root)
        args = ["--store", root / "store"]
        plan = json.loads(subprocess.check_output([exe, "dex-sweep-prepare", digest(sample), *args], timeout=60))
        assert plan["complete"] == 4160 and plan["pending"] == 0
        invocations[key] = [exe, "dex-sweep-run", plan["binary_id"], plan["sweep_id"],
                            "--all", "--workers", "2", *args]
    for i in range(pairs):
        for key in (list(versions) if i % 2 == 0 else list(reversed(versions))):
            start = perf_counter_ns()
            output = subprocess.check_output(invocations[key], timeout=15)
            elapsed = (perf_counter_ns() - start) / 1_000_000
            result = json.loads(output)
            assert result["processed_this_call"] == 0 and result["complete"] == 4160
            records[key].append(elapsed)
    report["resume_median_ms"] = {version: median(values) for version, values in records.items()}
    print(report["resume_median_ms"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("sample", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--repetitions", type=int, default=7)
    p.add_argument("--resume-pairs", type=int, default=0)
    args = p.parse_args()
    assert args.repetitions > 0 and args.resume_pairs >= 0 and not args.out.exists()
    versions = {"before": args.before.resolve(), "after": args.after.resolve()}
    report = {"exe": {k: digest(v) for k, v in versions.items()},
              "sample_sha256": digest(args.sample), "bytes": args.sample.stat().st_size,
              "machine": platform.platform(), "cpus": os.cpu_count(),
              "trials": {k: [] for k in versions}, "median": {}}
    with TemporaryDirectory(prefix="zda-dex-measure-") as work:
        local = Path(work) / "classes.dex"
        shutil.copyfile(args.sample, local)
        for i in range(args.repetitions):
            for key in (list(versions) if i % 2 == 0 else list(reversed(versions))):
                with TemporaryDirectory(dir=work) as fresh:
                    data = trial(versions[key], local, Path(fresh))
                    report["trials"][key].append(data)
                    print(i + 1, key, round(data["sweep"]["ms"], 2), flush=True)
        if args.resume_pairs:
            repeat_resume(report, versions, local, Path(work), args.resume_pairs)
    for version, trials in report["trials"].items():
        report["median"][version] = {
            step: {metric: median(t[step][metric] for t in trials) for metric in columns}
            for step, columns in trials[0].items()
        }
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
