# Modified by APIzero for ZDA. See NOTICE.
"""Check all available CIL rows and pins against .NET's local metadata reader."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from fixtures import HERE, SUFFIX, digest
from runtime_oracle import ORACLE, local_runtime_files

sys.path.insert(0, str(HERE.parent / "dex-compat"))
from check import invoke


def compile_reader(rlib, serde_json, work):
    reader = work / ("read-sweep" + SUFFIX)
    subprocess.run(["rustc", "--edition=2024", "-O", "-L", "dependency=" + str(rlib.parent),
                    "--extern", "zda=" + str(rlib), "--extern", "serde_json=" + str(serde_json),
                    HERE / "read_sweep.rs", "-o", reader], check=True, timeout=300)
    return reader


def run_cli(exe, root, key, sweep, count, workers):
    cmd = [exe, "cil-sweep-run", key, sweep, "--store", root,
           "--all", "--workers", str(workers), "--result-pages"]
    started = perf_counter()
    run = subprocess.run(cmd, capture_output=True, timeout=3600)
    elapsed = round((perf_counter() - started) * 1000, 3)
    if run.returncode:
        raise RuntimeError(run.stderr[-2048:].decode("utf8", "replace"))
    lines = run.stdout.splitlines()
    progress = json.loads(lines[0])
    assert progress["binary_id"] == key and progress["sweep_id"] == sweep
    assert not progress["pending"] and progress["method_count"] == count
    assert len(lines) == 1 + max(1, (count + 127) // 128)
    rows = []
    for line in lines[1:]:
        page = json.loads(line)
        assert page["offset"] == len(rows)
        assert page["binary_id"] == key and page["sweep_id"] == sweep
        assert len(page["entries"]) == min(count - len(rows), 128)
        rows.extend(page["entries"])
        assert page["next_offset"] == (len(rows) if len(rows) < count else None)
    assert len(rows) == count
    statuses = Counter(row["result"]["status"] for row in rows)
    for status in ("complete", "partial", "unsupported", "failed"):
        assert progress[status] == statuses[status] + (statuses["absent"] if status == "unsupported" else 0)
    assert sum(progress[k] for k in ("complete", "partial", "unsupported", "failed")) == count
    return progress, rows, statuses, elapsed


def verify(args, reader, source, key, reference, scratch):
    store = scratch / "store"

    def cli(*values):
        return invoke(args.exe, *values, store=store, timeout=1800)

    assert digest(source) == key
    assert cli("import", source)["binary_id"] == key
    plan = cli("cil-sweep-prepare", key)
    sweep, count = plan["sweep_id"], plan["method_count"]
    assert count == plan["pending"]
    done, rows, counts, elapsed = run_cli(args.exe, store, key, sweep, count, args.workers)
    assert done.pop("processed_this_call") == count
    assert cli("cil-sweep-progress", key, sweep) == done
    again, reread, _, replay = run_cli(args.exe, store, key, sweep, count, 1)
    assert again.pop("processed_this_call") == 0 and again == done and reread == rows
    for offset in sorted({0, count // 2, max(0, count - 1)}):
        chunk = rows[offset:offset + 128]
        page = cli("cil-sweep-page", key, sweep, "--offset", offset, "--limit", 128)
        assert page["entries"] == chunk
        checks = cli("sweep-integrity", key, sweep, "--kind", "cil", "--offset", offset, "--limit", 128)
        assert checks["total"] == count and checks["offset"] == offset
        for i, (item, row) in enumerate(zip(checks["entries"], chunk, strict=True), offset):
            assert item["index"] == i and item["integrity"] == "verified"
            status = row["result"]["status"]
            assert item["recorded_status"] == ("unsupported" if status == "absent" else status)
    selectors = scratch / "rows.jsonl"
    with selectors.open("xb") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=True, sort_keys=True,
                                    separators=(",", ":")).encode("ascii") + b"\n")
    check = subprocess.run([reader, store, key, sweep, source, reference, selectors,
                            str(args.version)], check=True, stdout=subprocess.PIPE, timeout=3600)
    verified = json.loads(check.stdout)
    assert verified["methods"] == count
    return dict(name=source.name, binary_id=key, sweep_id=sweep, counts=dict(counts),
                rows_sha256=digest(selectors), verified=verified,
                first_run_ms=elapsed, replay_ms=replay)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("runtime", type=Path)
    ap.add_argument("oracle", type=Path)
    ap.add_argument("report", type=Path)
    ap.add_argument("--version", type=int, required=True)
    ap.add_argument("--workers", type=int, choices=(1, 2, 3, 4), default=4)
    ap.add_argument("--reader", type=Path)
    ap.add_argument("--rlib", type=Path, help="libzda Rust build output")
    ap.add_argument("--serde-json", type=Path, help="corresponding libserde_json Rust build output")
    args = ap.parse_args()
    if args.report.exists():
        ap.error("refusing to overwrite an earlier run")
    if not args.reader and not (args.rlib and args.serde_json):
        ap.error("supply the two Rust build outputs or the prebuilt reader")
    index = json.loads((args.oracle / "index.json").read_text(encoding="utf8"))
    assert index["oracle_sha256"] == digest(ORACLE)
    if "deps_sha256" in index:
        assert index["deps_sha256"] == digest(args.runtime / "Microsoft.NETCore.App.deps.json")
        assert sorted(p.name for p in local_runtime_files(args.runtime)) == sorted(
            row["name"] for row in index["assemblies"].values())
    assemblies = {}
    report = dict(system=platform.platform(), executable_sha256=digest(args.exe),
                  runtime_version=args.runtime.name, dotnet_sdk=index["dotnet_sdk"],
                  deps_sha256=index.get("deps_sha256"), oracle_sha256=index["oracle_sha256"],
                  schema_version=args.version, workers=args.workers, assemblies=assemblies,
                  sources={f:digest(HERE / f) for f in
                           ("check_runtime.py", "runtime_oracle.py", "read_sweep.rs")})
    with TemporaryDirectory() as parent:
        reader = args.reader or compile_reader(args.rlib, args.serde_json, Path(parent))
        report["reader_sha256"] = digest(reader)
        for key, row in index["assemblies"].items():
            name = row["name"]
            assert Path(name).name == name and name not in assemblies
            source = args.runtime / name
            assert digest(source) == key
            reference = args.oracle / (key + ".json")
            assert digest(reference) == row["manifest_sha256"]
            with TemporaryDirectory(dir=parent) as scratch:
                result = verify(args, reader, source, key, reference, Path(scratch))
            assemblies[name] = result
            print(len(assemblies), name, result["counts"], result["verified"]["instructions"],
                  result["first_run_ms"], flush=True)
    counts, totals, diagnostics = Counter(), Counter(), Counter()
    for item in assemblies.values():
        counts.update(item["counts"])
        verified = item["verified"]
        diagnostics.update(verified["diagnostics"])
        totals.update({k:v for k,v in verified.items() if k != "diagnostics"})
    report.update(counts=dict(counts), totals=dict(totals), diagnostics=dict(diagnostics))
    assert sum(counts.values()) == totals["methods"]
    with args.report.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(counts, totals)


if __name__ == "__main__":
    main()
