# Modified by apizero for ZDA. See NOTICE.
"""Check full sweeps and pinned pseudocode against a local OpenJDK 17 JMOD."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter_ns
import zipfile

from jdk_corpus import HERE, SUFFIX, check_rows, decode, digest, invoke as cli, run

# Creating thousands of snapshots on disk can exceed the small fixture timeout.
invoke = partial(cli, timeout=900)

EXPORTS = ["--add-modules", "jdk.jdeps", "--add-exports", "jdk.jdeps/com.sun.tools.classfile=ALL-UNNAMED"]


def reference(jdk, archive, root, *, switches=None, handlers=None):
    assert handlers is None or switches is not None
    if not (root / "JdkMethods.class").exists():
        run(jdk / ("javac" + SUFFIX), *EXPORTS, "-d", root, HERE / "JdkMethods.java")
    data = run(jdk / ("java" + SUFFIX), *EXPORTS, "-Xmx384m", "-cp", root, "JdkMethods",
               archive, root / "methods.idx", *(p for p in (switches, handlers) if p is not None))
    classes = []
    with zipfile.ZipFile(archive) as jar:
        entries = [e for e in jar.infolist() if not e.is_dir() and e.filename.endswith(".class")]
        for line, entry in zip(data.splitlines(), entries, strict=True):
            key, count = line.split()
            assert key == sha256(jar.read(entry)).hexdigest()
            classes.append((key, int(count), entry.filename))
    return classes


def build_driver(rlib, directory, name="read_sweep", *, handlers=False):
    reader = directory / (name + SUFFIX)
    subprocess.run(["rustc", "--edition=2024", "-O", "-L", "dependency=" + str(rlib.parent),
                    *(["--cfg", "handler_pages"] if handlers else []),
                    "--extern", "zda=" + str(rlib), HERE / (name + ".rs"), "-o", reader],
                   timeout=180, check=True)
    return reader


def verify_pages(call, key, sweep, rows):
    offsets = sorted({0, len(rows) // 2, max(0, len(rows) - 1)})
    for offset in offsets:
        chunk = rows[offset:offset + 128]
        page = call("jvm-sweep-page", key, sweep, "--offset", offset, "--limit", 128)
        assert page["entries"] == chunk
        integrity = call("sweep-integrity", key, sweep, "--kind", "jvm", "--offset", offset,
                         "--limit", 128)
        assert integrity["total"] == len(rows) and integrity["offset"] == offset
        for i, (actual, row) in enumerate(zip(integrity["entries"], chunk, strict=True), offset):
            status = row["result"]["status"]
            assert actual["index"] == i and actual["integrity"] == "verified"
            assert actual["recorded_status"] == ("unsupported" if status == "absent" else status)
    return offsets


def verify_all(reader, store, key, sweep, classes, rows, root):
    index = 0
    selections = root / "selectors.txt"
    with selections.open("x", encoding="ascii") as dest:
        for ordinal, (class_key, count, _) in enumerate(classes):
            for method in range(count):
                row = rows[index]
                assert (row["class_ordinal"], row["class_binary_id"], row["method_index"]) == (
                    ordinal, class_key, method), index
                result = row["result"]
                print(ordinal, class_key, method, result["status"], result["artifact_id"], file=dest)
                index += 1
    assert index == len(rows)
    proc = subprocess.run([reader, store, key, sweep, root.parent / "methods.idx", selections],
                          capture_output=True, text=True, encoding="utf8", timeout=1800)
    if proc.returncode:
        raise RuntimeError(proc.stderr[:2048])
    lines = proc.stdout.splitlines()
    fields = ["methods", "artifact_pages", "instructions", "code_bytes", "shortened_previews",
              "shortened_names", "short_bodies", "missing_instructions", "missing_bytes"]
    if (root.parent / "handlers.idx").is_file():
        fields.extend(["methods_with_handlers", "exception_entries", "catch_all",
                       "handler_pages", "methods_over_64_handlers", "entries_past_64"])
    counts = dict(zip(fields, map(int, lines[0].split()), strict=True))
    assert counts["methods"] == len(rows)
    counts["diagnostics"] = {message: int(n) for n, message in (s.split(" ", 1) for s in lines[1:])}
    return counts


def sweep(args, archive, classes, root, reader, workers):
    store = root / "store"
    previous = args.previous or args.exe

    def call(*params):
        return invoke(args.exe, *params, store=store)

    key = invoke(previous, "import", archive, store=store)["binary_id"]
    assert key == digest(archive)
    plan = invoke(previous, "jvm-sweep-prepare", key, store=store)
    assert plan["class_count"] == len(classes) and not plan["failed_classes"]
    assert not plan["unsupported_classes"]
    count, sweep_id = plan["method_count"], plan["sweep_id"]
    assert count == sum(cls[1] for cls in classes) == plan["pending"]
    old = invoke(previous, "jvm-sweep-run", key, sweep_id, "--max-methods", 32, store=store)
    assert old["processed_this_call"] == min(count, 32)
    first = invoke(previous, "jvm-sweep-page", key, sweep_id, "--limit", 32, store=store)["entries"]
    cmd = [args.exe, "jvm-sweep-run", key, sweep_id, "--store", store, "--all",
           "--workers", str(workers or 2)]

    def execute(*extra):
        proc = subprocess.run([*cmd, *extra], capture_output=True, timeout=3600)
        if proc.returncode:
            raise RuntimeError(f"exit {proc.returncode} {proc.stderr[:800]!r}")
        return proc.stdout

    print(archive.name, workers or "2+2", count, "prepared", flush=True)
    start = perf_counter_ns()
    if workers:
        stream = execute("--result-pages")
        duration = (perf_counter_ns() - start) / 1e6
        progress, rows = decode(stream, key, sweep_id)
        published = [progress["processed_this_call"]]
    else:
        # Two independent processes compete for one store. Read ordered
        # results only once they have both stopped publishing.
        start_gate = Barrier(2)

        def client():
            start_gate.wait(timeout=15)
            return json.loads(execute())["processed_this_call"]

        with ThreadPoolExecutor(max_workers=2) as clients:
            results = [clients.submit(client) for _ in range(2)]
            published = [result.result() for result in results]
        duration = (perf_counter_ns() - start) / 1e6
        progress, rows = decode(execute("--result-pages"), key, sweep_id)
        assert progress["processed_this_call"] == 0
    assert sum(published) == old["pending"], published
    assert first == rows[:32]
    checked = check_rows(progress, rows)
    print(workers or "2+2", checked, published, round(duration), "ms", flush=True)
    resumed, again = decode(execute("--result-pages"), key, sweep_id)
    assert resumed.pop("processed_this_call") == 0 and again == rows
    assert resumed == call("jvm-sweep-progress", key, sweep_id) == call("jvm-sweep-prepare", key)
    assert resumed == invoke(previous, "jvm-sweep-progress", key, sweep_id, store=store)
    offsets = verify_pages(call, key, sweep_id, rows)
    checked["noncomplete"] = [
        [classes[r["class_ordinal"]][2], r["method_index"], r["result"]["status"]]
        for r in rows if r["result"]["status"] not in ("complete", "absent")
    ]
    checked["api"] = verify_all(reader, store, key, sweep_id, classes, rows, root)
    print("Rust read", checked["api"]["artifact_pages"], "pages", flush=True)
    return checked, {"workers": workers or [2, 2], "processed": published, "wall_ms": duration,
                     "prefix": len(first), "replay_processed": 0, "integrity_offsets": offsets}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "exe", "rlib", "report"):
        parser.add_argument(name, type=lambda p: Path(p).resolve())
    parser.add_argument("--previous", type=lambda p: Path(p).resolve())
    parser.add_argument("--module", default="java.base")
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 4],
                        choices=(0, 1, 2, 3, 4), help="0 tests two concurrent clients with two workers each")
    args = parser.parse_args()
    assert not args.report.exists()
    archive = args.jdk_bin.parent / "jmods" / (args.module + ".jmod")
    report = {"system": platform.platform(), "rustc": run("rustc", "--version").strip(),
              "javac": run(args.jdk_bin / ("javac" + SUFFIX), "-version").strip(),
              "module": args.module, "module_sha256": digest(archive), "exe_sha256": digest(args.exe),
              "rlib_sha256": digest(args.rlib), "prefix_exe_sha256": digest(args.previous or args.exe),
              "runs": []}
    with TemporaryDirectory(prefix="jvm-full-") as directory:
        root = Path(directory)
        reader = build_driver(args.rlib, root)
        classes = reference(args.jdk_bin, archive, root)
        report["classes"] = len(classes)
        report["reference_sha256"] = digest(root / "methods.idx")
        for workers in args.workers:
            with TemporaryDirectory(dir=root) as scratch:
                checked, record = sweep(args, archive, classes, Path(scratch), reader, workers)
                assert checked == report.setdefault("verified", checked)
                report["runs"].append(record)
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    if report["verified"]["api"]["missing_instructions"]:
        raise SystemExit("The report includes methods whose instructions were only partly saved")
    if report["verified"]["counts"]["failed"]:
        raise SystemExit("Inspect the failed methods in the report")


if __name__ == "__main__":
    main()
