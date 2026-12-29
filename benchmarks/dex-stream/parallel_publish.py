#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Publish one large synthetic DEX method concurrently from separate CLI processes."""
import argparse
import json
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event

from check import CLI, verify_line
from synthetic import MIB, generate


def measure(binary, root):
    store = root / "db"
    source = root / "sample.dex"
    count = 1_081_007
    info = generate(source, 67 * MIB, count)
    cli = CLI(binary, store)
    bid = cli("import", source)["binary_id"]
    sid = cli("dex-sweep-prepare", bid)["sweep_id"]
    ids = (bid, 0, 0)
    gate = Barrier(9, timeout=60)
    visible = Event()
    done = Event()

    def worker(i):
        gate.wait()
        if i == 8:
            # Hold the sweep until publication of a long method has begun.
            # A slow or busy machine may miss the staging window entirely.
            end = time.monotonic() + 30
            while time.monotonic() < end and not done.is_set():
                if any((store / "staging").glob("*/segment-0")):
                    visible.set()
                    break
                done.wait(0.005)
            run = cli("dex-sweep-run", bid, sid, "--all", "--workers", 2)
            return "batch", run
        if i % 2 == 0:
            item = cli("dex-persist", *ids)
            assert item["instruction_array_decoded"] and item["instruction_count"] == count
            return "raw", item["artifact_id"]
        item = cli("dex-decompile", *ids)
        done.set()
        assert item["status"] == "complete" and item["line_count"] == count
        return "semantic", item["artifact_id"]

    with ThreadPoolExecutor(max_workers=9) as pool:
        results = list(pool.map(worker, range(9)))
    first, = [out for kind, out in results if kind == "batch"]
    assert first["method_count"] == 1
    assert first["failed"] == first["partial"] == first["unsupported"] == 0
    assert first["pending"] + first["complete"] == 1
    if first["pending"]:
        assert first["processed_this_call"] == 0 and first["status"] == "pending", first
        resumed = cli("dex-sweep-run", bid, sid, "--all", "--workers", 2)
        assert resumed["complete"] == 1 and resumed["pending"] == 0
    item = cli("dex-sweep-page", bid, sid)["entries"][0]["result"]
    results.append(("semantic", item["artifact_id"]))
    raw, = {pin for kind, pin in results if kind == "raw"}
    semantic, = {pin for kind, pin in results if kind == "semantic"}
    assert len(list(store.rglob(f"dex-pages-{semantic}-*.seg"))) > 1
    offsets = [0, 511, 4095, 16383, 65535, 262143, 1048575, count - 1]

    def read(at):
        original = cli("dex-read", *ids, raw, "--offset", at, "--limit", 5)
        page = cli("dex-read-decompilation", *ids, semantic, "--offset", at, "--limit", 5)
        rows = page["lines"]
        assert len(rows) == len(original["instructions"]) == min(5, count - at)
        for i, (line, instruction) in enumerate(zip(rows, original["instructions"])):
            verify_line(line, at + i, info)
            assert instruction["unit_offset"] == at + i
            assert instruction["file_offset"] == line["file_offset"]
        return len(rows)

    with ThreadPoolExecutor(max_workers=4) as pool:
        checked = sum(pool.map(read, offsets))
    return {"rows": count, "size": info["size"], "simultaneous": gate.parties,
            "raw_writers": 4, "semantic_writers": 4, "batch_writers": 1,
            "observed_segment_during_publication": visible.is_set(),
            "resumed": bool(first["pending"]), "first_status": first["status"],
            "raw_id": raw, "semantic_id": semantic, "sampled_rows": checked}


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("checks require assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zda-race-") as d:
        print(json.dumps(measure(args.binary.resolve(), Path(d)), sort_keys=True, indent=2))
