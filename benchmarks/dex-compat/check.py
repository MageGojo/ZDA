#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Compare a ZDA executable with D8, dexdump, JVM and independent stores."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from replay import compare, execute

if not __debug__:
    raise SystemExit("Run the verification scripts without -O or PYTHONOPTIMIZE")


def parse_dump(listing):
    """The corpus has unique (class, name) pairs, including the two constructors."""
    methods = {}
    for line in listing.splitlines():
        if match := re.match(r"  Class descriptor\s+: '([^']+)'", line):
            owner = match[1]
        elif match := re.match(r"      name\s+: '([^']+)'", line):
            key = owner, match[1]
            assert key not in methods
            entry = methods[key] = {"ops": [], "code": None}
        elif match := re.match(r"      type\s+: '([^']+)'", line):
            entry["type"] = match[1]
        elif match := re.match(r"      insns size\s+: (\d+) 16-bit", line):
            entry["units"] = int(match[1])
        elif match := re.match(r"([0-9a-f]+):.*\|\[[0-9a-f]+\]", line):
            entry["code"] = int(match[1], 16)
        elif match := re.match(r"([0-9a-f]+):.*\|([0-9a-f]+): (\S+)", line):
            entry["ops"].append((int(match[1], 16), int(match[2], 16), match[3]))
    assert len(methods) == 16 and sum(m["code"] is not None for m in methods.values()) == 15
    return methods


def invoke(executable, *args, store=None, timeout=60):
    command = [executable, *map(str, args)]
    if store is not None:
        command += ["--store", str(store)]
    result = subprocess.run(command, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{command[1]} exit {result.returncode} {result.stderr[:300]!r}")
    return json.loads(result.stdout)


def pages(call, key, *args):
    offset = 0
    items = []
    while True:
        page = call(*args, "--offset", offset, "--limit", 5)
        items.extend(page[key])
        offset = page["next_offset"]
        if offset is None:
            return items
        assert page[key] and len(items) == offset and offset < 1024


def art_rows(directory):
    refs = {}
    with (directory / "art.tsv").open(encoding="utf-8") as stream:
        for fields in csv.DictReader(stream, delimiter="\t"):
            item = {k: int(v) for k, v in fields.items()}
            key = item.pop("class_index"), item.pop("method_index")
            assert key not in refs
            refs[key] = item
    return refs


def compare_art(code, entry):
    if not entry["code"]:
        assert code is None
        return
    assert code == {
        "offset": entry["code"], "instruction_bytes_offset": entry["instructions"],
        "instruction_code_units": entry["units"], "registers_size": entry["registers"],
        "ins_size": entry["ins"], "outs_size": entry["outs"], "tries_size": entry["tries"],
        "debug_info_offset": entry["debug"],
    }, (code, entry)


def check(exe, base, sample, manifest, work, oracle, compact=None):
    path = compact / "classes.cdex" if compact else base / sample / "classes.dex"
    data = path.read_bytes()
    assert sha256(data).hexdigest() == manifest["sha256"]
    d8 = base / "039" if compact else path.parent
    truth = parse_dump((d8 / "dump.txt").read_text(encoding="utf-8"))
    if compact:
        original = (d8 / "classes.dex").read_bytes()
        art = art_rows(compact)
        assert len(art) == len(truth)
    result = {"defined": len(truth), "bodies": len(truth) - 1, "pin_matches": 0,
              "dump_ops": sum(len(m["ops"]) for m in truth.values()), "matched_ops": 0,
              "methods": {}, "errors": []}
    programs = {}
    counts = Counter()
    try:
        inspected = invoke(exe, "inspect", path)
        dex = inspected["dex"]
        result["kind"], result["inspection"] = inspected["kind"], dex["status"]
        result["inspection_error"] = dex["issue"]
        if dex["issue"]:
            counts[dex["status"]] = len(truth)
        else:
            classes = dex["classes"]["items"]
            assert len(classes) == 2 and dex["classes"]["total"] == 2
            if sample.startswith("041"):
                heads = [h["container"]["header_offset"] for h in dex["logical_headers"]["items"]]
                assert heads == manifest["heads"]

            def target(*args):
                return invoke(exe, *args, store=work / "targeted")

            def swept(*args):
                return invoke(exe, *args, store=work / "swept")

            digest = target("import", path)["binary_id"]
            assert digest == manifest["sha256"] == swept("import", path)["binary_id"]
            plan = swept("dex-sweep-prepare", digest)
            assert plan["method_count"] == len(truth)
            sweep_id = plan["sweep_id"]
            first = swept("dex-sweep-run", digest, sweep_id, "--max-methods", 3)
            assert first["pending"] == len(truth) - 3
            finished = swept("dex-sweep-run", digest, sweep_id, "--all", "--workers", 2)
            assert finished["pending"] == 0
            result["sweep"] = {k: finished[k] for k in ("complete", "partial", "unsupported", "failed")}
            entries = pages(swept, "entries", "dex-sweep-page", digest, sweep_id)
            pins = {(e["class_index"], e["method_index"]): e["result"] for e in entries}
            assert len(entries) == len(pins) == len(truth)

            for cls in classes:
                ci = cls["index"]
                listing = target("dex-class-methods", digest, ci, "--limit", 64)
                assert listing["issue"] is None and listing["methods"]["next_start"] is None
                for definition in listing["methods"]["items"]:
                    method = definition["method"]
                    key = (cls["descriptor"]["value"], method["name"]["value"])
                    label = ".".join(key)
                    assert label not in result["methods"]
                    mi = method["index"]
                    sel = digest, ci, mi
                    try:
                        ref = truth[key]
                        signature = "(" + "".join(t["descriptor"]["value"] for t in method["parameter_types"])
                        assert signature + ")" + method["return_descriptor"]["value"] == ref["type"]
                        pin = target("dex-decompile", *sel)
                        if compact:
                            expected = art[ci, mi]
                            compare_art(pin["code_item"], expected)
                            assert definition["code_item_offset"] == (expected["code"] or None)
                            assert expected["units"] == ref.get("units", 0)
                            if ref["code"] is not None:
                                old = ref["code"] + 16
                                new = expected["instructions"]
                                length = ref["units"] * 2
                                assert data[new:new + length] == original[old:old + length]
                        else:
                            assert definition["code_item_offset"] == ref["code"]
                        result["methods"][label] = pin["status"]
                        counts[pin["status"]] += 1
                        assert pins[ci, mi]["artifact_id"] == pin["artifact_id"]
                        assert pins[ci, mi]["status"] == pin["status"]
                        lines = pages(target, "lines", "dex-read-decompilation", *sel, pin["artifact_id"])
                        assert lines == pages(swept, "lines", "dex-read-decompilation", *sel, pin["artifact_id"])
                        result["pin_matches"] += 1
                        if ref["code"] is None:
                            assert pin["status"] == "absent" and not lines
                            continue
                        if pin["status"] == "complete":
                            assert lines and pin["decoded_code_units"] == ref["units"]
                        else:
                            result["errors"].append([label, pin["status"], pin["diagnostics"]])
                        programs[key] = pin["code_item"], lines
                        saved = target("dex-persist", *sel)
                        assert saved["instruction_array_decoded"]
                        rows = pages(target, "instructions", "dex-read", *sel, saved["artifact_id"])
                        assert len(lines) == len(rows) == len(ref["ops"])
                        for line, row, op in zip(lines, rows, ref["ops"], strict=True):
                            start, unit, mnemonic = op
                            if compact:
                                start = expected["instructions"] + unit * 2
                            # dexdump uses -data for a packed/sparse switch payload.
                            mnemonic = mnemonic.replace("-switch-data", "-switch-payload")
                            assert (row["file_offset"], row["unit_offset"], row["mnemonic"]) == (
                                start, unit, mnemonic), (row["mnemonic"], op)
                            assert all(line[k] == row[k] for k in ("file_offset", "unit_offset", "code_units", "opcode_unit", "mnemonic"))
                            end = start + 2 * row["code_units"]
                            assert data[start:end].hex() == line["bytes_hex"]
                            result["matched_ops"] += 1
                    except (KeyError, RuntimeError, AssertionError, TypeError, ValueError) as error:
                        result["errors"].append([label, repr(error)])
            assert len(result["methods"]) == len(truth)
            assert result["sweep"] == {key: counts[key] + (counts["absent"] if key == "unsupported" else 0)
                                       for key in result["sweep"]}
    except (KeyError, RuntimeError, AssertionError, TypeError, ValueError) as error:
        result["errors"].append(["sample", repr(error)])
    result["outcomes"] = {key: counts[key] for key in ("complete", "partial", "unsupported", "failed", "absent")}
    result["unverified"] = len(truth) - sum(counts.values())
    result["behavior"] = compare(programs, oracle)
    result["behavior_total"] = {key: sum(probe[key] for probe in result["behavior"].values())
                                for key in ("matched", "failed", "unverified")}
    return result


def check_large(exe, directory, store, reference):
    """Check each saved method against its bytes, the optional ART table and the JVM."""
    expected = art_rows(directory) if directory else None
    if directory:
        assert len(expected) == 4160
    source = directory / "classes.cdex" if directory else reference / "classes.dex"
    data = source.read_bytes()
    report = {
        "sha256": sha256(data).hexdigest(), "bytes": len(data),
        "defined": 4160, "metadata_matches": 0, "rows": 0, "failed_checks": 0,
        "behavior_unverified": 4160, "errors": [],
    }
    if directory:
        report["art_tsv_sha256"] = sha256((directory / "art.tsv").read_bytes()).hexdigest()
    if reference:
        meta = json.loads((reference / "manifest.json").read_text(encoding="utf-8"))
        for name in ("classes.dex", "oracle.txt"):
            assert sha256((reference / name).read_bytes()).hexdigest() == meta[name]
        report["source"] = meta
        records = (reference / "oracle.txt").read_text(encoding="utf-8").splitlines()
        grid = list(map(int, records[0].split()))
        cases = [(x, y) for x in grid for y in grid]
        assert len(set(cases)) == len(cases) == 225 and len(records) == 4097
        truth = {}
        for record in records[1:]:
            owner, name, *values = record.split()
            assert (owner, name) not in truth and len(values) == len(cases)
            truth[owner, name] = list(map(int, values))
        report["behavior"] = {"matched": 0, "mismatched": 0, "unverified": len(cases) * len(truth)}
        seen = set()

    def call(*args):
        return invoke(exe, *args, store=store)

    bid = call("import", source)["binary_id"]
    assert bid == report["sha256"]
    plan = call("dex-sweep-prepare", bid)
    assert plan["method_count"] == report["defined"]
    args = bid, plan["sweep_id"]
    status = call("dex-sweep-run", *args, "--all", "--workers", 2)
    report["sweep"] = {k: status[k] for k in ("complete", "partial", "unsupported", "failed", "pending")}
    entries = {}
    for offset in range(0, report["defined"], 128):
        page = call("dex-sweep-page", *args, "--offset", offset, "--limit", 128)
        for entry in page["entries"]:
            key = entry["class_index"], entry["method_index"]
            assert key not in entries
            entries[key] = entry["result"]
        assert page["next_offset"] == (len(entries) if len(entries) < report["defined"] else None)
    assert len(entries) == report["defined"]
    if directory:
        assert entries.keys() == expected.keys()
    for ci, mi in entries:
        try:
            result = entries[ci, mi]
            assert result["status"] == "complete", result["status"]
            pin = result["artifact_id"]
            page = call("dex-read-decompilation", bid, ci, mi, pin, "--limit", 64)
            meta = page["artifact"]
            assert page["next_offset"] is None and meta["line_count"] == len(page["lines"]) > 0
            assert (meta["binary_id"], meta["class_index"], meta["method_index"]) == (bid, ci, mi)
            assert meta["artifact_id"] == pin and meta["status"] == "complete"
            code = meta["code_item"]
            if directory:
                compare_art(code, expected[ci, mi])
            unit = 0
            for line in page["lines"]:
                start = code["instruction_bytes_offset"] + 2 * unit
                assert line["unit_offset"] == unit and line["file_offset"] == start
                assert line["code_units"] > 0
                end = start + 2 * line["code_units"]
                assert end <= len(data) and line["bytes_hex"] == data[start:end].hex()
                unit += line["code_units"]
            assert unit == code["instruction_code_units"] == meta["decoded_code_units"]
            report["rows"] += len(page["lines"])
            report["metadata_matches"] += 1
            if reference:
                method = meta["method"]["method"]
                key = method["class_descriptor"]["value"], method["name"]["value"]
                if key[1] == "<init>":
                    continue
                assert key not in seen and key in truth
                seen.add(key)
                programs = {key: (code, page["lines"])}
                for pair, want in zip(cases, truth[key], strict=True):
                    actual = execute(programs, key, pair)
                    result = "matched" if actual == want else "mismatched"
                    report["behavior"][result] += 1
                    report["behavior"]["unverified"] -= 1
                    if actual != want:
                        report.setdefault("first_mismatch", [key, pair, actual, want])
                report["behavior_unverified"] -= 1
        except (KeyError, RuntimeError, AssertionError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
            report["failed_checks"] += 1
            if len(report["errors"]) < 8:
                report["errors"].append([ci, mi, repr(error)])
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("exe", type=Path)
    p.add_argument("corpus", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--compact", type=Path, help="ART output directory for the 039 sample")
    p.add_argument("--large-reference", type=Path, help="exercise the large DEX and compare JVM results")
    p.add_argument("--large-compact", type=Path, help="ART output directory for the timing fixture")
    args = p.parse_args()
    manifest = json.loads((args.corpus / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest["samples"]) == {"035", "037", "038", "039", "040", "041", "041-split"}
    oracle = [list(map(int, line.split())) for line in
              (args.corpus / "oracle.txt").read_text(encoding="utf-8").splitlines()]
    assert len(oracle) == 225 and all(len(row) == 14 for row in oracle)
    report = {"host": platform.platform(), "exe_sha256": sha256(args.exe.read_bytes()).hexdigest(),
              "corpus": manifest, "samples": {}}
    samples = manifest["samples"].copy()
    if args.compact:
        samples["cdex-001"] = {
            "sha256": sha256((args.compact / "classes.cdex").read_bytes()).hexdigest(),
            "art_tsv_sha256": sha256((args.compact / "art.tsv").read_bytes()).hexdigest(),
            "source": "039",
        }
        report["compact"] = samples["cdex-001"]
    failed = False
    for name, expected in samples.items():
        with tempfile.TemporaryDirectory(prefix="zda-dex-check-") as temp:
            compact = args.compact if name == "cdex-001" else None
            result = check(args.exe.resolve(), args.corpus, name, expected, Path(temp), oracle, compact)
        report["samples"][name] = result
        print(name, result["outcomes"], result["matched_ops"], "/", result["dump_ops"],
              result["behavior_total"], result["errors"][:1])
        failed |= (bool(result["errors"]) or result["unverified"] != 0
                   or result["outcomes"]["complete"] != result["bodies"]
                   or result["outcomes"]["absent"] != result["defined"] - result["bodies"]
                   or result["pin_matches"] != result["defined"]
                   or result["matched_ops"] != result["dump_ops"]
                   or result["behavior_total"]["matched"] != 11 * len(oracle))
    for label, directory in [("large_039", None), ("large_compact", args.large_compact)]:
        if not (args.large_reference if label == "large_039" else directory):
            continue
        with tempfile.TemporaryDirectory(prefix="zda-dex-large-") as temp:
            extra = check_large(args.exe.resolve(), directory, Path(temp) / "store", args.large_reference)
        report[label] = extra
        print(label, extra, flush=True)
        failed |= (extra["failed_checks"] != 0 or extra["metadata_matches"] != extra["defined"]
                   or extra["sweep"]["complete"] != extra["defined"])
        if args.large_reference:
            failed |= extra["behavior"]["matched"] != 4096 * 225 or extra["behavior_unverified"] != 64
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    raise SystemExit(int(failed))


if __name__ == "__main__":
    main()
