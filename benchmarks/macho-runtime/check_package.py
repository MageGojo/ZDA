# Modified by apizero for ZDA. See NOTICE.
"""Verify Apple package evidence, native sweep replay, CLI and MCP agreement."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Timer
import zipfile

from build_samples import MODES, archive, capture, digest, package_contents

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scorecard"))
from mcpclient import Mcp

IOS = [f"ios-arm64-{mode}-{fixups}" for mode in MODES for fixups in ("classic", "chained")]
PRIMARY = "ios-arm64-optimized-chained"
MAC = [f"mac-{arch}-optimized-chained" for arch in ("x86_64", "arm64")]


def save(path, data):
    with path.open("x", encoding="utf8") as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write("\n")


def reference(args, path):
    # llvm-objdump includes LC_ID_DYLIB as its first row when present.
    names = capture(args.objdump, "--macho", "--dylibs-used", path).splitlines()[1:]
    loads = [s.strip().split(" (compatibility", 1)[0] for s in names]
    identity = capture(args.objdump, "--macho", "--dylib-id", path).splitlines()[1:]
    assert not identity or (len(identity) == 1 and identity[0] == loads.pop(0))
    exports = {}
    for line in capture(args.nm, "-g", "-U", path).splitlines():
        address, kind, name = line.split(maxsplit=2)
        if kind == "T":
            assert name not in exports
            exports[name] = int(address, 16)
    imports, dynamic = {}, []
    for line in capture(args.nm, "-u", "-m", path).splitlines():
        text = line.split(" external ", 1)[1]
        if text.endswith(" (dynamically looked up)"):
            dynamic.append(text.split()[0])
        else:
            match = re.fullmatch(r"(\S+) \(from (.+)\)", text)
            assert match, line
            imports.setdefault(match[2], []).append(match[1])
    return {"loads": loads, "id": identity[0] if identity else None, "symbols": exports,
            "from": imports, "dynamic": dynamic, "sha256": digest(path)}


def listing(args, root, manifest):
    key = digest(root / "manifest.json")
    if args.reference:
        data = json.loads(args.reference.read_text(encoding="utf8"))
        assert data["manifest_sha256"] == key
        return data
    data = {
        "manifest_sha256": key,
        "tools": {x: capture(getattr(args, x), "--version").strip().splitlines()[:2]
                  for x in ("objdump", "nm", "lipo")},
        "archs": capture(args.lipo, "-archs", root / "UniversalDirections").split(),
        "samples": {},
    }
    for name in IOS + MAC:
        sample = manifest["samples"][name]
        files = {}
        for base, expected in sample["files"].items():
            ref = reference(args, root / name / base)
            assert ref["sha256"] == expected
            files[base] = ref
        data["samples"][name] = files
    if args.save_reference:
        save(args.save_reference, data)
    return data


def fat_rows(path, root, refs):
    data = path.read_bytes()
    magic, count = struct.unpack_from(">II", data)
    assert magic == 0xCAFEBABE and count == len(MAC) == len(refs["archs"])
    for index, arch in enumerate(refs["archs"]):
        cpu, subtype, start, size, align = struct.unpack_from(">5I", data, 8 + index * 20)
        assert start % (1 << align) == 0
        name = f"mac-{arch}-optimized-chained"
        assert name in MAC
        assert (root / name / "Directions").read_bytes() == data[start:start+size]
        yield {
            "slice": {"cpu_type": cpu, "cpu_subtype": subtype, "offset": start,
                      "size": size, "index": index},
            "arch": arch, "ref": refs["samples"][name]["Directions"],
        }


def archive_rows(path, folder, refs):
    payload = path.read_bytes()
    roles = {"Navigate": "application", "Directions": "framework", "Widget": "extension",
             "libGauge.dylib": "dylib"}
    entries = package_contents(folder)
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None and list(entries) == z.namelist()
        plists = {}
        for index, info in enumerate(z.infolist()):
            data = z.read(info)
            assert data == entries[info.filename]
            directory, base = info.filename.rsplit("/", 1)
            if base == "Info.plist":
                parsed = plistlib.loads(data)
                plists[directory + "/" + parsed["CFBundleExecutable"]] = {
                    "info_sha256": sha256(data).hexdigest(), "info_index": index,
                    "directory": directory, "executable": parsed["CFBundleExecutable"],
                    "identifier": parsed["CFBundleIdentifier"], "package_type": parsed["CFBundlePackageType"],
                    "encoding": "binary" if data.startswith(b"bplist00") else "xml",
                }
            elif base in roles:
                ref = refs[base]
                assert sha256(data).hexdigest() == ref["sha256"]
                name_size, extra = struct.unpack_from("<HH", payload, info.header_offset + 26)
                member = {
                    "name": info.filename, "role": roles[base], "zip_index": index,
                    "stored_offset": info.header_offset + 30 + name_size + extra,
                    "member_binary_id": ref["sha256"], "size": info.file_size,
                    "compressed_size": info.compress_size, "duplicate_name": False,
                    "declaration": plists.get(info.filename),
                }
                yield {"member": member, "ref": ref, "arch": "arm64", "slice": None}


def page_pair(binary, server, store, path, **options):
    cmd = [binary, "apple-analyze", "--store", store, "--path", path]
    cmd.extend(f"--{k.replace('_', '-')}={v}" for k, v in options.items())
    page = json.loads(subprocess.check_output(cmd, timeout=120))
    mcp, _, _, err = server.call("analyze_apple_bundle", path=str(path), **options)
    assert not err, err
    for field in ("annotations", "untrusted_text"):
        mcp.pop(field, None)
    if page != mcp:
        bad = [k for k in set(page) | set(mcp) if page.get(k) != mcp.get(k)]
        raise AssertionError((path, options, bad, str(mcp)[:600]))
    assert page["binary_id"] == digest(path)
    return page


def check_source(server, page, image, spec):
    member = dict(image["member"])
    assert image["slice"] == spec["slice"] and image["architecture"] == spec["arch"]
    if not spec["slice"]:
        origin_id = member.pop("origin_id")
        assert member == spec["member"]
        assert member["member_binary_id"] == image["binary_id"]
        origin, _, _, err = server.call("read_child_origin", origin_id=origin_id)
        assert not err and origin["origin_id"] == origin_id
        assert origin["index"] == member["zip_index"]
        assert origin["binary_id"] == image["binary_id"] == spec["ref"]["sha256"]
        assert origin["parent_binary_id"] == page["binary_id"]
        assert origin["zip_member"]["name"] == member["name"]
        assert origin["zip_member"]["source"]["stored_offset"] == member["stored_offset"]
    else:
        assert member["member_binary_id"] == page["binary_id"]
        assert image["binary_id"] not in (member["member_binary_id"], spec["ref"]["sha256"])
        assert image["cpu_type"] == spec["slice"]["cpu_type"]


def check_links(images, specs):
    targets = {spec["ref"]["id"]: i for i, spec in enumerate(specs) if spec["ref"]["id"]}
    found = Counter()
    for i, (image, spec) in enumerate(zip(images, specs, strict=True)):
        ref = spec["ref"]
        assert image["index"] == i and image["install_name"] == ref["id"]
        assert image["link_total"] == len(ref["loads"])
        assert [d["install_name"] for d in image["dependencies"]] == ref["loads"]
        assert image["unscoped_imports"] == len(ref["dynamic"]), (ref["dynamic"], image)
        found["dynamic"] += len(ref["dynamic"])
        for n, link in enumerate(image["dependencies"], 1):
            assert link["ordinal"] == n
            found["loads"] += 1
            target = targets.get(link["install_name"])
            if target is None:
                assert spec["slice"] and link["resolution"] == "unresolved"
                assert link["target_binary_id"] is None and link["matched_exports"] == 0
                found["unresolved"] += 1
                continue
            assert link["resolution"] == "package_candidate" and link["target_index"] == target
            assert link["target_binary_id"] == images[target]["binary_id"]
            assert link["target_path"] == images[target]["member"]["name"]
            assert not link["more_bindings"] and not link["symbols_partial"]
            expected = ref["from"][Path(link["install_name"]).stem]
            assert sorted(b["symbol"] for b in link["bindings"]) == sorted(expected)
            assert link["matched_exports"] == link["imports"] == len(expected)
            for b in link["bindings"]:
                assert b["issue"] is None and b["slots"] and b["slots_total"] >= len(b["slots"])
                assert b["export_address"] == specs[target]["ref"]["symbols"][b["symbol"]]
                assert 0 <= b["import_file_offset"] < image["member"]["size"]
                assert 0 <= b["export_file_offset"] < images[target]["member"]["size"]
                found["matched"] += 1
            found["local"] += 1
        if ref["dynamic"] or spec["slice"]:
            assert image["status"] == "partial" and image["issues"]
        else:
            assert image["status"] == "complete", image
    return found


def stream(binary, store, key, metadata=False):
    cmd = [binary, "apple-analyze", "--store", store, "--binary-id", key, "--all"]
    cmd.extend(["--metadata-only"] if metadata else ["--workers", "2"])
    output = [json.loads(s) for s in subprocess.check_output(cmd, timeout=600).splitlines()]
    rows = [r["image"] for r in output[1:-1]]
    assert [r["record"] for r in output] == ["inventory"] + ["image"] * len(rows) + ["summary"]
    summary = output[-1]["summary"]
    assert summary["binary_id"] == output[0]["binary_id"] == key
    assert summary["inventory"] == output[0]["inventory"]
    assert summary["inventory"]["images"] == len(rows)
    return rows, summary


def check_sweeps(binary, store, key, plans):
    images, summary = stream(binary, store, key)
    again, replay = stream(binary, store, key)
    assert replay == summary and summary["unique_sweeps"] == len(images)
    statuses, graphs, confidence, pins = Counter(), Counter(), Counter(), []
    for row, repeated, plan in zip(images, again, plans, strict=True):
        p = row["sweep"]
        assert p["binary_id"] == plan["binary_id"] and p["sweep_id"] == plan["sweep"]["sweep_id"]
        assert p["sweep_id"] == repeated["sweep"]["sweep_id"]
        assert p["candidate_count"] > 0 and p["pending"] == repeated["sweep"]["pending"] == 0
        assert row["run"]["published"] == p["candidate_count"] and repeated["run"] is None
        progress = json.loads(subprocess.check_output(
            [binary, "sweep-progress", p["binary_id"], p["sweep_id"], "--store", store], timeout=90))
        for key_name in ("complete", "partial", "failed", "pending", "unsupported"):
            assert progress[key_name] == p[key_name]
        local = Counter()
        offset = 0
        while True:
            cmd = [binary, "sweep-page", p["binary_id"], p["sweep_id"], "--store", store,
                   "--offset", str(offset), "--limit", "19"]
            page = json.loads(subprocess.check_output(cmd, timeout=90))
            assert page["offset"] == offset and page["binary_id"] == p["binary_id"]
            for entry in page["entries"]:
                result = entry["result"]
                assert result["address"] == entry["candidate"]["address"]
                statuses[result["status"]] += 1
                graphs[result["graph_status"]] += 1
                if result["status"] == "complete":
                    assert result["decompilation_status"] == "complete"
                    assert result["assumptions"] is not None
                    local["under_assumptions" if result["assumptions"] else "zero_assumptions"] += 1
                    if result["graph_status"] != "complete":
                        local["complete_with_partial_graph"] += 1
                pins.append([p["binary_id"], p["sweep_id"], result["address"],
                             result["graph_artifact_id"], result["decompilation_artifact_id"]])
            offset += len(page["entries"])
            if page["next_offset"] is None:
                assert offset == p["candidate_count"]
                break
            assert page["entries"] and page["next_offset"] == offset
        assert local["zero_assumptions"] == progress["complete_zero_assumptions"]
        assert local["under_assumptions"] == progress["complete_under_assumptions"]
        confidence.update(local)
    actual = summary["native_candidates"]
    assert all(statuses[k] == n for k, n in actual.items()) and sum(statuses.values()) == len(pins)
    return {"candidates": actual, "graph_status": dict(graphs), "confidence": dict(confidence),
            "sweeps": len(images),
            "pin_digest": sha256(json.dumps(pins).encode()).hexdigest()}


def check_one(binary, server, store, path, specs):
    page = page_pair(binary, server, store, path)
    rows = page["images"]
    key = page["binary_id"]
    counts = Counter(pairs=1)
    assert len(rows) == len(specs) == page["inventory"]["images"]
    assert page["next_offset"] is None and page["inventory"]["issue_count"] == 0
    for i, (image, spec) in enumerate(zip(rows, specs, strict=True)):
        check_source(server, page, image, spec)
        counts["views"] += 1
        if not spec["slice"]:
            counts["origins"] += 1
        # Walk both nested cursors. Offsets are per image and independent.
        deps = []
        while True:
            partial = page_pair(binary, server, store, path, offset=i, limit=1,
                                link_offset=len(deps), link_limit=1)
            counts["pairs"] += 1
            assert partial["inventory"] == page["inventory"]
            assert partial["next_offset"] == (i + 1 if i + 1 < len(rows) else None)
            (item,) = partial["images"]
            assert item["binary_id"] == image["binary_id"]
            deps.extend(item["dependencies"])
            if item["next_link_offset"] is None:
                break
            assert len(item["dependencies"]) == 1 and item["next_link_offset"] == len(deps)
        assert deps == image["dependencies"]
    counts.update(check_links(rows, specs))
    emitted, summary = stream(binary, store, key, metadata=True)
    assert emitted == rows and summary["status"] == page["status"] == "partial"
    assert summary["package_candidates"] == counts["local"]
    assert summary["matched_exports"] == counts["matched"]
    assert summary["unresolved"] == counts["unresolved"]
    assert summary["unscoped_imports"] == counts["dynamic"]
    assert summary["dependencies"] == counts["loads"]
    assert summary["unique_sweeps"] == 0
    prepared = page_pair(binary, server, store, path, max_functions=0)
    counts["pairs"] += 1
    sweeps = check_sweeps(binary, store, key, prepared["images"])
    return {"sha256": key, "totals": counts, "native": sweeps,
            "image_digest": sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()}


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--nm", default="llvm-nm-18")
    parser.add_argument("--objdump", default="llvm-objdump-18")
    parser.add_argument("--lipo", default="llvm-lipo-18")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--save-reference", type=Path)
    mode.add_argument("--reference", type=Path)
    args = parser.parse_args()
    root = args.samples.resolve()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf8"))
    assert not args.report.exists()
    for name, expected in manifest["artifacts"].items():
        assert digest(root / name) == expected
    refs = listing(args, root, manifest)
    suffix = ".exe" if os.name == "nt" else ""
    binary = (args.bin_dir / ("zda" + suffix)).resolve()
    mcp = (args.bin_dir / ("zda-mcp" + suffix)).resolve()
    rows, totals, candidates, graphs, confidence = {}, Counter(), Counter(), Counter(), Counter()
    with TemporaryDirectory(prefix="zda-apple-") as tmp:
        work = Path(tmp)
        inputs = work / "inputs"
        inputs.mkdir()
        jobs = {}
        for name in IOS:
            path = inputs / (name + ".ipa")
            if name == PRIMARY:
                path.write_bytes((root / "Bearings.ipa").read_bytes())
            else:
                archive(path, package_contents(root / name).items())
            jobs[path] = list(archive_rows(path, root / name, refs["samples"][name]))
        path = inputs / "UniversalDirections"
        path.write_bytes((root / path.name).read_bytes())
        jobs[path] = list(fat_rows(path, root, refs))
        server = Mcp(mcp, work / "mcp", inputs, tools="core,apple", extra=("--no-local-session",))
        timer = Timer(1200, server.p.kill)
        timer.start()
        try:
            for path, specs in jobs.items():
                print("Checking", path.name, flush=True)
                row = check_one(binary, server, work / "cli", path, specs)
                rows[path.name] = row
                totals.update(row["totals"])
                candidates.update(row["native"]["candidates"])
                graphs.update(row["native"]["graph_status"])
                confidence.update(row["native"]["confidence"])
                print(dict(row["totals"]), row["native"]["candidates"], flush=True)
        finally:
            timer.cancel()
            server.close()
    report = {"host": platform.system(), "totals": totals, "samples": rows,
              "candidates": candidates, "graphs": graphs, "tools": refs["tools"],
              "manifest_sha256": refs["manifest_sha256"], "confidence": dict(confidence),
              "zda_sha256": digest(binary), "mcp_sha256": digest(mcp)}
    save(args.report, report)
    print("Totals", dict(totals), dict(candidates), dict(graphs), dict(confidence))


if __name__ == "__main__":
    main()
