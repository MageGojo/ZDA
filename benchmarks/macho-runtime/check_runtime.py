# Modified by APIzero for ZDA. See NOTICE.
"""Check emitted names and addresses against independent Mach-O symbol listings."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Timer

from build_samples import TARGETS, MODES, capture, digest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scorecard"))
from mcpclient import Mcp


def symbols(path, args):
    nm = capture(args.nm, "-U", path)
    result = subprocess.run([args.demangle], input=nm, text=True, capture_output=True,
                            check=True, timeout=60)
    syms = {}
    for row in result.stdout.splitlines():
        match = re.fullmatch(r"([0-9A-Fa-f]+) [A-Za-z] (.+)", row)
        if match:
            syms.setdefault(match[2], []).append(int(match[1], 16))

    def addr(name):
        assert len(syms[name]) == 1, (path.name, name, syms[name])
        return syms[name][0]

    def named(prefix):
        return {name[len(prefix):]: addr(name) for name in syms if name.startswith(prefix)}

    expected = {
        "types": named("nominal type descriptor for "),
        "accessors": named("type metadata accessor for "),
        "protocols": named("protocol descriptor for "),
        "conformances": {
            re.sub(r"<[^>]*>", "", name.split(" in ")[0]): address
            for name, address in named("protocol conformance descriptor for ").items()
        },
        "methods": {name: addr(name) for name in syms if name.startswith(("+[", "-["))},
        "objects": {
            "class": addr("_OBJC_CLASS_$_ZWCompass"),
            "metaclass": addr("_OBJC_METACLASS_$_ZWCompass"),
            "category": addr("__OBJC_$_CATEGORY_ZWCompass_$_Reverse"),
            "protocol": addr("__OBJC_PROTOCOL_$_ZWRotating"),
        },
    }
    assert [len(items) for items in expected.values()] == [7, 7, 2, 2, 3, 4], expected
    assert "Directions.Source.Item" in named("associated type descriptor for ")
    return expected


def one_sample(binary, server, temp, sample, path, expected):
    calls = 0
    fingerprint = sha256()
    sha = sample["files"]["Directions"]
    assert digest(path) == sha

    def query(kind, name=None, **options):
        nonlocal calls
        if name is not None:
            options["name"] = name
        cmd = [binary, "metadata", path, "--kind", kind, "--store", temp / "cli"]
        cmd.extend(f"--{k}={v}" for k, v in options.items())
        # Windows can emit a separate diagnostic about the temporary
        # directory. Only stdout is the command's JSON protocol.
        cli = json.loads(subprocess.check_output(cmd, timeout=60))
        mcp, _, _, error = server.call("metadata", path=str(path), kind=kind, **options)
        assert error is None, (path, kind, error)
        for value in [cli, mcp]:
            for key in ("input", "untrusted_text", "annotations"):
                value.pop(key, None)
        assert cli == mcp, (path, kind, name, str(cli)[:800], str(mcp)[:800])
        assert cli["binary_id"] == sha and cli["architecture"] == sample["arch"]
        if name != "Point":
            assert cli["status"] == "complete", (path, kind, name, cli)
        fingerprint.update(json.dumps(cli, sort_keys=True).encode("utf8"))
        calls += 1
        return cli

    summary = query("summary")
    assert [summary["swift"][k] for k in ("types", "protocols", "conformances",
                                          "associated_type_records")] == [7, 2, 2, 1]
    assert [summary["objc"][k] for k in ("classes", "methods", "categories", "protocols")] == [1, 3, 1, 1]
    types = []
    for i, offset in enumerate([0, 3, 6]):
        page = query("swift_types", offset=offset, limit=3)
        assert page["total"] == 7 and page["next_offset"] == [3, 6, None][i]
        types += page["types"]
    assert len(types) == 7
    assert {r["name"]: int(r["descriptor"], 16) for r in types} == expected["types"]
    assert {r["name"]: int(r["access_function"], 16) for r in types} == expected["accessors"]
    assert [r["name"] for r in types if r["generic"]] == ["Directions.Container"]
    protocols = query("swift_protocols")["protocols"]
    assert {r["qualified_name"]: r["address"] for r in protocols} == expected["protocols"]
    assert next(p for p in protocols if p["name"] == "Source")["associated_types"] == ["Item"]
    conformances = query("swift_conformances")["conformances"]
    assert {r["conforming_type"] + " : " + r["protocol"]: r["address"]
            for r in conformances} == expected["conformances"]
    assert len(protocols) == len(conformances) == 2
    container = query("swift_type", "Directions.Container")["type"]
    assert container["generic"] and container["conformances"] == ["Directions.Source"]
    assert [item["name"] for item in container["fields"]] == ["payload"]
    for owner, field in [("East", "x"), ("West", "y")]:
        full = f"Directions.{owner}.Point"
        row = query("swift_type", full)["type"]
        assert row["address"] == expected["types"][full]
        assert [item["name"] for item in row["fields"]] == [field]

    cls = query("class", "ZWCompass")["class"]
    cat, = query("categories")["categories"]
    proto = query("protocol", "ZWRotating")["protocol"]
    assert cls["protocols"] == [proto["name"]] == ["ZWRotating"]
    assert cat["name"] == "Reverse" and cat["class"]["name"] == cls["name"] == "ZWCompass"
    assert {"class": int(cls["address"], 16), "metaclass": int(cls["metaclass"], 16),
            "category": int(cat["address"], 16), "protocol": int(proto["address"], 16)
            } == expected["objects"]
    assert [(ivar["name"], ivar["encoding"]) for ivar in cls["ivars"]] == [("_offset", "I")]
    for method, address in sorted(expected["methods"].items()):
        implementation, = query("imp", method)["implementations"]
        assert implementation["name"] == method and int(implementation["imp"], 16) == address

    ambiguous = query("swift_type", "Point")
    matches = {r["name"]: int(r["descriptor"], 16) for r in ambiguous.get("candidates", [])}
    safe = (ambiguous["status"] == "partial" and "type" not in ambiguous
            and len(ambiguous["candidates"]) == 2
            and matches == {k: v for k, v in expected["types"].items() if k.endswith(".Point")})
    return {
        "sha256": sha, "pairs": calls, "matched_addresses": sum(map(len, expected.values())),
        "ambiguous_name_safe": safe, "ambiguous_status": ambiguous["status"],
        "selected": ambiguous.get("type", {}).get("qualified_name"),
        "reply_digest": fingerprint.hexdigest(),
    }


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("bin_dir", type=Path, help="directory containing zda and zda-mcp")
    parser.add_argument("report", type=Path)
    parser.add_argument("--baseline", action="store_true", help="record earlier ambiguous-name behavior")
    parser.add_argument("--nm", default="llvm-nm-18")
    parser.add_argument("--demangle", default="swift-demangle")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--save-symbols", type=Path, help="save the independent symbols for another host")
    mode.add_argument("--symbols", type=Path, help="use a verified listing from a host with Swift")
    args = parser.parse_args()
    root = args.samples.resolve()
    ext = ".exe" if os.name == "nt" else ""
    binary = (args.bin_dir / ("zda" + ext)).resolve()
    mcp = (args.bin_dir / ("zda-mcp" + ext)).resolve()
    manifest = json.loads((root / "manifest.json").read_text())
    rows = {}
    assert not args.report.exists()
    expected_names = {f"{target}-{mode}-{chain}" for target in TARGETS for mode in MODES
                      for chain in ("classic", "chained")}
    assert set(manifest["samples"]) == expected_names
    manifest_sha = digest(root / "manifest.json")
    if args.symbols:
        listing = json.loads(args.symbols.read_text(encoding="utf8"))
        assert listing["manifest_sha256"] == manifest_sha
    else:
        listing = {
            "nm": capture(args.nm, "--version").strip().splitlines()[:2],
            "manifest_sha256": manifest_sha,
            "samples": {name: symbols(root / name / "Directions", args) for name in sorted(expected_names)},
        }
        if args.save_symbols:
            with args.save_symbols.open("x", encoding="utf8") as output:
                json.dump(listing, output, indent=2, sort_keys=True)
                output.write("\n")
    with TemporaryDirectory(prefix="zda-runtime-") as tmp:
        server = Mcp(mcp, Path(tmp) / "mcp", root, tools="all", extra=("--no-local-session",))
        timer = Timer(180, server.p.kill)
        timer.start()
        try:
            for name, sample in sorted(manifest["samples"].items()):
                path = root / name / "Directions"
                reference = listing["samples"][name]
                row = one_sample(binary, server, Path(tmp), sample, path, reference)
                if not args.baseline:
                    assert row["ambiguous_name_safe"], (name, row)
                rows[name] = row
        finally:
            timer.cancel()
            server.close()
    totals = Counter()
    for row in rows.values():
        totals.update({"libraries": 1, "pairs": row["pairs"], "matched_addresses": row["matched_addresses"],
                       "ambiguous_name_safe": int(row["ambiguous_name_safe"])})
    report = {
        "baseline": args.baseline, "zda_sha256": digest(binary), "mcp_sha256": digest(mcp),
        "tools": manifest["tools"], "nm": listing["nm"], "host": platform.system(),
        "manifest_sha256": manifest_sha,
        "sources": manifest["sources"], "totals": dict(totals), "rows": rows,
    }
    with args.report.open("x", encoding="utf8") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    print(json.dumps(report["totals"]))


if __name__ == "__main__":
    main()
