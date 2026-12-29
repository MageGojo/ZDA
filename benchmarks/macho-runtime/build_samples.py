# Modified by APIzero for ZDA. See NOTICE.
"""Build local Mach-O test inputs without an SDK. Does not run or sign them."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
SOURCES = HERE / "fixtures"
TARGETS = {
    "ios-arm64": ("arm64-apple-ios16.0", "ios", "16.0"),
    "mac-arm64": ("arm64-apple-macosx13.0", "macos", "13.0"),
    "mac-x86_64": ("x86_64-apple-macosx13.0", "macos", "13.0"),
}
MODES = {"debug": ("-Onone", "-O0"), "optimized": ("-O", "-O2")}
DIRECTIONS = "@rpath/Directions.framework/Directions"
GAUGE = "@rpath/libGauge.dylib"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def capture(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=60)


def run(out, *args):
    subprocess.run(args, cwd=out, check=True, timeout=120)


def binaries(args, out, target, mode, chains):
    triple, platform, version = TARGETS[target]
    arch = triple.split("-")[0]
    sw_opt, c_opt = MODES[mode]
    out.mkdir(parents=True)
    run(out, args.swiftc, "-frontend", "-target", triple, "-disable-objc-interop",
        "-parse-stdlib", "-parse-as-library", "-module-name", "Directions",
        sw_opt, "-emit-object", SOURCES / "Directions.swift", "-o", "Directions.o")
    for unit in ("Gauge.c", "Compass.m", "Application.c"):
        run(out, args.clang, "-target", triple, c_opt, "-Wall", "-Wextra", "-Werror",
            "-c", SOURCES / unit, "-o", Path(unit).stem + ".o")
    ld = (args.linker, "-arch", arch, "-platform_version", platform, version, version,
          "-undefined", "dynamic_lookup", "-no_adhoc_codesign", "-no_uuid",
          "-fixup_chains" if chains else "-no_fixup_chains")
    run(out, *ld, "-dylib", "-install_name", GAUGE, "-o", "libGauge.dylib", "Gauge.o")
    run(out, *ld, "-dylib", "-install_name", DIRECTIONS, "-rpath", "@loader_path/..",
        "-o", "Directions", "Directions.o", "Compass.o", "libGauge.dylib")
    for name, rpath in [("Navigate", "@executable_path/Frameworks"),
                        ("Widget", "@executable_path/../../Frameworks")]:
        run(out, *ld, "-e", "_main", "-rpath", rpath, "-o", name,
            "Application.o", "Directions", "libGauge.dylib")
    return {
        "target": target, "mode": mode, "chains": chains, "arch": arch,
        "files": {name: digest(out / name)
                  for name in ("Directions", "Navigate", "Widget", "libGauge.dylib")},
    }


def info(executable, kind, binary=True):
    fields = {
        "CFBundleExecutable": executable,
        "CFBundleIdentifier": "org.zda.samples." + executable,
        "CFBundleDisplayName": "方位 🧭 " + executable,
        "CFBundlePackageType": kind,
        "CFBundleVersion": "1",
        "CFBundleShortVersionString": "1.0.0",
        "Environment": {"Number": 42, "List": [False, True, 8, "x" * 180]},
    }
    return plistlib.dumps(fields, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


def package_contents(folder):
    app = "Payload/Bearings.app/"
    ext = app + "PlugIns/Tiny.appex/"
    framework = app + "Frameworks/Directions.framework/"
    return {
        app + "Info.plist": info("Navigate", "APPL"),
        app + "Navigate": (folder / "Navigate").read_bytes(),
        app + "Frameworks/libGauge.dylib": (folder / "libGauge.dylib").read_bytes(),
        framework + "Info.plist": info("Directions", "FMWK", False),
        framework + "Directions": (folder / "Directions").read_bytes(),
        ext + "Info.plist": info("Widget", "XPC!"),
        ext + "Widget": (folder / "Widget").read_bytes(),
        app + "Assets/notice.txt": b"zda development sample\n",
    }


def archive(path, rows):
    with zipfile.ZipFile(path, "x") as ipa:
        for name, contents in rows:
            entry = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            ipa.writestr(entry, contents)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--swiftc", default="swiftc")
    parser.add_argument("--linker", default=os.environ.get("LD64_LLD", "ld64.lld"))
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--lipo", default="llvm-lipo-18")
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True)  # Require a new path. Keep earlier evidence intact.
    tools = {
        key: capture(getattr(args, key), "--version").strip().splitlines()[0]
        for key in ("swiftc", "clang", "linker", "lipo")
    }
    samples = {}
    for target in TARGETS:
        for mode in MODES:
            for chains in (False, True):
                name = f"{target}-{mode}-" + ("chained" if chains else "classic")
                samples[name] = binaries(args, root / name, target, mode, chains)
                print(name, samples[name]["files"]["Directions"], flush=True)
    fat = root / "UniversalDirections"
    mac = [root / f"mac-{arch}-optimized-chained" / "Directions" for arch in ("arm64", "x86_64")]
    run(root, args.lipo, "-create", *mac, "-output", fat)
    app = root / "Bearings.ipa"
    archive(app, package_contents(root / "ios-arm64-optimized-chained").items())
    manifest = {
        "tools": tools, "samples": samples,
        "artifacts": {f.name: digest(f) for f in [app, fat]},
        "sources": {p.name: digest(p) for p in sorted(SOURCES.iterdir()) if p.is_file()},
    }
    with (root / "manifest.json").open("x", encoding="utf8") as output:
        json.dump(manifest, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
