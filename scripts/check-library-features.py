#!/usr/bin/env python3
# Modified by APIzero for ZDA. See NOTICE.
"""Check the downstream dependency boundary of ZDA's Rust feature sets.

Run from any directory. The default check inspects Cargo's selected graph.
Add --check to compile targets, or --test to exercise the public library API.
Set CARGO_NET_OFFLINE=true for a fully cached checkout.
"""

import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# These are independently maintained expectations. A manifest edit that
# accidentally enables a transport or a second decoder must fail this check.
NATIVE = {"object", "iced-x86", "yaxpeax-arm", "yaxpeax-arch"}
WASM = {"wasmparser"}
ARCHIVE = {"zip"}
SOURCE = {"ra_ap_parser", "ra_ap_syntax"}
DEBUGGER = {"quick-xml"}
FULL = NATIVE | WASM | ARCHIVE | SOURCE | DEBUGGER | {
    "aes", "aes-gcm", "ctr", "hkdf", "lzfse_rust", "p256",
}
CLI = FULL | {"clap"}
MCP = CLI | {"rmcp", "tokio", "axum"}
OBSERVED = MCP | {"egui", "eframe", "winit", "tauri", "zda-gui", "mimalloc"}

CASES = {
    "bare": set(),
    "archive": ARCHIVE,
    "wasm": WASM,
    "jvm": set(),
    "jar": ARCHIVE,
    "dex": set(),
    "dex,archive": ARCHIVE,
    "cil": set(),
    "bytecode": WASM | ARCHIVE,
    "native": NATIVE,
    "native,wasm": NATIVE | WASM,
    "native,archive": NATIVE | ARCHIVE,
    "decompile": NATIVE | WASM | ARCHIVE,
    "search": NATIVE,
    "bindiff": NATIVE,
    "patch": NATIVE,
    "source": NATIVE | SOURCE,
    "emulate": NATIVE,
    "debugger": NATIVE | DEBUGGER,
    "full": FULL,
    "cli": CLI,
    "mcp": MCP,
    "default": MCP,
}


def flags(case):
    if case == "default":
        return []
    result = ["--no-default-features"]
    if case != "bare":
        result += ["--features", case]
    return result


def cargo(*args, capture=False):
    return subprocess.run(
        ["cargo", *args], cwd=ROOT, check=True, encoding="utf-8",
        stdout=subprocess.PIPE if capture else None,
    ).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*", help=" ".join(CASES))
    parser.add_argument("--check", action="store_true", help="compile all enabled targets")
    parser.add_argument("--test", action="store_true", help="run library and Rust API tests")
    args = parser.parse_args()
    cases = args.cases or list(CASES)
    unknown = set(cases) - CASES.keys()
    if unknown:
        parser.error(f"unknown cases {sorted(unknown)}")

    failed = False
    for case in cases:
        graph = cargo("tree", "--locked", "--edges", "normal,build", "--prefix", "none",
                      "--format", "{p}", *flags(case), capture=True)
        packages = {line.split()[0] for line in graph.splitlines() if line.strip()}
        actual = packages & OBSERVED
        extra = actual - CASES[case]
        # The bytecode stores use zlib-rs. Only the native object reader
        # currently brings in flate2's other backend through its defaults.
        if not NATIVE.intersection(CASES[case]):
            extra |= packages & {"miniz_oxide"}
        missing = CASES[case] - actual
        if "zda" not in packages or extra or missing:
            print(f"{case} unexpected {sorted(extra)} missing {sorted(missing)}", file=sys.stderr)
            failed = True
        else:
            print(f"{case:16} ok", flush=True)
    if failed:
        return 1
    for case in cases:
        if args.check:
            cargo("check", "--locked", "--all-targets", *flags(case))
        if args.test:
            cargo("test", "--locked", "--lib", "--test", "rust_library", *flags(case))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
