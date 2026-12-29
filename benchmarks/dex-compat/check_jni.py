#!/usr/bin/env python3
# Modified by apizero for ZDA. See NOTICE.
"""Compare selected bindings with javac -h and readelf on a local test APK."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from threading import Timer
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from build_jni import TARGETS
from check import invoke
from check_mcp import Mcp


def headers(base):
    header = (base / "zword_fixture_JniProbe.h").read_text(encoding="utf-8")
    matches = re.findall(
        r"Method:\s+(\S+)\s+\* Signature:\s+(\S+)\s+\*/\s+"
        r"JNIEXPORT (\w+) JNICALL (\w+)\s+\(([^)]+)\);", header)
    assert len(matches) == 9
    return {(name, desc): (symbol, f"{ret} ({args.replace(' *', '*')})")
            for name, desc, ret, symbol, args in matches}


def symbols(base, abi):
    table = (base / (abi + ".so.txt")).read_text(encoding="utf-8")
    return {name: (int(address, 16), int(size)) for address, size, name in re.findall(
        r"\d+:\s+(\w+)\s+(\d+)\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\S+)", table)}


def methods(call, bid):
    page = call("dex-class-methods", bid, 0, "--limit", 64)["methods"]
    assert page["next_start"] is None
    result = {}
    for entry in page["items"]:
        if not entry["access_flags"] & 0x100:
            continue
        m = entry["method"]
        parameters = "".join(t["descriptor"]["value"] for t in m["parameter_types"])
        key = m["name"]["value"], "(" + parameters + ")" + m["return_descriptor"]["value"]
        assert key not in result
        result[key] = m["index"]
    return result


def check(exe, base, root, client=None, legacy=None):
    def call(*args):
        return invoke(exe, *args, store=root)

    manifest = json.loads((base / "manifest.json").read_text(encoding="utf-8"))
    for name, digest in manifest["hashes"].items():
        if name.endswith((".apk", ".dex", ".so", ".h")) and name != "jni-base.apk":
            assert sha256((base / name).read_bytes()).hexdigest() == digest
    expected = headers(base)
    ids = methods(call, call("import", base / "classes.dex")["binary_id"])
    assert len(expected) == 9 and expected.keys() == ids.keys()
    counts = Counter()
    errors = []
    successes = 0
    results = {"exe": sha256(exe.read_bytes()).hexdigest(), "inputs": manifest,
               "total": len(TARGETS) * len(ids), "errors": errors, "controls": {}}
    archives = {}

    def rpc(name, **args):
        reply, _, _, error = client.call(name, **args)
        assert not error, (name, error)
        reply.pop("untrusted_text", None)
        return reply

    def resolve(case, abi, mi):
        path = base / (case + ".apk")
        if case not in archives:
            with ZipFile(path) as apk:
                archives[case] = call("import", path)["binary_id"], apk.namelist()
            if client:
                data = rpc("inspect_artifact", path=path.name, limit=1)
                assert data["binary_id"] == archives[case][0]
        parent, entries = archives[case]
        dex = entries.index("classes.dex")
        elf = entries.index("lib/" + abi + "/libprobe.so")
        result = call("android-jni-binding", parent, dex, elf, 0, mi)
        if client:
            reply = rpc("android_jni_binding", binary_id=parent, dex_member_index=dex,
                        elf_member_index=elf, class_index=0, method_index=mi)
            assert result == reply, (case, abi, mi, reply)
            results["mcp_matches"] = results.get("mcp_matches", 0) + 1
            if "binding_id" in reply:
                assert rpc("read_android_jni_binding", binding_id=reply["binding_id"]) == reply
        return result

    for abi in TARGETS:
        elf = (base / (abi + ".so")).read_bytes()
        reference = symbols(base, abi)
        for key, (symbol, signature) in expected.items():
            item = resolve("main", abi, ids[key])
            evidence = item["evidence"]
            counts[evidence["status"]] += 1
            try:
                assert evidence["status"] == "complete", evidence["diagnostic"]
                assert evidence["runtime_resolution"] == "unknown"
                assert item["elf_member"]["binary_id"] == sha256(elf).hexdigest()
                assert item["dex_member"]["binary_id"] == manifest["hashes"]["classes.dex"]
                assert evidence["declaration"]["jni_signature"] == signature
                assert evidence["declaration"]["prototype"] == key[1]
                candidate = evidence["candidate"]
                assert candidate["abi"] == abi and candidate["symbol"] == symbol
                address, size = reference[symbol]
                physical = address & ~1 if abi == "armeabi-v7a" else address
                assert int(candidate["address"], 16) == physical and candidate["size"] == size
                assert int(candidate.get("symbol_value", candidate["address"]), 16) == address
                at = candidate["code_file_offset"]
                assert bytes(candidate["entry_bytes"]) == elf[at:at + min(size, 16)]
                name_at = candidate["symbol_name_file_offset"]
                assert elf[name_at:name_at + len(symbol) + 1] == symbol.encode() + b"\0"
                assert call("read-android-jni-binding", item["binding_id"]) == item
                successes += 1
            except (AssertionError, KeyError, TypeError, ValueError) as error:
                errors.append([abi, key, str(error)])
    for case, abi, key, wanted in [
        ("broken", "x86_64", ("mix", "(II)I"), "failed"),
        ("ambiguous", "x86_64", ("select", "(I)I"), "unsupported"),
        ("wrong-abi", "arm64-v8a", ("mix", "(II)I"), "unsupported"),
    ]:
        item = resolve(case, abi, ids[key])
        observed = item["evidence"]["status"]
        results["controls"][case] = {"expected": wanted, "observed": observed,
                                     "pinned": item.get("binding_id") is not None,
                                     "diagnostic": item["evidence"]["diagnostic"]}
        if observed != wanted or item.get("binding_id") is not None:
            errors.append([case, observed, wanted])
    if legacy:
        parent, entries = archives["broken"]
        old = invoke(legacy, "android-jni-binding", parent, entries.index("classes.dex"),
                     entries.index("lib/x86_64/libprobe.so"), 0, ids["mix", "(II)I"], store=root)
        assert old["schema_version"] == 1 and old["evidence"]["status"] == "complete"
        assert call("read-android-jni-binding", old["binding_id"]) == old
        fresh = resolve("broken", "x86_64", ids["mix", "(II)I"])
        assert fresh["schema_version"] == 2 and fresh["evidence"]["status"] == "failed"
        assert "binding_id" not in fresh and call("read-android-jni-binding", old["binding_id"]) == old
        results["legacy"] = {"v1_pin_read": True, "fresh_v2": "failed",
                             "exe": sha256(legacy.read_bytes()).hexdigest()}
    results["matched"] = successes
    results["outcomes"] = {key: counts[key] for key in ("complete", "partial", "unsupported", "failed")}
    results["runtime_unverified"] = results["total"]
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--server", type=Path, help="also check an independent Linux MCP store")
    parser.add_argument("--legacy", type=Path, help="CLI with the historical v1 initializer bug")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="zda-jni-check-") as directory:
        client = None
        if args.server:
            client = Mcp(args.server.resolve(), Path(directory) / "mcp", args.base.resolve(),
                         tools="core,android_jni_binding,read_android_jni_binding",
                         extra=("--no-local-session",), client="jni-compat")
            timer = Timer(120, client.p.kill)
            timer.start()
        try:
            result = check(args.exe.resolve(), args.base.resolve(), Path(directory) / "store", client,
                           args.legacy.resolve() if args.legacy else None)
            if args.server:
                result["server"] = sha256(args.server.read_bytes()).hexdigest()
        finally:
            if client:
                timer.cancel()
                client.close()
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(result["matched"], "/", result["total"], result["outcomes"], result["controls"])
    raise SystemExit(int(bool(result["errors"])))
