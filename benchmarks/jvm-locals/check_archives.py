# Modified by apizero for ZDA. See NOTICE.
"""Check JVM archive recognition, isolation, and durability with two private stores."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Timer
import zipfile
import zlib

from fixtures import SUFFIX, digest, run, source_builds
from verify import Mcp, counts, invoke


def class_archive(path, raw, damage):
    """Keep one valid member on each side of an isolated ZIP decoding problem."""
    method = zipfile.ZIP_DEFLATED if damage == "deflate" else zipfile.ZIP_STORED
    with zipfile.ZipFile(path, "x") as jar:
        for part in ("first", "middle", "last"):
            item = zipfile.ZipInfo(part + "/LocalProbe.class", (2026, 12, 27, 0, 0, 0))
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            jar.writestr(item, raw, compress_type=method)
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as jar:
        first, middle, _ = jar.infolist()
        local = middle.header_offset
        central = jar.start_dir + 46 + len(first.filename)
        assert data[central:central + 4] == b"PK\x01\x02"
        start = local + 30 + len(middle.filename)
        if damage == "deflate":
            data[start] |= 7  # reserved block type
        elif damage == "payload":
            data[start + len(raw) - 1] ^= 1
        elif damage == "crc":
            # The original bytes already exist in the store. They must be
            # read to EOF and validated for this occurrence too.
            for pos in (local + 14, central + 16):
                data[pos] ^= 1
        elif damage == "oversize":
            for pos in (local + 22, central + 24):
                struct.pack_into("<I", data, pos, (64 << 20) + 1)
        else:
            raise AssertionError(damage)
    path.write_bytes(data)
    with zipfile.ZipFile(path) as jar:
        first, middle, last = jar.infolist()
        assert jar.read(first) == raw == jar.read(last)
        if damage == "oversize":
            assert middle.file_size == (64 << 20) + 1
        else:
            try:
                jar.read(middle)
            except (zipfile.BadZipFile, zlib.error):
                pass
            else:
                raise AssertionError("the intended error was not reproduced")


def baseline(exe, path, store):
    old = invoke(exe, "inspect", path, "--limit", 1)
    key = invoke(exe, "import", path, store=store)["binary_id"]
    assert key == digest(path)
    proc = subprocess.run([exe, "jvm-sweep-prepare", key, "--store", store],
                          capture_output=True, timeout=360)
    # The CLI writes structured diagnostic results to stdout even on error.
    reply = json.loads(proc.stdout or proc.stderr)
    return {"kind": old["kind"], "exit": proc.returncode, "status": reply["status"],
            "methods": reply.get("method_count"), "reason": reply.get("message")}


def directory(client, exe, path, key, root, jdk):
    with zipfile.ZipFile(path) as jar:
        entries = jar.infolist()
        listed = run(jdk / ("jmod" + SUFFIX), "list", path).splitlines()
        assert listed == [row.filename for row in entries]
        classes = [(i, e.filename) for i, e in enumerate(entries)
                   if e.filename.endswith(".class") and not e.is_dir()]
        raw = path.read_bytes()
        offset = 0
        while offset < len(entries):
            page = invoke(exe, "inspect", path, "--offset", offset, "--limit", 512)
            assert page["kind"] == "zip"
            page = page["archive"]
            assert page["total_entries"] == len(entries) and page["entries"]
            for row in page["entries"]:
                info = entries[offset]
                assert (row["index"], row["name"], row["size"]) == (
                    offset, info.filename, info.file_size)
                head = row["headers"]
                assert head["local_header_offset"] == info.header_offset
                assert raw[info.header_offset:info.header_offset + 4] == b"PK\x03\x04"
                c = head["central_directory_offset"]
                assert raw[c:c + 4] == b"PK\x01\x02"
                assert head["declared_crc32"] == info.CRC
                offset += 1
            assert page["next_offset"] == (offset if offset < len(entries) else None)
        for i in sorted({0, len(entries) - 1, classes[-1][0]}):
            expected = jar.read(entries[i])
            sha = sha256(expected).hexdigest()
            material = invoke(exe, "materialize", path, i, "--output-dir", root)
            child = client("materialize_member", binary_id=key, index=i)
            assert material["sha256"] == sha == child["binary_id"]
            assert Path(material["path"]).read_bytes() == expected
            source = material["source"]
            start = source["stored_offset"]
            stored = raw[start:start + source["stored_size"]]
            if entries[i].compress_type == zipfile.ZIP_DEFLATED:
                stored = zlib.decompress(stored, -15)
            assert stored == expected
    return {"jmod_list": len(entries), "class_entries": len(classes),
            "materialized": len({0, len(entries) - 1, classes[-1][0]})}


def compare_pages(cli, rpc, key, sweep, class_list, total, count):
    # MCP may shorten a page to its configured byte limit. Fetch each
    # stream using its own verified cursor, then compare every ordered row.
    args = {"binary_id": key, "sweep_id": sweep}
    command = "jvm-sweep-classes" if class_list else "jvm-sweep-page"
    tool = "read_jvm_sweep_classes" if class_list else "read_jvm_sweep"
    streams = {}
    calls = {}
    for client in ("cli", "mcp"):
        rows = []
        calls[client] = 0
        while len(rows) < count:
            offset = len(rows)
            limit = min(24 if class_list else 64, count - offset)
            page = (cli(command, key, sweep, "--offset", offset, "--limit", limit)
                    if client == "cli" else rpc(tool, **args, offset=offset, limit=limit))
            assert page["binary_id"] == key and page["sweep_id"] == sweep
            assert 0 < len(page["entries"]) <= limit and page["offset"] == offset
            rows.extend(page["entries"])
            assert page["next_offset"] == (len(rows) if len(rows) < total else None)
            calls[client] += 1
        assert len(rows) == count
        streams[client] = rows
    assert streams["cli"] == streams["mcp"]
    encoded = json.dumps(streams["cli"], sort_keys=True, separators=(",", ":")).encode()
    return streams["cli"], {"pages": calls, "ordered_sha256": sha256(encoded).hexdigest()}


def inventory(cli, rpc, key, data, path, damaged):
    count = data["class_count"]
    classes, checks = compare_pages(cli, rpc, key, data["sweep_id"], True, count, count)
    with zipfile.ZipFile(path) as jar:
        entries = [(i, e) for i, e in enumerate(jar.infolist()) if not e.is_dir()
                   and e.filename.endswith(".class")]
        assert len(entries) == len(classes)
        for index, ((i, e), entry) in enumerate(zip(entries, classes)):
            assert (entry["entry_index"], entry["entry_name"]) == (i, e.filename)
            if damaged and index == 1:
                expect = "unsupported" if damaged == "oversize" else "failed"
                assert entry["binary_id"] is None and entry["issue"][expect]
                assert entry["method_count"] == 0
            else:
                assert not entry["issue"], (e.filename, entry["issue"])
                assert entry["binary_id"] == sha256(jar.read(e)).hexdigest()
    assert sum(c["method_count"] for c in classes) == data["method_count"]
    return classes, checks


def execute(cli, rpc, path, damaged, key, classes, progress):
    sweep = progress["sweep_id"]
    args = {"binary_id": key, "sweep_id": sweep}
    methods = progress["method_count"]
    summary = {"methods": methods, "class_count": len(classes), "sweep_id": sweep,
               "failed_classes": progress["failed_classes"],
               "unsupported_classes": progress["unsupported_classes"]}
    # The largest input is for structural inventory, admission and boundary
    # selectors. Its full execution is tracked in a separate benchmark.
    budget = 1 if path.name == "java.base.jmod" else methods
    calls = 0
    while progress["pending"] and calls < budget:
        progress = cli("jvm-sweep-run", key, sweep, "--max-methods", 32)
        assert progress == rpc("run_jvm_sweep_slice", **args, max_methods=32)
        assert progress["processed_this_call"] > 0
        calls += 1
    check = cli("jvm-sweep-progress", key, sweep)
    assert check == rpc("jvm_sweep_progress", **args)
    completed = methods - progress["pending"]
    assert check["pending"] == progress["pending"]
    assert cli("jvm-sweep-prepare", key) == check == rpc("prepare_jvm_sweep", binary_id=key)
    rows, checks = compare_pages(cli, rpc, key, sweep, False, methods, completed)
    summary["method_reads"] = checks
    for row in rows:
        member = classes[row["class_ordinal"]]
        assert row["class_binary_id"] == member["binary_id"]
        assert row["method_index"] < member["method_count"]
    if completed < methods:
        last = cli("jvm-sweep-page", key, sweep, "--offset", methods - 1, "--limit", 1)
        assert last == rpc("read_jvm_sweep", **args, offset=methods - 1, limit=1)
        assert last["entries"][0]["result"] is None
    actual = counts(r["result"]["status"] for r in rows)
    assert actual["absent"] + actual["unsupported"] == check["unsupported"]
    assert all(actual[k] == check[k] for k in ("complete", "partial", "failed"))
    if damaged:
        assert check["status"] == "partial" and completed == methods == 10
        assert {e["class_ordinal"] for e in rows} == {0, 2}
        for a, b in zip(rows[:5], rows[5:]):
            assert a["result"] == b["result"] and a["result"]["status"] == "complete"
        summary["diagnostic"] = classes[1]["issue"]
    return dict(summary, status=check["status"], pending=methods - completed,
                processed=completed, method_counts=actual, slices=calls)


def compare(args, work, root, samples, server):
    def rpc(tool, **kwargs):
        data, _, _, err = server.poll(tool, **kwargs)
        assert not err, (tool, err)
        data.pop("untrusted_text", None)
        return data

    exe = args.bin_dir / ("zda" + SUFFIX)

    def cli(*argv):
        return invoke(exe, *argv, store=work / "cli")

    result = {"system": platform.platform(), "before_cli": digest(args.before),
              "current_cli": digest(exe), "current_mcp": digest(args.bin_dir / ("zda-mcp" + SUFFIX)),
              "jdk": run(args.jdk_bin / ("javac" + SUFFIX), "-version").strip(), "inputs": {}}
    for path, damaged in samples:
        old = baseline(args.before, path, work / "before")
        print(path.name, "before", old, flush=True)
        key = cli("import", path)["binary_id"]
        assert key == digest(path)
        meta = rpc("inspect_artifact", path=path.name, limit=4)
        assert meta["binary_id"] == key and meta["observed"]["kind"] == "zip"
        row = {"before": old, "sha256": key, "bytes": path.stat().st_size}
        if not damaged:
            assert old["kind"] == "unknown"
            row["directory"] = directory(rpc, exe, path, key, work / "members", args.jdk_bin)
        else:
            assert old["exit"] != 0, old
        plan = cli("jvm-sweep-prepare", key)
        assert plan == rpc("prepare_jvm_sweep", binary_id=key)
        classes, row["class_reads"] = inventory(cli, rpc, key, plan, path, damaged)
        row["after"] = execute(cli, rpc, path, damaged, key, classes, plan)
        print(path.name, "after", row["after"], flush=True)
        result["inputs"][path.name] = row
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk_bin", "before", "bin_dir", "report"):
        parser.add_argument(name, type=lambda v: Path(v).resolve())
    parser.add_argument("--include-base", action="store_true")
    args = parser.parse_args()
    assert not args.report.exists()
    with TemporaryDirectory(prefix="jvm-archives-") as scratch:
        work = Path(scratch)
        root = work / "samples"
        build = source_builds(root, args.jdk_bin)["java17-plain"][0]
        raw = (build / "LocalProbe.class").read_bytes()
        samples = []
        for damage in ("payload", "crc", "deflate", "oversize"):
            path = root / (damage + ".jar")
            class_archive(path, raw, damage)
            samples.append((path, damage))
        modules = ["java.transaction.xa", "java.logging"]
        if args.include_base:
            modules.append("java.base")
        for module in modules:
            path = root / (module + ".jmod")
            shutil.copyfile(args.jdk_bin.parent / "jmods" / path.name, path)
            samples.append((path, None))
        server = Mcp(args.bin_dir / ("zda-mcp" + SUFFIX), work / "rpc", root,
                     tools="core,bytecode,materialize_member", extra=("--no-local-session",))
        timer = Timer(1800, server.p.kill)
        timer.start()
        try:
            result = compare(args, work, root, samples, server)
        finally:
            timer.cancel()
            server.close()
    with args.report.open("x", encoding="utf8") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
