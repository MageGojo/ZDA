# Modified by apizero for ZDA. See NOTICE.
"""Compare the same Swift enum witness in all 12 local builds.

--execute is for the trusted fixtures built by build_samples.py on Linux.
It recompiles the CLI's C export and runs it beside the original CPU instructions.
The benchmark never runs an application, a loader or arbitrary user input.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Timer

from build_samples import capture, digest
from check_package import Mcp, save

HERE = Path(__file__).resolve().parent
SYMBOL = "_$s10Directions7BearingOwst"
C_NAME = "storeEnumTagSinglePayload_value_witness_for_Directions_Bearing"
SUFFIX = ".exe" if os.name == "nt" else ""
VALUES = [0, 1, 2, 4]


def identity(data):
    return sha256(data).hexdigest()


def intel_listing(result, code, data):
    """Tables lie in __text. LLVM classifies each row as data after the UD2."""
    trap, = [pc for pc, op in code.items() if op == "ud2"]
    first = trap + 2
    rows = [pc for pc, op in code.items() if "KIND_JUMP_TABLE32" in op]
    assert rows == list(range(first, first + 40, 4))
    for pc in rows:
        assert code[pc].startswith(".long ")
        assert int(code[pc].split()[1], 0) == int.from_bytes(data[pc:pc + 4], "little")
    assert all(op.startswith("nop") for pc, op in code.items() if pc > rows[-1])
    starts = [pc for pc in code if pc < trap]
    assert not any(re.match(r"(callq?|syscall|sysenter|int)\b", code[pc]) for pc in starts)
    load_bases = [pc for pc in starts if "(%rip)" in code[pc]]
    assert len(load_bases) == 2
    definitions = [pc for pc in starts
                   if code[pc].startswith(("xorl %eax, %eax", "setae %al", "leal ",
                                           "movl $0x1, %eax", "cmovael "))]
    assert len(definitions) == 6
    result.update({"width": 4, "instructions": starts, "end": first, "tables": [],
                   "body_sha256": identity(data[result["start"]:first])})
    for pc in load_bases:
        match = re.fullmatch(r"leaq (0x[0-9a-f]+)\(%rip\), (%r\w+)", code[pc])
        assert match, code[pc]
        move, load, add, branch = pc - 2, pc + 7, pc + 11, pc + 14
        table = load + int(match[1], 16)
        assert table in (first, first + 20)
        assert code[move] == "movl %eax, %eax"
        assert code[load] == f"movslq ({match[2]},%rax,4), %rax"
        assert code[add] == f"addq {match[2]}, %rax" and code[branch] == "jmpq *%rax"
        payload = data[table:table + 20]
        targets = [table + n for n in struct.unpack("<5i", payload)]
        assert targets[3] == trap and all(targets[i] in starts for i in VALUES)
        result["tables"].append({"branch": branch, "table": table, "base": None,
                                 "data": payload.hex(), "targets": targets,
                                 "definitions": definitions + [move]})
    assert {item["table"] for item in result["tables"]} == {first, first + 20}
    return result


def listing(args, name, binary):
    """Read entry, extent and both branch bases with independent LLVM tools."""
    syms = capture(args.nm, "-n", "-U", binary).splitlines()
    functions = [(int(addr, 16), symbol) for addr, symbol in
                 (line.split(maxsplit=2)[::2] for line in syms if " t " in line or " T " in line)]
    start, = [addr for addr, symbol in functions if symbol == SYMBOL]
    end = min(addr for addr, _ in functions if addr > start)
    result = {"start": start, "end": end, "sha256": digest(binary)}
    data = binary.read_bytes()
    code = {}
    cursor = start
    for line in capture(args.objdump, "--macho", "-d", binary).splitlines():
        m = re.fullmatch(r"\s*([a-f0-9]+):\t([a-f0-9 ]+)\t(.+)", line)
        if not m or not start <= (pc := int(m[1], 16)) < end:
            continue
        # For these local dylibs the __TEXT VM address equals the file offset.
        payload = bytes.fromhex(m[2])
        assert pc == cursor and data[pc:pc + len(payload)] == payload
        cursor += len(payload)
        code[pc] = " ".join(m[3].split())
    assert cursor == end
    result["body_sha256"] = identity(data[start:end])
    if "-debug-" in name:
        assert not any(re.match(r"(bl|blr|adrp?|callq?|syscall|svc)\b", op) or "(%rip)" in op
                       for op in code.values())
        assert sum(op.startswith(("brk ", "ud2")) for op in code.values()) == 2
        return result
    if "x86_64-optimized" in name:
        return intel_listing(result, code, data)
    assert list(code) == list(range(start, end, 4))
    assert code[end - 4].startswith("brk ") and not any(
        op.startswith(("bl ", "blr ", "adrp ", "svc ")) for op in code.values())
    branches = [pc for pc, op in code.items() if op.startswith("br ")]
    assert len(branches) == 2
    result["tables"] = []

    def adr(pc):
        m = re.fullmatch(r"adr x\d+, #(-?\d+)", code[pc])
        assert m, code[pc]
        return pc + int(m[1])

    for branch in branches:
        table, base = adr(branch - 20), adr(branch - 12)
        assert code[branch - 16] == "nop" and code[branch - 8].startswith("ldrb ")
        payload = data[table:table + 5]
        targets = [base + n * 4 for n in payload]
        assert end <= table < end + 65536 and len(targets) == 5
        assert targets[3] == end - 4 and all(start <= t < end for t in targets)
        result["tables"].append({"branch": branch, "table": table, "base": base,
                                 "data": payload.hex(), "targets": targets})
    result["definitions"] = [pc for pc, op in code.items()
                             if op.startswith(("mov ", "csel ", "csinc ")) and "#0xffff00" not in op]
    return result


def execute(args, directory, binary, ref, export, body, *, previous_debug=False):
    # Reuse the ELF PT_LOAD check used for the four-ABI Android fixtures.
    sys.path.insert(0, str(HERE.parent / "dex-compat"))
    from check_native_returns import file_body

    start, end = ref["start"], ref["end"]
    data = binary.read_bytes()
    trusted = json.loads((HERE / "expected-manifest.json").read_bytes())["samples"]
    assert digest(binary) == trusted[binary.parent.name]["files"]["Directions"]
    x64 = "x86_64" in binary.parent.name
    rax = previous_debug
    assert not rax or (x64 and "-debug-" in binary.parent.name)
    header = ("uint64_t " if rax else "void ") + C_NAME
    assert export.endswith(body + "\n")
    if x64:
        disclaimer = "// assumes: saves of rbp not shown"
        if not rax:
            disclaimer += "; the Swift ABI declares the storeEnumTagSinglePayload value witness void"
        assert body.startswith(disclaimer + "\n")
        body = body.removeprefix(disclaimer + "\n")
    # Match the exact C prototype across translation units. Depending on
    # the observed uses, the export can keep a full-width RSI.
    wide = x64 and "(uint64_t rdi, uint64_t rsi, uint32_t rdx)" in body
    params = ("uint64_t rdi, " + ("uint64_t" if wide else "uint32_t") + " rsi, uint32_t rdx"
              if x64 else "uint64_t x0, uint32_t x1, uint32_t x2")
    assert body.startswith(header + "(" + params + ") {\n"), body[:250]
    if not rax:
        assert "return " not in body
    if x64 and ref.get("tables"):
        assert all(hex(table["table"]) not in body for table in ref["tables"])
    assert re.fullmatch(r"[A-Za-z0-9_ (){}<>=*+?:,;!&\n-]+", body)
    assert re.findall(r"(?m)^#include (.+)$", export) == ["<stdint.h>", "<stdbool.h>", "<stddef.h>"]
    if ref.get("tables"):
        assert body.count("switch (") == 2 and body.count("case ") == 8
    else:
        assert body.count("__trap()") == 2
    # Preserve each ADR or RIP distance and copy only the local leaf
    # and its two tables. No stubs or runtime fixups.
    fragment = bytearray(data[start:end])
    assert identity(fragment) == ref["body_sha256"]
    for table in sorted(ref.get("tables", []), key=lambda x: x["table"]):
        offset = table["table"]
        assert end <= offset <= end + 65536 and offset >= start + len(fragment)
        fragment.extend(bytes(offset - start - len(fragment)))
        payload = data[offset:offset + 5 * ref.get("width", 1)]
        assert payload.hex() == table["data"]
        fragment.extend(payload)
    (directory / "witness.bin").write_bytes(fragment)
    (directory / "original.S").write_text(
        '.text\n.p2align 2\n.global original\n.type original,%function\n'
        'original:\n.incbin "witness.bin"\n.size original, .-original\n', encoding="ascii")
    (directory / "export.c").write_text(export, encoding="ascii")
    (directory / "compare.c").write_bytes((HERE / "dispatch_compare.c").read_bytes())
    target = "x86_64" if x64 else "aarch64"
    emulator = args.qemu_x86_64 if x64 else args.qemu
    flags = [args.clang, f"--target={target}-linux-gnu", "-ffreestanding", "-fno-strict-aliasing",
             "-D__trap=__builtin_trap", *(["-DCOMPARE_RAX"] if rax else []),
             *(["-DWIDE_TAG"] if wide else []),
             "-fno-stack-protector", "-nostdlib", "-Werror", "-fuse-ld=" + str(args.lld)]
    program = directory / "compare"
    runs = {}
    for opt in ("-O0", "-O2"):
        subprocess.run([*flags, opt, "-D" + C_NAME + "=recovered", "-static", "-Wl,-e,_start",
                        "original.S", "export.c", "compare.c", "-o", program], check=True,
                       cwd=directory, timeout=60)
        linked = capture(args.nm, "-n", program)
        address = int(re.search(r"(?m)^([0-9a-f]+) T original$", linked)[1], 16)
        assert file_body(program, address, len(fragment)) == fragment
        assert re.search(r"(?m)^[0-9a-f]+ T recovered$", linked)
        out = subprocess.check_output([emulator, program], cwd=directory, timeout=30)
        trials, machine, generated, different, *rows, register = struct.unpack("<15I", out)
        assert trials == sum(rows) == 66560
        assert [i for i, count in enumerate(rows) if count] == VALUES + [5 + x for x in VALUES]
        runs[opt] = {"calls": trials, "widths_by_branch": [rows[:5], rows[5:]],
                     "original_model_errors": machine, "recompiled_model_errors": generated,
                     "disagreements": different, "linked_bytes_verified": len(fragment),
                     "nonzero_tag_high_half": trials // 2 if wide else 0,
                     "rax_checked": trials if rax else 0, "register_errors": register}
    return {"export_sha256": identity(export.encode()), "runs": runs}


def invoke(exe, store, *args):
    return json.loads(subprocess.check_output([exe, *args, "--store", store], stderr=subprocess.PIPE, timeout=180))


def direct(exe, store, path, addr):
    return invoke(exe, store, "decompile", path, addr, "--detail", "full", "--evidence")


def graph_page(exe, store, binary_id, addr, pin):
    page = invoke(exe, store, "read", binary_id, addr, "--artifact-id", pin, "--limit", "64")
    assert page["artifact_id"] == pin and page["offset"] == 0 and page["next_offset"] is None
    return page


def check_graph(binary, ref, graph, result):
    data = binary.read_bytes()
    instructions = {i["address"]: i for b in graph["blocks"] for i in b["instructions"]}
    assert len(instructions) == graph["instruction_count"]
    width = ref.get("width", 1)
    assert width in (1, 4)
    trap = ref["end"] - (2 if width == 4 else 4)
    starts = ref["instructions"] if width == 4 else list(range(ref["start"], trap, 4))
    assert sorted(instructions) == starts
    for pc, end in zip(starts, starts[1:] + [trap]):
        assert instructions[pc]["bytes"] == data[pc:end].hex()
    for source in (row["source"] for row in result["lines"] if row.get("source")):
        pc = int(source["address"], 16)
        assert instructions[pc]["bytes"] == source["bytes"]
    for info in ref["tables"]:
        jump = instructions[info["branch"]]
        ev = jump["jump_table"]
        proof = ev["selector_proof"]
        assert proof["kind"] == "conditional_selection" and proof["values"] == VALUES
        assert proof["definition_addresses"] == info.get("definitions", ref.get("definitions"))
        assert ev["encoding"] == ("x86_64_rip_relative_i32" if width == 4 else "aarch64_pc_relative_u8_scaled4")
        assert ev["table_address"] == ev["table_file_offset"] == info["table"]
        assert ev.get("target_base") == info["base"] and not ev.get("assumptions")
        assert [r["index"] for r in ev["entries"]] == VALUES
        assert set(jump["successors"]) == {info["targets"][i] for i in VALUES}
        for e in ev["entries"]:
            at = info["table"] + width * e["index"]
            assert at == e["entry_address"] == e["file_offset"]
            assert e["bytes"] == data[at:at + width].hex()
            assert e["target_address"] == info["targets"][e["index"]]
    assert all(result["decompilation"][key] == "complete" for key in ("status", "ir_status", "ssa_status"))
    assert result["analysis_status"] == graph["status"] == "complete"
    return len(instructions)


def narrow(result):
    graph, text = result["graph"], result["decompilation"]
    return {"status": result["analysis_status"], "graph": graph["status"],
            "ir": text["ir_status"], "ssa": text["ssa_status"], "text": text["status"],
            "blocks": graph["block_count"], "instructions": graph["instruction_count"],
            "lines": text["line_count"], "graph_pin": graph["artifact_id"], "text_pin": text["artifact_id"],
            "unknown": text["unknown_count"]}


def text_page(exe, store, binary_id, addr, graph_pin, text_pin):
    rows = []
    while True:
        reply = invoke(exe, store, "read-decompilation", binary_id, addr, text_pin,
                       "--offset", str(len(rows)), "--limit", "64")
        assert reply["graph_artifact_id"] == graph_pin and reply["artifact_id"] == text_pin
        assert reply["offset"] == len(rows)
        rows.extend(line["text"] for line in reply["lines"])
        if reply["next_offset"] is None:
            assert len(rows) == reply["line_count"]
            return rows
        assert reply["lines"] and len(rows) == reply["next_offset"]


def sweep(exe, store, binary_id, addr, sweep_id):
    run = invoke(exe, store, "sweep-run", binary_id, sweep_id, "--all", "--workers", "2")
    p = run["progress"]
    page = invoke(exe, store, "sweep-page", binary_id, sweep_id, "--limit", "128")
    assert page["next_offset"] is None and len(page["entries"]) == p["candidate_count"]
    result, = [row["result"] for row in page["entries"] if row["candidate"]["address"] == int(addr, 16)]
    graph, text = result["graph_artifact_id"], result["decompilation_artifact_id"]
    g = graph_page(exe, store, binary_id, addr, graph)
    assert g["status"] == result["graph_status"]
    lines = text_page(exe, store, binary_id, addr, graph, text)
    stats = {key: p[key] for key in ("candidate_count", "complete", "partial", "unsupported", "failed", "pending")}
    return {"plan": sweep_id, "counts": stats, "published": run["published"],
            "entry": result, "analyzer": g["analyzer_version"]}, lines


def check(args, server, binary, ref, directory):
    exe, store = args.bin_dir / ("zda" + SUFFIX), directory / "cli"
    directory.mkdir()
    addr, binary_id = hex(ref["start"]), ref["sha256"]
    assert digest(binary) == binary_id
    row = {"address": addr, "input_sha256": binary_id}
    if args.before:
        first = direct(args.before, store, binary, addr)
        row["old"] = narrow(first)
        # Retain the original register check for the previous debug text.
        # The old optimized exports contain unresolved jumps and are never run.
        if args.execute and "x86_64-debug-" in binary.parent.name:
            old_export = capture(args.before, "decompile", binary, addr, "--store", store, "--emit-c")
            old_body = "\n".join(line["text"] for line in first["lines"])
            prior = directory / "old"
            prior.mkdir()
            row["old_debug_execution"] = execute(args, prior, binary, ref, old_export,
                                                  old_body, previous_debug=True)
        previous = invoke(args.before, store, "sweep-prepare", binary_id)["sweep_id"]
        begun = invoke(args.before, store, "sweep-run", binary_id, previous, "--max-candidates", "2")
        assert begun["processed_this_call"] == 2 and begun["pending"] > 0
    result = direct(exe, store, binary, addr)
    row["new"] = narrow(result)
    assert result["binary_id"] == binary_id and result["address"] == addr
    assert result["function"]["name"] == SYMBOL and result["complete_text"]
    other, _, _, error = server.poll("decompile", path=str(binary), address=addr,
                                      detail="full", with_evidence=True)
    assert not error, error
    assert narrow(other) == row["new"] and other["lines"] == result["lines"]
    row["mcp_matches"] = True
    fresh = invoke(exe, store, "sweep-prepare", binary_id)["sweep_id"]
    graph = graph_page(exe, store, binary_id, addr, row["new"]["graph_pin"])
    row["analyzer"] = graph["analyzer_version"]
    row["warnings"] = graph["warnings"]
    if args.before:
        changed = not args.before_has_arm64 or "x86_64" in binary.parent.name
        assert (previous != fresh) == changed
        assert (row["old"]["graph_pin"] != row["new"]["graph_pin"]) == (previous != fresh)
        old_graph = graph_page(exe, store, binary_id, addr, row["old"]["graph_pin"])
        assert old_graph["status"] == row["old"]["graph"]
        old_text = text_page(exe, store, binary_id, addr, row["old"]["graph_pin"], row["old"]["text_pin"])
        assert old_text == [line["text"] for line in first["lines"]]
        row["old_direct_pins_replayed"] = True
        resumed, prior_lines = sweep(exe, store, binary_id, addr, previous)
        assert resumed["published"] + 2 == resumed["counts"]["candidate_count"]
        assert resumed["entry"]["status"] == row["old"]["text"]
        assert resumed["entry"]["graph_status"] == row["old"]["graph"]
        assert resumed["analyzer"] == old_graph["analyzer_version"]
        row["old_resumed"] = resumed
        row["old_resumed"]["direct_text_matches"] = old_text == prior_lines
    if not args.before or previous != fresh:
        current, lines = sweep(exe, store, binary_id, addr, fresh)
    else:
        current, lines = resumed.copy(), prior_lines
    current["direct_text_matches"] = lines == [line["text"] for line in result["lines"]]
    current["direct_pins_match"] = (current["entry"]["graph_artifact_id"] == row["new"]["graph_pin"]
                                    and current["entry"]["decompilation_artifact_id"] == row["new"]["text_pin"])
    assert current["analyzer"] == row["analyzer"]
    assert current["entry"]["status"] == row["new"]["text"]
    assert current["entry"]["graph_status"] == row["new"]["graph"]
    row["new_sweep"] = current
    if "x86_64" in binary.parent.name:
        assert current["direct_text_matches"], (lines[:2], result["lines"][:2])
        for pin in (row["new"]["text_pin"], current["entry"]["decompilation_artifact_id"]):
            page = invoke(exe, store, "read-decompilation", binary_id, addr, pin, "--limit", "64")
            declaration = page["library_types"]["returns"]
            assert declaration["source"] == "symbol" and declaration["via"] == [SYMBOL]
            assert declaration["type"] == "void" and declaration["c_type"] == "void"
            assert declaration["role"] in lines[0] and "Swift ABI" in lines[0]
            assert lines[1].startswith("void " + C_NAME + "(")
            assert not any("return " in line for line in lines)
            assert row.setdefault("return_evidence", declaration) == declaration
    if "tables" in ref:
        row["verified_instructions"] = check_graph(binary, ref, graph, result)
        assert current["direct_text_matches"] and current["entry"]["graph_artifact_id"] == row["new"]["graph_pin"]
        pages = [invoke(exe, store, "read-decompilation", binary_id, addr, pin, "--limit", "64")
                 for pin in (row["new"]["text_pin"], current["entry"]["decompilation_artifact_id"])]
        # Format-specific sweeps can retain schema 11 while a direct
        # request uses 12. Compare every exposed field besides the ID
        # and the version, including the instruction sources and tokens.
        current["text_schemas"] = [page.pop("schema_version") for page in pages]
        for page in pages:
            page.pop("artifact_id")
        assert pages[0] == pages[1] and pages[0]["next_offset"] is None
        row["checked_tables"] = len(ref["tables"])
    if args.execute and "body_sha256" in ref:
        assert current["direct_text_matches"] and row["new"]["text"] == "complete"
        export = capture(exe, "decompile", binary, addr, "--store", store, "--emit-c")
        row["execution"] = execute(args, directory, binary, ref, export, "\n".join(lines))
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--before", type=Path, help="Old zda CLI for the upgrade test.")
    parser.add_argument("--nm", default="llvm-nm-18")
    parser.add_argument("--objdump", default="llvm-objdump-18")
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--qemu", default="qemu-aarch64")
    parser.add_argument("--qemu-x86-64", default="qemu-x86_64")
    parser.add_argument("--lld", default="ld.lld")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--before-has-arm64", action="store_true",
                        help="Baseline already has the first ARM64 selector changes.")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--listing", type=Path)
    choice.add_argument("--save-listing", type=Path)
    args = parser.parse_args()
    assert not args.report.exists() and (not args.before_has_arm64 or args.before)
    root, args.bin_dir = args.samples.resolve(), args.bin_dir.resolve()
    manifest = json.loads((root / "manifest.json").read_bytes())
    assert manifest == json.loads((HERE / "expected-manifest.json").read_bytes())
    inputs = {k: root / k / "Directions" for k in sorted(manifest["samples"])}
    assert len(inputs) == 12
    if args.listing:
        assert not args.execute, "Execution requires a fresh independent LLVM listing"
        refs = json.loads(args.listing.read_bytes())
    else:
        refs = {k: listing(args, k, binary) for k, binary in inputs.items()}
        if args.save_listing:
            save(args.save_listing, refs)
    exe, mcp = [args.bin_dir / (name + SUFFIX) for name in ("zda", "zda-mcp")]
    report = {"platform": platform.platform(), "cli_sha256": digest(exe), "server_sha256": digest(mcp),
              "version": capture(exe, "--version").strip(), "manifest_sha256": digest(root / "manifest.json"),
              "cpu_count": os.cpu_count(), "cases": {}}
    if args.before:
        report["before_sha256"] = digest(args.before)
    if args.execute:
        report["tools"] = {key: capture(getattr(args, key), "--version").strip().splitlines()[0]
                           for key in ("clang", "qemu", "qemu_x86_64", "nm", "objdump", "lld")}
        report["driver_sha256"] = digest(HERE / "dispatch_compare.c")
    with TemporaryDirectory(prefix="zda-dispatch-") as temp:
        work = Path(temp)
        server = Mcp(mcp, work / "mcp", root, tools="core", extra=("--no-local-session",))
        timer = Timer(900, server.p.kill)
        timer.start()
        try:
            for name, binary in inputs.items():
                print("Checking", name, flush=True)
                if "-optimized-" in name:
                    assert len(refs[name]["tables"]) == 2
                    assert refs[name].get("width", 1) == (4 if "x86_64" in name else 1)
                row = check(args, server, binary, refs[name], work / name)
                report["cases"][name] = row
                print(row["new"]["status"], row["new_sweep"]["direct_text_matches"],
                      row.get("execution", {}).get("runs", {}).get("-O2", {}).get("calls", 0), flush=True)
        finally:
            timer.cancel()
            server.close()
    rows = report["cases"].values()
    statuses = ("complete", "partial", "unsupported", "failed")
    for phase in (["old", "new"] if args.before else ["new"]):
        counts = Counter(row[phase]["status"] for row in rows)
        assert set(counts) <= set(statuses) and sum(counts.values()) == len(inputs)
        report[phase] = {s: counts[s] for s in statuses}
    report["not_executed"] = sum("execution" not in row for row in rows)
    report["calls"] = sum(v["calls"] for row in rows
                          for v in row.get("execution", {}).get("runs", {}).values())
    report["old_debug_calls"] = sum(v["calls"] for row in rows
                                    for v in row.get("old_debug_execution", {}).get("runs", {}).values())
    save(args.report, report)
    print(report["new"], "calls", report["calls"], "not executed", report["not_executed"])
    for row in rows:
        for key in ("execution", "old_debug_execution"):
            for run in row.get(key, {}).get("runs", {}).values():
                assert not (run["disagreements"] or run["original_model_errors"]
                            or run["recompiled_model_errors"] or run["register_errors"])


if __name__ == "__main__":
    main()
