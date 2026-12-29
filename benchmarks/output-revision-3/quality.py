# Modified by APIzero for ZDA. See NOTICE.
"""Rebuild small PE probes and check the native Rust API through its example.

Run in a VS x64 developer shell. The only processes launched are the trusted
compilers and the supplied native_agent. No generated input file is executed.
"""

import argparse
import ast
import hashlib
import itertools
import json
import operator
import random
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
MASK = (1 << 32) - 1


def compile_fixtures(work):
    common = ["/nologo", "/O2", "/utf-8", "/MT"]
    link = ["/link", "/INCREMENTAL:NO", "/OPT:NOICF"]
    commands = [
        ["cl.exe", *common, "/std:c17", "/Fe:probe.exe", SOURCE / "probe.c",
         "user32.lib", *link, "/MAP:probe.map"],
        ["cl.exe", *common, "/std:c17", "/Fe:seh.exe", SOURCE / "seh.c",
         *link, "/MAP:seh.map"],
        ["cl.exe", *common, "/std:c++17", "/EHsc", "/d2FH4-", "/Fe:cleanup.exe",
         SOURCE / "cleanup.cpp", *link, "/MAP:cleanup.map"],
        ["cl.exe", "/nologo", "/O2", "/utf-8", "/MD", "/std:c++17", "/EHsc", "/d2FH4",
         "/Fe:fh4.exe", SOURCE / "cleanup.cpp", *link, "/MAP:fh4.map"],
        ["ml64.exe", "/nologo", "/c", "/Foflows.obj", SOURCE / "flows.asm"],
        ["link.exe", "/NOLOGO", "/MACHINE:X64", "/NODEFAULTLIB", "/ENTRY:joined_return",
         "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/OPT:NOICF", "/MAP:flows.map",
         "/OUT:flows.exe", "flows.obj"],
        ["rustc", "--edition=2024", "-C", "opt-level=3", "-C", "panic=unwind",
         "-C", "target-feature=+crt-static", "-C", "link-arg=/MAP:catch.map",
         "-C", "link-arg=/OPT:NOICF", SOURCE / "catch.rs", "-o", "catch.exe"],
    ]
    for cmd in commands:
        subprocess.run(cmd, cwd=work, check=True, stdout=subprocess.DEVNULL)


def symbols(path):
    # Use the actual VA from this link, including for C++ decorated names.
    data = path.read_text(encoding="utf-8", errors="replace")
    pattern = r"^\s*[\da-f]{4}:[\da-f]{8}\s+(\S+)\s+([\da-f]+)\s+f\s+"
    return {name: int(addr, 16) for name, addr in re.findall(pattern, data, re.I | re.M)}


def read_function(agent, work, binary, address):
    proc = subprocess.run([agent, work / "store", binary, hex(address)],
                          capture_output=True, timeout=120)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace")[-2000:])
    code = proc.stdout.decode("utf-8")
    head, *pages = [json.loads(line) for line in proc.stderr.splitlines()]
    assert head["pin"]["function"]["address"] == address
    assert head["pin"]["binary_id"] == hashlib.sha256(binary.read_bytes()).hexdigest()
    assert pages and pages[0]["offset"] == 0 and pages[-1]["next_offset"] is None
    lines = code.splitlines()
    scopes = (pages[0]["types"] or {}).get("routines", [])
    for scope in scopes:
        first = scope["first_line"]
        assert 0 <= first < first + scope["line_count"] <= len(lines)
        prefix = {"continuation": "exception_continuation", "fh3_handler": "catch_handler"}
        label = f'{prefix[scope["kind"]]}_{scope["entry"]:x}('
        # A routine can start with its own assumptions and type definitions.
        assert any(label in line and line.endswith("{") for line in
                   lines[first:first + scope["line_count"]]), (scope, lines[first:first + 6])
    for i, page in enumerate(pages):
        if i:
            assert page["offset"] == pages[i - 1]["next_offset"] and page["types"] is None
        end = page["offset"] + page["lines_read"]
        assert end == (page["next_offset"] if page["next_offset"] is not None else len(lines))
        assert [r["scope"] for r in page.get("routines", [])] == [
            s for s in scopes if s["first_line"] < end
            and page["offset"] < s["first_line"] + s["line_count"]]
        for call in page.get("calls", []):
            line, site, details = call["line"], call["site"], call["details"]
            assert page["offset"] <= line < end
            assert [s["entry"] for s in scopes if
                    s["first_line"] <= line < s["first_line"] + s["line_count"]] == (
                        [call["routine"]] if "routine" in call else [])
            assert len(bytes.fromhex(site["bytes"])) == site["size"]
            assert details and details["address"] == site["address"]
            assert details.get("tail", False) == site["tail"]
            inputs = details["inputs"]["positions"]
            assert len(inputs) == details["arguments"]
            for j, arg in enumerate(inputs):
                assert arg["position"] == j and arg["bits"] > 0
                assert ("register" in arg) != ("stack_offset" in arg)
                assert not arg.get("truncated", False)
        for use in page["strings"] + page["switches"]:
            owner = [s["entry"] for s in scopes if
                     s["first_line"] <= use["line"] < s["first_line"] + s["line_count"]]
            assert owner == ([use["routine"]] if "routine" in use else [])
            assert page["offset"] <= use["line"] < end
            assert use["details"] is not None
            start, length = use["token"][:2]
            word = lines[use["line"]].encode("utf-8")[start:start + length]
            assert word.decode("utf-8") == use.get("rendered", "switch")
    return code, head, pages


# The three switch probes use unsigned 32-bit binary operations. Parse a
# deliberately small subset shared by Python and C. Unrecognized syntax,
# calls, constants wider than a dword and variable shifts stop the check.
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
       ast.RShift: operator.rshift, ast.LShift: operator.lshift}


def expression(node):
    if isinstance(node, ast.Name) and node.id == "rdx":
        return lambda n: n
    if isinstance(node, ast.Constant) and type(node.value) is int and 0 <= node.value <= MASK:
        return lambda n: node.value
    if not isinstance(node, ast.BinOp) or type(node.op) not in OPS:
        raise ValueError(ast.dump(node))
    if isinstance(node.op, (ast.RShift, ast.LShift)):
        assert isinstance(node.right, ast.Constant) and 0 <= node.right.value < 32
    op = OPS[type(node.op)]
    left, right = expression(node.left), expression(node.right)
    return lambda n: op(left(n), right(n)) & MASK


def parse_cases(code):
    body = re.fullmatch(
        r"uint64_t \w+\(uint32_t rcx, uint32_t rdx\) \{\s*"
        r"switch \((?:rcx|\(uint32_t\)\(rcx\))\) \{(.*?)\}\s*\}\s*", code, re.S)
    assert body, code
    rest = body[1].strip()
    arms, pending = {}, []
    while rest:
        label = re.match(r"(?:case (0x[\da-f]+|\d+)|default):", rest)
        if label:
            pending.append(None if label[1] is None else int(label[1], 0))
            rest = rest[label.end():].lstrip()
            continue
        returned = re.match(r"return (?:\(uint32_t\))?([^;]+);", rest)
        assert pending and returned, rest
        tree = ast.parse(returned[1], mode="eval")
        fn = expression(tree.body)
        for key in pending:
            assert key not in arms
            arms[key] = fn
        pending = []
        rest = rest[returned.end():].lstrip()
    assert not pending and None in arms
    return arms


def check_switch(name, code, sites):
    sparse = name == "sparse"
    keys = [7, 111, 1531, 3053, 4000, 8002, 17041, 4059] if sparse else list(range(9))
    if name == "shifted":
        keys = [key + 37 for key in keys]
    operations = [lambda n: n + 713, lambda n: n ^ 41, lambda n: n * 67,
                  lambda n: n & 37, lambda n: n >> 3, lambda n: (n | 18) - 3,
                  lambda n: n - 17, lambda n: n * 67, lambda n: (n & 76) ^ 95]
    reference = dict(zip(keys, operations))
    miss = lambda n: n ^ 53
    site, = sites
    switch = site["details"]
    assert switch["instruction"] == site["instruction"] and switch["bits"] == 32
    assert switch["source"] == ("comparisons" if sparse else "jump_table")
    assert switch["default"] == "body"
    if name == "shifted":
        assert switch["offset"]["first"] == 37
        assert switch["offset"]["index"] != switch["selector"]
    else:
        assert "offset" not in switch
    edges = [(v, arm["target"]) for arm in switch["cases"] for v in arm["values"]]
    assert sorted(k for k, _ in edges) == sorted(keys)
    assert all(target is not None for _, target in edges)
    assert dict(edges)[keys[2]] == dict(edges)[keys[7]]
    printed = parse_cases(code)
    assert set(printed) == set(keys) | {None}
    rng = random.Random(0xB17)
    selectors = {0, 1, MASK >> 1, 1 << 31, MASK}
    selectors.update((x + d) & MASK for x in keys for d in (-1, 0, 1))
    selectors.update(rng.getrandbits(32) for _ in range(128))
    args = list(range(256)) + [MASK, MASK - 1, MASK >> 1, 1 << 31]
    args.extend(rng.getrandbits(32) for _ in range(256))
    for k in sorted(selectors):
        for n in args:
            assert printed.get(k, printed[None])(n) == reference.get(k, miss)(n) & MASK, (k, n)
    return dict(keys=len(keys), destinations=len(set(v for _, v in edges)),
                evaluated_pairs=len(selectors) * len(args))


def check_c(name, code, head, pages, linked):
    assert head["status"] == "complete", (name, code)
    strings = [x for p in pages for x in p["strings"]]
    switches = [x for p in pages for x in p["switches"]]
    inferred = (pages[0]["types"] or {}).get("inferred", [])
    types = {(row["kind"], row["type"]) for row in inferred}
    if name in ("field_read", "field_negative", "pair_sum", "stored_slice"):
        report = pages[0]["types"]
        assert not report.get("layouts_truncated")
        layout, = report["layouts"]
        assert f'struct {layout["name"]} {{' in code
        fields = layout["fields"]
        # The compiler sees the entire object. Only accessed fields are
        # required of the inferred view. The final two bytes of tail
        # padding in struct Entry carry no semantic information.
        expected = {
            "field_read": [(0, 64), (12, 16)],
            "field_negative": [(8, 32), (12, 16)],
            "pair_sum": [(0, 64), (8, 64)],
            "stored_slice": [(0, 64), (8, 64)],
        }[name]
        assert [(f["offset"], f["bits"]) for f in fields] == expected, layout
        assert layout["min_bytes"] == expected[-1][0] + expected[-1][1] // 8
        if name == "stored_slice":
            # The observed fields cover exactly the source's two words.
            # The recovered frame slot may include a trailing alignment gap.
            assert layout["min_bytes"] == 16
            gap = re.search(r"uint8_t pad_10\[(0x[0-9a-f]+|[0-9]+)\];", code)
            assert layout["frame_bytes"] == 16 + (int(gap[1], 0) if gap else 0)
        else:
            assert "frame_bytes" not in layout
        for field in fields:
            assert field["name"] == f'field_{field["offset"]:x}'
            assert not field.get("accesses_truncated")
            access, = field["accesses"]
            assert access["kind"] == ("write" if name == "stored_slice" else "read")
            assert access["bits"] == field["bits"] and access["instructions"]
            assert all(va >= linked[name] for va in access["instructions"])
    if name in ("dense", "shifted", "sparse"):
        return check_switch(name, code, switches)
    if name == "wide_caption":
        assert len(strings) == 2
        for s in strings:
            d = s["details"]
            e = d["evidence"]
            a, = d["arguments"]
            text = {1: "春风入画", 2: "青山"}[a["position"]]
            assert e["encoding"] == "utf16_le" and e["wide_prototype"]
            assert e["byte_len"] == len(text.encode("utf-16-le")) and e["zero_after"]
            assert s["rendered"] == f'L"{text}"' and d["address"] == s["address"]
            assert not e["truncated"] and s["instructions"]
    elif name in ("exact_slice", "stored_slice"):
        s, = strings
        d = s["details"]
        e = d["evidence"]
        if name == "exact_slice":
            a, = d["arguments"]
            assert a["position"] == 0 and a["target"] == linked["gather"]
        else:
            assert not d.get("arguments") and not d.get("stores_truncated", False)
            row, = d["stores"]
            assert row["pointer"]["instructions"] and row["length"]["instructions"]
            assert row["pointer"]["store"] != row["length"]["store"]
            a, = row["passed_by_address"]
            assert a["position"] == 0 and a["target"] == linked["pair_sum"]
        prefix = "(uint64_t)" if name == "stored_slice" else ""
        assert s["rendered"] == prefix + '"雨雪"' and e["encoding"] == "utf8", s
        assert e["slice"] == {"bytes": 6} and e["byte_len"] == 6 and not e["truncated"]
        assert e["zero_after"] is False and s["instructions"]
    elif name == "pair_sum":
        assert "rcx->field_0" in code and "rcx->field_8" in code, code
        assert "gather(rcx->field_0, rcx->field_8)" in code
    elif name == "gather":
        assert code.count("const uint8_t *") == 2 and "while (" in code
        assert {("local", "const uint8_t *"), ("parameter", "const uint8_t *")} <= types
    elif name == "change_word":
        assert "uint32_t *rcx" in code and "const" not in code
        assert ("parameter", "uint32_t *") in types and "*rcx = rdx;" in code
    elif name in ("field_read", "field_negative"):
        assert "const struct" in code
        if name == "field_read":
            assert ("field", "const uint16_t *") in types and "rcx->field_0[1]" in code
        else:
            assert ("field", "int32_t") in types and "rcx->field_8" in code
    elif name in ("signed_load", "word_load", "indirect_word"):
        ty = {"signed_load": "const int16_t *", "word_load": "const uint32_t *",
              "indirect_word": "const uint32_t * const *"}[name]
        assert ("parameter", ty) in types and ty in code
        assert ("return **rcx;" if name == "indirect_word" else "return *rcx;") in code
    elif name == "signed_bytes":
        assert code.count("__x86_sub_sat_i8(") == 2
        assert "rcx[1]" in code and "rdx[1]" in code and "r8[1]" in code
    elif name == "compare_bytes":
        assert "__x86_cmpeq_u8(" in code
    elif name == "packed_floats":
        assert "packed_add" in code and "packed_multiply" in code
    elif name == "saturating":
        assert "0x7fffffff" in code and "0x80000000" in code and "(int32_t)" in code
    else:
        raise AssertionError(f"Missing oracle for {name}")
    return dict(string_uses=len(strings), inferred_types=len(inferred))


def calls_in(pages):
    return [c for p in pages for c in p.get("calls", [])]


DYNAMIC = [
    "selected_callback", "open_callback", "table_callback", "indexed_callback",
    "overlap_callback", "alias_callback", "joined_callback", "indexed_input",
    "different_fields", "same_field", "copied_base", "clobber_callback", "partial_join",
    "selected_slot",
]


def check_dynamic(name, code, pages, linked):
    calls = calls_in(pages)
    left, right = linked["left_value"], linked["right_value"]
    memory = pages[0].get("memory", [])
    assert all("memory" not in page for page in pages[1:])
    if name in ("indexed_input", "different_fields", "same_field"):
        flow, = memory
        path, = flow["paths"]
        read, = path["reads"]
        assert flow["bits"] == read["bits"] == 32 and not flow["truncated"]
        assert read["load"] == flow["value"] and not path["guards"]
        out = path["outcome"]
        if name == "same_field":
            assert out["kind"] == "open" and out["reason"] == "may_alias"
            assert read["store"] is None and not read["disjoint_stores"]
            return dict(barrier=out["reason"])
        assert out["kind"] == "symbolic" and out["expression"] == "low32(entry.r9)"
        skipped, = read["disjoint_stores"]
        assert linked[name] <= read["store"] < skipped < read["instruction"]
        assert f'Load32 at 0x{read["instruction"]:x}' in code and out["expression"] in code
        if name == "indexed_input":
            arg = calls[0]["details"]["inputs"]["positions"][0]
            assert arg["reads"] == [read["load"]] and arg["callee_read"]
        return dict(load=read["instruction"], store=read["store"], skipped=skipped)
    assert len(calls) == (2 if name == "clobber_callback" else 1)
    site = calls[-1]["site"]
    row = calls[-1]["details"]
    assert site["indirect"] and "target" not in row and "import_slot" not in row
    assert f'Indirect call 0x{site["address"]:x}' in code
    flow = row["indirect"]
    assert flow["bits"] == 64 and not flow["truncated"]
    paths = flow["paths"]
    outcomes = [path["outcome"] for path in paths]
    constants = [o["value"] for o in outcomes if o["kind"] == "constant"]
    if name in ("selected_callback", "open_callback"):
        assert len(paths) == 2 and all(not p["reads"] for p in paths)
        yes, no = [p["guards"][0] for p in paths]
        assert yes == dict(no, taken=True) and no["taken"] is False
        assert yes["kind"] == "condition" and "entry.rcx" in yes["expression"]
        assert outcomes[1] == dict(kind="constant", value=left)
        if name == "selected_callback":
            assert " == " in yes["expression"] and constants == [right, left]
        else:
            assert " != " in yes["expression"] and constants == [left]
            assert outcomes[0]["kind"] == "symbolic" and outcomes[0]["expression"] == "entry.r8"
    elif name == "selected_slot":
        assert constants == [left, right]
        for i, path in enumerate(paths):
            guard, = path["guards"]
            read, = path["reads"]
            assert guard["kind"] == "condition" and "entry.rdx" in guard["expression"]
            assert guard["taken"] is (i == 0)
            assert linked[name] < read["store"] < read["instruction"] == site["address"]
        first, second = [path["reads"][0] for path in paths]
        assert first["disjoint_stores"] == [second["store"]] and not second["disjoint_stores"]
    elif name in ("joined_callback", "partial_join"):
        assert len(paths) == 2 and len({p["guards"][0]["from"] for p in paths}) == 2
        for path in paths:
            edge, condition = path["guards"]
            read, = path["reads"]
            assert edge["kind"] == "edge" and edge["to"] == site["address"]
            assert condition["kind"] == "condition" and " == " in condition["expression"]
            if path["outcome"]["kind"] == "constant":
                assert edge["from"] <= read["store"] < read["instruction"] == edge["to"]
                assert path["outcome"]["value"] == (right if condition["taken"] else left)
            else:
                assert name == "partial_join" and condition["taken"]
                assert path["outcome"]["reason"] == "incoming_memory" and read["store"] is None
        assert sorted(constants) == ([left, right] if name == "joined_callback" else [left])
    else:
        path, = paths
        read, = path["reads"]
        assert read["instruction"] == site["address"] and read["bits"] == 64
        if name in ("indexed_callback", "copied_base"):
            assert constants == [right if name == "copied_base" else left]
            assert linked[name] < read["store"] < site["address"]
            if name == "indexed_callback":
                skipped, = read["disjoint_stores"]
                assert read["store"] < skipped < site["address"]
            else:
                copy = memory[0]["paths"][0]
                assert copy["outcome"]["expression"] == "entry.rdx"
                assert copy["reads"][0]["instruction"] < read["store"]
        else:
            reason = {"table_callback": "incoming_memory", "alias_callback": "may_alias",
                      "overlap_callback": "overlap", "clobber_callback": "call"}[name]
            assert not constants and read["store"] is None
            assert outcomes[0]["kind"] == "open" and outcomes[0]["reason"] == reason
            if name == "table_callback":
                assert "load64(entry.rcx)" in read["address"] and "0x18" in read["address"]
                dispatch = row["dispatch"]
                assert dispatch["base_expression"] == "entry.rcx"
                assert dispatch["table_load"] < dispatch["slot_load"] == site["address"]
                assert dispatch["slot"] == 3 and dispatch["offset"] == 24
                assert not dispatch["depends_on_unknown"] and "slot 3 (+0x18)" in code
            if name == "clobber_callback":
                assert outcomes[0]["instruction"] == calls[0]["site"]["address"]
    return dict(paths=len(paths), constants=constants,
                open_reasons=[o["reason"] for o in outcomes if o["kind"] == "open"])


def check_dispatch(agent, binary, code, head, pages, linked):
    # Synthetic observations of one compiled test, never a trace of a user image.
    call, = calls_in(pages)
    d = call["details"]["dispatch"]
    ip = call["site"]["address"]
    pin, work = head["pin"], binary.parent
    target = linked["left_value"]
    event = dict(pin=pin, call=ip)
    facts = dict(kind="dispatch", table_load=d["table_load"], table=0x20000,
                 slot_load=d["slot_load"], slot_address=0x20018,
                 slot_value=target, branch_target=target)
    path = work / "branch.json"
    for change in [{}, {"table_load": ip}, {"slot_address": 0x20020},
                   {"branch_target": linked["right_value"]}, {"slot_value": 0}]:
        path.write_text(json.dumps(dict(event, facts={**facts, **change})), encoding="utf-8")
        proc = subprocess.run([agent, work / "store", binary, hex(pin["function"]["address"]), path],
                              capture_output=True, timeout=120)
        if change:
            assert proc.returncode and b"branch observation" in proc.stderr
            continue
        assert proc.returncode == 0 and proc.stdout.decode("utf-8") == code
        summary, *body, result = [json.loads(line) for line in proc.stderr.splitlines()]
        assert summary == head and body == pages
        assert result["observed_target"]["target"] == target
        assert result["observed_target"]["slot_address"] == 0x20018
        assert "target" not in call["details"]
    return 5


def check_selection(agent, binary, code, head, pages):
    call = calls_in(pages)[0]
    scope = call["details"]["protection"]
    pin = head["pin"]
    work = binary.parent
    event = dict(pin=pin, call=call["site"]["address"])
    path = work / "event.json"
    cases = 0

    def choose(facts, expected, **changed):
        nonlocal cases
        path.write_text(json.dumps(dict(event, facts=facts, **changed)), encoding="utf-8")
        proc = subprocess.run([agent, work / "store", binary, hex(pin["function"]["address"]), path],
                              capture_output=True, timeout=120)
        if expected is None:
            assert proc.returncode and b"does not match this pin" in proc.stderr
            return
        assert not proc.returncode and proc.stdout.decode("utf-8") == code
        summary, *body, result = [json.loads(line) for line in proc.stderr.splitlines()]
        assert summary == head and body == pages
        assert result["call"] == event["call"] and result["routine"] is None
        current = result["exception_selection"]
        assert current["decision"]["kind"] == expected, current
        cases += 1
        return current

    if scope["kind"] == "c_scope":
        row, = scope["rows"]
        key = row["record_address"]
        assert "0 searches further" in code
        choose(dict(kind="seh"), "need_filter")
        for value, expected in [(1, "select_except"), (0, "continue_search"), (-1, "resume_requested"),
                                (2, "invalid_facts")]:
            obs = dict(kind="seh", filters=[dict(record=key, result=value)])
            result = choose(obs, expected)
            if value == 1:
                assert result["decision"]["continuation"] == row["action"]["Except"]["continuation"]
            elif value == -1:
                choose(dict(obs, continuable=False), "noncontinuable")
        choose(dict(kind="seh", filters=[dict(record=key+1, result=1)]), "invalid_facts")
    else:
        first, fallback = scope["handlers"]
        assert first["catch_type"] == dict(decorated=".H", qualified="int")
        assert "catch_type" not in fallback and "type match for int " in code
        if scope["kind"] == "fh4":
            assert "FH4 tests in order" in code and not scope["truncated"]
            assert first["search"]["type_descriptor"] and fallback["search"]["type_descriptor"] is None
            assert first["search"]["try_record"] == fallback["search"]["try_record"]
            assert fallback["search"]["qualifiers"] & 0x40
            assert first["continuation"] != fallback["continuation"]
        else:
            assert first["type_descriptor"] and fallback["type_descriptor"] is None
            assert "runtime type match" in code
        assert "C++ catch-all" in code
        key = first["handler_record"]
        assert choose(dict(kind="cpp"), "need_match")["examined"] == [key]
        for value, selected in [(True, first), (False, fallback)]:
            obs = dict(kind="cpp", matches=[dict(record=key, matched=value)])
            result = choose(obs, "select_catch")
            assert result["examined"] == ([key] if value else [key, fallback["handler_record"]])
            assert result["decision"]["handler"] == selected["handler"]
    choose(dict(kind="seh"), None, pin=dict(pin, artifact_id="0" * 64))
    return cases


def check_flows(name, code, head, pages, linked):
    if name in DYNAMIC:
        return check_dynamic(name, code, pages, linked)
    calls = calls_in(pages)
    assert len(calls) == (3 if name == "joined_input" else 2)
    if name == "one_sided":
        assert head["status"] == "partial"
        assert "return unknown_rdx_" in code and "__result_rdx()" not in code
        assert sum(c["site"]["indirect"] for c in calls) == 1
        return dict(unresolved_return="rdx")
    if name in ("forwarded_pair", "implicit_pair"):
        assert head["status"] == "complete" and code.count("__result_rdx()") == 1
        producer, reader = calls
        assert producer["details"]["target"] == linked["left_value"]
        dest = "pair_wrapper" if name == "forwarded_pair" else "sum_pair"
        assert reader["details"]["target"] == linked[dest]
        first, second = reader["details"]["inputs"]["positions"]
        assert first["source"] == {"kind": "constant", "hex": "0xd"}
        assert first["callee_read"] and second["callee_read"]
        assert second["source"]["kind"] == "call_result" and not second["depends_on_unknown"]
        assert second["producers"] == [dict(call=producer["site"]["address"],
                                            target=linked["left_value"], register="rdx")]
        return dict(producers=1, read_positions=2, consumer=dest)
    if name != "missing_input":
        assert head["status"] == "complete" and "unknown_rdx" not in code
        assert code.count("__result_rdx()") == 2
        producers = {c["site"]["address"]: c["details"]["target"] for c in calls
                     if c["details"]["target"] != linked["sum_pair"]}
        assert set(producers.values()) == {linked["left_value"], linked["right_value"]}
    if name == "joined_return":
        assert " + " in code
        return dict(producers=len(producers))
    reader, = [c for c in calls if c["details"].get("target") == linked["sum_pair"]]
    assert reader["details"]["arity"] == "summary"
    first, second = reader["details"]["inputs"]["positions"]
    assert first["register"] == "rcx" and second["register"] == "rdx"
    assert first["callee_read"] and second["callee_read"]
    assert not second["depends_on_unknown"]
    if name == "joined_input":
        assert first["source"] == {"kind": "constant", "hex": "0x7"}
        assert second["source"]["kind"] == "merge"
        assert {p["call"]: p["target"] for p in second["producers"]} == producers
        assert all(p["register"] == "rdx" for p in second["producers"])
        assert set(second["instructions"]) == set(producers)
        for c in calls:
            if c["site"]["address"] in producers:
                candidates = c["details"]["inputs"]["positions"]
                assert candidates and all(a["callee_read"] is False and
                                          a["confidence"] == "low" for a in candidates)
        return dict(producers=len(producers), read_positions=2)
    assert name == "missing_input" and head["status"] == "partial"
    assert first["source"]["kind"] == "unknown" and first["depends_on_unknown"]
    assert first["confidence"] == "low" and "producers" not in first
    assert second["source"] == {"kind": "constant", "hex": "0x1f"}
    assert re.search(r"unknown_rcx_\w+, 0x1f\)", code)
    return dict(read_positions=2, unresolved_positions=[0])


def check_eh(name, code, head, pages):
    f = head["fh3"]
    assert f and f["owner"]["start"] == head["pin"]["function"]["address"]
    assert f["ip_states"] and f["unwind_states"]
    for area in f["try_blocks"]:
        assert [h["handler_address"] for h in area["handlers"]] == area["catch_functions"]
    protected = 0
    for call in calls_in(pages):
        ip = call["site"]["address"]
        scope = call["details"].get("protection")
        if not scope:
            continue
        protected += 1
        assert scope["kind"] == "fh3" and not scope["truncated"]
        assert f["owner"]["start"] <= ip < f["owner"]["end"]
        rows = f["ip_states"]
        current = max(r["address"] for r in rows if r["address"] <= ip)
        end = min([r["address"] for r in rows if r["address"] > ip] + [f["owner"]["end"]])
        assert scope["interval"] == {"start": current, "end": end}
        state, = [r["state"] for r in rows if r["address"] == current]
        assert state == scope["state"]
        expected = [(area["record_address"], h["record_address"], h["handler_address"],
                     h["type_descriptor_address"]) for area in f["try_blocks"]
                    if area["low"] <= state <= area["high"] for h in area["handlers"]]
        assert expected == [(h["try_record"], h["handler_record"], h["handler"],
                             h["type_descriptor"]) for h in scope["handlers"]]
        for h in scope["handlers"]:
            assert h["exit"] == next((e for e in f["catch_exits"]
                                      if e["handler_address"] == h["handler"]), None)
        actions = []
        while state is not None:
            row = f["unwind_states"][state]
            if row["callback_address"] is not None:
                actions.append(row["callback_address"])
            assert row["parent"] is None or row["parent"] < state
            state = row["parent"]
        assert scope["full_unwind"] == actions
        assert f"Call 0x{ip:x} is in FH3 state" in code
    assert protected >= 1
    if name in ("guarded", "nested"):
        assert head["status"] == "partial"
        handlers = {h for t in f["try_blocks"] for h in t["catch_functions"]}
        outcomes = f["catch_exits"]
        assert {o["handler_address"] for o in outcomes} <= handlers
        assert any(o["outcome"] == "Trap" for o in outcomes)
        returns = [o["outcome"]["ReturnsAddress"] for o in outcomes
                   if isinstance(o["outcome"], dict) and "ReturnsAddress" in o["outcome"]]
        assert returns and "exception continuation" in code
        for site in returns:
            assert f'0x{site["address"]:x}' in code
            assert f'0x{site["definition"]:x}' in code
    elif name == "typed_catch":
        area, = f["try_blocks"]
        typed, other = area["handlers"]
        assert typed["type_descriptor_address"] and other["type_descriptor_address"] is None
        assert typed["handler_address"] != other["handler_address"]
        assert typed["record_address"] + 20 == other["record_address"]
        assert typed["catch_object_offset"] != other["catch_object_offset"]
        assert area["low"] <= area["high"] < area["catch_high"]
        exits = {e["handler_address"]: e["outcome"]["ReturnsAddress"]
                 for e in f["catch_exits"]}
        assert set(exits) == set(area["catch_functions"])
        assert len({item["address"] for item in exits.values()}) == 2
        for item in exits.values():
            assert f'exception continuation 0x{item["address"]:x}' in code
        assert "has no decoded continuation" not in code
        assert head["status"] == "partial"
    elif name == "main":
        assert f["try_blocks"] and "exception continuation" in code
    else:
        assert not f["try_blocks"]
    return {"states": len(f["unwind_states"]), "try_blocks": len(f["try_blocks"]),
            "catch_exits": len(f["catch_exits"]), "protected_calls": protected}


def check_child_rows(agent, binary, data, base, linked, branch):
    """Cross-check this fixture's MSVC RVA table, then invalidate one row at a time."""
    details = branch["details"]
    assert details["source"] == "jump_table" and details["default"] == "body"
    rows = {key: arm["target"] for arm in details["cases"] for key in arm["values"]}
    assert list(sorted(rows)) == list(range(6)) and len(set(rows.values())) == 6
    observed = struct.pack("<6I", *(rows[i] - base for i in range(6)))
    assert data.count(observed) == 1
    slot = data.index(observed)
    # Move the last target out of the function, into the guard's protected
    # sequence, and one byte into an ordinary instruction respectively.
    for label, destination in [
        ("outside", linked["update"]),
        ("bypass", details["instruction"]),
        ("overlap", linked["handle_choice"] + 1),
    ]:
        broken = bytearray(data)
        struct.pack_into("<I", broken, slot + 5 * 4, destination - base)
        path = binary.with_name(f"invalid-row-{label}.exe")
        path.write_bytes(broken)
        code, head, pages = read_function(agent, path.parent, path, linked["handle_choice"])
        assert not any(p["switches"] for p in pages), label
        assert "__jump_indirect" in code and head["status"] == "partial", label


def check_seh(agent, name, code, head, pages, linked, binary):
    table = head["c_scope"]
    assert table and head["fh3"] is None
    assert table["language_handler_address"] == linked["__C_specific_handler"]
    assert table["owner"]["start"] == linked[name]
    row, = table["rows"]
    assert row["record_address"] == table["table_address"] + 4
    # Cross-check the independent link map and the raw scope record.
    data = binary.read_bytes()
    pe = struct.unpack_from("<I", data, 60)[0]
    base = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
    lo, hi, target, jump = struct.unpack_from("<IIII", data, row["file_offset"])
    assert row["protected"] == {"start": base + lo, "end": base + hi}
    assert linked[name] <= base + lo < base + hi <= table["owner"]["end"]
    calls = calls_in(pages)
    original, = [c for c in calls if "routine" not in c]
    ip = original["site"]["address"]
    dest = "update_pair" if name == "handle_pair" else "update"
    assert base + lo <= ip < base + hi and original["details"]["target"] == linked[dest]
    positions = original["details"]["inputs"]["positions"]
    expected = ["rcx", "rdx"] if name == "handle_pair" else ["rcx"]
    assert [a["register"] for a in positions] == expected
    assert all(a["callee_read"] and not a["depends_on_unknown"] for a in positions)
    assert original["details"]["protection"] == dict(kind="c_scope", rows=[row], truncated=False)
    assert f"If call 0x{ip:x} raises" in code
    assert all("protection" not in c["details"] for c in calls if "routine" in c)
    if name == "on_exit":
        assert row["action"] == {"Finally": {"callback": linked["on_exit$fin$0"]}}
        assert jump == 0 and base + target == linked["on_exit$fin$0"]
        assert "exception continuation" not in code and " + 9;" in code
    else:
        clause = row["action"]["Except"]
        cont = clause["continuation"]
        assert base + jump == cont and f"exception continuation 0x{cont:x}" in code
        scopes = (pages[0]["types"] or {})["routines"]
        scope, = scopes
        assert scope["kind"] == "continuation" and scope["entry"] == cont
        if name == "handle_choice":
            assert len(calls) == 8 and all(c["details"]["target"] == linked["puts"]
                                           for c in calls if "routine" in c)
            strings = [s for p in pages for s in p["strings"]]
            branch, = (s for p in pages for s in p["switches"])
            assert target == 1 and branch["routine"] == cont
            assert sorted(n for c in branch["details"]["cases"] for n in c["values"]) == list(range(6))
            assert len(strings) == 7 and all(s["routine"] == cont for s in strings)
            for color in ("violet", "amber", "magenta", "green", "yellow", "orange", "unlisted"):
                value, = [s for s in strings if f'"{color}"' in s["rendered"]]
                assert value["instructions"] and value["details"]["evidence"]["byte_len"] == len(color)
                arg, = value["details"]["arguments"]
                assert arg["target"] == linked["puts"] and arg["position"] == 0
                # The table base in RDX is a temporary, not a puts argument.
                call = code.splitlines()[value["line"]]
                literal = f'{value["rendered"]} /* 0x{value["address"]:x} */'
                assert f'sub_{linked["puts"]:x}({literal})' in call
            check_child_rows(agent, binary, data, base, linked, branch)
            return dict(scope=row["action"], child_literals=len(strings), child_switches=1, rejected=3)
        if name == "handle_pair":
            assert target == 1 and clause["filter"] == "ExecuteHandler"
            assert f'sub_{linked["update_pair"]:x}(rcx, rdx)' in code
            assert f'sub_{linked["update"]:x}(7)' in code
            return dict(scope=row["action"], read_positions=2)
        assert code.count(f'sub_{linked["update"]:x}(') == 2
        if name == "handle_any":
            assert target == 1 and clause["filter"] == "ExecuteHandler"
            assert head["status"] == "complete" and " + 0xb;" in code and "(7)" in code
        else:
            assert name == "handle_code"
            assert base + target == linked["handle_code$filt$0"]
            assert clause["filter"] == {"Function": {"address": base + target}}
            assert head["status"] == "partial" and " + 0x25;" in code and "(0x13)" in code
            assert "exception filter" in code
    return {"scope": row["action"]}


def check(agent, work):
    exports = re.findall(r"^EXPORT\s+\w+\s+(\w+)\(", (SOURCE / "probe.c").read_text("utf-8"), re.M)
    assert len(exports) == 18
    summary = {}
    for stem, functions in [
        ("probe", exports),
        ("flows", ["joined_return", "joined_input", "missing_input",
                   "forwarded_pair", "implicit_pair", "one_sided", "frame_callback", "xmm_copy", *DYNAMIC]),
        ("seh", ["handle_any", "handle_code", "on_exit", "handle_choice", "handle_pair"]),
        ("catch", ["stage", "guarded", "nested"]),
        ("fh4", ["?typed_catch@@YAHH@Z"]),
        ("cleanup", ["?worker@@YAHH@Z", "?protected_call@@YAHH@Z", "?typed_catch@@YAHH@Z", "main"]),
    ]:
        binary = work / f"{stem}.exe"
        linked = symbols(work / f"{stem}.map")
        for symbol in functions:
            name = symbol.lstrip("?").split("@")[0]
            address = linked[symbol]
            first = read_function(agent, work, binary, address)
            # Every call opens a new engine. Check forms, pages and IDs after reopening.
            assert first == read_function(agent, work, binary, address), name
            code, head, pages = first
            try:
                if stem == "probe":
                    data = check_c(name, code, head, pages, linked)
                elif stem == "fh4":
                    scope = calls_in(pages)[0]["details"]["protection"]
                    assert scope["kind"] == "fh4"
                    data = dict(handlers=len(scope["handlers"]))
                elif name == "xmm_copy":
                    source, dest = calls_in(pages)
                    transfer = dest["details"]["xmm_forward"]
                    assert transfer["producer"] == source["site"]["address"]
                    assert transfer["producer"] < transfer["copy"] < dest["site"]["address"]
                    assert transfer["bits"] == 128 and transfer["destination"] == 1
                    assert "Argument use is unverified" in code
                    data = dict(transfer=transfer)
                elif name == "frame_callback":
                    call, = calls_in(pages)
                    row = call["details"]
                    assert "target" not in row and "dispatch" not in row
                    path, = row["indirect"]["paths"]
                    assert path["outcome"] == dict(kind="constant", value=linked["left_value"])
                    read, = path["reads"]
                    saved, = read["private_frame_skips"]
                    assert read["store"] < saved < read["instruction"] == call["site"]["address"]
                    data = dict(frame_store=saved)
                elif stem == "flows":
                    data = check_flows(name, code, head, pages, linked)
                elif stem == "seh":
                    data = check_seh(agent, name, code, head, pages, linked, binary)
                else:
                    data = check_eh(name, code, head, pages)
                if name == "table_callback":
                    data["branch_cases"] = check_dispatch(agent, binary, code, head, pages, linked)
                if name in ("typed_catch", "handle_code"):
                    data["selection_cases"] = check_selection(agent, binary, code, head, pages)
            except Exception:
                print(f"Failed at {name} ({address:#x})\n{code}", file=sys.stderr)
                raise
            summary["fh4_typed_catch" if stem == "fh4" else name] = dict(
                data, status=head["status"], pin=head["pin"],
                lines=len(code.splitlines()))
    return summary


def expected_alias(mode, width, offset):
    # One exact displacement, arbitrary multiples of eight or arbitrary
    # byte differences. These representatives include every overlap with
    # the four-byte read and at least one disjoint placement if possible.
    step = dict(same_index=0, independent_index=8, independent_pointer=1)[mode]
    results = set()
    for delta in range(-32, 33):
        first = offset + step * delta
        written = set(range(first, first + width))
        read = {0, 1, 2, 3}
        if not read & written:
            results.add("earlier")
        elif read == written:
            results.add("later")
        elif read < written:
            # Every byte is present. Determine the value independently by
            # slicing the byte string of the second store.
            word = (7).to_bytes(width, "little")[-first:4-first]
            results.add(f"slice_{int.from_bytes(word, 'little')}")
        else:
            results.add("overlap")
    return results.pop() if len(results) == 1 else "may_alias"


def check_aliases(agent, work):
    bases = dict(same_index="rcx+rdx*8", independent_index="rcx+r8*8",
                 independent_pointer="r8+rdx*8")
    widths = {1: "byte", 2: "word", 4: "dword", 8: "qword"}
    offsets = [-9, -8, -7, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    cases = list(itertools.product(bases, widths, offsets))
    asm = [".code"]
    for i, (mode, width, offset) in enumerate(cases):
        asm.extend([f"probe_{i} PROC", "    mov dword ptr [rcx+rdx*8+16], 42",
                    f"    mov {widths[width]} ptr [{bases[mode]}+{16+offset}], 7",
                    "    mov eax, [rcx+rdx*8+16]", "    ret", f"probe_{i} ENDP"])
    (work / "matrix.asm").write_text("\n".join(asm + ["END", ""]), encoding="ascii")
    for args in [
        ["ml64.exe", "/nologo", "/c", "matrix.asm"],
        ["link.exe", "/NOLOGO", "/MACHINE:X64", "/NODEFAULTLIB", "/ENTRY:probe_0",
         "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/OPT:NOICF", "/MAP:matrix.map",
         "/OUT:matrix.exe", "matrix.obj"],
    ]:
        subprocess.run(args, cwd=work, check=True, stdout=subprocess.DEVNULL)
    linked = symbols(work / "matrix.map")
    results = []
    for i, (mode, width, offset) in enumerate(cases):
        address = linked[f"probe_{i}"]
        code, head, pages = read_function(agent, work, work / "matrix.exe", address)
        assert head["status"] == "complete", code
        flow, = pages[0]["memory"]
        assert not flow["truncated"] and flow["bits"] == 32
        path, = flow["paths"]
        read, = path["reads"]
        out = path["outcome"]
        if out["kind"] == "constant":
            if "store_byte_offset" in read:
                assert width == 8 and mode == "same_index"
                assert read["store_byte_offset"] == -offset and -4 <= offset <= 0
                actual = f'slice_{out["value"]}'
            else:
                actual = {42: "earlier", 7: "later"}[out["value"]]
            assert read["store"] is not None
            assert (read["store"] == address) == (actual == "earlier")
            assert bool(read["disjoint_stores"]) == (actual == "earlier")
        else:
            assert read["store"] is None
            actual = out["reason"]
        expected = expected_alias(mode, width, offset)
        assert expected == actual, (mode, width, offset, expected, actual, code)
        results.append(dict(mode=mode, store_bytes=width, offset=offset,
                            expected=expected, observed=actual))
    return dict(cases=len(results), failed=0,
                observed=Counter(r["observed"] for r in results), rows=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path, help="path to the built native_agent.exe")
    parser.add_argument("--alias-matrix", action="store_true",
                        help="check byte overlaps in a separate set of 204 compiled functions")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run without Python -O so assertions are enabled")
    agent = args.agent.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="zda-native-check-") as root:
        work = Path(root)
        if args.alias_matrix:
            results = check_aliases(agent, work)
        else:
            compile_fixtures(work)
            results = check(agent, work)
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
