# Modified by apizero for ZDA. See NOTICE.
"""Local, reproducible output regression. Use trusted local builds only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_mcp import check as check_mcp, check_views
from check_pe32 import measure as pe32_measure
from check_replay import controls, sweep
from fixtures import (ACCUMULATORS, ARM32, ARM64, FUNCTIONS, R5900, MMI,
                      ee_call_fixtures, elf, mmi_fixtures, vu_fixtures, vu_math_fixtures)
from fh3 import guarded
import check_cpp
import check_index
import semantics

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OPTIMIZERS = [compiler + "-O" + level for level in "123s"
              for compiler in ("gcc-ipa-ra", "gcc-no-ipa-ra", "clang")]
TABLE_SIZES = [4, 8, 31, 63, 64, 65, 96, 128, 257]


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf8")


def compact(report):
    """Publish the test matrix without the store, input files or process logs."""
    out = {"schema": 1, "fixture_sha256": report["fixtures"]}
    shared = set(report["candidate"]["semantics"])
    if "baseline" in report:
        shared.intersection_update(report["baseline"]["semantics"])
    for role in ("baseline", "candidate"):
        if role not in report:
            continue
        row = report[role]
        checks = row["checks"]
        assert all(type(ok) is bool for ok in checks.values())
        stats = row["semantics"]

        def counts(names):
            return {key: sum(stats[name][key] for name in names)
                    for key in ("tested", "mismatches")}

        out[role] = {"output_passed": sum(checks.values()), "output_total": len(checks),
                     "common_vectors": counts(shared), "all_vectors": counts(stats),
                     "semantics": stats}
    if "baseline" in report:
        assert report["baseline"]["checks"].keys() == report["candidate"]["checks"].keys()
        for key in shared:
            assert (report["baseline"]["semantics"][key]["tested"]
                    == report["candidate"]["semantics"][key]["tested"]), key
    if "mcp" in report["candidate"]:
        out["mcp"] = report["candidate"]["mcp"]
    if "views" in report["candidate"]:
        out["views"] = report["candidate"]["views"]
    if "profiles" in report:
        p = report["profiles"]
        out["profiles"] = {"pinned_pairs": len(p["full_pins"]),
                           "sweep_entries": sum(item["entries"] for item in p["sweeps"].values())}
    out["checks"] = {key: {role: report[role]["checks"][key]
                           for role in ("baseline", "candidate") if role in report}
                     for key in sorted(report["candidate"]["checks"])}
    return out


def disclosed_pair(row):
    # GCC -O0 spills both halves to memory. Depending on the proven
    # scalar lanes, the operations may be raw SSE intrinsics. Verify the
    # two *values*, not merely the presence of their instruction names.
    text = row["text"]
    head = re.search(r"\b(v\d+) = (?:zw_addsd\(|__x86_float_bits64_add__xmm\d+\()", text)
    tail = re.search(r"\b(v\d+) = (?:zw_mulsd\(|__x86_float_bits64_multiply__xmm\d+\()", text)
    if not head or not tail or head[1] == tail[1]:
        return False
    result = re.search(r"return [^;\n]*\b(v\d+); /\* xmm1 = [^:\n]*\b(v\d+): may be the second half", text)
    return (row["status"] == "partial" and row["confidence"] in {"low", "medium"}
            and result is not None and result.groups() == (head[1], tail[1]))


def decompile(exe, work, image, name, readable=False):
    select = ["--export", name, "--no-pdb"] if image.suffix == ".dll" else [name]
    cmd = [str(exe), "decompile", str(image), *select, "--store", str(work / "store")]
    if name.startswith("table_"):
        cmd.extend(["--max-bytes", "1048576"])
    if readable:
        cmd.append("--readable-floats")
    process = subprocess.run(cmd, capture_output=True, timeout=90)
    if process.returncode:
        raise RuntimeError(process.stderr.decode("utf8", errors="replace")[-1400:])
    obj = json.loads(process.stdout)
    if not obj.get("complete_text"):
        raise RuntimeError("unexpected pagination for " + name)
    return obj


def collect(exe, work, images, candidate, mcp, classes, pe32, mixed):
    work.mkdir()
    report, rows, bodies, refs = {}, {}, {}, {}
    virtual_calls = {}
    sweep_targets = {}
    for label, image, symbol in images:
        readable = candidate and label in {"scale", "discount", "read_changing"}
        obj = decompile(exe, work, image, symbol, readable=readable)
        text = obj["pseudocode"]
        bodies[label] = text
        (work / (label + ".txt")).write_text(text, encoding="utf8")
        meta = obj["decompilation"]
        rows[label] = dict(address=obj["address"], status=obj["status"], confidence=meta.get("confidence", {}).get("min"),
                           prototype_basis=meta.get("prototype_basis"), text=text)
        if label == "score":
            rows[label]["return_width_fallback"] = meta.get("confidence", {}).get("return_width_fallback")
        if label.endswith(("-use_animal", "-use_shape")):
            virtual_calls[label] = check_cpp.calls(label.split("-")[0], label, obj, report)
        if label == "guarded":
            rows[label]["reasons"] = obj.get("partial_reasons", {}).get("decompilation", {}).get("reasons", [])
        if candidate and image.name.startswith(("messages-", "thumb", "machine-40.", "clang-O2",
                                                "guarded.", "path-Oz", "ee-calls.", "names-")):
            sweep_targets.setdefault(image, {})[obj["address"]] = text
        if label in ("thumb", "thumb-stripped") or label.startswith("path-O"):
            refs[label] = {}
            last = "%s/%s" if label.startswith("path-O") else "inline name"
            for needle in ("set path:", "config.dat", last):
                cmd = [str(exe), "find-string", str(image), needle, "--store", str(work / "store")]
                proc = subprocess.run(cmd, capture_output=True, check=True, timeout=90)
                hits = json.loads(proc.stdout)["strings"]
                matches = [item for item in hits if needle in item["text"]]
                row = matches[0]
                refs[label][needle] = dict(address=row["address"], matches=len(matches),
                    references=row["references_total"],
                    owners=[fn.get("name") for fn in row["functions"] if fn["address"] == symbol],
                    sites=[site for fn in row["functions"] if fn["address"] == symbol
                           for site in fn["sites"]])
        if label == "scale" and candidate:
            default = decompile(exe, work, image, symbol)
            assert "zw_mulss(" in default["pseudocode"] and "0.45f" not in default["pseudocode"]
            assert default["decompilation"]["artifact_id"] == meta["artifact_id"]
            assert meta["prototype_basis"] == "assumed"
            if mcp:
                report["mcp"] = check_mcp(mcp, work, image, obj, default)

    checks = {
        "conditional_return_visible": "*" in bodies["g2"] and rows["g2"]["status"] == "partial"
                                      and rows["g2"]["confidence"] == "low",
        "entry_return_annotation": "return rax; /* rax as the function received it */" in bodies["g2"]
                                   and bodies["g2"].count("as the function received it */") == 1,
        "pair_visible": "mulsd(" in bodies["mkdd"] and "addsd(" in bodies["mkdd"]
                        and "second half" in bodies["mkdd"] and rows["mkdd"]["status"] == "partial",
        "sign_extended_before_join": "(uint64_t)(int16_t)" in bodies["sgn"],
        "wide_remainder": "(uint64_t)(rdi % (uint32_t)rsi) * 0x1f177d46" in bodies["mulr"],
        "wide_quotient": "(uint64_t)(rdi / (uint32_t)rsi) * 0x1f177d46" in bodies["mulq"],
        "high_word_retained": "uint64_t rdi" in bodies["wide"] and ">>" in bodies["wide"],
    }
    if "scale" in bodies:
        checks.update(
            score_32_bits="uint32_t rcx" in bodies["score"],
            score_width_evidence=rows["score"]["return_width_fallback"] ==
                {"register": "rax", "register_bits": 64, "value_bits_at_most": 32},
            float_operators="* 0.45f" in bodies["scale"] and "+ 1.0f" in bodies["scale"]
                            and "* 27.0f" in bodies["scale"] and "zw_minss(" in bodies["scale"],
            double_operators="+ 13.0" in bodies["discount"] and "* xmm1" in bodies["discount"],
            writable_load_retained="0.875" not in bodies["read_changing"]
                                   and "*(uint32_t*)" in bodies["read_changing"],
        )
    for key in ARM32:
        body = bodies[key]
        checks["rvct-" + key] = (
            "__opaque" not in body and "unknown_arm" not in body
            and "unknown arguments" not in body and all(part in body for part in {
                "countdown": ("arm_r1 == 0", "*(uint32_t*)arm_r0", " - 1", "return "),
                "clamp": ("if (", "arm_r0 + 8", "!= 0", " = *(uint32_t*)(arm_r0 + 4);"),
                "forward": (" + 0x2c", "arm_r0,", "arm_r1)", "tail call"),
                "set_pair": ("*(uint64_t*)arm_r0 = arm_r2 | ((uint64_t)arm_r3 << 32);",
                             "+ 8) = 0;", "+ 0xc) = 0;"),
            }[key])
            and rows[key]["status"] == "complete"
        )
    checks["returning-svc"] = (bodies["twice"].count("__svc_0x0") == 2 and "+ 7" in bodies["twice"]
                               and rows["twice"]["status"] == "complete")
    checks["exit-svc"] = ("__linux_exit" in bodies["terminates"] and "+ 7" not in bodies["terminates"])
    ee_tokens = {
        "ee_add3": ("r5900_r4", "r5900_r5", "r5900_r6", "return ", " + "),
        "ee_store": ("*(uint32_t*)", "r5900_r4", " = r5900_r5"),
        "ee_load": ("return ", "*(uint32_t*)", "r5900_r4", "+ 4"),
        "ee_sync_l": ("__r5900_sync_l();", "r5900_r4", "r5900_r5", "return "),
        "ee_sync_p": ("__r5900_sync_p();", " = r5900_r5", "return "),
        "ee_mul": ("return ", "r5900_r4", "r5900_r5", " * ", "(int32_t)"),
        "ee_hi": ("return ", "r5900_r4", "r5900_r5", " * ", ">> 0x20"),
        "ee_por": ("uint128_t ee_por", "return r5900_r4 | r5900_r5;"),
        "ee_div": (" / ", "r5900_r5 == 0", "0x80000000", "__unmodeled_mips_quotient"),
        "ee_rem1": (" % ", "r5900_r5 == 0", "__unmodeled_mips_remainder"),
        "ee_madd": ("int32_t r5900_r4", "r5900_hi <<", "r5900_lo &", " * ", " + "),
        "ee_maddu1": ("uint32_t r5900_r4", "r5900_hi1 <<", "r5900_lo1 &", " * ", " + "),
        "ee_maddu1_hi": ("r5900_hi1 <<", "r5900_lo1 &", " * ", " + ", "(uint64_t)", ">> 0x20"),
        "ee_fsub": ("uint32_t ee_fsub", "return __r5900_sub_s", "src1=r5900_f12, src2=r5900_f14"),
        "ee_frev": ("return __r5900_sub_s", "src1=r5900_f14, src2=r5900_f12"),
        "ee_fdup": ("return __r5900_mul_s", "src1=r5900_f12, src2=r5900_f12"),
        "ee_froot": ("return __r5900_sqrt_s", "src1=r5900_f12"),
        "ee_facc": ("__r5900_mula_s", "return __r5900_madd_s", "acc=v1", "r5900_fcr31=v2"),
        "ee_fcopy": ("int32_t r5900_r4", "return r5900_r4;"),
        "ee_fstatus": ("return (int32_t)__r5900_c_lt_s", "r5900_fcr31", "src1=r5900_f12, src2=r5900_f14"),
        "ee_fboth": ("__r5900_sub_s", "return (int32_t)(r5900_r4 + 2)", "r5900_f0 = v1: possible COP1 result"),
        "ee_trapadd": ("return (int32_t)(r5900_r4 + r5900_r5)",),
        "ee_daddi": ("return r5900_r4 - 2",),
        "ee_bc1t": ("uint64_t ee_bc1t(", "__r5900_c_lt_s", "& 0x800000) != 0) return 9;", "return 3;"),
        "ee_bc1fl": ("uint64_t ee_bc1fl(", "__r5900_c_lt_s", "& 0x800000) != 0) return 3;", "return 9;"),
        "ee_beql": ("uint64_t ee_beql(", "if (r5900_r4 != 0) return 3;", "return 9;"),
        "ee_lwl": ("uint64_t ee_lwl(", "__r5900_lwl__", "previous=r5900_r2, offset=3",
                   "__r5900_lwr__", "previous=v1, offset=0", "return v2;"),
        "ee_swr": ("__r5900_swl(base=r5900_r4, value=r5900_r5, offset=2)",
                   "__r5900_swr(base=r5900_r4, value=r5900_r5, offset=-1)"),
        "ee_ldr": ("uint64_t ee_ldr(", "__r5900_ldl__", "previous=r5900_r2, offset=7",
                   "__r5900_ldr__", "previous=v1, offset=0", "return v2;"),
        "ee_sdl": ("__r5900_sdl(base=r5900_r4, value=r5900_r5, offset=7)",
                   "__r5900_sdr(base=r5900_r4, value=r5900_r5, offset=0)"),
        "ee_mixed": ("uint128_t ee_mixed(", "r5900_r4 | r5900_r5", "return __insert64_into128_at0(v1, 9);"),
        "ee_alias": ("uint64_t ee_alias(", "__r5900_lwr__r5900_r2(base_and_previous=r5900_r2, offset=-2)"),
        "ee_discard": ("void ee_discard()", "__r5900_lwl_discard(base=0, offset=3)"),
    }
    # The encoded sources are independent of the emitted text. Use the
    # instruction order for variable shifts and the SA input to QFSRV.
    for op, word in MMI.items():
        key = "ee_" + op
        asm = ["r5900_r4", "r5900_r5"]
        if op in ("psllvw", "psrlvw", "psravw"):
            asm.reverse()
        elif op == "qfsrv":
            asm.append("r5900_sa")
        elif op == "plzcw":
            asm = ["r5900_r4"]
        elif not ((word >> 21) & 31):
            asm = ["r5900_r5"]
            if (word & 63) in (0x34, 0x36, 0x37, 0x3c, 0x3e, 0x3f):
                asm.append("0x1f")
        width = 64 if op == "plzcw" else 128
        ee_tokens[key] = (f"uint{width}_t {key}(", f"return __r5900_{op}({', '.join(asm)});")
    ee_tokens.update(
        ee_funnel=("return __r5900_qfsrv(", "& 0xf) ^ 0xb) << 3"),
        ee_funnel_h=("return __r5900_qfsrv(", "& 7) ^ 7) << 4"),
        ee_mmi_chain=("__r5900_pextlb(r5900_r4, r5900_r5)", "return __r5900_paddsw(v1,", "__r5900_psllh(v1, 2)"),
        ee_mmi_alias=("return __r5900_pcgtw(", "__r5900_padduw(r5900_r4, r5900_r5)", ", r5900_r5);"),
        ee_mmi_zero=("return __r5900_psllw(", "__r5900_pextlb(0, r5900_r5)", ", 0x1e);"),
    )
    ee_tokens["ee_qfsrv"] += ("uint64_t r5900_sa",)
    for key in ACCUMULATORS:
        if key.startswith("ee_p"):
            name = key.removeprefix("ee_")
            ee_tokens[key] = ("uint128_t " + key, "__r5900_" + name + "__")
            if not name.startswith(("pmf", "pmt")):
                ee_tokens[key] += ("src1=r5900_r4, src2=r5900_r5",)
            if name.startswith(("pmadd", "pmsub", "pmthl", "pmfhl")):
                ee_tokens[key] += ("r5900_lo=", "r5900_lo1=", "r5900_hi=", "r5900_hi1=")
    ee_tokens.update(
        ee_implicit_hi=("uint64_t ee_implicit_hi", "return __r5900_pmultw__r5900_hi1("),
        ee_implicit_lo=("__r5900_pmultw__r5900_lo(src1=r5900_r4, src2=r5900_r4)",),
        ee_implicit_zero=("src1=0, src2=r5900_r5", "return __r5900_pmflo__r5900_r2("),
        ee_multiple=("__r5900_pmultw__r5900_r2__r5900_lo__r5900_lo1(", "r5900_lo=v2, r5900_lo1=v3",
                     "return v1 + v4;"),
    )
    ee_tokens["ee_pdivw"] += ("__r5900_pmfhi__r5900_r2(r5900_hi=v1, r5900_hi1=v2)",)
    ee_tokens["ee_pdivuw"] += ("__r5900_pmflo__r5900_r2(r5900_lo=v1, r5900_lo1=v2)",)
    checks["ee_no_stale_sa"] = all(
        "__r5900_qfsrv(" in bodies[key] and "r5900_sa" not in bodies[key]
        for key in ("ee_funnel", "ee_funnel_h")
    )
    ee_tokens.update(
        ee_vu_copy=("*(uint128_t*)(r5900_r4 - 0x10)", "*(uint128_t*)(r5900_r5 + 0x20) = v1"),
        ee_vu_load=("uint128_t ee_vu_load", "return *(uint128_t*)(r5900_r4 + 0x10);"),
        ee_vu_store=("uint128_t r5900_r5", "*(uint128_t*)(r5900_r4) = r5900_r5;"),
        ee_vu_from=("uint128_t r5900_vf2", "return r5900_vf2;"),
        ee_vu_zero=("return __r5900_vf00();",),
        ee_vu_alias=("return __r5900_vmr32_xw(r5900_r4, r5900_r4);",),
        ee_vu_abs=("return __r5900_vabs_xyzw(r5900_vf1);",),
        ee_vu_masked=("return __r5900_vmove_xyz(r5900_vf1, r5900_vf2);",),
        ee_vu_signed=("uint16_t r5900_r4", "return __r5900_vmfir_xyzw(r5900_r4);"),
        ee_vu_field=("__r5900_vmtir_z(r5900_vf1)",),
        ee_vu_imm=("return 0xfff0;",),
        ee_vu_int=("return (uint16_t)(r5900_r4 - r5900_r5);",),
        ee_vu_live=("uint16_t r5900_vi1", "return (uint16_t)(r5900_vi1 + r5900_vi2);"),
        ee_vu_bits=("r5900_vi2 | (r5900_vi1 & r5900_vi2)",),
        ee_vu_nop=("return 7;",),
    )
    ee_tokens.update(
        ee_vu_add=("vadd_xyzw__r5900_vf2(src1=r5900_vf1, src2=r5900_vf3",),
        ee_vu_sub=("vsub_xyzw__r5900_vf2(src1=r5900_vf3, src2=r5900_vf1",),
        ee_vu_mul_x=("vmulx_xyz__r5900_vf4(", "src1=r5900_vf4, src2=r5900_vf6, previous=r5900_vf4"),
        ee_vu_add_zero=("src1=__r5900_vf00(), src2=r5900_vf1",),
        ee_vu_square=("vmul_xyzw__", "src1=r5900_vf1, src2=r5900_vf1"),
        ee_vu_acc=("vmula_xyzw__r5900_vacc__r5900_vstatus", "vmadd_xyzw__r5900_vf2(acc=v1", "r5900_vstatus=v2"),
        ee_vu_outer=("vopmula_xyz__", "previous=r5900_vacc", "vopmsub_xyz__",
                     "acc=v1, src1=r5900_vf3, src2=r5900_vf1, previous=r5900_vf2"),
        ee_vu_mac=("return __r5900_vadd_xyzw__r5900_vmac(",),
        ee_vu_status=("vadd_xyzw__r5900_vstatus(", "v1 & 0xfff"),
        ee_vu_ftoi=("return __r5900_vftoi12_xyzw__",),
        ee_vu_itof=("return __r5900_vitof4_xyzw__",),
        ee_vu_min=("vmini_xyzw__r5900_vf2(src1=r5900_vf1, src2=r5900_vf3);",),
        ee_vu_max=("vmaxw_xy__r5900_vf2(", "src2=r5900_vf3, previous=r5900_vf2);"),
        ee_vu_mul_q=("vmulq_xyzw__r5900_vf2(src1=r5900_vf1, src2=r5900_r4",),
        ee_vu_max_i=("vmaxi_xyzw__r5900_vf2(src1=r5900_vf1, src2=r5900_r4);",),
        ee_vu_store_math=("*(uint128_t*)(r5900_r5 + 0x10) = __r5900_vmul_xyzw__", "src1=*(uint128_t*)(r5900_r4)"),
    )
    assert set(ee_tokens) | {"ee_nothing"} == (set(R5900) | set(mmi_fixtures()) |
                                              set(vu_fixtures()) | set(vu_math_fixtures()))
    for key, tokens in ee_tokens.items():
        checks[key] = (rows[key]["status"] == "partial" and "r5900_r31" not in bodies[key]
                       and "__opaque" not in bodies[key] and "unknown_" not in bodies[key]
                       and all(token in bodies[key] for token in tokens))
    for suffix, earlier, later in [
        ("l", " = *(uint32_t*)(r5900_r4)", "*(uint32_t*)(r5900_r5) = "),
        ("p", "*(uint32_t*)(r5900_r4) = ", "*(uint32_t*)(r5900_r4 + 4)"),
    ]:
        # A deferred load must stay on its side even if the final
        # expression using the loaded value is after the barrier.
        key = "ee_sync_" + suffix
        before, fence, after = bodies[key].partition("__r5900_sync_" + suffix + "();")
        checks[key + "_order"] = (bool(fence) and fence not in after and earlier in before
                                 and earlier not in after and later not in before and later in after)
    checks["ee_nothing"] = (rows["ee_nothing"]["status"] == "complete"
                            and bodies["ee_nothing"].strip() == "void ee_nothing() {\n}")
    ee_calls = {
        "ee_sum": ("return (int32_t)(r5900_r4 + r5900_r5);",),
        "ee_forward_args": ("return ee_sum(r5900_r4, r5900_r5)",),
        "ee_plus_seven": ("ee_sum((int32_t)(r5900_r4 + 7), r5900_r5)", "+ 4);"),
        "ee_add_both": ("ee_sum((int32_t)(r5900_r4 + 1), (int32_t)(r5900_r5 + 7))",),
        "ee_two_calls": ("v1 = ee_sum((int32_t)(r5900_r4 + 7), r5900_r5)", "return ee_sum(v1, 8)"),
        "ee_indirect": ("((uint64_t (*)())r5900_r25)((int32_t)(r5900_r4 + 7))", "+ 4);"),
        "ee_latched": ("return ((uint64_t (*)())r5900_r25)(/* unknown arguments */);",),
        "ee_pass_ra": (f"ee_sum({hex(int(rows['ee_pass_ra']['address'], 16) + 16)}, r5900_r5)",),
        "ee_slot_store": ("r5900_r4 + 4) = r5900_r5;", "return ee_sum(r5900_r4, r5900_r5)"),
        "ee_saved_low": ("ee_sum(r5900_r4, r5900_r5)", "r5900_r4 + 1"),
        "ee_saved_high": ("ee_sum(r5900_r4, r5900_r5)", "__insert64_into128_at0(unknown_r5900_r16_"),
        "ee_result_high": ("v1 = ee_sum(r5900_r4, r5900_r5)", "__insert64_into128_at0(unknown_r5900_r2_", ", v1);"),
    }
    for key, tokens in ee_calls.items():
        body = bodies[key]
        offsets = [body.find(t) for t in tokens]
        checks[key] = (rows[key]["status"] == "partial" and "opaque memory" not in body
                       and (key == "ee_sum" or "r5900_scalar" in body)
                       and (key.endswith("_high") or "unknown_r5900" not in body)
                       and min(offsets) >= 0 and offsets == sorted(offsets))
    checks["ee_broken_link"] = ("ee_sum(/* unknown arguments */)" in bodies["ee_broken_link"]
                                and "r5900_scalar" not in bodies["ee_broken_link"]
                                and rows["ee_broken_link"]["status"] == "partial")
    assert set(ee_calls) | {"ee_broken_link"} == set(ee_call_fixtures())
    ordinary, marker, catch = bodies["guarded"].partition("catch_handler_140001080(")
    checks["fh3-identified"] = (rows["guarded"]["status"] == "partial"
        and rows["guarded"]["confidence"] == "low"
        and "FH3 catch handler at 0x140001080" in ordinary
        and any(r.get("at") == "0x140001080" and "FH3" in r["reason"] for r in rows["guarded"]["reasons"]))
    checks["fh3-separate-body"] = bool(marker and "0xffffffff;" in catch
        and "0xffffffff;" not in ordinary and "0x14000101e" in catch
        and "sub_140001180(" in catch and "field_38" in catch and "field_2c" in catch
        and "indirect call at 0x140001095" in ordinary)
    report["semantics"] = semantics.run(bodies, candidate)
    if any(label.startswith("integer-") for label in bodies):
        optimizers, semantics_by_function = semantics.compiled(bodies)
        checks.update(optimizers)
        report["semantics"].update(semantics_by_function)
    for mode in ("ipa-ra", "no-ipa-ra"):
        key = mode + "-half"
        if key in bodies:
            checks[key] = "double half(" in bodies[key] and "zw_mulsd(" in bodies[key]
            main = bodies[mode + "-main"]
            checks[mode + "-argument"] = (
                0 <= main.find("half(") < main.find("__result_xmm0()") < main.find("printf")
                and "unknown_xmm0" not in main
            )
            checks[mode + "-arity"] = bool(
                re.search(r"\bhalf\(/\*double\*/ \(uint64_t\)v\d+\)", main)
                and re.search(r"\binc\((?:\(uint32_t\))?rdi\)", main)
            )
            checks[mode + "-pair"] = "zw_mulsd(" in bodies[mode + "-mkdd"]
            checks[mode + "-use"] = "__result_xmm1()" in bodies[mode + "-consume"]
    for mode in OPTIMIZERS:
        if mode + "-half" not in bodies:
            continue
        main = bodies[mode + "-main"]
        half = bodies[mode + "-half"]
        checks[mode + "-result"] = (
            "double half(double xmm0)" in half and "return zw_mulsd(" in half
            and 0 <= main.find("half(") < main.find("__result_xmm0()") < main.find("printf(")
        )
        call = next((line for line in main.splitlines() if "printf(" in line), "")
        checks[mode + "-format"] = (
            r'printf("%d %f\n"' in call and "/*?*/" not in call and "unknown_xmm0" not in main
            and call.count("/*double*/") == 1 and call.count(", ") == 2
        )
    for level in "0123s":
        name = "pair-O" + level
        if name in rows:
            checks[name] = disclosed_pair(rows[name])
    if "table" in bodies:
        table = bodies["table"]
        match = re.search(r"uint64_t (local_[0-9a-f]+)\[5\];", table)
        checks["bounded_stack_array"] = bool(match and "take(" + match[1] + ", 5)" in table
            and all(f"{match[1]}[{i}] =" in table for i in range(5)) and ".field_" not in table)
        small = bodies["short_table"]
        checks["short_table_kept"] = ".field_10" in small and "take(&local_" in small
        for size in TABLE_SIZES:
            key = f"table_{size}"
            body = bodies[key]
            array = re.search(r"uint64_t (local_[0-9a-f]+)\[(\d+)\];", body)
            checks[key] = bool(
                array and int(array[2]) == size and rows[key]["status"] == "complete"
                and set(map(int, re.findall(rf"{array[1]}\[(\d+)\] =", body))) == set(range(size))
                and f"take({array[1]}, " in body and f" + {array[1]}[{size - 1}];" in body
                and ".field_" not in body and "*(uint64_t*)" not in body
            )
    if refs:
        report["references"] = refs
        for name, hits in refs.items():
            start = int(rows[name]["address"], 16)
            if name.startswith("path-O"):
                body = bodies[name]
                checks[name] = (rows[name]["status"] == "complete"
                    and 'printf("set path:%s' in body and "snprintf(" in body
                    and all(info["matches"] == info["references"] == len(info["sites"]) == 1
                        and (name.endswith("-stripped") or info["owners"] == ["make_path"])
                        and needle in body and info["address"] in body for needle, info in hits.items()))
                continue
            for (needle, info), delta in zip(hits.items(), (8, 18, 26), strict=True):
                checks[name + "-" + needle] = (info["matches"] == info["references"] == 1
                    and info["sites"] == [hex(start + delta)]
                    and (name != "thumb" or info["owners"] == ["set_path"])
                    and needle in bodies[name] and info["address"] in bodies[name])
    for arch, receiver, selector in [("arm64", "x0", "x1"), ("x86_64", "rdi", "rsi")]:
        prefix = "messages-" + arch
        if prefix + "-title" not in bodies:
            continue
        literal = 'CFSTR("window title")'
        title = bodies[prefix + "-title"]
        setter = bodies[prefix + "-setTitle"]
        checks[prefix + "-literal"] = literal in title and "CFString pointer" in title
        checks[prefix + "-selector"] = (
            "setTitle(uint64_t " + receiver + ")" in setter
            and not re.search(r"\b" + selector + r"\b", setter)
            and "objc_msgSend_setTitle_count(" + receiver in setter and "setTitle:count:" in setter
            and 0 <= setter.find(literal) < setter.find(", 0x25)") and "argument count unknown" not in setter
        )
    if sweep_targets:
        report["cached_exports"] = {image.name: sweep(exe, work, image, targets)
                                    for image, targets in sweep_targets.items()}
        report["rejected_slots"] = {}
        for image in sweep_targets:
            if image.name.startswith("messages-"):
                rejected = []
                for reason, path in controls(image, work):
                    text = decompile(exe, work, path, "title")["pseudocode"]
                    assert "CFSTR(" not in text and "*(uint64_t*)" in text, (reason, text)
                    rejected.append(reason)
                report["rejected_slots"][image.name] = rejected
    if classes:
        checks.update(virtual_calls)
        report["hierarchies"] = {}
        check_cpp.check_names(exe, work, images, bodies, candidate, report, checks, decompile)
        for image in classes:
            check_cpp.hierarchy(exe, work, image, rows, report, checks, candidate, decompile)
            if candidate and image.name == "gauge-arm":
                report["rejected_relr"] = check_cpp.rejected_tables(exe, work, image)
        check_cpp.headers(bodies, checks)
        for label, typ in [("gauge", "Gauge"), ("scaled-gauge", "ScaledGauge")]:
            text = bodies[label]
            checks[label + "-this"] = typ + "::update(" + typ + "* rdi, int rsi)" in text
            checks[label + "-field"] = text.count("((uint32_t *)rdi)[2]") == 2 and " rdi[2]" not in text
        checks["static_member"] = "Gauge::scale(" in bodies["static"] and "Gauge*" not in bodies["static"]
        if candidate:
            # Evidence pages retain the original token spans. Typed versions
            # are separate and must agree with a full read across page breaks.
            for label, image, symbol in images:
                if label not in ("gauge", "scaled-gauge"):
                    continue
                cmd = [str(exe), "decompile", str(image), symbol, "--store", str(work / "store"),
                       "--evidence", "--detail", "full", "--offset", "1"]
                page = json.loads(subprocess.run(cmd, capture_output=True, timeout=90, check=True).stdout)
                assert "rdi[2]" in page["lines"][0]["text"]
                assert page["lines"][0]["class_text"] == bodies[label].splitlines()[1]
    if pe32:
        report["pe32"] = {}
        for image in pe32:
            stats = pe32_measure(exe, work, image)
            report["pe32"][image.name] = stats
            checks[image.name + "-slots"] = stats["targets"] == stats["covered"] == stats["with_text"] == 20
    if mixed:
        from check_mixed import measure
        result = report["mixed"] = measure(exe, work, mixed, candidate)
        checks["mixed-arm32"] = result["entries"] == ["0x200400" + n for n in ("00", "40", "50", "60", "70", "78")]
        checks["mixed-startup"] = result["startup_complete"]
    report["checks"] = checks
    report["outputs"] = rows
    save(work / "report.json", report)
    return report


def main():
    if not __debug__:
        sys.exit("Run without -O so the regression assertions are active")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zda", required=True, type=Path)
    parser.add_argument("--work-root", type=Path, default=ROOT / "target",
                        help="private directory for temporary stores and reports")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--mcp", type=Path)
    parser.add_argument("--pe-image", type=Path, help="optional trusted MSVC build of scale.c, read as data only")
    parser.add_argument("--pe32-dir", type=Path, help="repository tests/fixtures/classes directory")
    parser.add_argument("--mixed", type=Path, help="flat mixed.bin compiled from mixed.S")
    parser.add_argument("--gcc-dir", type=Path, help="directory with calls-*, pairs-*.so and tables")
    parser.add_argument("--optimizer-dir", type=Path, help="GCC and Clang call and integer fixtures")
    parser.add_argument("--thumb-dir", type=Path, help="directory with thumb and thumb-stripped")
    parser.add_argument("--macho-dir", type=Path, help="directory with messages-arm64, messages-x86_64")
    parser.add_argument("--class-dir", type=Path, help="directory with all gauge-* and names-* fixtures")
    opts = parser.parse_args()
    root = opts.work_root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=root, prefix="output-check-"))
    print("Run directory", work, flush=True)
    fixtures = work / "fixtures"
    fixtures.mkdir()
    binary = fixtures / "expressions.elf"
    binary.write_bytes(elf())
    images = [(name, binary, name) for name in FUNCTIONS]
    typed = fixtures / "guarded.bin"
    typed.write_bytes(guarded())
    images.append(("guarded", typed, "guarded"))
    for functions, machine in ((ARM32, 40), (ARM64, 183), (R5900, 8)):
        image = fixtures / f"machine-{machine}.elf"
        image.write_bytes(elf(functions, machine))
        images.extend((name, image, name) for name in functions)
    mmi = mmi_fixtures()
    packed = fixtures / "mmi-8.elf"
    packed.write_bytes(elf(mmi, 8))
    images.extend((name, packed, name) for name in mmi)
    vu = vu_fixtures()
    vector = fixtures / "vu-8.elf"
    vector.write_bytes(elf(vu, 8))
    images.extend((name, vector, name) for name in vu)
    vu_math = vu_math_fixtures()
    arithmetic = fixtures / "vu-math-8.elf"
    arithmetic.write_bytes(elf(vu_math, 8))
    images.extend((name, arithmetic, name) for name in vu_math)
    ee_calls = ee_call_fixtures()
    calls = fixtures / "ee-calls.elf"
    calls.write_bytes(elf(ee_calls, 8))
    images.extend((name, calls, name) for name in ee_calls)
    if opts.pe_image:
        pe = opts.pe_image.resolve(strict=True)
        for name in ("scale", "score", "discount", "read_changing"):
            images.append((name, pe, name))
    if opts.gcc_dir:
        tables = (opts.gcc_dir / "tables").resolve(strict=True)
        for name in ("table", "short_table"):
            images.append((name, tables, name))
        for size in TABLE_SIZES:
            images.append((f"table_{size}", tables, f"table_{size}"))
        for mode in ("ipa-ra", "no-ipa-ra"):
            image = (opts.gcc_dir / ("calls-" + mode)).resolve(strict=True)
            for name in ("half", "main", "mkdd", "consume"):
                images.append((mode + "-" + name, image, name))
        for level in "0123s":
            image = (opts.gcc_dir / ("pairs-" + level + ".so")).resolve(strict=True)
            images.append(("pair-O" + level, image, "mkdd"))
    if opts.optimizer_dir:
        for mode in OPTIMIZERS:
            image = (opts.optimizer_dir / mode).resolve(strict=True)
            images.extend((mode + "-" + name, image, name) for name in ("half", "main"))
        for mode in semantics.MODES:
            prefix = "integer-" + mode
            image = (opts.optimizer_dir / (prefix + ".so")).resolve(strict=True)
            images.extend((prefix + "-" + name, image, name) for name in semantics.INTEGER)
    if opts.thumb_dir:
        variants = ["path-O" + level + suffix for level in "0123sz" for suffix in ("", "-stripped")]
        for name in ["thumb", "thumb-stripped", *variants]:
            image = (opts.thumb_dir / name).resolve(strict=True)
            # Thumb's entry point includes the instruction-set bit.
            entry = int.from_bytes(image.read_bytes()[24:28], "little") & ~1
            images.append((name, image, hex(entry)))
    if opts.macho_dir:
        for arch in ("arm64", "x86_64"):
            image = (opts.macho_dir / ("messages-" + arch)).resolve(strict=True)
            for name in ("title", "setTitle"):
                images.append((image.name + "-" + name, image, name))
    classes = []
    if opts.class_dir:
        classes = check_cpp.inputs(opts.class_dir, images)
    pe32 = [(opts.pe32_dir / f"hier-msvc-i686-O2{suffix}.exe").resolve(strict=True)
            for suffix in ("-fixed", "")] if opts.pe32_dir else []
    mixed = opts.mixed.resolve(strict=True) if opts.mixed else None
    layouts = check_index.fixtures(fixtures)
    files = dict.fromkeys([image for _, image, _ in images] + classes + pe32 +
                          ([mixed] if mixed else []) + list(layouts.values()))
    summary = {"fixtures": {image.name: hashlib.sha256(image.read_bytes()).hexdigest() for image in files}}
    for label, exe in (("baseline", opts.baseline), ("candidate", opts.zda)):
        if not exe:
            continue
        mcp = opts.mcp.resolve(strict=True) if opts.mcp and label == "candidate" else None
        report = collect(exe.resolve(strict=True), work / label, images, label == "candidate",
                         mcp, classes, pe32, mixed)
        if mcp:
            report["views"] = check_views(exe.resolve(strict=True), mcp, work / label)
            print("CLI/MCP views", len(report["views"]))
        indexes = report["indexes"] = check_index.measure(exe.resolve(strict=True),
                                                         work / label / "store", layouts)
        report["checks"].update(check_index.checks(indexes))
        save(work / label / "report.json", report)
        summary[label] = report
        print(label, sum(report["checks"].values()), "/", len(report["checks"]), "output checks")
        for key, row in report["semantics"].items():
            print(" ", key, row["mismatches"], "mismatches /", row["tested"])
        if "mcp" in report:
            print("  MCP", report["mcp"])
    if opts.baseline:
        # Reuse the old store twice. The second pass must also work on
        # the bad suffix, where the mapping warning still applies.
        for _ in range(2):
            reopened = check_index.measure(opts.zda.resolve(strict=True),
                                           work / "baseline" / "store", layouts)
            assert reopened == summary["candidate"]["indexes"], reopened
        from check_profiles import check
        cpp = [path for label, path, _ in images if label.startswith("names-")]
        profiles = summary["profiles"] = check(opts.baseline.resolve(strict=True),
            opts.zda.resolve(strict=True), work / "profiles", fixtures, cpp)
        print("Profiles", len(profiles["full_pins"]), "pinned pairs,",
              sum(item["entries"] for item in profiles["sweeps"].values()), "sweep entries")
    save(work / "report.json", summary)
    save(work / "summary.json", compact(summary))
    new = summary["candidate"]
    failed = [key for key, ok in new["checks"].items() if not ok]
    failed += [key for key, stats in new["semantics"].items() if stats["mismatches"]]
    if failed:
        sys.exit("Failed: " + ", ".join(failed))


if __name__ == "__main__":
    main()
