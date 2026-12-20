#!/usr/bin/env python3
"""Erklaerbarer Multi-Feature Obfuskations- & VM-Triage-Scorer (re_lab).

Explizite feste Liste der 14 Welle-18-DLLs (kein blindes glob, race-frei).
Rein Python-3-Stdlib + read-only Imports von pe_disasm_cfg.py,
deobf_cfg_analyzer.py, pe_control_dep_and_slice.py, pe_metadata_triage.py
und pe_yara_style_rules.py. Kein VMProtect-Disassembly, keine Drittpakete.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Kann {path.name} nicht laden")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pe_cfg = _load_mod("pe_disasm_cfg", HERE / "pe_disasm_cfg.py")
deobf = _load_mod("deobf_cfg_analyzer", HERE / "deobf_cfg_analyzer.py")
cdg_mod = _load_mod("pe_control_dep_and_slice", HERE / "pe_control_dep_and_slice.py")
triage_mod = _load_mod("pe_metadata_triage", HERE / "pe_metadata_triage.py")
yara_mod = _load_mod("pe_yara_style_rules", HERE / "pe_yara_style_rules.py")

# Explizite feste DLL-Liste (Stand Welle 18 — race-frei gegen parallele W19-Builds)
FIXED_W18_DLLS: List[Path] = [
    ROOT / "vmp_c_demo.dll",
    ROOT / "vmp_c_demo_sdk.dll",
    HERE / "toy_stack_vm.dll",
    HERE / "toy_reg_vm.dll",
    HERE / "obf_bench.dll",
    HERE / "api_hash_demo.dll",
    HERE / "toy_packed_demo.dll",
    HERE / "toy_vm_with_api_demo.dll",
    HERE / "toy_nested_vm_demo.dll",
    HERE / "toy_dynload_demo.dll",
    HERE / "toy_tls_demo.dll",
    HERE / "toy_fwd_provider.dll",
    HERE / "toy_fwd_proxy.dll",
    HERE / "toy_eh_demo.dll",
]

# Explizite, dokumentierte Gewichte (Summe der Einzelkappen >= 100, Endscore auf 0..100 gekappt)
WEIGHTS = {
    "size_cc_cap": 15.0,
    "loops_indirect_cap": 20.0,
    "cdg_hub_cap": 15.0,
    "dispatcher_weight": 28.0,
    "opaque_per_hit": 2.5,
    "opaque_cap": 18.0,
    "mba_cap": 16.0,
    "api_hash_bonus": 12.0,
    "packed_dll_bonus": 15.0,
    "yara_dll_bonus_cap": 10.0,
}

BITWISE_ARITH_OPS = {
    "xor", "xorl", "xorq", "and", "andl", "andq", "or", "orl", "orq",
    "not", "notl", "notq", "neg", "negl", "negq",
    "add", "addl", "addq", "sub", "subl", "subq",
    "imul", "imull", "imulq", "mul", "mull", "mulq",
    "shl", "shll", "shlq", "shr", "shrl", "shrq",
    "rol", "roll", "rolq", "ror", "rorl", "rorq",
}

STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".eh_fram", ".pdata", ".xdata", ".bss",
    ".edata", ".idata", ".tls", ".reloc", ".CRT", ".rsrc",
}

CRT_SKIP = {
    "_CRT_INIT", "DllMainCRTStartup", "atexit", "__gcc_register_frame",
    "__gcc_deregister_frame", "__do_global_dtors", "__do_global_ctors",
    "__main", "__dyn_tls_dtor", "__dyn_tls_init", "_fpreset", "fpreset",
    "_amsg_exit", "DllMain",
}


def _parse_exports(dll_path: Path) -> List[str]:
    data = dll_path.read_bytes()
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = pe_off + 24
    exp_rva, exp_sz = struct.unpack_from("<II", data, opt_off + 112)
    if not exp_rva or not exp_sz:
        return []
    pe = pe_cfg.PeImageInfo(str(dll_path))
    off = pe.rva_to_off(exp_rva)
    if off is None:
        return []
    num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", data, off + 20)
    f_off = pe.rva_to_off(funcs_rva)
    n_off = pe.rva_to_off(names_rva)
    o_off = pe.rva_to_off(ords_rva)
    if None in (f_off, n_off, o_off):
        return []
    out: List[str] = []
    for i in range(num_names):
        nr = struct.unpack_from("<I", data, n_off + i * 4)[0]
        oi = struct.unpack_from("<H", data, o_off + i * 2)[0]
        if oi < num_funcs:
            fn_rva = struct.unpack_from("<I", data, f_off + oi * 4)[0]
            if exp_rva <= fn_rva < exp_rva + exp_sz:
                continue  # Export-Forwarder hat keinen lokalen Code
        out.append(pe._read_cstr_rva(nr))
    return out


def _list_project_functions(dll_path: Path) -> Tuple[List[str], Set[str]]:
    """Liefert (sortierte Projekt-Funktionen, Export-Menge)."""
    exports = set(_parse_exports(dll_path))
    res = subprocess.run([pe_cfg.NM, "-n", str(dll_path)], capture_output=True, text=True)
    if res.returncode != 0:
        return sorted(exports), exports
    tail_va = None
    rows: List[Tuple[int, str, str]] = []
    for ln in res.stdout.splitlines():
        p = ln.split()
        if len(p) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", p[0]) and p[1] in {"T", "t"} and not p[2].startswith("."):
            va = int(p[0], 16)
            nm = p[2]
            rows.append((va, p[1], nm))
            if nm in {"__do_global_dtors", "__do_global_ctors", "_fpreset"}:
                if tail_va is None or va < tail_va:
                    tail_va = va
    out: List[str] = []
    seen: Set[str] = set()
    for va, _st, nm in rows:
        if nm in seen:
            continue
        if nm in exports:
            seen.add(nm)
            out.append(nm)
        elif (
            nm not in CRT_SKIP
            and not nm.startswith(("__", "_pei386", "_FindPE", "_GetPE", "_IsNonwritable", "mark_section", "restore_modified"))
            and (tail_va is None or va < tail_va)
        ):
            # Import-/Delay-Load-Thunks (einzelner jmp *disp(%rip)) ueberspringen
            try:
                _rn, _ins = pe_cfg.disassemble_function(str(dll_path), nm)
                _nn = [i for i in _ins if i["mnemonic"] not in pe_cfg.NOP_OPS]
                if len(_nn) == 1 and _nn[0]["mnemonic"] in pe_cfg.UNCOND_JMP and _nn[0]["operands"].startswith("*"):
                    continue
            except Exception:
                pass
            seen.add(nm)
            out.append(nm)
    return out, exports


def _detect_api_hash_insns(insns: List[dict]) -> List[str]:
    hits: List[str] = []
    text = "\n".join(f"{i['mnemonic']} {i['operands']}" for i in insns)
    if "0x811c9dc5" in text or "0xffffffff811c9dc5" in text:
        hits.append("fnv1a_basis")
    if "0x1000193" in text:
        hits.append("fnv1a_prime")
    if re.search(r"\bror[l]?\s+\$0xd\b", text):
        hits.append("ror13_step")
    return hits


def _analyze_dll_context(dll_path: Path) -> dict:
    tr = triage_mod.triage_dll(dll_path)
    yr = yara_mod.scan_file(dll_path)
    non_dwarf_secs = [s for s in tr["sections"] if not s["name"].startswith("/")]
    custom_secs = [s for s in non_dwarf_secs if s["name"] not in STANDARD_SECTIONS]
    max_ent = max((s["entropy"] for s in non_dwarf_secs if s["raw_size"] > 0), default=0.0)
    custom_ent = {s["name"]: s["entropy"] for s in custom_secs}
    packed_flag = any(s["name"].startswith((".vmp", ".payld")) for s in custom_secs) or max_ent >= 7.0
    text_ent = next((s["entropy"] for s in non_dwarf_secs if s["name"] == ".text"), 0.0)
    return {
        "triage": tr,
        "yara_hits": yr["matched_rules"],
        "custom_sections": custom_ent,
        "max_section_entropy": round(max_ent, 4),
        "text_entropy": round(text_ent, 4),
        "packed_flag": packed_flag,
        "delay_import_count": tr["delay_import_count"],
        "export_forwarder_count": tr["export_forwarder_count"],
        "tls_callback_count": tr["tls_callback_count"],
    }


def score_function(dll_path: Path, func_name: str, is_exported: bool, ctx: dict) -> dict:
    base_cfg = pe_cfg.analyze_function(str(dll_path), func_name)
    _res_nm, insns = pe_cfg.disassemble_function(str(dll_path), func_name)
    non_nop = [i for i in insns if i["mnemonic"] not in pe_cfg.NOP_OPS]
    ins_cnt = len(non_nop)
    mba_ops = sum(1 for i in non_nop if i["mnemonic"] in BITWISE_ARITH_OPS)
    mba_ratio = round(mba_ops / ins_cnt, 4) if ins_cnt else 0.0
    api_hash_hits = _detect_api_hash_insns(non_nop)
    api_hash_flag = len(api_hash_hits) >= 2 or ("ror13_step" in api_hash_hits and ins_cnt <= 80)

    dca = deobf.analyze_deobf(str(dll_path), func_name)
    disp_list = dca.get("dispatchers", [])
    deobf_kind = disp_list[0]["kind"] if disp_list else None
    opq_cnt = dca.get("opaque_predicate_count", 0)
    rec_m = dca.get("recovered_metrics", base_cfg["metrics"])

    cdg_rep = cdg_mod.analyze_cdg_and_slice(str(dll_path), func_name)
    blocks = cdg_rep["reachable_blocks"]
    hoisted_added = cdg_rep["hoisted_jt_edges_added"]
    cdg_fo = cdg_rep["max_cdg_fan_out"]
    cdg_depth = cdg_rep["max_cdg_depth"]
    # Effektiv-Metriken: hoistere JT-Kanten (wie reg_vm_exec / nested dispatchers) beruecksichtigen
    bm = base_cfg["metrics"]
    loops = max(rec_m.get("loops", bm["loops"]), len(cdg_rep["cdg_self_edges"]))
    ind_jmps = max(rec_m.get("indirect_jmps", 0), bm["indirect_jmps"])
    jts = max(bm["jump_tables"], len(dca.get("jump_tables", [])), 1 if hoisted_added > 0 else 0)
    cc = max(rec_m.get("cc", rec_m.get("cyclomatic_complexity", bm["cyclomatic_complexity"])), bm["cyclomatic_complexity"])
    if hoisted_added > 0 and cdg_rep["reachable_blocks"] > rec_m.get("blocks", bm["blocks"]):
        # Neuberechnung CC fuer zusaetzlich erschlossene Bloecke (z. B. reg_vm_exec 57/57)
        cc = max(cc, cdg_fo + 2)

    # CFF/VM Dispatcher-Score (0.0 .. 1.0)
    if deobf_kind in {"cff_dispatcher", "vm_interpreter_dispatcher"}:
        disp_score = 1.0
    elif ind_jmps >= 1 and loops >= 1 and (jts >= 1 or cdg_fo >= 8):
        disp_score = 0.90
    elif ind_jmps >= 1 and cdg_fo >= 5:
        disp_score = 0.55
    else:
        disp_score = 0.0

    # Transparente Punktebeitraege
    pts_size_cc = min(WEIGHTS["size_cc_cap"], max(0.0, (ins_cnt - 30) * 0.05) + max(0.0, (cc - 2) * 0.45))
    pts_loops_ind = min(WEIGHTS["loops_indirect_cap"], loops * 3.0 + ind_jmps * 9.0 + jts * 4.0)
    pts_cdg = min(WEIGHTS["cdg_hub_cap"], max(0.0, (cdg_fo - 3) * 1.1))
    pts_disp = WEIGHTS["dispatcher_weight"] * disp_score
    pts_opq = min(WEIGHTS["opaque_cap"], opq_cnt * WEIGHTS["opaque_per_hit"])
    pts_mba = min(WEIGHTS["mba_cap"], max(0.0, (mba_ratio - 0.30) * 35.0) if ins_cnt >= 40 and loops == 0 else 0.0)
    pts_api = WEIGHTS["api_hash_bonus"] if api_hash_flag else 0.0
    pts_pack = 6.0 if (ctx["packed_flag"] and loops >= 1 and api_hash_flag) else 0.0

    raw_score = pts_size_cc + pts_loops_ind + pts_cdg + pts_disp + pts_opq + pts_mba + pts_api + pts_pack
    score = round(min(100.0, raw_score), 2)

    reasons: List[str] = []
    if deobf_kind:
        reasons.append(f"deobf_cfg_analyzer:{deobf_kind}")
    elif disp_score >= 0.90:
        reasons.append(f"structural_dispatcher(ind={ind_jmps},loops={loops},cdg_fo={cdg_fo})")
    if opq_cnt > 0:
        reasons.append(f"opaque_predicates={opq_cnt}")
    if hoisted_added > 0:
        reasons.append(f"hoisted_jt_edges={hoisted_added}")
    if ind_jmps > 0:
        reasons.append(f"indirect_jmps={ind_jmps},jump_tables={jts}")
    if cdg_fo >= 8:
        reasons.append(f"cdg_hub_fanout={cdg_fo}")
    if ins_cnt >= 60 and loops == 0 and mba_ratio >= 0.30:
        reasons.append(f"high_mba_ratio={mba_ratio:.2f}(insns={ins_cnt})")
    if api_hash_hits:
        reasons.append(f"api_hash_consts={','.join(api_hash_hits)}")
    if ctx["custom_sections"]:
        reasons.append(f"custom_sections={ctx['custom_sections']}")

    # Klassifikation (transparent & regelbasiert)
    if deobf_kind == "vm_interpreter_dispatcher" or (
        disp_score >= 0.90 and opq_cnt == 0 and (jts >= 1 or ind_jmps >= 1) and loops >= 1
    ):
        label = "VM_DISPATCHER"
    elif deobf_kind == "cff_dispatcher" or (opq_cnt >= 2 and loops >= 1 and ind_jmps >= 1):
        label = "CFF_OBFUSCATED"
    elif ctx["packed_flag"] and loops >= 1 and "fnv1a_prime" in api_hash_hits and ins_cnt <= 80:
        label = "PACKED_STUB"
    elif api_hash_flag and loops >= 1 and ind_jmps == 0 and ins_cnt <= 80:
        label = "API_HASH_UTIL"
    elif ins_cnt >= 60 and loops == 0 and ind_jmps == 0 and mba_ratio >= 0.30:
        label = "MBA_HEAVY"
    elif score >= 10.0:
        label = "LIGHT_MATH"
    else:
        label = "CLEAN"

    rel = str(dll_path.resolve().relative_to(ROOT.resolve())) if dll_path.resolve().is_relative_to(ROOT.resolve()) else str(dll_path)
    return {
        "dll": rel,
        "function": func_name,
        "exported": is_exported,
        "score": score,
        "classification": label,
        "features": {
            "insns": ins_cnt,
            "blocks": blocks,
            "cc": cc,
            "loops": loops,
            "cdg_max_fanout": cdg_fo,
            "cdg_max_depth": cdg_depth,
            "cff_dispatcher_score": disp_score,
            "opaque_predicates": opq_cnt,
            "indirect_jmps": ind_jmps,
            "jump_tables": jts,
            "mba_ratio": mba_ratio,
            "section_entropy": ctx["text_entropy"],
            "max_section_entropy": ctx["max_section_entropy"],
            "packed_flag": ctx["packed_flag"],
            "api_hash_flag": api_hash_flag,
            "yara_rule_hits": ctx["yara_hits"],
        },
        "components": {
            "size_cc": round(pts_size_cc, 2),
            "loops_indirect": round(pts_loops_ind, 2),
            "cdg_hub": round(pts_cdg, 2),
            "dispatcher": round(pts_disp, 2),
            "opaque": round(pts_opq, 2),
            "mba": round(pts_mba, 2),
            "api_hash": round(pts_api, 2),
            "packed": round(pts_pack, 2),
        },
        "reasons": reasons,
    }


def score_dll(dll_path: Path) -> dict:
    ctx = _analyze_dll_context(dll_path)
    funcs, exports = _list_project_functions(dll_path)
    func_results = [score_function(dll_path, fn, fn in exports, ctx) for fn in funcs]
    max_f = max(func_results, key=lambda r: r["score"], default=None)
    top_score = max_f["score"] if max_f else 0.0
    dll_bonus = (WEIGHTS["packed_dll_bonus"] if ctx["packed_flag"] else 0.0) + min(
        WEIGHTS["yara_dll_bonus_cap"], len(ctx["yara_hits"]) * 5.0
    )
    dll_score = round(min(100.0, top_score + dll_bonus), 2)
    rel = str(dll_path.resolve().relative_to(ROOT.resolve())) if dll_path.resolve().is_relative_to(ROOT.resolve()) else str(dll_path)
    labels_present = sorted({r["classification"] for r in func_results})
    return {
        "dll": rel,
        "dll_score": dll_score,
        "max_func_score": top_score,
        "top_function": max_f["function"] if max_f else None,
        "top_classification": max_f["classification"] if max_f else "CLEAN",
        "function_count": len(func_results),
        "classifications": labels_present,
        "text_entropy": ctx["text_entropy"],
        "max_section_entropy": ctx["max_section_entropy"],
        "custom_sections": ctx["custom_sections"],
        "packed_flag": ctx["packed_flag"],
        "yara_rule_hits": ctx["yara_hits"],
        "delay_import_count": ctx["delay_import_count"],
        "export_forwarder_count": ctx["export_forwarder_count"],
        "tls_callback_count": ctx["tls_callback_count"],
        "functions": func_results,
    }


def render_summary(dll_reports: Sequence[dict], min_score: float = 0.0) -> str:
    lines = [f"=== Multi-Feature Obfuskations- & VM-Triage-Scorer ({len(dll_reports)} feste W18-DLLs) ==="]
    hdr = f"{'DLL':34s} {'DLL_S':>5s} {'MaxF':>5s} {'Top-Funktion':28s} {'Klasse':14s} {'MaxEnt':>6s}  Custom/YARA"
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for d in dll_reports:
        if d["dll_score"] < min_score:
            continue
        extras = []
        if d["custom_sections"]:
            extras.append(f"secs={d['custom_sections']}")
        if d["yara_rule_hits"]:
            extras.append(f"yara={d['yara_rule_hits']}")
        lines.append(
            f"{d['dll']:34s} {d['dll_score']:5.1f} {d['max_func_score']:5.1f} "
            f"{(d['top_function'] or '-'):28s} {d['top_classification']:14s} "
            f"{d['max_section_entropy']:6.3f}  {' '.join(extras) or '-'}"
        )
    lines.append("")
    lines.append("=== Alle Funktionen mit Score >= max(15.0, min_score) ===")
    thr = max(15.0, min_score)
    all_f = [f for d in dll_reports for f in d["functions"] if f["score"] >= thr]
    all_f.sort(key=lambda r: (-r["score"], r["dll"], r["function"]))
    for f in all_f:
        exp = "*" if f["exported"] else " "
        lines.append(
            f"  {f['score']:5.1f} [{f['classification']:14s}] {f['dll']}:{f['function']}{exp} "
            f"(ins={f['features']['insns']},cc={f['features']['cc']},lp={f['features']['loops']},"
            f"ind={f['features']['indirect_jmps']},fo={f['features']['cdg_max_fanout']},opq={f['features']['opaque_predicates']})"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Multi-Feature Obfuskations- & VM-Triage-Scorer")
    ap.add_argument("--dll", help="Einzelne DLL bewerten")
    ap.add_argument("--summary", action="store_true", help="Kompakte Uebersichtstabelle")
    ap.add_argument("--min-score", type=float, default=0.0, help="Mindestscore fuer Ausgabe")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    paths = [Path(args.dll)] if args.dll else FIXED_W18_DLLS
    dll_reports = [score_dll(p) for p in paths]

    if args.json:
        out = {
            "weights": WEIGHTS,
            "dll_count": len(dll_reports),
            "dll_list": [d["dll"] for d in dll_reports],
            "dlls": dll_reports,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(render_summary(dll_reports, min_score=args.min_score))
    return 0


if __name__ == "__main__":
    sys.exit(main())
