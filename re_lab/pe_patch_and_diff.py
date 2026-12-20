#!/usr/bin/env python3
"""BinDiff-aehnlicher Windows-PE64-Funktionsvergleich (re_lab).

Nutzt ausschliesslich Python-3-Stdlib und importiert re_lab/pe_disasm_cfg.py.
Vergleicht nur EIGENE ungeschuetzte Windows-DLLs (kein VMProtect-Disassembly).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

IMM_RE = re.compile(r"\$(-?(?:0x[0-9a-fA-F]+|[0-9]+))")

DEFAULT_FUNCS = [
    "fn01_fetch_and_store_hwid",
    "fn02_hash_hwid_param",
    "fn03_fetch_disk_into_struct",
    "fn04_mix_disk_params",
    "fn05_derive_hwid_key_inplace",
    "fn06_fetch_system_score",
    "fn07_fold_hwid_and_disk",
    "fn08_fetch_and_scramble_hostinfo",
    "fn09_fetch_cpu_ram_fingerprint",
    "fn10_update_session_state",
]


def _load_pe_cfg():
    spec = importlib.util.spec_from_file_location("pe_disasm_cfg", str(HERE / "pe_disasm_cfg.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("Kann pe_disasm_cfg.py nicht laden")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pe_cfg = _load_pe_cfg()


def _extract_constants(insns: List[dict]) -> Set[int]:
    """Extrahiert nicht-triviale Hex-/Dezimal-Immediates (Wert >= 0x10)."""
    consts: Set[int] = set()
    for ins in insns:
        if ins["mnemonic"] in pe_cfg.NOP_OPS:
            continue
        for m in IMM_RE.finditer(ins["operands"]):
            try:
                val = int(m.group(1), 0)
            except ValueError:
                continue
            aval = abs(val)
            if aval >= 0x10:
                consts.add(val & 0xFFFFFFFFFFFFFFFF)
    return consts


def _ngrams(seq: List[str], n: int) -> Set[Tuple[str, ...]]:
    if len(seq) < n:
        return set()
    return {tuple(seq[i : i + n]) for i in range(len(seq) - n + 1)}


def _cosine(a: Counter[str], b: Counter[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    keys = set(a) | set(b)
    dot = sum(a[k] * b[k] for k in keys)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _jaccard(a: Set, b: Set) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def extract_features(dll_path: str, func_name: str) -> dict:
    """Extrahiert Mnemonic-N-Grams, Konstanten und CFG-Vektor einer Funktion."""
    res = pe_cfg.analyze_function(dll_path, func_name)
    _resolved, insns = pe_cfg.disassemble_function(dll_path, func_name)
    real_mnems = [ins["mnemonic"] for ins in insns if ins["mnemonic"] not in pe_cfg.NOP_OPS]
    consts = _extract_constants(insns)
    m = res["metrics"]
    return {
        "dll": str(Path(dll_path).name),
        "dll_path": str(dll_path),
        "function": res["function"],
        "start_addr": res["start_addr"],
        "end_addr": res["end_addr"],
        "mnems": real_mnems,
        "unigrams": Counter(real_mnems),
        "bigrams": _ngrams(real_mnems, 2),
        "trigrams": _ngrams(real_mnems, 3),
        "constants": consts,
        "metrics": m,
        "cfg_vec": {
            "blocks": m["blocks"],
            "edges": m["unique_edges"],
            "cc": m["cyclomatic_complexity"],
            "loops": m["loops"],
            "indirect_jmps": m["indirect_jmps"],
            "calls": m["calls"],
            "jump_tables": m["jump_tables"],
        },
        "vmp_marker_calls": m["vmp_marker_calls"],
    }


def _cfg_similarity(a: Dict[str, int], b: Dict[str, int]) -> Tuple[float, Dict[str, float]]:
    weights = {
        "blocks": 0.20,
        "edges": 0.20,
        "cc": 0.25,
        "loops": 0.15,
        "indirect_jmps": 0.08,
        "calls": 0.07,
        "jump_tables": 0.05,
    }
    per_feat: Dict[str, float] = {}
    total = 0.0
    for k, w in weights.items():
        va, vb = a[k], b[k]
        if va == 0 and vb == 0:
            s = 1.0
        else:
            s = 1.0 - (abs(va - vb) / max(va, vb, 1))
        per_feat[k] = round(s, 4)
        total += w * s
    return total, per_feat


def _classify(
    score: float,
    ngram_score: float,
    const_jac: float,
    cfg_sim: float,
    fa: dict,
    fb: dict,
) -> str:
    ma, mb = fa["cfg_vec"], fb["cfg_vec"]
    ia, ib = fa["metrics"]["insns_no_nop"], fb["metrics"]["insns_no_nop"]
    va_m, vb_m = fa["vmp_marker_calls"], fb["vmp_marker_calls"]
    exact_mnems = fa["mnems"] == fb["mnems"]
    exact_consts = fa["constants"] == fb["constants"]
    exact_cfg = ma == mb

    if exact_mnems and exact_consts and exact_cfg and score >= 0.999:
        return "identical"

    if va_m != vb_m and (cfg_sim >= 0.65 or score >= 0.60):
        return "patched_marker"

    # CFF-Erkennung: eine Seite bekommt Dispatcher-Loop + indirect_jmp (oder massives Block-Wachstum mit Loop)
    ind_diff = abs(ma["indirect_jmps"] - mb["indirect_jmps"])
    loop_diff = abs(ma["loops"] - mb["loops"])
    blk_ratio = max(ma["blocks"], mb["blocks"]) / max(1, min(ma["blocks"], mb["blocks"]))
    ins_ratio = max(ia, ib) / max(1, min(ia, ib))
    if ind_diff >= 1 and loop_diff >= 1 and blk_ratio >= 3.0 and (const_jac >= 0.25 or cfg_sim >= 0.05):
        return "cff_flattened"

    # MBA-Erkennung: starkes Instruktionswachstum ohne neue Loops/indirect_jmps
    if (
        ind_diff == 0
        and loop_diff == 0
        and ins_ratio >= 2.0
        and ngram_score < 0.90
        and (const_jac >= 0.20 or cfg_sim >= 0.45)
    ):
        return "mba_rewritten"

    if score >= 0.65:
        return "similar"
    return "unrelated"


def compare_features(fa: dict, fb: dict) -> dict:
    uni = _cosine(fa["unigrams"], fb["unigrams"])
    bi = _jaccard(fa["bigrams"], fb["bigrams"])
    tri = _jaccard(fa["trigrams"], fb["trigrams"])
    ngram_score = 0.40 * uni + 0.35 * bi + 0.25 * tri

    if not fa["constants"] and not fb["constants"]:
        # Keine nicht-trivialen Konstanten auf beiden Seiten -> nur bei sehr hoher Code-Aehnlichkeit 1.0
        const_jac = 1.0 if (fa["mnems"] == fb["mnems"]) else round(ngram_score, 4)
    else:
        const_jac = _jaccard(fa["constants"], fb["constants"])

    cfg_sim, cfg_detail = _cfg_similarity(fa["cfg_vec"], fb["cfg_vec"])
    combined = 0.45 * ngram_score + 0.25 * const_jac + 0.30 * cfg_sim

    # Exakte Identitaet der normalisierten Struktur auf 1.0000 normieren
    if fa["mnems"] == fb["mnems"] and fa["constants"] == fb["constants"] and fa["cfg_vec"] == fb["cfg_vec"]:
        combined = 1.0
        uni = bi = tri = ngram_score = const_jac = cfg_sim = 1.0

    label = _classify(combined, ngram_score, const_jac, cfg_sim, fa, fb)
    shared_consts = sorted(f"0x{c:x}" for c in (fa["constants"] & fb["constants"]))
    return {
        "a": {"dll": fa["dll"], "function": fa["function"], "insns_no_nop": fa["metrics"]["insns_no_nop"], "cfg": fa["cfg_vec"], "vmp_markers": fa["vmp_marker_calls"]},
        "b": {"dll": fb["dll"], "function": fb["function"], "insns_no_nop": fb["metrics"]["insns_no_nop"], "cfg": fb["cfg_vec"], "vmp_markers": fb["vmp_marker_calls"]},
        "unigram_cosine": round(uni, 4),
        "bigram_jaccard": round(bi, 4),
        "trigram_jaccard": round(tri, 4),
        "ngram_score": round(ngram_score, 4),
        "const_jaccard": round(const_jac, 4),
        "cfg_similarity": round(cfg_sim, 4),
        "cfg_detail": cfg_detail,
        "score": round(combined, 4),
        "classification": label,
        "shared_constants": shared_consts,
        "only_a_constants": len(fa["constants"] - fb["constants"]),
        "only_b_constants": len(fb["constants"] - fa["constants"]),
    }


def diff_functions(dll_a: str, func_a: str, dll_b: str, func_b: str) -> dict:
    return compare_features(extract_features(dll_a, func_a), extract_features(dll_b, func_b))


def run_default_matrix() -> dict:
    base_dll = str(ROOT / "vmp_c_demo.dll")
    sdk_dll = str(ROOT / "vmp_c_demo_sdk.dll")
    sdk_all_dll = str(ROOT / "vmp_c_demo_sdk_all.dll")
    obf_dll = str(HERE / "obf_bench.dll")
    vm_dll = str(HERE / "toy_stack_vm.dll")

    # Feature-Cache vermeidet redundante objdump-Aufrufe
    cache: Dict[Tuple[str, str], dict] = {}

    def feat(dll: str, fn: str) -> dict:
        key = (dll, fn)
        if key not in cache:
            cache[key] = extract_features(dll, fn)
        return cache[key]

    base_vs_sdk = [compare_features(feat(base_dll, fn), feat(sdk_dll, fn)) for fn in DEFAULT_FUNCS]
    base_vs_all = [compare_features(feat(base_dll, fn), feat(sdk_all_dll, fn)) for fn in DEFAULT_FUNCS]
    sdk_vs_all = [compare_features(feat(sdk_dll, fn), feat(sdk_all_dll, fn)) for fn in DEFAULT_FUNCS]

    obf_pairs = [
        (obf_dll, "clean_bitwise", obf_dll, "clean_bitwise"),
        (obf_dll, "clean_bitwise", obf_dll, "mba_bitwise"),
        (obf_dll, "clean_bitwise", obf_dll, "cff_bitwise"),
        (obf_dll, "mba_bitwise", obf_dll, "cff_bitwise"),
        (obf_dll, "clean_mix", obf_dll, "clean_mix"),
        (obf_dll, "clean_mix", obf_dll, "mba_mix"),
        (obf_dll, "clean_mix", obf_dll, "cff_mix"),
        (obf_dll, "mba_mix", obf_dll, "cff_mix"),
        (obf_dll, "clean_mix", sdk_dll, "fn04_mix_disk_params"),
        (obf_dll, "clean_mix", base_dll, "fn04_mix_disk_params"),
        (sdk_dll, "fn04_mix_disk_params", vm_dll, "vm_exec"),
        (obf_dll, "clean_bitwise", sdk_dll, "fn07_fold_hwid_and_disk"),
    ]
    obf_results = [compare_features(feat(da, fa), feat(db, fb)) for da, fa, db, fb in obf_pairs]

    return {
        "base_vs_sdk": base_vs_sdk,
        "base_vs_sdk_all": base_vs_all,
        "sdk_vs_sdk_all": sdk_vs_all,
        "obf_and_cross": obf_results,
    }


def _fmt_row(r: dict, label_override: Optional[str] = None) -> str:
    pair = label_override or f"{r['a']['dll']}:{r['a']['function']} vs {r['b']['dll']}:{r['b']['function']}"
    return (
        f"{pair:<58s} {r['unigram_cosine']:6.3f} {r['bigram_jaccard']:6.3f} {r['trigram_jaccard']:6.3f} "
        f"{r['const_jaccard']:6.3f} {r['cfg_similarity']:6.3f} {r['score']:6.3f}  {r['classification']}"
    )


def render_matrix_text(mat: dict) -> str:
    hdr = f"{'Vergleichspaar':<58s} {'Uni':>6s} {'Bi':>6s} {'Tri':>6s} {'Const':>6s} {'CFG':>6s} {'Score':>6s}  Klasse"
    sep = "-" * len(hdr)
    lines = ["=== vmp_c_demo.dll vs vmp_c_demo_sdk.dll (fn01..fn10) ===", hdr, sep]
    for r in mat["base_vs_sdk"]:
        lines.append(_fmt_row(r, r["a"]["function"]))
    lines += ["", "=== vmp_c_demo.dll vs vmp_c_demo_sdk_all.dll (fn01..fn10) ===", hdr, sep]
    for r in mat["base_vs_sdk_all"]:
        lines.append(_fmt_row(r, r["a"]["function"]))
    lines += ["", "=== vmp_c_demo_sdk.dll vs vmp_c_demo_sdk_all.dll (fn01..fn10) ===", hdr, sep]
    for r in mat["sdk_vs_sdk_all"]:
        lines.append(_fmt_row(r, r["a"]["function"]))
    lines += ["", "=== obf_bench.dll & Kreuzvergleiche ===", hdr, sep]
    for r in mat["obf_and_cross"]:
        lbl = f"{r['a']['function']} vs {r['b']['function']}" if r["a"]["dll"] == r["b"]["dll"] else None
        lines.append(_fmt_row(r, lbl))
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="BinDiff-aehnlicher Windows-PE64-Funktionsvergleich")
    ap.add_argument("--dll-a", help="Erste DLL")
    ap.add_argument("--func-a", help="Erste Funktion")
    ap.add_argument("--dll-b", help="Zweite DLL")
    ap.add_argument("--func-b", help="Zweite Funktion")
    ap.add_argument("--matrix", action="store_true", help="Standard-Vergleichsmatrix ausfuehren")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    if args.matrix:
        mat = run_default_matrix()
        if args.json:
            print(json.dumps(mat, indent=2, ensure_ascii=False))
        else:
            print(render_matrix_text(mat))
        return 0

    if not all((args.dll_a, args.func_a, args.dll_b, args.func_b)):
        ap.error("Entweder --matrix oder alle vier Argumente --dll-a/--func-a/--dll-b/--func-b angeben.")

    res = diff_functions(args.dll_a, args.func_a, args.dll_b, args.func_b)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        hdr = f"{'Vergleichspaar':<58s} {'Uni':>6s} {'Bi':>6s} {'Tri':>6s} {'Const':>6s} {'CFG':>6s} {'Score':>6s}  Klasse"
        print(hdr)
        print("-" * len(hdr))
        print(_fmt_row(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
