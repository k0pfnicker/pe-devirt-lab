#!/usr/bin/env python3
"""objdump-freier Weisfeiler-Lehman (WL) CFG-BinDiff auf Basis von Capstone 5.

Baut ueber `re_lab/capstone_cfg_builder.py` (read-only) und `Capstone 5`
(`detail=True`) abstrahierte Basisblock-CFGs direkt aus PE32+-Bytes ohne
`objdump` oder `glob()`/`rglob()`. Jeder Block erhaelt eine register- und
adressunabhaengige Instruktionsklassen-Signatur (`ALU`, `BIT`, `SHIFT`, `MUL`,
`MEM`, `MOV`, `CMOV`, `CMP`, `CBR`, `UBR`, `IBR`, `CALL`, `RET`, `STACK`);
darueber laufen `k` Runden gerichtetes Weisfeiler-Lehman-Color-Refinement
(deterministisch via `blake2b`).

Vergleicht die WL-CFG-Aehnlichkeit (Cosine & Ruzicka/Jaccard) gegen flache
Mnemonic-N-Gram-Aehnlichkeit aus `pe_patch_and_diff.py` (read-only) und prueft
synthetische wie reale Invarianz (Block-Permutation, Register-Renaming,
Branch-Mutation).

Bei Aufruf unter System-`python3` delegiert das Skript automatisch an
`.venv/bin/python -B` (abschaltbar mit `--no-venv`).
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import random
import subprocess
import sys
from typing import Any, Optional, Sequence

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore

    CAPSTONE_AVAILABLE = True
    CAPSTONE_VERSION = capstone.__version__
except ImportError:
    capstone = None  # type: ignore
    CAPSTONE_AVAILABLE = False
    CAPSTONE_VERSION = None


# Feste Benchmark-Paare (kein glob()/rglob()!)
BENCH_PAIRS: tuple[tuple[str, str, str, str, str], ...] = (
    ("obf_bench.dll", "clean_mix", "vmp_c_demo_sdk.dll", "fn04_mix_disk_params", "same_algo_cross_dll"),
    ("vmp_c_demo.dll", "fn07_fold_hwid_and_disk", "vmp_c_demo_sdk.dll", "fn07_fold_hwid_and_disk", "vmp_markers_added"),
    ("obf_bench.dll", "clean_bitwise", "obf_bench.dll", "mba_bitwise", "mba_same_cfg"),
    ("obf_bench.dll", "clean_bitwise", "obf_bench.dll", "cff_bitwise", "cff_flattened_bw"),
    ("obf_bench.dll", "mba_bitwise", "obf_bench.dll", "cff_bitwise", "mba_vs_cff_bw"),
    ("obf_bench.dll", "clean_mix", "obf_bench.dll", "cff_mix", "cff_flattened_mix"),
    ("toy_stack_vm.dll", "vm_exec", "toy_reg_vm.dll", "reg_vm_exec", "stack_vs_reg_vm"),
    ("toy_stack_vm.dll", "vm_exec", "toy_nested_vm_demo.dll", "inner_stack_vm_exec", "stack_vs_nested_inner"),
    ("toy_reg_vm.dll", "reg_vm_exec", "toy_nested_vm_demo.dll", "outer_reg_vm_exec", "reg_vs_nested_outer"),
    ("toy_fwd_provider.dll", "prov_hash_u32", "api_hash_demo.dll", "demo_hash_fnv1a", "different_hash_algos"),
)


def find_capstone_python() -> Optional[Path]:
    """Liefert den Python-Interpreter mit verfuegbarem `capstone` oder `None`."""
    if CAPSTONE_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


@dataclass(frozen=True)
class AbstractCFG:
    """Abstrahierter CFG fuer register- und adressinvariantes WL-Color-Refinement."""

    name: str
    block_labels: dict[int, str]
    edges: tuple[tuple[int, int], ...]
    metrics: dict[str, int]


def _resolve_dll_path(dll_name: str) -> Path:
    """Loest explizite DLL-Namen eindeutig gegen Projekt-Root oder `re_lab/` auf."""
    cand = Path(dll_name)
    if cand.is_file():
        return cand
    root_cand = ROOT_DIR / dll_name
    if root_cand.is_file():
        return root_cand
    lab_cand = LAB_DIR / dll_name
    if lab_cand.is_file():
        return lab_cand
    raise FileNotFoundError(f"DLL nicht gefunden: {dll_name}")


def classify_instruction(ins: Any) -> Optional[str]:
    """Ordnet eine Capstone-x64-Instruktion einer abstrakten Klasse zu (`None` = NOP)."""
    from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM

    mn = ins.mnemonic.lower()
    if mn in ("nop", "endbr64", "endbr32", "fnop"):
        return None
    if CS_GRP_RET in ins.groups:
        return "RET"
    if CS_GRP_CALL in ins.groups:
        return "CALL"
    if CS_GRP_JUMP in ins.groups:
        if mn == "jmp":
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                return "UBR"
            return "IBR"
        return "CBR"
    if mn.startswith(("cmov", "set")):
        return "CMOV"
    if mn in ("cmp", "test", "ucomisd", "comisd", "ucomiss", "comiss"):
        return "CMP"
    if mn in ("push", "pop", "pushfq", "popfq"):
        return "STACK"
    if mn in ("shl", "sal", "shr", "sar", "rol", "ror", "shld", "shrd", "shlx", "shrx", "sarx"):
        return "SHIFT"
    if mn in ("and", "or", "xor", "not", "bswap", "bt", "bts", "btr", "btc", "popcnt", "tzcnt", "lzcnt", "bsf", "bsr"):
        return "BIT"
    if mn in ("mul", "imul", "div", "idiv"):
        return "MUL"
    if mn in ("add", "adc", "sub", "sbb", "inc", "dec", "neg", "lea"):
        return "ALU"
    if any(op.type == X86_OP_MEM for op in ins.operands):
        return "MEM"
    if mn.startswith(("mov", "cdq", "cqo", "cbw", "cwde", "cdqe")):
        return "MOV"
    return "OTHER"


def _label_from_classes(classes: Sequence[str]) -> str:
    """Bildet eine deterministische Histogramm-Signatur eines Basisblocks."""
    if not classes:
        return "EMPTY"
    cnt = Counter(classes)
    return "|".join(f"{k}:{cnt[k]}" for k in sorted(cnt))


def extract_abstract_cfg(dll_path: Path, func_name: str, *, resolve_hoisted_jt: bool = True) -> AbstractCFG:
    """Baut einen `AbstractCFG` rein in-process ueber `capstone_cfg_builder` + `Capstone 5`."""
    from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_REG
    import capstone_cfg_builder as ccb  # noqa: E402

    raw = dll_path.read_bytes()
    summary = ccb.build_cfg_from_pe_bytes(raw, func_name, resolve_hoisted_jt=resolve_hoisted_jt)
    pe = ccb._parse_pe_layout(raw)
    label, begin_rva, end_rva = ccb._resolve_func_bounds(pe, func_name)
    begin_off = pe["rva_to_off"](begin_rva)
    if begin_off is None:
        raise ValueError(f"Unmapped RVA 0x{begin_rva:x} in {dll_path}")
    code = raw[begin_off : begin_off + (end_rva - begin_rva)]
    image_base = pe["image_base"]
    f_start = image_base + begin_rva
    f_end = image_base + end_rva

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(code, f_start))
    if not insns:
        raise ValueError(f"Keine Instruktionen fuer {dll_path.name}:{label}")

    addr_set = {ins.address for ins in insns}
    jts = ccb._recover_jump_tables(raw, pe, insns, f_start, f_end, allow_hoisted=resolve_hoisted_jt)
    jt_by_jmp = {int(t["jmp_va"], 16): t["targets"] for t in jts}

    leaders = {insns[0].address}
    for idx, ins in enumerate(insns):
        next_va = insns[idx + 1].address if idx + 1 < len(insns) else None
        is_jmp = CS_GRP_JUMP in ins.groups
        is_call = CS_GRP_CALL in ins.groups
        is_ret = CS_GRP_RET in ins.groups
        if is_jmp and ins.mnemonic != "jmp":
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                tgt = int(ins.operands[0].imm)
                if tgt in addr_set:
                    leaders.add(tgt)
            if next_va is not None:
                leaders.add(next_va)
        elif is_call and next_va is not None:
            leaders.add(next_va)
        elif is_jmp:
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                tgt = int(ins.operands[0].imm)
                if tgt in addr_set:
                    leaders.add(tgt)
            elif ins.operands and ins.operands[0].type == X86_OP_REG:
                for tgt in jt_by_jmp.get(ins.address, []):
                    if tgt in addr_set:
                        leaders.add(tgt)
            if next_va is not None:
                leaders.add(next_va)
        elif is_ret and next_va is not None:
            leaders.add(next_va)

    leader_set = set(sorted(leaders))
    blocks: list[list[Any]] = []
    block_starts: list[int] = []
    addr_to_bid: dict[int, int] = {}
    cur: list[Any] = []
    cur_start = insns[0].address
    for ins in insns:
        if ins.address in leader_set and cur:
            bid = len(blocks)
            for ci in cur:
                addr_to_bid[ci.address] = bid
            blocks.append(cur)
            block_starts.append(cur_start)
            cur = []
            cur_start = ins.address
        cur.append(ins)
    if cur:
        bid = len(blocks)
        for ci in cur:
            addr_to_bid[ci.address] = bid
        blocks.append(cur)
        block_starts.append(cur_start)
    start_to_bid = {va: bid for bid, va in enumerate(block_starts)}

    block_labels: dict[int, str] = {}
    edge_set: set[tuple[int, int]] = set()
    for bid, bl in enumerate(blocks):
        classes = [cls for ins in bl if (cls := classify_instruction(ins)) is not None]
        block_labels[bid] = _label_from_classes(classes)
        last = bl[-1]
        is_jmp = CS_GRP_JUMP in last.groups
        is_ret = CS_GRP_RET in last.groups
        fall_bid = bid + 1 if bid + 1 < len(blocks) else None
        if is_jmp and last.operands and last.operands[0].type == X86_OP_IMM:
            tgt = int(last.operands[0].imm)
            if last.mnemonic == "jmp":
                if tgt in start_to_bid:
                    edge_set.add((bid, start_to_bid[tgt]))
                elif tgt in addr_to_bid:
                    edge_set.add((bid, addr_to_bid[tgt]))
            else:
                if tgt in addr_to_bid:
                    edge_set.add((bid, addr_to_bid[tgt]))
                if fall_bid is not None:
                    edge_set.add((bid, fall_bid))
        elif is_jmp and last.address in jt_by_jmp:
            for tgt in jt_by_jmp[last.address]:
                if tgt in addr_to_bid:
                    edge_set.add((bid, addr_to_bid[tgt]))
        elif not is_jmp and not is_ret and fall_bid is not None:
            edge_set.add((bid, fall_bid))

    m = summary["metrics"]
    return AbstractCFG(
        name=f"{dll_path.name}:{label}",
        block_labels=block_labels,
        edges=tuple(sorted(edge_set)),
        metrics={
            "insns": int(m["insns"]),
            "blocks": int(m["blocks"]),
            "edges": int(m["unique_edges"]),
            "cc": int(m["cyclomatic_complexity"]),
            "loops": int(m["loops"]),
            "indirect_jmps": int(m["indirect_jmps"]),
            "jump_tables": int(m["jump_tables"]),
            "calls": int(m["calls"]),
            "rip_xrefs": int(m["rip_xrefs"]),
        },
    )


def _hash_color(payload: str) -> str:
    """Berechnet einen deterministischen 64-Bit-WL-Farbhash."""
    return hashlib.blake2b(payload.encode("utf-8"), digest_size=8).hexdigest()


def compute_wl_histograms(cfg: AbstractCFG, rounds: int = 3) -> list[Counter[str]]:
    """Fuehrt `rounds` Runden gerichtetes Weisfeiler-Lehman-Color-Refinement aus."""
    preds: dict[int, list[int]] = {bid: [] for bid in cfg.block_labels}
    succs: dict[int, list[int]] = {bid: [] for bid in cfg.block_labels}
    for u, v in cfg.edges:
        if u in succs and v in preds:
            succs[u].append(v)
            preds[v].append(u)

    colors: dict[int, str] = {bid: _hash_color(f"r0:{lbl}") for bid, lbl in cfg.block_labels.items()}
    histograms: list[Counter[str]] = [Counter(colors.values())]

    for r in range(1, rounds + 1):
        nxt: dict[int, str] = {}
        for bid in cfg.block_labels:
            in_cols = sorted(colors[p] for p in preds[bid])
            out_cols = sorted(colors[s] for s in succs[bid])
            sig = f"r{r}:{colors[bid]}|IN:{','.join(in_cols)}|OUT:{','.join(out_cols)}"
            nxt[bid] = _hash_color(sig)
        colors = nxt
        histograms.append(Counter(colors.values()))
    return histograms


def _multiset_cosine(a: Counter[str], b: Counter[str]) -> float:
    """Cosinus-Aehnlichkeit zweier Zaehlvektoren."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    dot = sum(v * b[k] for k, v in a.items() if k in b)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return 0.0 if (na == 0.0 or nb == 0.0) else (dot / (na * nb))


def _multiset_jaccard(a: Counter[str], b: Counter[str]) -> float:
    """Verallgemeinerte Jaccard-/Ruzicka-Aehnlichkeit zweier Multimengen."""
    keys = set(a) | set(b)
    if not keys:
        return 1.0
    num = sum(min(a[k], b[k]) for k in keys)
    den = sum(max(a[k], b[k]) for k in keys)
    return 1.0 if den == 0 else (num / den)


def compare_wl_cfgs(cfg_a: AbstractCFG, cfg_b: AbstractCFG, rounds: int = 3) -> dict[str, Any]:
    """Vergleicht zwei `AbstractCFG` mittels WL-Kernel (Cosine, Jaccard, Struktur)."""
    ha = compute_wl_histograms(cfg_a, rounds=rounds)
    hb = compute_wl_histograms(cfg_b, rounds=rounds)
    per_round_cos = [round(_multiset_cosine(a, b), 4) for a, b in zip(ha, hb)]
    per_round_jac = [round(_multiset_jaccard(a, b), 4) for a, b in zip(ha, hb)]
    # Einheitliche Gewichtung ueber Runden 0..k
    wl_cos = sum(per_round_cos) / len(per_round_cos)
    wl_jac = sum(per_round_jac) / len(per_round_jac)

    # Strukturelle Rest-Aehnlichkeit ueber kompakte CFG-Metriken
    s_keys = ("blocks", "edges", "cc", "loops", "indirect_jmps", "calls", "jump_tables")
    parts: list[float] = []
    for k in s_keys:
        va = cfg_a.metrics.get(k, 0)
        vb = cfg_b.metrics.get(k, 0)
        parts.append(1.0 if (va == 0 and vb == 0) else 1.0 - abs(va - vb) / max(va, vb, 1))
    struct_sim = sum(parts) / len(parts)
    return {
        "func_a": cfg_a.name,
        "func_b": cfg_b.name,
        "rounds": rounds,
        "wl_cosine": round(wl_cos, 4),
        "wl_jaccard": round(wl_jac, 4),
        "struct_sim": round(struct_sim, 4),
        "per_round_cosine": per_round_cos,
        "per_round_jaccard": per_round_jac,
        "metrics_a": cfg_a.metrics,
        "metrics_b": cfg_b.metrics,
    }


def compare_pair_with_ngram(
    dll1: str,
    fn1: str,
    dll2: str,
    fn2: str,
    *,
    tag: str = "custom",
    rounds: int = 3,
) -> dict[str, Any]:
    """Vergleicht ein DLL:Funktions-Paar per WL-CFG (Capstone) und N-Gram (`pe_patch_and_diff`)."""
    import pe_patch_and_diff as ppd  # noqa: E402

    p1 = _resolve_dll_path(dll1)
    p2 = _resolve_dll_path(dll2)
    cfg1 = extract_abstract_cfg(p1, fn1)
    cfg2 = extract_abstract_cfg(p2, fn2)
    wl = compare_wl_cfgs(cfg1, cfg2, rounds=rounds)

    # Flache N-Gram-Basis rein lesend aus pe_patch_and_diff.py
    fa = ppd.extract_features(str(p1), fn1)
    fb = ppd.extract_features(str(p2), fn2)
    ng = ppd.compare_features(fa, fb)
    wl["tag"] = tag
    wl["ngram_score"] = round(float(ng["ngram_score"]), 4)
    wl["ngram_combined"] = round(float(ng["score"]), 4)
    wl["ngram_classification"] = ng["classification"]
    wl["delta_wl_vs_ngram"] = round(wl["wl_cosine"] - wl["ngram_score"], 4)
    return wl


def run_invariance_tests(rounds: int = 3) -> dict[str, Any]:
    """Prueft Block-Permutations-, Register-Renaming-Invarianz & Branch-Mutation."""
    base = AbstractCFG(
        name="synthetic_base",
        block_labels={
            0: "ALU:2|CBR:1|CMP:1",
            1: "BIT:2|SHIFT:1|UBR:1",
            2: "ALU:1|CBR:1|CMP:1|MEM:1",
            3: "CALL:1|MOV:2|UBR:1",
            4: "ALU:1|RET:1",
        },
        edges=((0, 1), (0, 2), (1, 4), (2, 3), (2, 2), (3, 4)),
        metrics={"blocks": 5, "edges": 6, "cc": 3, "loops": 1, "indirect_jmps": 0, "calls": 1, "jump_tables": 0},
    )

    # 1) Zufaellige Block-ID-Permutation (entspricht Reordering + Register-Renaming)
    rng = random.Random(20261224)
    ids = list(base.block_labels.keys())
    perm_ids = ids[:]
    rng.shuffle(perm_ids)
    mapping = {old: new for old, new in zip(ids, perm_ids)}
    permuted = AbstractCFG(
        name="synthetic_permuted_renamed",
        block_labels={mapping[k]: v for k, v in base.block_labels.items()},
        edges=tuple(sorted((mapping[u], mapping[v]) for u, v in base.edges)),
        metrics=dict(base.metrics),
    )
    res_perm = compare_wl_cfgs(base, permuted, rounds=rounds)

    # 2) Mutation: zusaetzlicher Branch-Block
    added_labels = dict(base.block_labels)
    added_labels[5] = "BIT:1|CBR:1|CMP:1"
    added_edges = tuple(sorted(set(base.edges) | {(1, 5), (5, 4)}))
    branch_added = AbstractCFG(
        name="synthetic_branch_added",
        block_labels=added_labels,
        edges=added_edges,
        metrics={**base.metrics, "blocks": 6, "edges": 8, "cc": 4},
    )
    res_added = compare_wl_cfgs(base, branch_added, rounds=rounds)

    # 3) Reale Permutation auf vmp_c_demo_sdk.dll:fn07_fold_hwid_and_disk
    real_cfg = extract_abstract_cfg(_resolve_dll_path("vmp_c_demo_sdk.dll"), "fn07_fold_hwid_and_disk")
    r_ids = list(real_cfg.block_labels.keys())
    r_perm = r_ids[:]
    rng.shuffle(r_perm)
    rmap = {old: new for old, new in zip(r_ids, r_perm)}
    real_shuffled = AbstractCFG(
        name=real_cfg.name + "_shuffled",
        block_labels={rmap[k]: v for k, v in real_cfg.block_labels.items()},
        edges=tuple(sorted((rmap[u], rmap[v]) for u, v in real_cfg.edges)),
        metrics=dict(real_cfg.metrics),
    )
    res_real_perm = compare_wl_cfgs(real_cfg, real_shuffled, rounds=rounds)

    ok = (
        res_perm["wl_cosine"] == 1.0
        and res_perm["wl_jaccard"] == 1.0
        and res_real_perm["wl_cosine"] == 1.0
        and res_real_perm["wl_jaccard"] == 1.0
        and res_added["wl_cosine"] < 1.0
        and res_added["wl_jaccard"] < 1.0
    )
    return {
        "synthetic_permuted_wl_cos": res_perm["wl_cosine"],
        "synthetic_permuted_wl_jac": res_perm["wl_jaccard"],
        "synthetic_branch_added_wl_cos": res_added["wl_cosine"],
        "synthetic_branch_added_wl_jac": res_added["wl_jaccard"],
        "real_fn07_shuffled_wl_cos": res_real_perm["wl_cosine"],
        "real_fn07_shuffled_wl_jac": res_real_perm["wl_jaccard"],
        "all_invariance_ok": ok,
    }


def _parse_spec(spec: str) -> tuple[str, str]:
    """Parst ein Paar-Argument im Format `dll:func`."""
    if ":" not in spec:
        raise ValueError(f"Erwarte Format <dll:func>, erhalten: {spec}")
    dll_part, fn_part = spec.rsplit(":", 1)
    if not dll_part or not fn_part:
        raise ValueError(f"Ungueltige Spezifikation: {spec}")
    return dll_part, fn_part


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Uebersicht auf stdout aus."""
    print(f"=== Capstone-5 WL-CFG BinDiff (Capstone {report['capstone_version']}, k={report['rounds']}) ===")
    print(f"{'Paar':<46} {'WL-Cos':>6} {'WL-Jac':>6} {'Struct':>6} {'N-Gram':>6} {'NG-Cls':<14}")
    for r in report["pairs"]:
        lbl = f"{r['func_a']} vs {r['func_b']}"
        if len(lbl) > 45:
            lbl = lbl[:42] + "..."
        print(
            f"{lbl:<46} {r['wl_cosine']:>6.4f} {r['wl_jaccard']:>6.4f} "
            f"{r['struct_sim']:>6.4f} {r['ngram_score']:>6.4f} {r['ngram_classification']:<14}"
        )
    if "invariance" in report:
        inv = report["invariance"]
        print(
            f"[Invarianz] synth_perm=({inv['synthetic_permuted_wl_cos']:.4f}/{inv['synthetic_permuted_wl_jac']:.4f}) "
            f"real_fn07_perm=({inv['real_fn07_shuffled_wl_cos']:.4f}/{inv['real_fn07_shuffled_wl_jac']:.4f}) "
            f"branch_added=({inv['synthetic_branch_added_wl_cos']:.4f}/{inv['synthetic_branch_added_wl_jac']:.4f}) "
            f"ok={inv['all_invariance_ok']}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="objdump-freier Weisfeiler-Lehman CFG-BinDiff (Capstone 5).")
    ap.add_argument("--bench", action="store_true", help="Vergleiche die 10 festen Benchmark-Paare + Invarianz")
    ap.add_argument("--pair", nargs=2, metavar=("DLL1:FN1", "DLL2:FN2"), help="Vergleiche genau ein Paar")
    ap.add_argument("--rounds", type=int, default=3, help="Anzahl WL-Color-Refinement-Runden")
    ap.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not CAPSTONE_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
            return proc.returncode
        payload = {"capstone_available": False, "python": sys.executable, "venv_found": VENV_PYTHON.is_file()}
        print(json.dumps(payload, indent=2) if args.json else f"capstone_available=False (venv={VENV_PYTHON})")
        return 0

    pairs_out: list[dict[str, Any]] = []
    if args.pair:
        d1, f1 = _parse_spec(args.pair[0])
        d2, f2 = _parse_spec(args.pair[1])
        pairs_out.append(compare_pair_with_ngram(d1, f1, d2, f2, tag="cli_pair", rounds=args.rounds))
        invariance = None
        ok_all = True
    else:
        for d1, f1, d2, f2, tag in BENCH_PAIRS:
            pairs_out.append(compare_pair_with_ngram(d1, f1, d2, f2, tag=tag, rounds=args.rounds))
        invariance = run_invariance_tests(rounds=args.rounds)
        ok_all = bool(invariance["all_invariance_ok"])

    report: dict[str, Any] = {
        "schema": "re_lab.capstone_wl_cfg_diff.v1",
        "capstone_available": True,
        "capstone_version": CAPSTONE_VERSION,
        "python": sys.executable,
        "rounds": args.rounds,
        "pairs": pairs_out,
    }
    if invariance is not None:
        report["invariance"] = invariance
    report["all_ok"] = ok_all

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_text_report(report)
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
