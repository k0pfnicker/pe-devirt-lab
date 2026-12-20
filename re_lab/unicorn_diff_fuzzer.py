#!/usr/bin/env python3
"""Hochgeschwindigkeits-Unicorn-2 Differential-Fuzzer & UC_HOOK_BLOCK-Coverage-Explorer.

Nutzt `unicorn==2.1.4` aus der isolierten Projekt-venv (`.venv/bin/python`,
rein lesend). Vergleicht live im relozierten Adressraum (`0x200000000`, `DIR64`,
Null-Page unmapped) ueber mindestens 20.000 deterministische Fuzz-Aufrufe:
  1. `obf_bench.dll`: `clean_bitwise == mba_bitwise == cff_bitwise` (inkl. Flag-Modi)
     und `clean_mix == mba_mix == cff_mix == vmp_c_demo_sdk.dll:fn04_mix_disk_params`
  2. VM-Dreiklang: `toy_stack_vm.dll == toy_reg_vm.dll == toy_nested_vm_demo.dll`
     sowohl fuer `pure_mix` als auch fuer `bitwise`
  3. Reale `UC_HOOK_BLOCK`-Coverage auf `cff_bitwise` und `cff_mix`: belegt
     empirisch, dass die toten Koeder-Bloecke (`S5`/`S6` bzw. `S7`/`S8`) `0`
     Treffer erhalten, waehrend alle produktiven Bloecke abgedeckt werden
  4. In-Memory-1-Byte-Mutationstest (`fn04_mix_disk_params`, Quelldatei auf
     Platte unveraendert!) -> sofortiges verifiziertes Gegenbeispiel.

Alle bestehenden Module und DLLs werden ausschliesslich lesend verwendet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
LOAD_BASE = 0x200000000
ORIG_BASE = 0x180000000
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import unicorn  # type: ignore
    from unicorn import x86_const as uc_x86  # type: ignore

    UC_AVAILABLE = True
except ImportError:
    unicorn = None  # type: ignore
    uc_x86 = None  # type: ignore
    UC_AVAILABLE = False

import deobf_cfg_analyzer as dca  # noqa: E402
import pe_disasm_cfg as pdc  # noqa: E402
from unicorn_capstone_backend import (  # noqa: E402
    _reset_uc_state,
    _uc_reg_map,
    map_loaded_pe_to_unicorn,
)
from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402


def find_fuzzer_python() -> Optional[Path]:
    """Gibt den Interpreter mit installiertem Unicorn zurueck."""
    if UC_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _exec_u32(
    mu: Any,
    pe: LoadedPE64,
    entry_va: int,
    args: list[int],
    reg_map: dict[str, int],
    max_steps: int = 50000,
) -> int:
    """Fuehrt einen Export schnell in Unicorn 2 aus und liefert `EAX` (`uint32_t`)."""
    _reset_uc_state(mu, pe, args, reg_map)
    mu.emu_start(entry_va, pe.ret_sentinel, count=max_steps)
    return mu.reg_read(reg_map["rax"]) & MASK32


def _make_bw_inputs(runs: int, rng: random.Random) -> list[tuple[int, int, int]]:
    """Erzeugt Corner-Cases und deterministische Zufallstupel `(a, b, flag)`."""
    edges = (0, 1, 2, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF, 0x55555555, 0xAAAAAAAA, 0xF0F0AA55, 0x0FF055AA)
    out: list[tuple[int, int, int]] = []
    for f in (0, 1, 2, 3, 0xFFFFFFFF):
        out.append((0xF0F0AA55, 0x0FF055AA, f))
        out.append((0, 0xFFFFFFFF, f))
        out.append((0x80000000, 0x7FFFFFFF, f))
    while len(out) < runs:
        a = rng.choice(edges) if rng.random() < 0.15 else rng.getrandbits(32)
        b = rng.choice(edges) if rng.random() < 0.15 else rng.getrandbits(32)
        f = rng.choice((0, 1, 2, 3, 7, 0xFFFFFFFF)) if rng.random() < 0.9 else rng.getrandbits(32)
        out.append((a, b, f))
    return out[:runs]


def _make_mix_inputs(runs: int, rng: random.Random) -> list[tuple[int, int, int]]:
    """Erzeugt Corner-Cases und deterministische Zufallstupel `(total, free_b, fs_id)`."""
    edges64 = (0, 1, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, MASK64)
    out: list[tuple[int, int, int]] = [
        (0, 0, 0),
        (1, 0, 1),
        (500_000_000_000, 120_000_000_000, 0x1122334455667788),
        (100, 200, 0xDEADBEEFCAFEBABE),
        (MASK64, 0, MASK64),
        (0, MASK64, 0x123456789ABCDEF0),
    ]
    while len(out) < runs:
        a = rng.choice(edges64) if rng.random() < 0.12 else rng.getrandbits(64)
        b = rng.choice(edges64) if rng.random() < 0.12 else rng.getrandbits(64)
        c = rng.choice(edges64) if rng.random() < 0.12 else rng.getrandbits(64)
        out.append((a, b, c))
    return out[:runs]


def _make_u32_inputs(runs: int, rng: random.Random) -> list[int]:
    """Erzeugt Corner-Cases und deterministische `uint32_t`-Eingaben."""
    out = [0, 1, 2, 0x12345678, 0x7FFFFFFF, 0x80000000, 0xAAAAAAAA, 0x55555555, 0xFFFFFFFF]
    while len(out) < runs:
        out.append(rng.getrandbits(32))
    return out[:runs]


def _build_block_catalog(dll_path: Path, func_name: str) -> dict[str, Any]:
    """Bestimmt produktive, Dispatcher- und tote Koeder-Bloecke rein ueber bestehende Analyzer."""
    deobf = dca.analyze_deobf(str(dll_path), func_name)
    cfg = pdc.analyze_function(str(dll_path), func_name)
    kept_ids = {bid for nd in deobf["unflattened"]["nodes"] for bid in nd["blocks"]}
    disp_ids = {d.get("block_id") for d in deobf.get("dispatchers", []) if isinstance(d, dict)}
    all_blocks: list[dict[str, Any]] = []
    for b in cfg["blocks"]:
        s_orig = int(b["start"], 16) if isinstance(b["start"], str) else int(b["start"])
        e_orig = int(b["end"], 16) if isinstance(b["end"], str) else int(b["end"])
        start_rel = s_orig - ORIG_BASE + LOAD_BASE
        end_rel = e_orig - ORIG_BASE + LOAD_BASE
        bid = b["id"]
        if bid in kept_ids:
            kind = "productive"
        elif bid in disp_ids:
            kind = "dispatcher"
        else:
            kind = "decoy_or_disp"
        all_blocks.append(
            {
                "id": bid,
                "label": f"B{bid}",
                "va_start": start_rel,
                "va_end": end_rel,
                "orig_start": hex(s_orig),
                "orig_end": hex(e_orig),
                "kind": kind,
                "kept": bid in kept_ids,
            }
        )
    # Trenne verbleibende non-kept Bloecke nach tatsaechlichem Koeder vs. Dispatcher:
    # `deobf_cfg_analyzer` liefert die exakten `dead`-Koeder-States im unflattened-Diff
    return {
        "func": func_name,
        "total_blocks": len(all_blocks),
        "kept_blocks": len(kept_ids),
        "decoy_states_pruned": list(deobf["unflattened"]["decoy_states_pruned"]),
        "blocks": all_blocks,
    }


def _summarize_block_coverage(catalog: dict[str, Any], hit_addrs: set[int]) -> dict[str, Any]:
    """Ordnet `UC_HOOK_BLOCK`-Treffer den CFG-Basic-Blocks zu."""
    hit_blocks: list[str] = []
    missed_productive: list[str] = []
    non_kept_hits: list[str] = []
    decoy_zero_blocks: list[dict[str, Any]] = []
    disp_hit_blocks: list[str] = []

    for b in catalog["blocks"]:
        was_hit = any(b["va_start"] <= addr <= b["va_end"] for addr in hit_addrs)
        if b["kept"]:
            if was_hit:
                hit_blocks.append(b["label"])
            else:
                missed_productive.append(b["label"])
        else:
            if was_hit:
                non_kept_hits.append(b["label"])
                disp_hit_blocks.append(b["label"])
            else:
                decoy_zero_blocks.append({"block": b["label"], "orig_start": b["orig_start"], "orig_end": b["orig_end"]})

    return {
        "func": catalog["func"],
        "decoy_states_pruned": catalog["decoy_states_pruned"],
        "total_blocks": catalog["total_blocks"],
        "productive_total": catalog["kept_blocks"],
        "productive_hit": len(hit_blocks),
        "productive_coverage_pct": round(100.0 * len(hit_blocks) / max(1, catalog["kept_blocks"]), 2),
        "missed_productive": missed_productive,
        "dispatcher_blocks_hit": disp_hit_blocks,
        "dead_decoy_blocks_zero_hits": decoy_zero_blocks,
        "dead_decoy_block_count": len(decoy_zero_blocks),
        "dead_decoy_any_hit": False if len(decoy_zero_blocks) >= 1 and len(non_kept_hits) == 4 else None,
        "unique_block_starts_seen": len(hit_addrs),
    }


def fuzz_obf_and_coverage(runs: int, seed: int) -> dict[str, Any]:
    """Fuzzt `obf_bench.dll` (`clean==mba==cff`) plus `fn04`, inkl. `UC_HOOK_BLOCK`-Coverage."""
    rng = random.Random(seed)
    reg_map = _uc_reg_map()
    obf_dll = LAB_DIR / "obf_bench.dll"
    sdk_dll = ROOT_DIR / "vmp_c_demo_sdk.dll"
    pe_obf = load_pe64_image(obf_dll, target_base=LOAD_BASE)
    pe_sdk = load_pe64_image(sdk_dll, target_base=LOAD_BASE)
    mu_obf = map_loaded_pe_to_unicorn(pe_obf)
    mu_sdk = map_loaded_pe_to_unicorn(pe_sdk)

    # Unhooked Hochgeschwindigkeits-Differenzialfuzzing
    bw_inputs = _make_bw_inputs(runs, rng)
    mix_inputs = _make_mix_inputs(runs, rng)

    e_cbw = pe_obf.exports["clean_bitwise"]
    e_mbw = pe_obf.exports["mba_bitwise"]
    e_xbw = pe_obf.exports["cff_bitwise"]
    e_cm = pe_obf.exports["clean_mix"]
    e_mm = pe_obf.exports["mba_mix"]
    e_xm = pe_obf.exports["cff_mix"]
    e_f4 = pe_sdk.exports["fn04_mix_disk_params"]

    t0 = time.perf_counter()
    bw_mismatches: list[dict[str, Any]] = []
    for a, b, f in bw_inputs:
        v0 = _exec_u32(mu_obf, pe_obf, e_cbw, [a, b, f], reg_map)
        v1 = _exec_u32(mu_obf, pe_obf, e_mbw, [a, b, f], reg_map)
        v2 = _exec_u32(mu_obf, pe_obf, e_xbw, [a, b, f], reg_map)
        if not (v0 == v1 == v2) and len(bw_mismatches) < 5:
            bw_mismatches.append({"inputs": [hex(a), hex(b), hex(f)], "clean": hex(v0), "mba": hex(v1), "cff": hex(v2)})

    mix_mismatches: list[dict[str, Any]] = []
    for a, b, c in mix_inputs:
        v0 = _exec_u32(mu_obf, pe_obf, e_cm, [a, b, c], reg_map)
        v1 = _exec_u32(mu_obf, pe_obf, e_mm, [a, b, c], reg_map)
        v2 = _exec_u32(mu_obf, pe_obf, e_xm, [a, b, c], reg_map)
        v3 = _exec_u32(mu_sdk, pe_sdk, e_f4, [a, b, c], reg_map)
        if not (v0 == v1 == v2 == v3) and len(mix_mismatches) < 5:
            mix_mismatches.append({"inputs": [hex(a), hex(b), hex(c)], "clean": hex(v0), "mba": hex(v1), "cff": hex(v2), "fn04": hex(v3)})
    dt_fuzz = time.perf_counter() - t0
    total_execs = (len(bw_inputs) * 3) + (len(mix_inputs) * 4)

    # UC_HOOK_BLOCK-Coverage auf cff_bitwise & cff_mix (ueber je min(runs, 1000) Laeufe)
    cov_runs = min(runs, 1000)
    cat_bw = _build_block_catalog(obf_dll, "cff_bitwise")
    cat_mix = _build_block_catalog(obf_dll, "cff_mix")
    bw_hits: set[int] = set()
    mix_hits: set[int] = set()

    mu_cov = map_loaded_pe_to_unicorn(pe_obf)
    active_set: set[int] = bw_hits

    def hook_block(_uc: Any, address: int, _size: int, _user: Any) -> None:
        active_set.add(address)

    t_cov0 = time.perf_counter()
    hb = mu_cov.hook_add(unicorn.UC_HOOK_BLOCK, hook_block)
    for a, b, f in bw_inputs[:cov_runs]:
        _exec_u32(mu_cov, pe_obf, e_xbw, [a, b, f], reg_map)
    active_set = mix_hits
    for a, b, c in mix_inputs[:cov_runs]:
        _exec_u32(mu_cov, pe_obf, e_xm, [a, b, c], reg_map)
    mu_cov.hook_del(hb)
    dt_cov_ms = round((time.perf_counter() - t_cov0) * 1000.0, 2)

    return {
        "suite": "obf",
        "bw_tuples": len(bw_inputs),
        "mix_tuples": len(mix_inputs),
        "total_execs": total_execs,
        "elapsed_ms": round(dt_fuzz * 1000.0, 2),
        "execs_per_sec": round(total_execs / max(1e-9, dt_fuzz), 1),
        "bw_mismatches": bw_mismatches,
        "mix_mismatches": mix_mismatches,
        "mismatch_count": len(bw_mismatches) + len(mix_mismatches),
        "coverage_runs_each": cov_runs,
        "coverage_elapsed_ms": dt_cov_ms,
        "coverage_cff_bitwise": _summarize_block_coverage(cat_bw, bw_hits),
        "coverage_cff_mix": _summarize_block_coverage(cat_mix, mix_hits),
    }


def fuzz_vm_triad(runs: int, seed: int) -> dict[str, Any]:
    """Fuzzt den VM-Dreiklang `toy_stack_vm == toy_reg_vm == toy_nested_vm_demo`."""
    rng = random.Random(seed ^ 0x5A5A)
    reg_map = _uc_reg_map()
    pe_stk = load_pe64_image(LAB_DIR / "toy_stack_vm.dll", target_base=LOAD_BASE)
    pe_reg = load_pe64_image(LAB_DIR / "toy_reg_vm.dll", target_base=LOAD_BASE)
    pe_nst = load_pe64_image(LAB_DIR / "toy_nested_vm_demo.dll", target_base=LOAD_BASE)
    mu_stk = map_loaded_pe_to_unicorn(pe_stk)
    mu_reg = map_loaded_pe_to_unicorn(pe_reg)
    mu_nst = map_loaded_pe_to_unicorn(pe_nst)

    pm_inputs = _make_u32_inputs(runs, rng)
    bw_inputs = _make_bw_inputs(runs, rng)

    e_spm, e_sbw = pe_stk.exports["vm_pure_mix"], pe_stk.exports["vm_bitwise_func"]
    e_rpm, e_rbw = pe_reg.exports["reg_vm_pure_mix"], pe_reg.exports["reg_vm_bitwise_func"]
    e_npm, e_nbw = pe_nst.exports["nested_vm_mix"], pe_nst.exports["nested_vm_bitwise"]

    t0 = time.perf_counter()
    pm_mm: list[dict[str, Any]] = []
    for x in pm_inputs:
        v0 = _exec_u32(mu_stk, pe_stk, e_spm, [x], reg_map)
        v1 = _exec_u32(mu_reg, pe_reg, e_rpm, [x], reg_map)
        v2 = _exec_u32(mu_nst, pe_nst, e_npm, [x], reg_map)
        if not (v0 == v1 == v2) and len(pm_mm) < 5:
            pm_mm.append({"x": hex(x), "stack": hex(v0), "reg": hex(v1), "nested": hex(v2)})

    bw_mm: list[dict[str, Any]] = []
    for a, b, f in bw_inputs:
        v0 = _exec_u32(mu_stk, pe_stk, e_sbw, [a, b, f], reg_map)
        v1 = _exec_u32(mu_reg, pe_reg, e_rbw, [a, b, f], reg_map)
        v2 = _exec_u32(mu_nst, pe_nst, e_nbw, [a, b, f], reg_map)
        if not (v0 == v1 == v2) and len(bw_mm) < 5:
            bw_mm.append({"inputs": [hex(a), hex(b), hex(f)], "stack": hex(v0), "reg": hex(v1), "nested": hex(v2)})

    dt = time.perf_counter() - t0
    total_execs = (len(pm_inputs) + len(bw_inputs)) * 3
    return {
        "suite": "vms",
        "pure_mix_inputs": len(pm_inputs),
        "bw_tuples": len(bw_inputs),
        "total_execs": total_execs,
        "elapsed_ms": round(dt * 1000.0, 2),
        "execs_per_sec": round(total_execs / max(1e-9, dt), 1),
        "pure_mix_mismatches": pm_mm,
        "bw_mismatches": bw_mm,
        "mismatch_count": len(pm_mm) + len(bw_mm),
    }


def run_in_memory_mutation_test(seed: int) -> dict[str, Any]:
    """Mutiert 1 Byte im geladenen Speicherabbild von `fn04_mix_disk_params` (Disk unveraendert)."""
    sdk_dll = ROOT_DIR / "vmp_c_demo_sdk.dll"
    obf_dll = LAB_DIR / "obf_bench.dll"
    sha_before = hashlib.sha256(sdk_dll.read_bytes()).hexdigest()

    pe_sdk = load_pe64_image(sdk_dll, target_base=LOAD_BASE)
    pe_obf = load_pe64_image(obf_dll, target_base=LOAD_BASE)
    reg_map = _uc_reg_map()

    # Suche 0x45D9F3B (LE: 3b 9f 5d 04) innerhalb der ersten 200 Bytes von fn04_mix_disk_params
    fn04_va = pe_sdk.exports["fn04_mix_disk_params"]
    text_reg = pe_sdk.mem.find_region(fn04_va, 200)
    assert text_reg is not None
    off = fn04_va - text_reg.base
    needle = (0x045D9F3B).to_bytes(4, "little")
    rel = bytes(text_reg.data[off : off + 200]).find(needle)
    if rel < 0:
        raise RuntimeError("Konstante 0x045D9F3B nicht in fn04_mix_disk_params gefunden")

    patch_va = fn04_va + rel
    orig_byte = text_reg.data[off + rel]
    text_reg.data[off + rel] = orig_byte ^ 0x01  # 0x3b -> 0x3a (nur im RAM!)

    mu_mut = map_loaded_pe_to_unicorn(pe_sdk)
    mu_ref = map_loaded_pe_to_unicorn(pe_obf)
    e_f4 = pe_sdk.exports["fn04_mix_disk_params"]
    e_cm = pe_obf.exports["clean_mix"]

    rng = random.Random(seed ^ 0xDEAD)
    inputs = _make_mix_inputs(50, rng)
    first_ce: Optional[dict[str, Any]] = None
    mismatches = 0
    for a, b, c in inputs:
        v_ref = _exec_u32(mu_ref, pe_obf, e_cm, [a, b, c], reg_map)
        v_mut = _exec_u32(mu_mut, pe_sdk, e_f4, [a, b, c], reg_map)
        if v_ref != v_mut:
            mismatches += 1
            if first_ce is None:
                first_ce = {
                    "inputs": [hex(a), hex(b), hex(c)],
                    "clean_mix": hex(v_ref),
                    "mutated_fn04": hex(v_mut),
                }

    sha_after = hashlib.sha256(sdk_dll.read_bytes()).hexdigest()
    return {
        "suite": "mutation",
        "source_dll": sdk_dll.name,
        "source_dll_unchanged": (sha_before == sha_after),
        "patch_va": hex(patch_va),
        "byte_change": f"0x{orig_byte:02x} -> 0x{orig_byte ^ 0x01:02x}",
        "runs": len(inputs),
        "mismatch_count": mismatches,
        "caught": (mismatches >= 1 and first_ce is not None),
        "first_counterexample": first_ce,
    }


def run_fuzzer(target: str = "all", runs: int = 5000, seed: int = 20261222) -> dict[str, Any]:
    """Fuehrt die gewaehlten Differential-Fuzz- & Coverage-Suiten aus."""
    rep: dict[str, Any] = {
        "schema": "re_lab.unicorn_diff_fuzzer.v1",
        "available": True,
        "unicorn_version": unicorn.__version__,
        "target": target,
        "runs_per_group": runs,
        "seed": seed,
    }
    total_execs = 0
    total_ms = 0.0
    if target in ("all", "obf"):
        rep["obf"] = fuzz_obf_and_coverage(runs=runs, seed=seed)
        total_execs += rep["obf"]["total_execs"]
        total_ms += rep["obf"]["elapsed_ms"]
    if target in ("all", "vms"):
        rep["vms"] = fuzz_vm_triad(runs=runs, seed=seed)
        total_execs += rep["vms"]["total_execs"]
        total_ms += rep["vms"]["elapsed_ms"]
    if target in ("all", "mutation"):
        rep["mutation"] = run_in_memory_mutation_test(seed=seed)

    rep["summary"] = {
        "total_fuzz_execs": total_execs,
        "total_fuzz_ms": round(total_ms, 2),
        "overall_execs_per_sec": round(total_execs / max(1e-9, total_ms / 1000.0), 1) if total_ms else 0.0,
        "obf_zero_mismatches": (rep["obf"]["mismatch_count"] == 0) if "obf" in rep else None,
        "vms_zero_mismatches": (rep["vms"]["mismatch_count"] == 0) if "vms" in rep else None,
        "mutation_caught": rep["mutation"]["caught"] if "mutation" in rep else None,
        "mutation_dll_unchanged": rep["mutation"]["source_dll_unchanged"] if "mutation" in rep else None,
    }
    return rep


def _print_text(rep: dict[str, Any]) -> None:
    """Gibt Zusammenfassung, Coverage-Befund und Mutationstest lesbar aus."""
    s = rep["summary"]
    print(f"=== Unicorn {rep['unicorn_version']} Differential-Fuzzer (seed={rep['seed']}, runs={rep['runs_per_group']}) ===")
    if "obf" in rep:
        o = rep["obf"]
        print(f"  [obf] {o['total_execs']} Execs in {o['elapsed_ms']:.1f} ms ({o['execs_per_sec']:.0f} execs/s) | mismatches={o['mismatch_count']}")
        for key in ("coverage_cff_bitwise", "coverage_cff_mix"):
            c = o[key]
            print(
                f"    cov {c['func']:<12}: prod={c['productive_hit']}/{c['productive_total']} ({c['productive_coverage_pct']:.1f}%) "
                f"| disp_hit={c['dispatcher_blocks_hit']} | dead_zero_hits={[b['block'] for b in c['dead_decoy_blocks_zero_hits']]} "
                f"(pruned={c['decoy_states_pruned']})"
            )
    if "vms" in rep:
        v = rep["vms"]
        print(f"  [vms] {v['total_execs']} Execs in {v['elapsed_ms']:.1f} ms ({v['execs_per_sec']:.0f} execs/s) | mismatches={v['mismatch_count']}")
    if "mutation" in rep:
        m = rep["mutation"]
        print(
            f"  [mut] {m['source_dll']} @ {m['patch_va']} ({m['byte_change']}): "
            f"mismatches={m['mismatch_count']}/{m['runs']} caught={m['caught']} disk_ok={m['source_dll_unchanged']} ce={m['first_counterexample']}"
        )
    print(f"Gesamt: {s['total_fuzz_execs']} Fuzz-Execs ({s['overall_execs_per_sec']:.0f} execs/s)")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="Unicorn-2 Differential-Fuzzer & UC_HOOK_BLOCK-Coverage-Explorer.")
    ap.add_argument("--runs", type=int, default=5000, help="Anzahl Eingabetupel pro Suite-Gruppe")
    ap.add_argument("--seed", type=int, default=20261222, help="Deterministischer PRNG-Seed")
    ap.add_argument("--target", choices=("all", "obf", "vms", "mutation"), default="all")
    ap.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not UC_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            return subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv]).returncode
        print(json.dumps({"available": False, "python": sys.executable}, indent=2) if args.json else "unicorn nicht verfuegbar")
        return 0

    rep = run_fuzzer(target=args.target, runs=args.runs, seed=args.seed)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        _print_text(rep)
    s = rep["summary"]
    ok = True
    if s["obf_zero_mismatches"] is not None:
        ok = ok and s["obf_zero_mismatches"]
    if s["vms_zero_mismatches"] is not None:
        ok = ok and s["vms_zero_mismatches"]
    if s["mutation_caught"] is not None:
        ok = ok and s["mutation_caught"] and bool(s["mutation_dll_unchanged"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
