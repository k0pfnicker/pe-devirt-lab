#!/usr/bin/env python3
"""Magic-Multiplier-Division/Modulo-Recovery (Granlund-Montgomery) & Constant Unfolding.

Rein mit der Python-3-Standardbibliothek. Importiert rein lesend:
  - re_lab/equiv_checker_smt2.py (QF_BV SMT-LIB2 Validation)
  - re_lab/ssa_mba_optimizer.py (SSA-LLVM-IR-Parser fuer out/*.ll)

Faehigkeiten:
  1. Granlund-Montgomery-Inverter (`invert_magic_unsigned`):
     - Standard-Variante: q = (n * M) >> (w + shift)
     - Add-Shift-Variante: q = (((n - t) >> 1) + t) >> shift mit t = (n * M) >> w
       (z. B. d=7 auf 32-Bit)
     - Optionale Pre-Shift-Variante fuer gerade Divisoren: ((n >> pre) * M) >> (w + shift)
     - Exakter O(1)-Beweis fuer alle 2^w Eingaben ueber volle & letzte Restklasse
       plus Verifikation auf Randfaellen & 50.000 konkreten Testwerten.
  2. Automatischer LLVM-IR-Erkennungspass (`recover_magic_in_ll_file`):
     - Liest reale `.ll`-Dateien (u. a. fn04_mix_disk_params.ll, win_fn04_from_trace.ll,
       obf_cff_mix.ll), erkennt automatisch 64-Bit-`i128`-Magic-Division & `sub(n, q*d)`
       -> `urem i64 %n, 4294967291` (`0xFFFFFFFB`) und verifiziert auf 10.000 BV64-Werten.
  3. Constant-Unfolding-Pass (`unfold_constant_expr`):
     - Faltet `(a ^ b)`, `((c1 + c2) - (c1 ^ c2))`, `rotl32(c, r)`, `rotr32(c, r)`
       sowie verschachtelte Konstanten-Ausdruecke ohne `eval()`.
  4. Optionaler QF_BV-SMT-LIB2-Miter (Euklidische Eindeutigkeit: n == q*d + r & r <u d)
     und `--json`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
import re
import sys
from typing import Any, Callable, Optional, Union

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq_smt  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402


CLASSIC_DIVISORS_32: list[int] = [3, 5, 7, 10, 13, 25, 100, 1000, 0x10001, 0xFFFFFFFB]
DEFAULT_IR_FILES: list[str] = [
    "fn04_mix_disk_params.ll",
    "win_fn04_from_trace.ll",
    "obf_cff_mix.ll",
]


# ---------------------------------------------------------------------------
# 1. Granlund-Montgomery: Forward-Berechnung, Inverter & O(1)-Exaktheitsbeweis
# ---------------------------------------------------------------------------

def _magic_eval(
    n: int,
    magic: int,
    shift: int,
    bits: int,
    add_flag: bool = False,
    pre_shift: int = 0,
) -> int:
    mask = (1 << bits) - 1
    x = (n & mask) >> pre_shift
    hi = (x * magic) >> bits
    if add_flag:
        t = ((x - hi) >> 1) + hi
        return t >> shift
    return hi >> shift


def _verify_all_2w_exact(
    d: int,
    magic: int,
    shift: int,
    bits: int,
    add_flag: bool = False,
    pre_shift: int = 0,
) -> tuple[bool, Optional[dict[str, Any]]]:
    """O(1)-Beweis: gilt magic_eval(n) == n // d fuer ALLE 0 <= n < 2^bits?

    Begründung: Mit M_eff >= 2^L / d_eff ist q(n) >= floor(n / d_eff) stets erfuellt;
    der Fehler q(n) - floor(n / d_eff) erreicht sein Maximum zwingend im hoechsten
    vollen Bucket (n1 = d_eff * floor(2^w / d_eff) - 1) oder beim Maximalwert 2^w - 1.
    """
    if d <= 0:
        return False, {"reason": "non_positive_divisor"}
    mod = 1 << bits
    n_max = mod - 1
    eff_bits = bits - pre_shift
    if pre_shift > 0 and (d & ((1 << pre_shift) - 1)) != 0:
        return False, {"reason": "divisor_not_divisible_by_preshift"}
    d_eff = d >> pre_shift
    if d_eff <= 0:
        return False, {"reason": "invalid_d_eff"}

    m_eff = (1 << eff_bits) + magic if add_flag else magic
    l_exp = eff_bits + shift + (1 if add_flag else 0)
    if pre_shift > 0:
        # ((n >> pre) * M) >> (bits + shift) entspricht eff_bits-Bit-Eingabe x < 2^(bits-pre)
        l_exp = bits + shift + (1 if add_flag else 0)
        if add_flag:
            m_eff = (1 << bits) + magic
    if m_eff * d_eff < (1 << l_exp):
        return False, {
            "n": hex(d_eff),
            "expected": 1,
            "got": _magic_eval(d, magic, shift, bits, add_flag=add_flag, pre_shift=pre_shift),
            "reason": "m_eff_too_small",
        }

    # Pruefpunkte: 0, 1, d-1, d, letzter voller Bucket, Maximalwert 2^bits - 1
    x_max = (1 << eff_bits) - 1
    n_full_bucket_x = (d_eff * ((x_max + 1) // d_eff)) - 1
    check_xs = [0, 1, d_eff - 1, d_eff, n_full_bucket_x, x_max]
    for cx in check_xs:
        if 0 <= cx <= x_max:
            n_val = (cx << pre_shift) | ((1 << pre_shift) - 1) if pre_shift > 0 else cx
            got = _magic_eval(n_val, magic, shift, bits, add_flag=add_flag, pre_shift=pre_shift)
            exp = n_val // d
            if got != exp:
                return False, {"n": hex(n_val), "expected": exp, "got": got}
    # Zusaetzlich: bei pre_shift > 0 kleinsten Rest pro Bucket gegen Floor pruefen
    if pre_shift > 0:
        for cx in (0, d_eff, x_max):
            n_val = cx << pre_shift
            if n_val <= n_max:
                got = _magic_eval(n_val, magic, shift, bits, add_flag=add_flag, pre_shift=pre_shift)
                exp = n_val // d
                if got != exp:
                    return False, {"n": hex(n_val), "expected": exp, "got": got}
    return True, None


def compute_magic_unsigned(d: int, bits: int = 32) -> dict[str, Any]:
    """Berechnet (magic, shift, add_flag) fuer unsigned Division durch d mod 2^bits (Hacker's Delight)."""
    if d <= 1:
        raise ValueError(f"Divisor muss >= 2 sein, erhalten {d}")
    # Reine Zweierpotenz -> einfacher Rechtsshift
    if (d & (d - 1)) == 0:
        return {"d": d, "bits": bits, "magic": 1 << bits, "shift": d.bit_length() - 1, "add_flag": False, "pre_shift": 0, "is_pow2": True}

    limit = 1 << bits
    # Warren magicgu(nmax = 2^bits - 1, d):
    nmax = limit - 1
    p_base = bits
    for extra in range(0, bits + 2):
        l_exp = p_base + extra
        m_cand = ((1 << l_exp) + d - 1) // d
        if m_cand < limit:
            ok, _ = _verify_all_2w_exact(d, m_cand, extra, bits, add_flag=False)
            if ok:
                return {"d": d, "bits": bits, "magic": m_cand, "shift": extra, "add_flag": False, "pre_shift": 0, "is_pow2": False}
        else:
            # Add-Shift-Variante: m_cand = 2^bits + m_lo, extra >= 1
            if extra >= 1 and m_cand < (2 * limit):
                m_lo = m_cand - limit
                ok, _ = _verify_all_2w_exact(d, m_lo, extra - 1, bits, add_flag=True)
                if ok:
                    return {"d": d, "bits": bits, "magic": m_lo, "shift": extra - 1, "add_flag": True, "pre_shift": 0, "is_pow2": False}
    raise RuntimeError(f"Kein Magic-Multiplier fuer d={d}, bits={bits} gefunden (nmax={nmax})")


def invert_magic_unsigned(
    magic: int,
    shift: int,
    bits: int = 32,
    add_flag: bool = False,
    pre_shift: int = 0,
    verify_samples: int = 50000,
    seed: int = 20261223,
) -> dict[str, Any]:
    """Rekonstruiert den exakten Divisor d aus (magic, shift, add_flag, pre_shift)."""
    if magic <= 0 or shift < 0 or pre_shift < 0 or pre_shift >= bits:
        return {
            "status": "unresolved",
            "divisor": None,
            "bits": bits,
            "magic": hex(magic),
            "shift": shift,
            "add_flag": add_flag,
            "pre_shift": pre_shift,
            "exact_all_2w": False,
            "verified_vectors": 0,
            "reason": "invalid_parameters",
        }

    m_eff = (1 << bits) + magic if add_flag else magic
    l_exp = bits + shift + (1 if add_flag else 0)
    two_l = 1 << l_exp

    if m_eff >= two_l:
        return {
            "status": "unresolved",
            "divisor": None,
            "bits": bits,
            "magic": hex(magic),
            "shift": shift,
            "add_flag": add_flag,
            "pre_shift": pre_shift,
            "exact_all_2w": False,
            "verified_vectors": 0,
            "reason": "magic_exceeds_shift_scale",
        }

    d_floor = two_l // m_eff
    d_ceil = (two_l + m_eff - 1) // m_eff
    candidates_eff: list[int] = []
    for c in (d_ceil, d_floor, d_ceil + 1, d_floor - 1):
        if c >= 1 and c not in candidates_eff:
            candidates_eff.append(c)

    matched_d: Optional[int] = None
    last_ce: Optional[dict[str, Any]] = None
    for d_eff in candidates_eff:
        d_full = d_eff << pre_shift
        if d_full >= (1 << bits):
            continue
        ok, ce = _verify_all_2w_exact(d_full, magic, shift, bits, add_flag=add_flag, pre_shift=pre_shift)
        if ok:
            matched_d = d_full
            break
        last_ce = ce

    if matched_d is None:
        return {
            "status": "unresolved",
            "divisor": None,
            "bits": bits,
            "magic": hex(magic),
            "shift": shift,
            "add_flag": add_flag,
            "pre_shift": pre_shift,
            "exact_all_2w": False,
            "verified_vectors": 0,
            "counterexample": last_ce,
            "reason": "no_exact_divisor_for_all_2w",
        }

    # Zusaetzliche konkrete Stichprobe (Randfaelle + verify_samples Zufallswerte)
    mod = 1 << bits
    mask = mod - 1
    edges = [
        0, 1, 2,
        max(0, matched_d - 1), matched_d, min(mask, matched_d + 1),
        min(mask, max(0, 2 * matched_d - 1)), min(mask, 2 * matched_d),
        mask - 1, mask, 1 << (bits - 1), (1 << (bits - 1)) - 1,
    ]
    rng = random.Random(seed ^ matched_d)
    checked = 0
    ok_samples = True
    for n in edges:
        checked += 1
        if _magic_eval(n, magic, shift, bits, add_flag=add_flag, pre_shift=pre_shift) != (n // matched_d):
            ok_samples = False
            break
    if ok_samples:
        for _ in range(verify_samples):
            n = rng.getrandbits(bits)
            checked += 1
            q = _magic_eval(n, magic, shift, bits, add_flag=add_flag, pre_shift=pre_shift)
            rem = n - q * matched_d
            if q != (n // matched_d) or rem != (n % matched_d):
                ok_samples = False
                break

    return {
        "status": "resolved" if ok_samples else "unresolved",
        "divisor": matched_d,
        "divisor_hex": hex(matched_d),
        "bits": bits,
        "magic": magic,
        "magic_hex": hex(magic),
        "shift": shift,
        "total_shift": l_exp,
        "add_flag": add_flag,
        "pre_shift": pre_shift,
        "exact_all_2w": ok_samples,
        "verified_vectors": checked,
        "modulo_identity": f"x - q * {matched_d} == x % {matched_d}",
        "division_identity": f"q == x udiv {matched_d}",
    }


def build_magic_div_smt2(
    d: int,
    magic: int,
    shift: int,
    bits: int = 32,
    add_flag: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Erzeugt validierten QF_BV-SMT-LIB2-Miter via Euklidischer Eindeutigkeit (n == q*d + r & r <u d)."""
    w2 = bits * 2
    s_w = eq_smt.smt_sort(bits)
    m_c = eq_smt.smt_const(magic, w2)
    d_c = eq_smt.smt_const(d, bits)
    hi_expr = f"((_ extract {w2 - 1} {bits}) (bvmul ((_ zero_extend {bits}) n) {m_c}))"
    if add_flag:
        q_expr = f"(bvlshr (bvadd (bvlshr (bvsub n {hi_expr}) {eq_smt.smt_const(1, bits)}) {hi_expr}) {eq_smt.smt_const(shift, bits)})"
    else:
        q_expr = f"(bvlshr {hi_expr} {eq_smt.smt_const(shift, bits)})"

    lines = [
        f"; Granlund-Montgomery Magic-Division-Beweis: d = {d} ({hex(d)}), M = {hex(magic)}, shift = {shift}, add = {add_flag}",
        "; Euklidische Eindeutigkeit: (n == q*d + r) und (r <_u d) => q = n udiv d, r = n urem d",
        "(set-logic QF_BV)",
        '(set-info :source "re_lab/magic_div_and_const_pass.py")',
        "(set-info :status unsat)",
        "",
        f"(declare-const n {s_w})",
        f"(define-fun q_magic () {s_w}",
        f"  {q_expr})",
        f"(define-fun r_magic () {s_w}",
        f"  (bvsub n (bvmul q_magic {d_c})))",
        "",
        f"(assert (not (and (= (bvadd (bvmul q_magic {d_c}) r_magic) n) (bvult r_magic {d_c}))))",
        "(check-sat)",
    ]
    text = "\n".join(lines) + "\n"
    return text, eq_smt.validate_smt2(text)


# ---------------------------------------------------------------------------
# 2. Automatischer LLVM-IR-Pass fuer echte .ll-Dateien (fn04 / win_fn04 / cff_mix)
# ---------------------------------------------------------------------------

def _is_int_lit(tok: str) -> bool:
    return bool(re.fullmatch(r"-?\d+", tok))


def recover_magic_in_ll_file(path: Path, verify_samples: int = 10000) -> dict[str, Any]:
    """Erkennt Magic-Division & Modulo in einer SSA-LLVM-IR-Datei (ohne Hardcoding!)."""
    text = path.read_text(encoding="utf-8")
    fn = ssa_opt.parse_opt_ir(text)
    findings: list[dict[str, Any]] = []
    rewritten_blocks: list[str] = []

    for blk in fn.blocks.values():
            defs: dict[str, ssa_opt.OptInst] = {inst.lhs: inst for inst in blk.insts if inst.lhs}
            # Hilfsfunktion: hole konstanten i64/i128-Wert einer SSA-Referenz oder eines Literals
            def const_of(tok: str) -> Optional[int]:
                if _is_int_lit(tok):
                    return int(tok, 10)
                di = defs.get(tok)
                if di and di.op == "zext" and len(di.args) >= 2 and _is_int_lit(di.args[1]):
                    return int(di.args[1], 10)
                return None

            def zext_src(tok: str) -> Optional[tuple[str, int]]:
                di = defs.get(tok)
                if di and di.op == "zext" and len(di.args) >= 2 and di.args[0].startswith("i"):
                    return di.args[1], int(di.args[0][1:])
                return None

            # Suche Pattern:
            #   %hi = trunc i{2w} (lshr i{2w} (mul i{2w} (zext %n), M), w) to i{w}
            #   %q  = lshr i{w} %hi, s
            # Optional Modulo:
            #   %qd = mul i{w} %q, d
            #   %r  = sub i{w} %n, %qd
            raw_lines = text.splitlines()
            for inst in blk.insts:
                if inst.op != "lshr" or not inst.ty.startswith("i"):
                    continue
                w = int(inst.ty[1:])
                if w not in (32, 64) or len(inst.args) != 2 or not _is_int_lit(inst.args[1]):
                    continue
                shift_s = int(inst.args[1], 10)
                hi_ref = inst.args[0]
                hi_inst = defs.get(hi_ref)
                if not hi_inst or hi_inst.op != "trunc" or len(hi_inst.args) != 2:
                    continue
                src_w2_ty, lshr2_ref = hi_inst.args
                if src_w2_ty != f"i{2 * w}":
                    continue
                lshr2 = defs.get(lshr2_ref)
                if not lshr2 or lshr2.op != "lshr" or lshr2.ty != f"i{2 * w}" or not _is_int_lit(lshr2.args[1]):
                    continue
                if int(lshr2.args[1], 10) != w:
                    continue
                mul2 = defs.get(lshr2.args[0])
                if not mul2 or mul2.op != "mul" or mul2.ty != f"i{2 * w}":
                    continue

                a, b = mul2.args
                ca, cb = const_of(a), const_of(b)
                if ca is not None and cb is None:
                    magic_val, n_ext_ref = ca, b
                elif cb is not None and ca is None:
                    magic_val, n_ext_ref = cb, a
                else:
                    continue
                n_info = zext_src(n_ext_ref)
                if not n_info or n_info[1] != w:
                    continue
                n_reg = n_info[0]

                inv = invert_magic_unsigned(magic_val, shift_s, bits=w, add_flag=False, verify_samples=verify_samples)
                if inv["status"] != "resolved":
                    continue
                d_rec = inv["divisor"]

                # Pruefe auf anschliessendes x - q * d == x % d
                rem_reg: Optional[str] = None
                mul_qd_reg: Optional[str] = None
                for sub_inst in blk.insts:
                    if sub_inst.op == "sub" and sub_inst.ty == f"i{w}" and sub_inst.args[0] == n_reg:
                        m_inst = defs.get(sub_inst.args[1])
                        if m_inst and m_inst.op == "mul" and m_inst.ty == f"i{w}":
                            ma, mb = m_inst.args
                            if (ma == inst.lhs and const_of(mb) == d_rec) or (mb == inst.lhs and const_of(ma) == d_rec):
                                rem_reg = sub_inst.lhs
                                mul_qd_reg = m_inst.lhs
                                break

                # Vorher/Nachher-IR-Ausschnitt sammeln
                drop_regs = {lshr2.lhs, hi_inst.lhs, inst.lhs}
                if const_of(a) is not None and a in defs:
                    drop_regs.add(a)
                if const_of(b) is not None and b in defs:
                    drop_regs.add(b)
                if n_ext_ref in defs:
                    drop_regs.add(n_ext_ref)
                drop_regs.add(mul2.lhs)
                if rem_reg and mul_qd_reg:
                    drop_regs.add(mul_qd_reg)
                    drop_regs.add(rem_reg)

                before_snippet = [ln.strip() for ln in raw_lines if any(ln.strip().startswith(f"{r} =") for r in sorted(drop_regs))]
                if rem_reg:
                    after_line = f"{rem_reg} = urem i{w} {n_reg}, {d_rec} ; recovered from M={hex(magic_val)}, shr={w}+{shift_s}={w + shift_s} (d={hex(d_rec)})"
                else:
                    after_line = f"{inst.lhs} = udiv i{w} {n_reg}, {d_rec} ; recovered from M={hex(magic_val)}, shr={w}+{shift_s}={w + shift_s} (d={hex(d_rec)})"

                smt_text, smt_chk = build_magic_div_smt2(d_rec, magic_val, shift_s, bits=w, add_flag=False)
                findings.append(
                    {
                        "func": fn.name,
                        "block": blk.label,
                        "bits": w,
                        "dividend_reg": n_reg,
                        "quotient_reg": inst.lhs,
                        "remainder_reg": rem_reg,
                        "magic": magic_val,
                        "magic_hex": hex(magic_val),
                        "shift_low": w,
                        "shift_high": shift_s,
                        "total_shift": w + shift_s,
                        "recovered_divisor": d_rec,
                        "recovered_divisor_hex": hex(d_rec),
                        "kind": "urem" if rem_reg else "udiv",
                        "before_inst_count": len(before_snippet),
                        "after_inst_count": 1,
                        "before_ir": before_snippet,
                        "after_ir": after_line,
                        "exact_all_2w": inv["exact_all_2w"],
                        "verified_vectors": inv["verified_vectors"],
                        "smt2_valid": smt_chk["valid"],
                    }
                )
                rewritten_blocks.append(after_line)

    return {
        "file": str(path),
        "finding_count": len(findings),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. Constant-Unfolding-Pass (ohne eval())
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _CNode:
    kind: str  # "num" | "un" | "bin" | "call"
    val: Any
    args: tuple["_CNode", ...] = ()


def _c_tokenize(text: str) -> list[tuple[str, str]]:
    toks: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch in "(),~+-*&|^":
            toks.append(("OP", ch))
            i += 1
        elif ch == "<" and i + 1 < n and text[i + 1] == "<":
            toks.append(("OP", "<<"))
            i += 2
        elif ch == ">" and i + 1 < n and text[i + 1] == ">":
            toks.append(("OP", ">>"))
            i += 2
        elif ch.isdigit():
            j = i
            if text[j] == "0" and j + 1 < n and text[j + 1] in "xXbBoO":
                j += 2
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
            else:
                while j < n and (text[j].isdigit() or text[j] == "_"):
                    j += 1
            toks.append(("NUM", text[i:j].replace("_", "")))
            i = j
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            toks.append(("ID", text[i:j]))
            i = j
        else:
            raise ValueError(f"Unerwartetes Zeichen {ch!r} in Konstanten-Ausdruck")
    return toks


def _c_parse(text: str) -> _CNode:
    toks = _c_tokenize(text)
    pos = 0

    def peek() -> Optional[tuple[str, str]]:
        return toks[pos] if pos < len(toks) else None

    def eat(val: Optional[str] = None) -> tuple[str, str]:
        nonlocal pos
        if pos >= len(toks):
            raise ValueError("Unerwartetes Ende in Konstanten-Ausdruck")
        t = toks[pos]
        if val is not None and t[1] != val:
            raise ValueError(f"Erwartet {val!r}, erhalten {t[1]!r}")
        pos += 1
        return t

    def bin_level(nxt: Callable[[], _CNode], ops: set[str]) -> _CNode:
        lhs = nxt()
        while True:
            t = peek()
            if t and t[0] == "OP" and t[1] in ops:
                op = eat()[1]
                rhs = nxt()
                lhs = _CNode("bin", op, (lhs, rhs))
            else:
                break
        return lhs

    def p_or() -> _CNode:
        return bin_level(p_xor, {"|"})

    def p_xor() -> _CNode:
        return bin_level(p_and, {"^"})

    def p_and() -> _CNode:
        return bin_level(p_sh, {"&"})

    def p_sh() -> _CNode:
        return bin_level(p_add, {"<<", ">>"})

    def p_add() -> _CNode:
        return bin_level(p_mul, {"+", "-"})

    def p_mul() -> _CNode:
        return bin_level(p_un, {"*"})

    def p_un() -> _CNode:
        t = peek()
        if t and t[0] == "OP" and t[1] in ("+", "-", "~"):
            op = eat()[1]
            a = p_un()
            return a if op == "+" else _CNode("un", op, (a,))
        return p_prim()

    def p_prim() -> _CNode:
        t = peek()
        if t is None:
            raise ValueError("Operand erwartet")
        if t[0] == "NUM":
            eat()
            return _CNode("num", int(t[1], 0))
        if t[0] == "ID":
            fn = eat()[1]
            eat("(")
            args = [p_or()]
            while peek() and peek()[1] == ",":
                eat(",")
                args.append(p_or())
            eat(")")
            return _CNode("call", fn, tuple(args))
        if t[0] == "OP" and t[1] == "(":
            eat("(")
            node = p_or()
            eat(")")
            return node
        raise ValueError(f"Unerwartetes Token {t!r}")

    root = p_or()
    if pos != len(toks):
        raise ValueError(f"Unerwartetes Rest-Token {toks[pos]!r}")
    return root


def _c_nodes(n: _CNode) -> int:
    return 1 + sum(_c_nodes(a) for a in n.args)


def _c_eval(n: _CNode, bits: int) -> int:
    mask = (1 << bits) - 1
    if n.kind == "num":
        return int(n.val) & mask
    if n.kind == "un":
        a = _c_eval(n.args[0], bits)
        return (-a) & mask if n.val == "-" else (~a) & mask
    if n.kind == "bin":
        l = _c_eval(n.args[0], bits)
        r = _c_eval(n.args[1], bits)
        op = n.val
        if op == "+":
            return (l + r) & mask
        if op == "-":
            return (l - r) & mask
        if op == "*":
            return (l * r) & mask
        if op == "&":
            return l & r
        if op == "|":
            return l | r
        if op == "^":
            return l ^ r
        if op == "<<":
            return (l << (r & (bits - 1))) & mask
        if op == ">>":
            return (l >> (r & (bits - 1))) & mask
    if n.kind == "call":
        fn = n.val
        if fn in ("rotl32", "rotr32", "rotl64", "rotr64"):
            if len(n.args) != 2:
                raise ValueError(f"{fn} erwartet 2 Argumente")
            w = 32 if fn.endswith("32") else 64
            mw = (1 << w) - 1
            x = _c_eval(n.args[0], w)
            r = _c_eval(n.args[1], w) & (w - 1)
            if r == 0:
                return x & mask
            if fn.startswith("rotl"):
                res = ((x << r) | (x >> (w - r))) & mw
            else:
                res = ((x >> r) | (x << (w - r))) & mw
            return res & mask
        raise ValueError(f"Unbekannte Konstanten-Funktion: {fn!r}")
    raise ValueError(f"Unbekannter Knoten: {n!r}")


def _c_to_smt2(n: _CNode, bits: int) -> str:
    if n.kind == "num":
        return eq_smt.smt_const(int(n.val), bits)
    if n.kind == "un":
        a = _c_to_smt2(n.args[0], bits)
        if n.val == "~":
            return f"(bvnot {a})"
        return f"(bvsub {eq_smt.smt_const(0, bits)} {a})"
    if n.kind == "bin":
        l = _c_to_smt2(n.args[0], bits)
        r = _c_to_smt2(n.args[1], bits)
        m = {"+": "bvadd", "-": "bvsub", "*": "bvmul", "&": "bvand", "|": "bvor", "^": "bvxor", "<<": "bvshl", ">>": "bvlshr"}
        return f"({m[n.val]} {l} {r})"
    if n.kind == "call" and n.val in ("rotl32", "rotr32", "rotl64", "rotr64"):
        w = 32 if n.val.endswith("32") else 64
        x = _c_to_smt2(n.args[0], w)
        r = _c_eval(n.args[1], w) & (w - 1)
        if n.val.startswith("rotl"):
            return f"((_ rotate_left {r}) {x})"
        return f"(bvor (bvlshr {x} {eq_smt.smt_const(r, w)}) (bvshl {x} {eq_smt.smt_const((w - r) & (w - 1), w)}))"
    raise ValueError(f"SMT2 nicht unterstuetzt fuer: {n!r}")


def unfold_constant_expr(expr_text: str, bits: int = 32, emit_smt2: bool = False) -> dict[str, Any]:
    ast = _c_parse(expr_text)
    val = _c_eval(ast, bits)
    res: dict[str, Any] = {
        "expr": expr_text,
        "bits": bits,
        "raw_nodes": _c_nodes(ast),
        "folded_nodes": 1,
        "value_dec": val,
        "value_hex": hex(val),
    }
    if emit_smt2:
        s_w = eq_smt.smt_sort(bits)
        smt_lines = [
            f"; Constant-Unfolding-Check: {expr_text} == {hex(val)}",
            "(set-logic QF_BV)",
            '(set-info :source "re_lab/magic_div_and_const_pass.py")',
            "(set-info :status unsat)",
            "",
            f"(define-fun const_orig () {s_w} {_c_to_smt2(ast, bits)})",
            f"(define-fun const_folded () {s_w} {eq_smt.smt_const(val, bits)})",
            "(assert (not (= const_orig const_folded)))",
            "(check-sat)",
        ]
        smt_text = "\n".join(smt_lines) + "\n"
        res["smt2"] = smt_text
        res["smt2_check"] = eq_smt.validate_smt2(smt_text)
    return res


# ---------------------------------------------------------------------------
# 4. Benchmark & CLI
# ---------------------------------------------------------------------------

def run_benchmark() -> dict[str, Any]:
    classic_rows: list[dict[str, Any]] = []
    for d in CLASSIC_DIVISORS_32:
        fwd = compute_magic_unsigned(d, bits=32)
        inv = invert_magic_unsigned(
            fwd["magic"],
            fwd["shift"],
            bits=32,
            add_flag=fwd["add_flag"],
            verify_samples=50000,
        )
        smt_text, smt_chk = build_magic_div_smt2(d, fwd["magic"], fwd["shift"], bits=32, add_flag=fwd["add_flag"])
        _ = smt_text
        classic_rows.append(
            {
                "divisor": d,
                "divisor_hex": hex(d),
                "magic_hex": hex(fwd["magic"]),
                "shift": fwd["shift"],
                "add_flag": fwd["add_flag"],
                "recovered_divisor": inv["divisor"],
                "status": inv["status"],
                "exact_all_2w": inv["exact_all_2w"],
                "verified_vectors": inv["verified_vectors"],
                "smt2_valid": smt_chk["valid"],
            }
        )

    ir_rows = [recover_magic_in_ll_file(OUT_DIR / fn, verify_samples=10000) for fn in DEFAULT_IR_FILES]

    const_samples = [
        ("xor_const", "0x12345678 ^ 0x1669C943", 32),
        ("add_xor_const", "(0x22ECF9D + 0x32ECF9D) - (0x22ECF9D ^ 0x32ECF9D)", 32),
        ("rotl_const", "rotl32(0x45D9F3B0, 4)", 32),
        ("mixed_const", "(0xdead0000 | 0x0000beef) ^ rotl32(0x00001234, 8)", 32),
    ]
    const_rows = [
        {"id": cid, **unfold_constant_expr(cexpr, bits=cbits, emit_smt2=True)}
        for cid, cexpr, cbits in const_samples
    ]
    for cr in const_rows:
        cr.pop("smt2", None)

    neg_non_magic = invert_magic_unsigned(0x12345678, 3, bits=32, add_flag=False)

    return {
        "classic_total": len(classic_rows),
        "classic_resolved": sum(1 for r in classic_rows if r["status"] == "resolved" and r["recovered_divisor"] == r["divisor"]),
        "classic": classic_rows,
        "ir_files_total": len(ir_rows),
        "ir_files_with_magic": sum(1 for r in ir_rows if r["finding_count"] > 0),
        "ir_findings": ir_rows,
        "constant_unfolding": const_rows,
        "non_magic_negative": neg_non_magic,
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Granlund-Montgomery Magic-Div/Mod-Recovery & Constant Unfolding.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--invert-magic", action="store_true", help="Rekonstruiert Divisor d aus --magic und --shift")
    mode.add_argument("--scan-ir", type=str, help="Scannt eine .ll-Datei nach Magic-Division/Modulo")
    mode.add_argument("--unfold", type=str, help="Faltet einen konstanten Ausdruck")
    mode.add_argument("--bench", action="store_true", help="Fuehrt die gesamte Suite (10 Klassiker + 3 .ll + Unfolding) aus")
    ap.add_argument("--magic", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--shift", type=int, default=None)
    ap.add_argument("--bits", type=int, default=32)
    ap.add_argument("--add-flag", action="store_true")
    ap.add_argument("--pre-shift", type=int, default=0)
    ap.add_argument("--smt2", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.bench:
        b = run_benchmark()
        if args.json:
            print(json.dumps(b, indent=2, ensure_ascii=False))
        else:
            print(f"Klassische Magic-Divisoren (BV32): {b['classic_resolved']}/{b['classic_total']} exakt")
            for r in b["classic"]:
                print(
                    f"  d={r['divisor']:>10} ({r['divisor_hex']:<10}) M={r['magic_hex']:<11} "
                    f"sh={r['shift']:<2} add={str(r['add_flag']):<5} -> {r['status']} ({r['verified_vectors']} checks)"
                )
            print(f"\nReale LLVM-IR-Funde: {b['ir_files_with_magic']}/{b['ir_files_total']} Dateien")
            for ir in b["ir_findings"]:
                for f in ir["findings"]:
                    print(f"  {Path(ir['file']).name}: {f['after_ir']} ({f['before_inst_count']} -> {f['after_inst_count']} Inst.)")
            print("\nConstant-Unfolding:")
            for c in b["constant_unfolding"]:
                print(f"  {c['id']:<14} {c['raw_nodes']}n -> 1n | {c['value_hex']} ({c['value_dec']})")
            print(f"\nNegativtest (nicht-magic M): {b['non_magic_negative']['status']} ({b['non_magic_negative']['reason']})")
        return 0

    if args.invert_magic:
        if args.magic is None or args.shift is None:
            ap.error("--invert-magic benoetigt --magic und --shift")
        res = invert_magic_unsigned(args.magic, args.shift, bits=args.bits, add_flag=args.add_flag, pre_shift=args.pre_shift)
        if args.smt2 and res["status"] == "resolved":
            smt_t, smt_c = build_magic_div_smt2(res["divisor"], args.magic, args.shift, bits=args.bits, add_flag=args.add_flag)
            res["smt2"] = smt_t
            res["smt2_check"] = smt_c
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        elif args.smt2 and res.get("smt2"):
            print(res["smt2"], end="")
        else:
            print(f"status={res['status']} divisor={res['divisor']} ({res.get('divisor_hex')}) exact_all_2w={res['exact_all_2w']}")
        return 0

    if args.scan_ir:
        res = recover_magic_in_ll_file(Path(args.scan_ir))
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else "\n".join(f["after_ir"] for f in res["findings"]))
        return 0

    res = unfold_constant_expr(args.unfold, bits=args.bits, emit_smt2=args.smt2)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.smt2 and res.get("smt2"):
        print(res["smt2"], end="")
    else:
        print(f"{res['expr']} == {res['value_hex']} ({res['value_dec']}) [{res['raw_nodes']}n -> 1n]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
