#!/usr/bin/env python3
"""LLVM-style KnownBits-, Interval- und SCCP-Optimizer mit Z3-QF_BV-Soundness-Beweis.

Analysiert eine saubere Untermenge von SSA-LLVM-IR (`add`, `sub`, `mul`, `and`,
`or`, `xor`, `shl`, `lshr`, `ashr`, `zext`, `trunc`, `icmp`, `select`, `br`,
`phi`, `ret`, `urem`) ueber das reduzierte Produkt aus:
  1. 3-wertigen `KnownBits` (`known_zero`, `known_one`, Invariante `kz & ko == 0`)
  2. Unsigned-/Signed-Intervallen `[u_lo, u_hi]` x `[s_lo, s_hi]`
  3. Sparse Conditional Constant Propagation (`SCCP`) inkl. ausführbarer CFG-Kanten

Fuehrt ausschliesslich beweisbare Rewrites durch (Konstantenfaltung, Streichen
redundanter `and`/`or`-Masken, `or`-Masken-Verkleinerung, `xor`-/`add`-/`sub`-
Identitaeten, `icmp`/`select`/`br`-Faltung inkl. Dead-Block-Pruning, `phi`-Kollaps
und DCE) und beweist jeden Rewrite sowie die Gesamt-Aequivalenz `before == after`
formal mit Z3 `QF_BV` (`unsat`, frischer `z3.Context()`).

Enthaelt einen Negativtest, bei dem eine manuell injizierte unsounde
Masken-Streichung sowie eine Transfer-Verletzung von Z3 sofort als `sat` mit
konkretem Gegenbeispiel abgelehnt werden.

Verwendung:
  python3 -B re_lab/llvm_knownbits_optimizer.py --bench [--json]
  python3 -B re_lab/llvm_knownbits_optimizer.py --ir re_lab/out/toy_vm_x64_bitwise_merged.ll [--json]
  python3 -B re_lab/llvm_knownbits_optimizer.py --bench --json --no-venv
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
OUT_DIR = LAB_DIR / "out"
VENV_PY = ROOT_DIR / ".venv" / "bin" / "python"

TY_BITS: dict[str, int] = {
    "i1": 1,
    "i8": 8,
    "i16": 16,
    "i32": 32,
    "i64": 64,
    "i128": 128,
}
SUPPORTED_BINOPS = frozenset(
    {"add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "ashr", "urem"}
)
SUPPORTED_CASTS = frozenset({"zext", "trunc"})
SUPPORTED_ICMPS = frozenset(
    {"eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"}
)
INT_RE = re.compile(r"^-?\d+$")
HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
REAL_BENCH_FILES = (
    "win_fn04_from_trace.ll",
    "obf_cff_mix.ll",
    "toy_vm_x64_bitwise_merged.ll",
    "symexec_opaque_pruned.ll",
    "fn04_mix_disk_params.ll",
)
Z3_TIMEOUT_MS = 5000


def _ensure_venv(no_venv: bool) -> bool:
    """Delegiert bei fehlendem `z3` automatisch an `.venv/bin/python -B`."""
    try:
        import z3 as _z3  # noqa: F401
        return True
    except ImportError:
        if no_venv or not VENV_PY.is_file():
            return False
        if os.environ.get("VMP_KB_DELEGATED") == "1":
            return False
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["VMP_KB_DELEGATED"] = "1"
        os.execve(str(VENV_PY), [str(VENV_PY), "-B", str(Path(__file__).resolve()), *sys.argv[1:]], env)
    return False


# ---------------------------------------------------------------------------
# Bitvektor-Hilfsfunktionen
# ---------------------------------------------------------------------------


def _mask(width: int) -> int:
    """Liefert die Bitmaske `(1 << width) - 1`."""
    return (1 << width) - 1


def _sign_bit(width: int) -> int:
    """Liefert das Vorzeichenbit `1 << (width - 1)`."""
    return 1 << (width - 1)


def _s_min(width: int) -> int:
    """Liefert den kleinsten vorzeichenbehafteten `width`-Bit-Wert."""
    return -(1 << (width - 1))


def _s_max(width: int) -> int:
    """Liefert den groessten vorzeichenbehafteten `width`-Bit-Wert."""
    return (1 << (width - 1)) - 1


def _to_u(val: int, width: int) -> int:
    """Konvertiert einen Integer modulo `2^width` in den unsigned-Bereich."""
    return val & _mask(width)


def _to_s(val: int, width: int) -> int:
    """Konvertiert einen `width`-Bit-Wert in den signed-Zweierkomplementbereich."""
    u = val & _mask(width)
    sb = _sign_bit(width)
    return u - (1 << width) if (u & sb) else u


def _is_const(tok: str) -> bool:
    """Prueft, ob ein IR-Operand eine Integer- oder Bool-Konstante ist."""
    return tok in ("true", "false") or bool(INT_RE.match(tok)) or bool(HEX_RE.match(tok))


def _parse_const(tok: str, width: int) -> int:
    """Parst ein Konstanten-Token modulo `2^width`."""
    if tok == "true":
        return 1
    if tok == "false":
        return 0
    if tok.startswith("0x") or tok.startswith("0X"):
        return int(tok, 16) & _mask(width)
    return int(tok, 10) & _mask(width)


def _fmt_const(val: int, width: int) -> str:
    """Formatiert eine Konstante fuer die LLVM-IR-Ausgabe."""
    u = val & _mask(width)
    if width == 1:
        return "true" if u else "false"
    return str(u)


def _ty_bits(ty: str) -> int:
    """Liefert die Bitbreite zu einem unterstuetzten LLVM-Integer-Typ."""
    if ty not in TY_BITS:
        raise ValueError(f"Nicht unterstuetzter Typ: {ty!r}")
    return TY_BITS[ty]


# ---------------------------------------------------------------------------
# Abstrakte Domaenen: KnownBits und Interval (reduziertes Produkt)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KnownBits:
    """3-wertige KnownBits-Domaene (`0`, `1`, `?`) mit Invariante `kz & ko == 0`."""

    width: int
    known_zero: int
    known_one: int

    def __post_init__(self) -> None:
        """Prueft die Soundness-Invarianten auf Bitbreite und Disjunktheit."""
        m = _mask(self.width)
        if not (0 <= self.known_zero <= m and 0 <= self.known_one <= m):
            raise ValueError(
                f"KnownBits ausserhalb [{0}, {hex(m)}]: kz={hex(self.known_zero)}, ko={hex(self.known_one)}"
            )
        if (self.known_zero & self.known_one) != 0:
            raise ValueError(
                f"KnownBits-Konflikt: kz={hex(self.known_zero)} & ko={hex(self.known_one)} != 0"
            )

    @staticmethod
    def top(width: int) -> KnownBits:
        """Erzeugt den unbestimmten Top-Wert (alle Bits unbekannt)."""
        return KnownBits(width, 0, 0)

    @staticmethod
    def const(width: int, value: int) -> KnownBits:
        """Erzeugt einen exakten konstanten KnownBits-Wert."""
        m = _mask(width)
        u = value & m
        return KnownBits(width, m & ~u, u)

    def is_constant(self) -> bool:
        """Gibt `True` zurueck, wenn alle Bits eindeutig bekannt sind."""
        return (self.known_zero | self.known_one) == _mask(self.width)

    def const_value(self) -> int:
        """Liefert den konstanten unsigned-Wert (nur gueltig bei `is_constant()`)."""
        if not self.is_constant():
            raise ValueError("KnownBits ist nicht konstant.")
        return self.known_one

    def known_bit_count(self) -> int:
        """Zaehlt die Anzahl der sicher bekannten Bits (`0` oder `1`)."""
        return (self.known_zero | self.known_one).bit_count()

    def join(self, other: KnownBits) -> KnownBits:
        """Bildet die Join-Vereinigung (groebere, sichere Ueberapproximation)."""
        assert self.width == other.width
        return KnownBits(
            self.width,
            self.known_zero & other.known_zero,
            self.known_one & other.known_one,
        )

    def meet(self, other: KnownBits) -> Optional[KnownBits]:
        """Bildet den Meet-Schnitt; gibt `None` bei Widerspruch zurueck."""
        assert self.width == other.width
        kz = self.known_zero | other.known_zero
        ko = self.known_one | other.known_one
        if (kz & ko) != 0:
            return None
        return KnownBits(self.width, kz, ko)


@dataclass(frozen=True)
class Interval:
    """Simultanes unsigned- und signed-Intervall `[u_lo, u_hi] x [s_lo, s_hi]`."""

    width: int
    u_lo: int
    u_hi: int
    s_lo: int
    s_hi: int

    def __post_init__(self) -> None:
        """Prueft Gueltigkeit der unsigned- und signed-Grenzen."""
        m = _mask(self.width)
        smn, smx = _s_min(self.width), _s_max(self.width)
        if not (0 <= self.u_lo <= self.u_hi <= m):
            raise ValueError(
                f"Ungueltiges unsigned-Intervall [{self.u_lo}, {self.u_hi}] fuer i{self.width}"
            )
        if not (smn <= self.s_lo <= self.s_hi <= smx):
            raise ValueError(
                f"Ungueltiges signed-Intervall [{self.s_lo}, {self.s_hi}] fuer i{self.width}"
            )

    @staticmethod
    def top(width: int) -> Interval:
        """Erzeugt das vollstaendige unbeschraenkte Intervall fuer `width` Bits."""
        return Interval(width, 0, _mask(width), _s_min(width), _s_max(width))

    @staticmethod
    def const(width: int, value: int) -> Interval:
        """Erzeugt ein Punktintervall fuer eine exakte Konstante."""
        u = _to_u(value, width)
        s = _to_s(u, width)
        return Interval(width, u, u, s, s)

    def join(self, other: Interval) -> Interval:
        """Bildet die sichere Intervall-Huelle (Join)."""
        assert self.width == other.width
        return Interval(
            self.width,
            min(self.u_lo, other.u_lo),
            max(self.u_hi, other.u_hi),
            min(self.s_lo, other.s_lo),
            max(self.s_hi, other.s_hi),
        )

    def meet(self, other: Interval) -> Optional[Interval]:
        """Bildet den Intervall-Schnitt; gibt `None` bei leerem Schnitt zurueck."""
        assert self.width == other.width
        u_lo = max(self.u_lo, other.u_lo)
        u_hi = min(self.u_hi, other.u_hi)
        s_lo = max(self.s_lo, other.s_lo)
        s_hi = min(self.s_hi, other.s_hi)
        if u_lo > u_hi or s_lo > s_hi:
            return None
        return Interval(self.width, u_lo, u_hi, s_lo, s_hi)

    def to_known_bits(self) -> KnownBits:
        """Extrahiert gemeinsame High-Bit-Praefixe aus unsigned- und signed-Grenzen."""
        w = self.width
        m = _mask(w)
        # Unsigned gemeinsames Praefix
        u_diff = self.u_lo ^ self.u_hi
        if u_diff == 0:
            kb_u = KnownBits.const(w, self.u_lo)
        else:
            u_var = (1 << u_diff.bit_length()) - 1
            u_fix = m & ~u_var
            kb_u = KnownBits(w, (~self.u_lo) & u_fix, self.u_lo & u_fix)
        # Signed gemeinsames Praefix (nur eindeutig bei gleichem Vorzeichen)
        if self.s_lo >= 0 or self.s_hi < 0:
            lo_u = _to_u(self.s_lo, w)
            hi_u = _to_u(self.s_hi, w)
            s_diff = lo_u ^ hi_u
            if s_diff == 0:
                kb_s = KnownBits.const(w, lo_u)
            else:
                s_var = (1 << s_diff.bit_length()) - 1
                s_fix = m & ~s_var
                kb_s = KnownBits(w, (~lo_u) & s_fix, lo_u & s_fix)
            merged = kb_u.meet(kb_s)
            return merged if merged is not None else kb_u
        return kb_u


@dataclass(frozen=True)
class AbsVal:
    """Reduziertes Produkt aus `KnownBits` und `Interval`."""

    kb: KnownBits
    iv: Interval

    @staticmethod
    def top(width: int) -> AbsVal:
        """Erzeugt den Top-Wert (unbekannte Bits, volles Intervall)."""
        return AbsVal(KnownBits.top(width), Interval.top(width))

    @staticmethod
    def const(width: int, value: int) -> AbsVal:
        """Erzeugt einen exakten konstanten abstrakten Wert."""
        return AbsVal(KnownBits.const(width, value), Interval.const(width, value))

    @staticmethod
    def from_parts(kb: KnownBits, iv: Interval) -> AbsVal:
        """Reduziert `(kb, iv)` gegenseitig bis zum Fixpunkt."""
        w = kb.width
        m = _mask(w)
        sb = _sign_bit(w)
        cur_kb = kb
        cur_iv = iv
        for _ in range(3):
            # KnownBits -> Interval
            u_lo = cur_kb.known_one
            u_hi = (~cur_kb.known_zero) & m
            if cur_kb.known_zero & sb:
                s_lo, s_hi = u_lo, u_hi
            elif cur_kb.known_one & sb:
                s_lo, s_hi = _to_s(u_lo, w), _to_s(u_hi, w)
            else:
                mag_mask = sb - 1
                s_lo = -sb | (cur_kb.known_one & mag_mask)
                s_hi = (~cur_kb.known_zero) & mag_mask
            iv_from_kb = Interval(w, u_lo, u_hi, s_lo, s_hi)
            nxt_iv = cur_iv.meet(iv_from_kb)
            if nxt_iv is None:
                # Defensiv: bei Inkonsistenz sicher auf KnownBits-Huelle zurueckfallen
                nxt_iv = cur_iv.join(iv_from_kb)
            # Interval -> KnownBits
            kb_from_iv = nxt_iv.to_known_bits()
            nxt_kb = cur_kb.meet(kb_from_iv)
            if nxt_kb is None:
                nxt_kb = cur_kb.join(kb_from_iv)
            if nxt_kb == cur_kb and nxt_iv == cur_iv:
                break
            cur_kb, cur_iv = nxt_kb, nxt_iv
        return AbsVal(cur_kb, cur_iv)

    def join(self, other: AbsVal) -> AbsVal:
        """Bildet den sicheren Join beider Komponenten mit anschliessender Reduktion."""
        return AbsVal.from_parts(self.kb.join(other.kb), self.iv.join(other.iv))

    def is_constant(self) -> bool:
        """Gibt `True` zurueck, wenn `KnownBits` oder `Interval` eine Konstante beweist."""
        return self.kb.is_constant() or (self.iv.u_lo == self.iv.u_hi)

    def const_value(self) -> int:
        """Gibt den eindeutigen unsigned-Konstantenwert zurueck."""
        if self.kb.is_constant():
            return self.kb.const_value()
        if self.iv.u_lo == self.iv.u_hi:
            return self.iv.u_lo
        raise ValueError("AbsVal ist nicht konstant.")


# ---------------------------------------------------------------------------
# Soundness-gepruefte Transfer-Funktionen
# ---------------------------------------------------------------------------


def kb_and(a: KnownBits, b: KnownBits) -> KnownBits:
    """Exakte KnownBits-Transferregel fuer bitweises `AND`."""
    return KnownBits(a.width, a.known_zero | b.known_zero, a.known_one & b.known_one)


def kb_or(a: KnownBits, b: KnownBits) -> KnownBits:
    """Exakte KnownBits-Transferregel fuer bitweises `OR`."""
    return KnownBits(a.width, a.known_zero & b.known_zero, a.known_one | b.known_one)


def kb_xor(a: KnownBits, b: KnownBits) -> KnownBits:
    """Exakte KnownBits-Transferregel fuer bitweises `XOR`."""
    kz = (a.known_zero & b.known_zero) | (a.known_one & b.known_one)
    ko = (a.known_zero & b.known_one) | (a.known_one & b.known_zero)
    return KnownBits(a.width, kz, ko)


def _kb_add_with_carry(a: KnownBits, b: KnownBits, carry_in: int) -> KnownBits:
    """LLVM-konforme KnownBits-Addition `a + b + carry_in` (monotone Carry-Grenzen)."""
    w = a.width
    m = _mask(w)
    a_min, a_max = a.known_one, (~a.known_zero) & m
    b_min, b_max = b.known_one, (~b.known_zero) & m
    sum_min = a_min + b_min + carry_in
    sum_max = a_max + b_max + carry_in
    carry_min = (sum_min ^ a_min ^ b_min) & m
    carry_max = (sum_max ^ a_max ^ b_max) & m
    cin = KnownBits(w, (~carry_max) & m, carry_min)
    return kb_xor(kb_xor(a, b), cin)


def kb_add(a: KnownBits, b: KnownBits) -> KnownBits:
    """Sounde KnownBits-Transferregel fuer `add`."""
    return _kb_add_with_carry(a, b, 0)


def kb_sub(a: KnownBits, b: KnownBits) -> KnownBits:
    """Sounde KnownBits-Transferregel fuer `sub` via `a + (~b) + 1`."""
    nb = KnownBits(b.width, b.known_one, b.known_zero)
    return _kb_add_with_carry(a, nb, 1)


def kb_mul(a: KnownBits, b: KnownBits) -> KnownBits:
    """Sounde KnownBits-Transferregel fuer `mul` via Shift-and-Add-Partialprodukten."""
    w = a.width
    m = _mask(w)
    if a.is_constant() and b.is_constant():
        return KnownBits.const(w, (a.const_value() * b.const_value()) & m)
    acc = KnownBits.const(w, 0)
    for i in range(w):
        bit = 1 << i
        if b.known_zero & bit:
            continue
        sh_kz = ((a.known_zero << i) | ((1 << i) - 1)) & m
        sh_ko = (a.known_one << i) & m
        if b.known_one & bit:
            pp = KnownBits(w, sh_kz, sh_ko)
        else:
            pp = KnownBits(w, sh_kz, 0)
        acc = kb_add(acc, pp)
    return acc


def _kb_shl_const(a: KnownBits, s: int) -> KnownBits:
    """KnownBits-Linksshift um eine exakte nicht-negative Konstante `s`."""
    w = a.width
    if s >= w:
        return KnownBits.const(w, 0)
    m = _mask(w)
    low_zeros = (1 << s) - 1
    return KnownBits(w, ((a.known_zero << s) | low_zeros) & m, (a.known_one << s) & m)


def _kb_lshr_const(a: KnownBits, s: int) -> KnownBits:
    """KnownBits-Logik-Rechtsshift um eine exakte nicht-negative Konstante `s`."""
    w = a.width
    if s >= w:
        return KnownBits.const(w, 0)
    m = _mask(w)
    hi_zeros = m ^ (m >> s)
    return KnownBits(w, (a.known_zero >> s) | hi_zeros, a.known_one >> s)


def _kb_ashr_const(a: KnownBits, s: int) -> KnownBits:
    """KnownBits-Arithmetik-Rechtsshift um eine Konstante `s` (SMT-LIB-kompatibel)."""
    w = a.width
    eff = min(s, w - 1)
    m = _mask(w)
    sb = _sign_bit(w)
    sign_fill = m ^ (m >> eff)
    kz = a.known_zero >> eff
    ko = a.known_one >> eff
    if a.known_zero & sb:
        kz |= sign_fill
    if a.known_one & sb:
        ko |= sign_fill
    return KnownBits(w, kz, ko)


def kb_zext(a: KnownBits, dst_width: int) -> KnownBits:
    """Exakte KnownBits-Transferregel fuer `zext`."""
    hi_zeros = _mask(dst_width) ^ _mask(a.width)
    return KnownBits(dst_width, a.known_zero | hi_zeros, a.known_one)


def kb_trunc(a: KnownBits, dst_width: int) -> KnownBits:
    """Exakte KnownBits-Transferregel fuer `trunc`."""
    dm = _mask(dst_width)
    return KnownBits(dst_width, a.known_zero & dm, a.known_one & dm)


def transfer_binop(op: str, a: AbsVal, b: AbsVal) -> AbsVal:
    """Berechnet die sounde reduzierte Transferfunktion fuer eine binaere Operation."""
    w = a.kb.width
    m = _mask(w)
    smn, smx = _s_min(w), _s_max(w)

    if a.is_constant() and b.is_constant():
        av = a.const_value()
        bv = b.const_value()
        if op == "add":
            return AbsVal.const(w, av + bv)
        if op == "sub":
            return AbsVal.const(w, av - bv)
        if op == "mul":
            return AbsVal.const(w, av * bv)
        if op == "and":
            return AbsVal.const(w, av & bv)
        if op == "or":
            return AbsVal.const(w, av | bv)
        if op == "xor":
            return AbsVal.const(w, av ^ bv)
        if op == "shl":
            return AbsVal.const(w, 0 if bv >= w else (av << bv))
        if op == "lshr":
            return AbsVal.const(w, 0 if bv >= w else (av >> bv))
        if op == "ashr":
            eff = min(bv, w - 1)
            return AbsVal.const(w, _to_s(av, w) >> eff)
        if op == "urem":
            # SMT-LIB `bvurem(x, 0) == x`
            return AbsVal.const(w, av if bv == 0 else (av % bv))

    if op == "and":
        kb = kb_and(a.kb, b.kb)
        iv = Interval(w, 0, min(a.iv.u_hi, b.iv.u_hi), smn, smx)
        return AbsVal.from_parts(kb, iv)
    if op == "or":
        kb = kb_or(a.kb, b.kb)
        iv = Interval(w, max(a.iv.u_lo, b.iv.u_lo), m, smn, smx)
        return AbsVal.from_parts(kb, iv)
    if op == "xor":
        return AbsVal.from_parts(kb_xor(a.kb, b.kb), Interval.top(w))
    if op == "add":
        kb = kb_add(a.kb, b.kb)
        if a.iv.u_hi + b.iv.u_hi <= m:
            u_lo, u_hi = a.iv.u_lo + b.iv.u_lo, a.iv.u_hi + b.iv.u_hi
        else:
            u_lo, u_hi = 0, m
        s_lo_raw, s_hi_raw = a.iv.s_lo + b.iv.s_lo, a.iv.s_hi + b.iv.s_hi
        if smn <= s_lo_raw and s_hi_raw <= smx:
            s_lo, s_hi = s_lo_raw, s_hi_raw
        else:
            s_lo, s_hi = smn, smx
        return AbsVal.from_parts(kb, Interval(w, u_lo, u_hi, s_lo, s_hi))
    if op == "sub":
        kb = kb_sub(a.kb, b.kb)
        if a.iv.u_lo >= b.iv.u_hi:
            u_lo, u_hi = a.iv.u_lo - b.iv.u_hi, a.iv.u_hi - b.iv.u_lo
        else:
            u_lo, u_hi = 0, m
        s_lo_raw, s_hi_raw = a.iv.s_lo - b.iv.s_hi, a.iv.s_hi - b.iv.s_lo
        if smn <= s_lo_raw and s_hi_raw <= smx:
            s_lo, s_hi = s_lo_raw, s_hi_raw
        else:
            s_lo, s_hi = smn, smx
        return AbsVal.from_parts(kb, Interval(w, u_lo, u_hi, s_lo, s_hi))
    if op == "mul":
        kb = kb_mul(a.kb, b.kb)
        if a.iv.u_hi * b.iv.u_hi <= m:
            u_lo, u_hi = a.iv.u_lo * b.iv.u_lo, a.iv.u_hi * b.iv.u_hi
        else:
            u_lo, u_hi = 0, m
        corners = [
            a.iv.s_lo * b.iv.s_lo,
            a.iv.s_lo * b.iv.s_hi,
            a.iv.s_hi * b.iv.s_lo,
            a.iv.s_hi * b.iv.s_hi,
        ]
        c_lo, c_hi = min(corners), max(corners)
        if smn <= c_lo and c_hi <= smx:
            s_lo, s_hi = c_lo, c_hi
        else:
            s_lo, s_hi = smn, smx
        return AbsVal.from_parts(kb, Interval(w, u_lo, u_hi, s_lo, s_hi))
    if op == "shl":
        lo_s = b.iv.u_lo
        hi_s = min(b.iv.u_hi, w)
        if b.is_constant():
            s = b.const_value()
            kb = _kb_shl_const(a.kb, s)
            if s >= w:
                return AbsVal.const(w, 0)
            if (a.iv.u_hi << s) <= m:
                iv = Interval(w, a.iv.u_lo << s, a.iv.u_hi << s, smn, smx)
            else:
                iv = Interval.top(w)
            return AbsVal.from_parts(kb, iv)
        acc = _kb_shl_const(a.kb, lo_s)
        for s in range(lo_s + 1, hi_s + 1):
            acc = acc.join(_kb_shl_const(a.kb, s))
        return AbsVal.from_parts(acc, Interval.top(w))
    if op == "lshr":
        lo_s = b.iv.u_lo
        hi_s = min(b.iv.u_hi, w)
        if b.is_constant():
            s = b.const_value()
            kb = _kb_lshr_const(a.kb, s)
            if s >= w:
                return AbsVal.const(w, 0)
            u_lo, u_hi = a.iv.u_lo >> s, a.iv.u_hi >> s
            return AbsVal.from_parts(kb, Interval(w, u_lo, u_hi, smn, smx))
        acc = _kb_lshr_const(a.kb, lo_s)
        for s in range(lo_s + 1, hi_s + 1):
            acc = acc.join(_kb_lshr_const(a.kb, s))
        u_hi = 0 if lo_s >= w else (a.iv.u_hi >> lo_s)
        u_lo = 0 if hi_s >= w else (a.iv.u_lo >> hi_s)
        return AbsVal.from_parts(acc, Interval(w, u_lo, u_hi, smn, smx))
    if op == "ashr":
        lo_s = min(b.iv.u_lo, w - 1)
        hi_s = min(b.iv.u_hi, w - 1)
        if b.is_constant():
            s = b.const_value()
            eff = min(s, w - 1)
            kb = _kb_ashr_const(a.kb, eff)
            s_lo, s_hi = a.iv.s_lo >> eff, a.iv.s_hi >> eff
            return AbsVal.from_parts(kb, Interval(w, 0, m, s_lo, s_hi))
        acc = _kb_ashr_const(a.kb, lo_s)
        s_lo = min(a.iv.s_lo >> lo_s, a.iv.s_lo >> hi_s)
        s_hi = max(a.iv.s_hi >> lo_s, a.iv.s_hi >> hi_s)
        for s in range(lo_s + 1, hi_s + 1):
            acc = acc.join(_kb_ashr_const(a.kb, s))
        return AbsVal.from_parts(acc, Interval(w, 0, m, s_lo, s_hi))
    if op == "urem":
        if b.is_constant() and b.const_value() == 0:
            return a
        if b.is_constant():
            bv = b.const_value()
            if bv == 1:
                return AbsVal.const(w, 0)
            if (bv & (bv - 1)) == 0:
                return transfer_binop("and", a, AbsVal.const(w, bv - 1))
        if b.iv.u_lo >= 1:
            u_hi = min(a.iv.u_hi, b.iv.u_hi - 1)
            s_lo, s_hi = (0, u_hi) if u_hi <= smx else (smn, smx)
            return AbsVal.from_parts(KnownBits.top(w), Interval(w, 0, u_hi, s_lo, s_hi))
        return AbsVal.top(w)
    raise ValueError(f"Unbekannte binaere Operation: {op!r}")


def transfer_cast(op: str, a: AbsVal, dst_width: int) -> AbsVal:
    """Berechnet die sounde reduzierte Transferfunktion fuer `zext` oder `trunc`."""
    if op == "zext":
        kb = kb_zext(a.kb, dst_width)
        iv = Interval(dst_width, a.iv.u_lo, a.iv.u_hi, a.iv.u_lo, a.iv.u_hi)
        return AbsVal.from_parts(kb, iv)
    if op == "trunc":
        dm = _mask(dst_width)
        dsmn, dsmx = _s_min(dst_width), _s_max(dst_width)
        kb = kb_trunc(a.kb, dst_width)
        u_lo, u_hi = (a.iv.u_lo, a.iv.u_hi) if a.iv.u_hi <= dm else (0, dm)
        if dsmn <= a.iv.s_lo and a.iv.s_hi <= dsmx:
            s_lo, s_hi = a.iv.s_lo, a.iv.s_hi
        else:
            s_lo, s_hi = dsmn, dsmx
        return AbsVal.from_parts(kb, Interval(dst_width, u_lo, u_hi, s_lo, s_hi))
    raise ValueError(f"Unbekannter Cast: {op!r}")


def transfer_icmp(pred: str, a: AbsVal, b: AbsVal) -> AbsVal:
    """Berechnet das 1-Bit-Ergebnis (`0`, `1` oder `?`) eines `icmp`-Vergleichs."""
    # Bekannter Bit-Widerspruch fuer eq/ne
    bit_disjoint = bool((a.kb.known_zero & b.kb.known_one) | (a.kb.known_one & b.kb.known_zero))
    u_disjoint = (a.iv.u_hi < b.iv.u_lo) or (b.iv.u_hi < a.iv.u_lo)
    s_disjoint = (a.iv.s_hi < b.iv.s_lo) or (b.iv.s_hi < a.iv.s_lo)
    both_const = a.is_constant() and b.is_constant()
    if pred == "eq":
        if both_const:
            return AbsVal.const(1, int(a.const_value() == b.const_value()))
        if bit_disjoint or u_disjoint or s_disjoint:
            return AbsVal.const(1, 0)
    elif pred == "ne":
        if both_const:
            return AbsVal.const(1, int(a.const_value() != b.const_value()))
        if bit_disjoint or u_disjoint or s_disjoint:
            return AbsVal.const(1, 1)
    elif pred == "ult":
        if a.iv.u_hi < b.iv.u_lo:
            return AbsVal.const(1, 1)
        if a.iv.u_lo >= b.iv.u_hi:
            return AbsVal.const(1, 0)
    elif pred == "ule":
        if a.iv.u_hi <= b.iv.u_lo:
            return AbsVal.const(1, 1)
        if a.iv.u_lo > b.iv.u_hi:
            return AbsVal.const(1, 0)
    elif pred == "ugt":
        if a.iv.u_lo > b.iv.u_hi:
            return AbsVal.const(1, 1)
        if a.iv.u_hi <= b.iv.u_lo:
            return AbsVal.const(1, 0)
    elif pred == "uge":
        if a.iv.u_lo >= b.iv.u_hi:
            return AbsVal.const(1, 1)
        if a.iv.u_hi < b.iv.u_lo:
            return AbsVal.const(1, 0)
    elif pred == "slt":
        if a.iv.s_hi < b.iv.s_lo:
            return AbsVal.const(1, 1)
        if a.iv.s_lo >= b.iv.s_hi:
            return AbsVal.const(1, 0)
    elif pred == "sle":
        if a.iv.s_hi <= b.iv.s_lo:
            return AbsVal.const(1, 1)
        if a.iv.s_lo > b.iv.s_hi:
            return AbsVal.const(1, 0)
    elif pred == "sgt":
        if a.iv.s_lo > b.iv.s_hi:
            return AbsVal.const(1, 1)
        if a.iv.s_hi <= b.iv.s_lo:
            return AbsVal.const(1, 0)
    elif pred == "sge":
        if a.iv.s_lo >= b.iv.s_hi:
            return AbsVal.const(1, 1)
        if a.iv.s_hi < b.iv.s_lo:
            return AbsVal.const(1, 0)
    else:
        raise ValueError(f"Unbekanntes icmp-Praedikat: {pred!r}")
    return AbsVal.top(1)


def transfer_select(cond: AbsVal, t_val: AbsVal, f_val: AbsVal) -> AbsVal:
    """Berechnet die sounde Transferfunktion fuer `select i1`."""
    if cond.is_constant():
        return t_val if cond.const_value() == 1 else f_val
    return t_val.join(f_val)


# ---------------------------------------------------------------------------
# SSA-LLVM-IR-Datenmodell, Parser und Emitter
# ---------------------------------------------------------------------------


@dataclass
class IRInst:
    """Repraesentiert eine einzelne SSA-Instruktion."""

    lhs: str
    op: str
    ty: str
    args: tuple[str, ...]
    src_ty: Optional[str] = None
    pred: Optional[str] = None


@dataclass
class IRPhi:
    """Repraesentiert einen `phi`-Knoten am Blockanfang."""

    lhs: str
    ty: str
    incoming: list[tuple[str, str]]


@dataclass
class IRBlock:
    """Repraesentiert einen Basic Block inklusive Terminator."""

    label: str
    phis: list[IRPhi] = field(default_factory=list)
    insts: list[IRInst] = field(default_factory=list)
    term_op: str = ""
    term_ty: str = ""
    term_args: tuple[str, ...] = ()


@dataclass
class IRFunc:
    """Repraesentiert eine vollstaendige SSA-Funktion."""

    name: str
    ret_ty: str
    params: list[tuple[str, str]]
    blocks: dict[str, IRBlock]
    order: list[str]
    header_comments: list[str] = field(default_factory=list)

    @property
    def entry(self) -> str:
        """Liefert das Label des Entry-Blocks."""
        return self.order[0]

    def inst_count(self) -> int:
        """Zaehlt alle Phis, Instruktionen und Terminatoren."""
        return sum(len(b.phis) + len(b.insts) + 1 for b in self.blocks.values())

    def clone(self) -> IRFunc:
        """Erstellt eine tiefe Kopie dieser Funktion."""
        return IRFunc(
            name=self.name,
            ret_ty=self.ret_ty,
            params=list(self.params),
            blocks={
                lbl: IRBlock(
                    label=b.label,
                    phis=[IRPhi(p.lhs, p.ty, list(p.incoming)) for p in b.phis],
                    insts=[
                        IRInst(i.lhs, i.op, i.ty, tuple(i.args), i.src_ty, i.pred)
                        for i in b.insts
                    ],
                    term_op=b.term_op,
                    term_ty=b.term_ty,
                    term_args=tuple(b.term_args),
                )
                for lbl, b in self.blocks.items()
            },
            order=list(self.order),
            header_comments=list(self.header_comments),
        )

    def value_types(self) -> dict[str, str]:
        """Liefert eine Abbildung aller SSA-Namen auf ihre LLVM-Typen."""
        vt: dict[str, str] = {name: ty for ty, name in self.params}
        for b in self.blocks.values():
            for p in b.phis:
                vt[p.lhs] = p.ty
            for i in b.insts:
                vt[i.lhs] = i.ty
        return vt


def parse_llvm_ir(text: str) -> IRFunc:
    """Parst eine Funktion unserer SSA-LLVM-IR-Untermenge."""
    comments: list[str] = []
    ret_ty = ""
    func_name = ""
    params: list[tuple[str, str]] = []
    blocks: dict[str, IRBlock] = {}
    order: list[str] = []
    cur: Optional[IRBlock] = None

    def_re = re.compile(r"^define\s+(i\d+)\s+@([\w.$]+)\s*\(([^)]*)\)\s*\{$")
    lbl_re = re.compile(r"^([\w.$]+):$")
    phi_re = re.compile(r"^(%[\w.$]+)\s*=\s*phi\s+(i\d+)\s+(.+)$")
    phi_pair_re = re.compile(r"\[\s*([^,\s]+)\s*,\s*%([\w.$]+)\s*\]")
    bin_re = re.compile(r"^(%[\w.$]+)\s*=\s*(\w+)\s+(i\d+)\s+([^,\s]+),\s*([^,\s]+)$")
    cast_re = re.compile(
        r"^(%[\w.$]+)\s*=\s*(zext|trunc)\s+(i\d+)\s+([^,\s]+)\s+to\s+(i\d+)$"
    )
    icmp_re = re.compile(
        r"^(%[\w.$]+)\s*=\s*icmp\s+(\w+)\s+(i\d+)\s+([^,\s]+),\s*([^,\s]+)$"
    )
    sel_re = re.compile(
        r"^(%[\w.$]+)\s*=\s*select\s+i1\s+([^,\s]+),\s*(i\d+)\s+([^,\s]+),\s*(i\d+)\s+([^,\s]+)$"
    )
    br_uncond_re = re.compile(r"^br\s+label\s+%([\w.$]+)$")
    br_cond_re = re.compile(
        r"^br\s+i1\s+([^,\s]+),\s*label\s+%([\w.$]+),\s*label\s+%([\w.$]+)$"
    )
    ret_re = re.compile(r"^ret\s+(i\d+)\s+([^,\s]+)$")

    for raw in text.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            if not func_name and raw.strip().startswith(";"):
                comments.append(raw.strip())
            continue
        if line == "}":
            cur = None
            continue
        m_def = def_re.match(line)
        if m_def:
            ret_ty, func_name, param_str = m_def.groups()
            _ty_bits(ret_ty)
            if param_str.strip():
                for part in param_str.split(","):
                    tokens = part.strip().split()
                    if len(tokens) != 2:
                        raise ValueError(f"Ungueltiger Parameter: {part!r}")
                    _ty_bits(tokens[0])
                    params.append((tokens[0], tokens[1]))
            continue
        m_lbl = lbl_re.match(line)
        if m_lbl:
            lbl = m_lbl.group(1)
            cur = IRBlock(label=lbl)
            blocks[lbl] = cur
            order.append(lbl)
            continue
        if cur is None:
            raise ValueError(f"Unerwartete Zeile ausserhalb eines Blocks: {line!r}")

        m_phi = phi_re.match(line)
        if m_phi:
            lhs, ty, rest = m_phi.groups()
            _ty_bits(ty)
            pairs = [(v, lbl) for v, lbl in phi_pair_re.findall(rest)]
            if not pairs:
                raise ValueError(f"Ungueltiger phi-Knoten: {line!r}")
            cur.phis.append(IRPhi(lhs, ty, pairs))
            continue
        m_cast = cast_re.match(line)
        if m_cast:
            lhs, op, src_ty, src, dst_ty = m_cast.groups()
            _ty_bits(src_ty)
            _ty_bits(dst_ty)
            cur.insts.append(IRInst(lhs, op, dst_ty, (src,), src_ty=src_ty))
            continue
        m_icmp = icmp_re.match(line)
        if m_icmp:
            lhs, pred, op_ty, a, b = m_icmp.groups()
            if pred not in SUPPORTED_ICMPS:
                raise ValueError(f"Nicht unterstuetztes icmp-Praedikat: {pred!r}")
            _ty_bits(op_ty)
            cur.insts.append(IRInst(lhs, "icmp", "i1", (a, b), src_ty=op_ty, pred=pred))
            continue
        m_sel = sel_re.match(line)
        if m_sel:
            lhs, cond, t_ty, t_val, f_ty, f_val = m_sel.groups()
            if t_ty != f_ty:
                raise ValueError(f"Typ-Mismatch bei select: {line!r}")
            _ty_bits(t_ty)
            cur.insts.append(IRInst(lhs, "select", t_ty, (cond, t_val, f_val)))
            continue
        m_bin = bin_re.match(line)
        if m_bin:
            lhs, op, ty, a, b = m_bin.groups()
            if op not in SUPPORTED_BINOPS:
                raise ValueError(f"Nicht unterstuetzte Operation: {op!r} in {line!r}")
            _ty_bits(ty)
            cur.insts.append(IRInst(lhs, op, ty, (a, b)))
            continue
        m_bru = br_uncond_re.match(line)
        if m_bru:
            cur.term_op = "br_uncond"
            cur.term_ty = "label"
            cur.term_args = (m_bru.group(1),)
            continue
        m_brc = br_cond_re.match(line)
        if m_brc:
            c, t_lbl, f_lbl = m_brc.groups()
            cur.term_op = "br_cond"
            cur.term_ty = "i1"
            cur.term_args = (c, t_lbl, f_lbl)
            continue
        m_ret = ret_re.match(line)
        if m_ret:
            ty, val = m_ret.groups()
            _ty_bits(ty)
            cur.term_op = "ret"
            cur.term_ty = ty
            cur.term_args = (val,)
            continue
        raise ValueError(f"Unbekannte IR-Zeile: {line!r}")

    if not func_name or not order:
        raise ValueError("Keine gueltige LLVM-IR-Funktion gefunden.")
    for b in blocks.values():
        if not b.term_op:
            raise ValueError(f"Block %{b.label} hat keinen Terminator.")
    return IRFunc(func_name, ret_ty, params, blocks, order, comments)


def emit_llvm_ir(fn: IRFunc) -> str:
    """Serialisiert ein `IRFunc`-Objekt zurueck nach lesbarem SSA-LLVM-IR."""
    lines: list[str] = list(fn.header_comments)
    pstr = ", ".join(f"{ty} {name}" for ty, name in fn.params)
    lines.append(f"define {fn.ret_ty} @{fn.name}({pstr}) {{")
    for lbl in fn.order:
        b = fn.blocks[lbl]
        lines.append(f"{lbl}:")
        for p in b.phis:
            plist = ", ".join(f"[ {v}, %{pred} ]" for v, pred in p.incoming)
            lines.append(f"  {p.lhs} = phi {p.ty} {plist}")
        for i in b.insts:
            if i.op in SUPPORTED_CASTS:
                assert i.src_ty is not None
                lines.append(f"  {i.lhs} = {i.op} {i.src_ty} {i.args[0]} to {i.ty}")
            elif i.op == "icmp":
                assert i.src_ty is not None and i.pred is not None
                lines.append(
                    f"  {i.lhs} = icmp {i.pred} {i.src_ty} {i.args[0]}, {i.args[1]}"
                )
            elif i.op == "select":
                lines.append(
                    f"  {i.lhs} = select i1 {i.args[0]}, {i.ty} {i.args[1]}, {i.ty} {i.args[2]}"
                )
            else:
                lines.append(f"  {i.lhs} = {i.op} {i.ty} {i.args[0]}, {i.args[1]}")
        if b.term_op == "br_uncond":
            lines.append(f"  br label %{b.term_args[0]}")
        elif b.term_op == "br_cond":
            lines.append(
                f"  br i1 {b.term_args[0]}, label %{b.term_args[1]}, label %{b.term_args[2]}"
            )
        elif b.term_op == "ret":
            lines.append(f"  ret {b.term_ty} {b.term_args[0]}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _topo_order(fn: IRFunc) -> list[str]:
    """Berechnet eine topologische Reihenfolge aller von `entry` erreichbaren Bloecke."""
    reachable: set[str] = set()
    stack = [fn.entry]
    while stack:
        lbl = stack.pop()
        if lbl in reachable:
            continue
        reachable.add(lbl)
        b = fn.blocks[lbl]
        if b.term_op == "br_uncond":
            stack.append(b.term_args[0])
        elif b.term_op == "br_cond":
            stack.extend([b.term_args[1], b.term_args[2]])

    preds: dict[str, set[str]] = {lbl: set() for lbl in reachable}
    succs: dict[str, list[str]] = {lbl: [] for lbl in reachable}
    for lbl in reachable:
        b = fn.blocks[lbl]
        targets = (
            [b.term_args[0]]
            if b.term_op == "br_uncond"
            else ([b.term_args[1], b.term_args[2]] if b.term_op == "br_cond" else [])
        )
        for t in targets:
            if t in reachable and t not in succs[lbl]:
                succs[lbl].append(t)
                preds[t].add(lbl)

    indeg = {lbl: len(preds[lbl]) for lbl in reachable}
    ready = [lbl for lbl in fn.order if lbl in reachable and indeg[lbl] == 0]
    res: list[str] = []
    while ready:
        cur = ready.pop(0)
        res.append(cur)
        for s in succs[cur]:
            indeg[s] -= 1
            if indeg[s] == 0:
                ready.append(s)
    if len(res) != len(reachable):
        raise ValueError("Zyklischer CFG wird vom Z3-QF_BV-DAG-Encoder nicht unterstuetzt.")
    return res


def _build_preds(fn: IRFunc) -> dict[str, list[str]]:
    """Erstellt die Vorgaenger-Adjazenzliste aller Bloecke."""
    preds: dict[str, list[str]] = {lbl: [] for lbl in fn.order}
    for lbl in fn.order:
        b = fn.blocks[lbl]
        targets = (
            [b.term_args[0]]
            if b.term_op == "br_uncond"
            else ([b.term_args[1], b.term_args[2]] if b.term_op == "br_cond" else [])
        )
        for t in targets:
            if t in preds and lbl not in preds[t]:
                preds[t].append(lbl)
    return preds


# ---------------------------------------------------------------------------
# Sparse Conditional Constant Propagation (SCCP) mit KnownBits x Interval
# ---------------------------------------------------------------------------


@dataclass
class AnalysisResult:
    """Ergebnis der kombinierten KnownBits-, Interval- und SCCP-Fixpunktanalyse."""

    vals: dict[str, AbsVal]
    exec_blocks: set[str]
    exec_edges: set[tuple[str, str]]
    dead_blocks: list[str]


def analyze_sccp_knownbits(fn: IRFunc, max_iters: int = 64) -> AnalysisResult:
    """Fuehrt SCCP auf dem reduzierten Produkt `KnownBits x Interval` aus."""
    vt = fn.value_types()
    # Unbesuchte Werte sind `None` (= Lattice-TOP im SCCP-Sinn!)
    vals: dict[str, Optional[AbsVal]] = {name: AbsVal.top(_ty_bits(ty)) for ty, name in fn.params}
    exec_blocks: set[str] = set()
    exec_edges: set[tuple[str, str]] = set()
    block_worklist: list[str] = [fn.entry]
    exec_blocks.add(fn.entry)

    def lookup(tok: str, ty: str) -> Optional[AbsVal]:
        """Loest ein Token (Konstante oder SSA-Wert) in einen `AbsVal` auf."""
        w = _ty_bits(ty)
        if _is_const(tok):
            return AbsVal.const(w, _parse_const(tok, w))
        return vals.get(tok)

    def join_val(name: str, new_av: AbsVal) -> bool:
        """Hebt den Lattice-Eintrag monoton nach oben und meldet Aenderungen."""
        old = vals.get(name)
        merged = new_av if old is None else old.join(new_av)
        if old != merged:
            vals[name] = merged
            return True
        return False

    def mark_edge(src: str, dst: str) -> bool:
        """Markiert die CFG-Kante `(src, dst)` als ausfuehrbar."""
        edge = (src, dst)
        if edge in exec_edges:
            return False
        exec_edges.add(edge)
        if dst not in exec_blocks:
            exec_blocks.add(dst)
        if dst not in block_worklist:
            block_worklist.append(dst)
        return True

    steps = 0
    while block_worklist and steps < max_iters * max(1, len(fn.order)):
        steps += 1
        lbl = block_worklist.pop(0)
        b = fn.blocks[lbl]
        changed = False

        for phi in b.phis:
            acc: Optional[AbsVal] = None
            for src_val, pred_lbl in phi.incoming:
                if (pred_lbl, lbl) not in exec_edges:
                    continue
                av = lookup(src_val, phi.ty)
                if av is None:
                    continue
                acc = av if acc is None else acc.join(av)
            if acc is not None:
                if join_val(phi.lhs, acc):
                    changed = True

        for inst in b.insts:
            res: Optional[AbsVal] = None
            if inst.op in SUPPORTED_BINOPS:
                av = lookup(inst.args[0], inst.ty)
                bv = lookup(inst.args[1], inst.ty)
                if av is not None and bv is not None:
                    res = transfer_binop(inst.op, av, bv)
            elif inst.op in SUPPORTED_CASTS:
                assert inst.src_ty is not None
                av = lookup(inst.args[0], inst.src_ty)
                if av is not None:
                    res = transfer_cast(inst.op, av, _ty_bits(inst.ty))
            elif inst.op == "icmp":
                assert inst.src_ty is not None and inst.pred is not None
                av = lookup(inst.args[0], inst.src_ty)
                bv = lookup(inst.args[1], inst.src_ty)
                if av is not None and bv is not None:
                    res = transfer_icmp(inst.pred, av, bv)
            elif inst.op == "select":
                cv = lookup(inst.args[0], "i1")
                tv = lookup(inst.args[1], inst.ty)
                fv = lookup(inst.args[2], inst.ty)
                if cv is not None:
                    if cv.is_constant():
                        res = tv if cv.const_value() == 1 else fv
                    elif tv is not None and fv is not None:
                        res = tv.join(fv)
            if res is not None:
                if join_val(inst.lhs, res):
                    changed = True

        if b.term_op == "br_uncond":
            mark_edge(lbl, b.term_args[0])
        elif b.term_op == "br_cond":
            c_tok, t_lbl, f_lbl = b.term_args
            cv = lookup(c_tok, "i1")
            if cv is not None and cv.is_constant():
                target = t_lbl if cv.const_value() == 1 else f_lbl
                mark_edge(lbl, target)
            else:
                mark_edge(lbl, t_lbl)
                mark_edge(lbl, f_lbl)

        if changed:
            succs = (
                [b.term_args[0]]
                if b.term_op == "br_uncond"
                else ([b.term_args[1], b.term_args[2]] if b.term_op == "br_cond" else [])
            )
            for s in succs:
                if s in exec_blocks and s not in block_worklist:
                    block_worklist.append(s)

    final_vals: dict[str, AbsVal] = {}
    for name, ty in vt.items():
        cur = vals.get(name)
        final_vals[name] = cur if cur is not None else AbsVal.top(_ty_bits(ty))
    dead_blocks = [lbl for lbl in fn.order if lbl not in exec_blocks]
    return AnalysisResult(final_vals, exec_blocks, exec_edges, dead_blocks)


# ---------------------------------------------------------------------------
# Beweisbare Simplifikations- & DCE-Paesse
# ---------------------------------------------------------------------------


@dataclass
class RewriteRecord:
    """Protokolliert einen einzelnen angewandten IR-Rewrite."""

    round_idx: int
    block: str
    rule: str
    before: str
    after: str


def _substitute_uses(fn: IRFunc, repl: dict[str, str]) -> None:
    """Ersetzt SSA-Registerverwendungen gemaess `repl` transitiv aufgeloest."""

    def resolve(tok: str) -> str:
        """Loest Ersetzungsketten bis zum Zieltoken auf."""
        seen: set[str] = set()
        cur = tok
        while cur in repl and cur not in seen:
            seen.add(cur)
            cur = repl[cur]
        return cur

    for b in fn.blocks.values():
        for p in b.phis:
            p.incoming = [(resolve(v), pred) for v, pred in p.incoming]
        for i in b.insts:
            i.args = tuple(resolve(a) for a in i.args)
        if b.term_op == "br_cond":
            b.term_args = (resolve(b.term_args[0]), b.term_args[1], b.term_args[2])
        elif b.term_op == "ret":
            b.term_args = (resolve(b.term_args[0]),)


def _dce_function(fn: IRFunc) -> int:
    """Entfernt unbenutzte SSA-Definitionen und Phi-Knoten bis zum Fixpunkt."""
    removed = 0
    while True:
        used: set[str] = set()
        for b in fn.blocks.values():
            for p in b.phis:
                for v, _ in p.incoming:
                    if v.startswith("%"):
                        used.add(v)
            for i in b.insts:
                for a in i.args:
                    if a.startswith("%"):
                        used.add(a)
            if b.term_op in ("br_cond", "ret") and b.term_args[0].startswith("%"):
                used.add(b.term_args[0])
        step = 0
        for b in fn.blocks.values():
            new_phis = [p for p in b.phis if p.lhs in used]
            new_insts = [i for i in b.insts if i.lhs in used]
            step += (len(b.phis) - len(new_phis)) + (len(b.insts) - len(new_insts))
            b.phis = new_phis
            b.insts = new_insts
        removed += step
        if step == 0:
            break
    return removed


def _count_partial_redundant_mask_bits(fn: IRFunc, analysis: AnalysisResult) -> dict[str, int]:
    """Zaehlt redundant gesetzte `and`-/`or`-Maskenbits gemaess `KnownBits`."""
    and_bits = 0
    or_bits = 0
    vt = fn.value_types()

    def get_kb(tok: str, ty: str) -> KnownBits:
        """Liefert `KnownBits` fuer ein Token."""
        w = _ty_bits(ty)
        if _is_const(tok):
            return KnownBits.const(w, _parse_const(tok, w))
        return analysis.vals[tok].kb

    for lbl in fn.order:
        if lbl not in analysis.exec_blocks:
            continue
        b = fn.blocks[lbl]
        for i in b.insts:
            if i.op not in ("and", "or"):
                continue
            w = _ty_bits(i.ty)
            m = _mask(w)
            a, rhs = i.args
            if _is_const(rhs) and not _is_const(a):
                c = _parse_const(rhs, w)
                kb = get_kb(a, vt[a])
            elif _is_const(a) and not _is_const(rhs):
                c = _parse_const(a, w)
                kb = get_kb(rhs, vt[rhs])
            else:
                continue
            if i.op == "and":
                cleared = (~c) & m
                and_bits += (cleared & kb.known_zero).bit_count()
            else:
                or_bits += (c & kb.known_one).bit_count()
    return {"partial_redundant_and_bits": and_bits, "partial_redundant_or_bits": or_bits}


def optimize_function(fn_in: IRFunc, max_rounds: int = 12) -> tuple[IRFunc, dict[str, Any]]:
    """Optimiert eine SSA-Funktion iterativ mit KnownBits, Interval, SCCP und DCE."""
    fn = fn_in.clone()
    rewrites: list[RewriteRecord] = []
    round_snapshots: list[tuple[IRFunc, IRFunc]] = []
    total_dead_blocks = 0
    total_dce = 0
    initial_analysis = analyze_sccp_knownbits(fn)
    partial_before = _count_partial_redundant_mask_bits(fn, initial_analysis)

    for r_idx in range(1, max_rounds + 1):
        round_before = fn.clone()
        analysis = analyze_sccp_knownbits(fn)
        repl: dict[str, str] = {}
        changed = False

        def val_kb(tok: str, ty: str) -> KnownBits:
            """Liefert die analysierten `KnownBits` fuer ein Token."""
            w = _ty_bits(ty)
            if _is_const(tok):
                return KnownBits.const(w, _parse_const(tok, w))
            return analysis.vals[tok].kb

        # Lookup fuer verschachtelte `xor`-Faltung
        def_map: dict[str, IRInst] = {}
        for lbl in fn.order:
            if lbl in analysis.exec_blocks:
                for inst in fn.blocks[lbl].insts:
                    def_map[inst.lhs] = inst

        for lbl in fn.order:
            if lbl not in analysis.exec_blocks:
                continue
            b = fn.blocks[lbl]

            # 1) Phi-Knoten auf lebendige Vorgaenger beschraenken und ggf. kollabieren
            for p in b.phis:
                live_inc = [(v, pred) for v, pred in p.incoming if (pred, lbl) in analysis.exec_edges]
                if len(live_inc) != len(p.incoming):
                    old_s = f"{p.lhs} = phi {p.ty} {p.incoming}"
                    p.incoming = live_inc
                    rewrites.append(RewriteRecord(r_idx, lbl, "phi_prune_dead_pred", old_s, str(live_inc)))
                    changed = True
                if live_inc:
                    uniq = {v for v, _ in live_inc}
                    if len(uniq) == 1:
                        target = next(iter(uniq))
                        repl[p.lhs] = target
                        rewrites.append(
                            RewriteRecord(r_idx, lbl, "phi_collapse", f"{p.lhs} = phi ...", target)
                        )
                        changed = True
                    elif analysis.vals[p.lhs].is_constant():
                        cstr = _fmt_const(analysis.vals[p.lhs].const_value(), _ty_bits(p.ty))
                        repl[p.lhs] = cstr
                        rewrites.append(
                            RewriteRecord(r_idx, lbl, "phi_const_fold", f"{p.lhs} = phi ...", cstr)
                        )
                        changed = True

            # 2) Instruktionen vereinfachen
            for inst in b.insts:
                w = _ty_bits(inst.ty)
                m = _mask(w)
                av_res = analysis.vals[inst.lhs]

                # Konstantenfaltung ueber KnownBits x Interval (deckt auch icmp/urem/ashr ab)
                if av_res.is_constant():
                    cstr = _fmt_const(av_res.const_value(), w)
                    if inst.lhs not in repl:
                        repl[inst.lhs] = cstr
                        rewrites.append(
                            RewriteRecord(
                                r_idx,
                                lbl,
                                f"const_fold_{inst.op}",
                                f"{inst.lhs} = {inst.op} {inst.ty} {', '.join(inst.args)}",
                                cstr,
                            )
                        )
                        changed = True
                    continue

                if inst.op == "and":
                    a, b_arg = inst.args
                    if a == b_arg:
                        repl[inst.lhs] = a
                        rewrites.append(RewriteRecord(r_idx, lbl, "idempotent_and", f"{inst.lhs} = and {a}, {b_arg}", a))
                        changed = True
                        continue
                    c_pair: Optional[tuple[str, int]] = None
                    if _is_const(b_arg) and not _is_const(a):
                        c_pair = (a, _parse_const(b_arg, w))
                    elif _is_const(a) and not _is_const(b_arg):
                        c_pair = (b_arg, _parse_const(a, w))
                    if c_pair is not None:
                        x_tok, c_val = c_pair
                        kb_x = val_kb(x_tok, inst.ty)
                        cleared = (~c_val) & m
                        if (cleared & kb_x.known_zero) == cleared:
                            repl[inst.lhs] = x_tok
                            rewrites.append(
                                RewriteRecord(
                                    r_idx,
                                    lbl,
                                    "redundant_and_mask",
                                    f"{inst.lhs} = and {inst.ty} {x_tok}, {c_val}",
                                    x_tok,
                                )
                            )
                            changed = True
                            continue
                        prev = def_map.get(x_tok)
                        if prev is not None and prev.op in ("xor", "or"):
                            pa, pb = prev.args
                            if _is_const(pb) and (_parse_const(pb, w) & c_val) == 0:
                                cf = _fmt_const(c_val, w)
                                old_s = f"{inst.lhs} = and {inst.ty} {x_tok}, {cf}"
                                inst.args = (pa, cf)
                                rule = f"{prev.op}_masked_out"
                                rewrites.append(
                                    RewriteRecord(r_idx, lbl, rule, old_s, f"and {inst.ty} {pa}, {cf}")
                                )
                                changed = True
                                continue
                            if _is_const(pa) and (_parse_const(pa, w) & c_val) == 0:
                                cf = _fmt_const(c_val, w)
                                old_s = f"{inst.lhs} = and {inst.ty} {x_tok}, {cf}"
                                inst.args = (pb, cf)
                                rule = f"{prev.op}_masked_out"
                                rewrites.append(
                                    RewriteRecord(r_idx, lbl, rule, old_s, f"and {inst.ty} {pb}, {cf}")
                                )
                                changed = True
                                continue

                elif inst.op == "or":
                    a, b_arg = inst.args
                    if a == b_arg:
                        repl[inst.lhs] = a
                        rewrites.append(RewriteRecord(r_idx, lbl, "idempotent_or", f"{inst.lhs} = or {a}, {b_arg}", a))
                        changed = True
                        continue
                    c_pair = None
                    if _is_const(b_arg) and not _is_const(a):
                        c_pair = (a, _parse_const(b_arg, w))
                    elif _is_const(a) and not _is_const(b_arg):
                        c_pair = (b_arg, _parse_const(a, w))
                    if c_pair is not None:
                        x_tok, c_val = c_pair
                        kb_x = val_kb(x_tok, inst.ty)
                        if (c_val & kb_x.known_one) == c_val:
                            repl[inst.lhs] = x_tok
                            rewrites.append(
                                RewriteRecord(
                                    r_idx,
                                    lbl,
                                    "redundant_or_mask",
                                    f"{inst.lhs} = or {inst.ty} {x_tok}, {c_val}",
                                    x_tok,
                                )
                            )
                            changed = True
                            continue
                        new_c = c_val & (~kb_x.known_one & m)
                        if new_c != c_val:
                            old_s = f"{inst.lhs} = or {inst.ty} {x_tok}, {c_val}"
                            inst.args = (x_tok, _fmt_const(new_c, w))
                            rewrites.append(
                                RewriteRecord(
                                    r_idx,
                                    lbl,
                                    "narrow_or_mask",
                                    old_s,
                                    f"or {inst.ty} {x_tok}, {_fmt_const(new_c, w)}",
                                )
                            )
                            changed = True
                            continue

                elif inst.op == "xor":
                    a, b_arg = inst.args
                    if a == b_arg:
                        zstr = _fmt_const(0, w)
                        repl[inst.lhs] = zstr
                        rewrites.append(RewriteRecord(r_idx, lbl, "self_cancel_xor", f"{inst.lhs} = xor {a}, {b_arg}", zstr))
                        changed = True
                        continue
                    c_pair = None
                    if _is_const(b_arg) and not _is_const(a):
                        c_pair = (a, _parse_const(b_arg, w))
                    elif _is_const(a) and not _is_const(b_arg):
                        c_pair = (b_arg, _parse_const(a, w))
                    if c_pair is not None:
                        x_tok, c_val = c_pair
                        if c_val == 0:
                            repl[inst.lhs] = x_tok
                            rewrites.append(RewriteRecord(r_idx, lbl, "xor_zero", f"{inst.lhs} = xor {x_tok}, 0", x_tok))
                            changed = True
                            continue
                        prev = def_map.get(x_tok)
                        if prev is not None and prev.op == "xor" and _is_const(prev.args[1]):
                            combined = c_val ^ _parse_const(prev.args[1], w)
                            if combined == 0:
                                repl[inst.lhs] = prev.args[0]
                                rewrites.append(
                                    RewriteRecord(
                                        r_idx,
                                        lbl,
                                        "nested_xor_cancel",
                                        f"{inst.lhs} = xor {x_tok}, {c_val}",
                                        prev.args[0],
                                    )
                                )
                            else:
                                old_s = f"{inst.lhs} = xor {x_tok}, {c_val}"
                                inst.args = (prev.args[0], _fmt_const(combined, w))
                                rewrites.append(
                                    RewriteRecord(
                                        r_idx,
                                        lbl,
                                        "fold_nested_xor",
                                        old_s,
                                        f"xor {inst.ty} {prev.args[0]}, {_fmt_const(combined, w)}",
                                    )
                                )
                            changed = True
                            continue

                elif inst.op == "add":
                    a, b_arg = inst.args
                    if _is_const(b_arg) and _parse_const(b_arg, w) == 0:
                        repl[inst.lhs] = a
                        rewrites.append(RewriteRecord(r_idx, lbl, "add_zero", f"{inst.lhs} = add {a}, 0", a))
                        changed = True
                    elif _is_const(a) and _parse_const(a, w) == 0:
                        repl[inst.lhs] = b_arg
                        rewrites.append(RewriteRecord(r_idx, lbl, "add_zero", f"{inst.lhs} = add 0, {b_arg}", b_arg))
                        changed = True

                elif inst.op == "sub":
                    a, b_arg = inst.args
                    if a == b_arg:
                        zstr = _fmt_const(0, w)
                        repl[inst.lhs] = zstr
                        rewrites.append(RewriteRecord(r_idx, lbl, "self_cancel_sub", f"{inst.lhs} = sub {a}, {b_arg}", zstr))
                        changed = True
                    elif _is_const(b_arg) and _parse_const(b_arg, w) == 0:
                        repl[inst.lhs] = a
                        rewrites.append(RewriteRecord(r_idx, lbl, "sub_zero", f"{inst.lhs} = sub {a}, 0", a))
                        changed = True

                elif inst.op == "mul":
                    a, b_arg = inst.args
                    if _is_const(b_arg) and _parse_const(b_arg, w) == 1:
                        repl[inst.lhs] = a
                        rewrites.append(RewriteRecord(r_idx, lbl, "mul_one", f"{inst.lhs} = mul {a}, 1", a))
                        changed = True
                    elif _is_const(a) and _parse_const(a, w) == 1:
                        repl[inst.lhs] = b_arg
                        rewrites.append(RewriteRecord(r_idx, lbl, "mul_one", f"{inst.lhs} = mul 1, {b_arg}", b_arg))
                        changed = True

                elif inst.op in ("shl", "lshr", "ashr"):
                    a, b_arg = inst.args
                    if _is_const(b_arg) and _parse_const(b_arg, w) == 0:
                        repl[inst.lhs] = a
                        rewrites.append(RewriteRecord(r_idx, lbl, f"{inst.op}_zero", f"{inst.lhs} = {inst.op} {a}, 0", a))
                        changed = True

                elif inst.op == "select":
                    c_tok, t_val, f_val = inst.args
                    if t_val == f_val:
                        repl[inst.lhs] = t_val
                        rewrites.append(RewriteRecord(r_idx, lbl, "select_same", f"{inst.lhs} = select ...", t_val))
                        changed = True
                    else:
                        ckb = val_kb(c_tok, "i1")
                        if ckb.is_constant():
                            chosen = t_val if ckb.const_value() == 1 else f_val
                            rule = "select_true" if ckb.const_value() == 1 else "select_false"
                            repl[inst.lhs] = chosen
                            rewrites.append(RewriteRecord(r_idx, lbl, rule, f"{inst.lhs} = select ...", chosen))
                            changed = True

            # 3) Konstante bedingte Branches falten
            if b.term_op == "br_cond":
                c_tok, t_lbl, f_lbl = b.term_args
                ckb = val_kb(c_tok, "i1")
                if ckb.is_constant():
                    chosen = t_lbl if ckb.const_value() == 1 else f_lbl
                    rule = "fold_br_true" if ckb.const_value() == 1 else "fold_br_false"
                    rewrites.append(
                        RewriteRecord(
                            r_idx,
                            lbl,
                            rule,
                            f"br i1 {c_tok}, label %{t_lbl}, label %{f_lbl}",
                            f"br label %{chosen}",
                        )
                    )
                    b.term_op = "br_uncond"
                    b.term_ty = "label"
                    b.term_args = (chosen,)
                    changed = True

        if repl:
            _substitute_uses(fn, repl)

        # 4) Tote Bloecke nach Branch-Faltung entfernen
        post_analysis = analyze_sccp_knownbits(fn)
        if post_analysis.dead_blocks:
            dead_set = set(post_analysis.dead_blocks)
            for dlbl in post_analysis.dead_blocks:
                rewrites.append(
                    RewriteRecord(r_idx, dlbl, "prune_dead_block", f"block %{dlbl}", "<removed>")
                )
            fn.blocks = {k: v for k, v in fn.blocks.items() if k not in dead_set}
            fn.order = [k for k in fn.order if k not in dead_set]
            for b in fn.blocks.values():
                for p in b.phis:
                    p.incoming = [(v, pred) for v, pred in p.incoming if pred not in dead_set]
            total_dead_blocks += len(dead_set)
            changed = True

        dce_cnt = _dce_function(fn)
        if dce_cnt:
            total_dce += dce_cnt
            changed = True

        if changed:
            round_snapshots.append((round_before, fn.clone()))
        else:
            break

    # KnownBits-Abdeckung auf der Eingangs-IR (Parameter ausgeschlossen)
    param_names = {n for _, n in fn_in.params}
    total_bits = 0
    known_bits = 0
    for name, ty in fn_in.value_types().items():
        if name in param_names:
            continue
        total_bits += _ty_bits(ty)
        known_bits += initial_analysis.vals[name].kb.known_bit_count()

    rule_counts: dict[str, int] = {}
    for rec in rewrites:
        rule_counts[rec.rule] = rule_counts.get(rec.rule, 0) + 1

    stats: dict[str, Any] = {
        "insts_before": fn_in.inst_count(),
        "insts_after": fn.inst_count(),
        "insts_delta": fn_in.inst_count() - fn.inst_count(),
        "blocks_before": len(fn_in.order),
        "blocks_after": len(fn.order),
        "dead_blocks_removed": total_dead_blocks,
        "dce_removed": total_dce,
        "rewrite_count": len(rewrites),
        "rule_counts": rule_counts,
        "rewrites": [
            {
                "round": r.round_idx,
                "block": r.block,
                "rule": r.rule,
                "before": r.before,
                "after": r.after,
            }
            for r in rewrites
        ],
        "known_bits_total": total_bits,
        "known_bits_proven": known_bits,
        "known_bits_ratio": round((known_bits / total_bits), 4) if total_bits else 0.0,
        "partial_redundant_and_bits": partial_before["partial_redundant_and_bits"],
        "partial_redundant_or_bits": partial_before["partial_redundant_or_bits"],
        "round_snapshots": round_snapshots,
    }
    return fn, stats


# ---------------------------------------------------------------------------
# Formale Z3-QF_BV-Soundness-Beweise (frischer z3.Context() pro Check)
# ---------------------------------------------------------------------------


def _encode_ir_to_z3(fn: IRFunc, ctx: Any, param_syms: dict[str, Any]) -> Any:
    """Kodiert eine azyklische SSA-LLVM-IR-Funktion exakt in einen Z3-QF_BV-Term."""
    import z3

    order = _topo_order(fn)
    preds = _build_preds(fn)
    env: dict[str, Any] = dict(param_syms)
    reach_blk: dict[str, Any] = {}
    reach_edge: dict[tuple[str, str], Any] = {}

    def eval_tok(tok: str, ty: str) -> Any:
        """Uebersetzt eine Konstante oder ein SSA-Register in einen Z3-BitVec."""
        w = _ty_bits(ty)
        if _is_const(tok):
            return z3.BitVecVal(_parse_const(tok, w), w, ctx=ctx)
        return env[tok]

    ret_terms: list[tuple[Any, Any]] = []
    for lbl in order:
        b = fn.blocks[lbl]
        if lbl == fn.entry:
            rb = z3.BoolVal(True, ctx=ctx)
        else:
            inc = [reach_edge[(p, lbl)] for p in preds[lbl] if (p, lbl) in reach_edge]
            rb = z3.Or(*inc) if len(inc) > 1 else (inc[0] if inc else z3.BoolVal(False, ctx=ctx))
        reach_blk[lbl] = rb

        for phi in b.phis:
            pw = _ty_bits(phi.ty)
            live_pairs = [(v, p) for v, p in phi.incoming if (p, lbl) in reach_edge]
            if not live_pairs:
                env[phi.lhs] = z3.BitVecVal(0, pw, ctx=ctx)
            else:
                expr = eval_tok(live_pairs[-1][0], phi.ty)
                for v, p in reversed(live_pairs[:-1]):
                    expr = z3.If(reach_edge[(p, lbl)], eval_tok(v, phi.ty), expr)
                env[phi.lhs] = expr

        for inst in b.insts:
            w = _ty_bits(inst.ty)
            if inst.op in SUPPORTED_BINOPS:
                a = eval_tok(inst.args[0], inst.ty)
                bv = eval_tok(inst.args[1], inst.ty)
                if inst.op == "add":
                    env[inst.lhs] = a + bv
                elif inst.op == "sub":
                    env[inst.lhs] = a - bv
                elif inst.op == "mul":
                    env[inst.lhs] = a * bv
                elif inst.op == "and":
                    env[inst.lhs] = a & bv
                elif inst.op == "or":
                    env[inst.lhs] = a | bv
                elif inst.op == "xor":
                    env[inst.lhs] = a ^ bv
                elif inst.op == "shl":
                    env[inst.lhs] = a << bv
                elif inst.op == "lshr":
                    env[inst.lhs] = z3.LShR(a, bv)
                elif inst.op == "ashr":
                    env[inst.lhs] = a >> bv
                elif inst.op == "urem":
                    env[inst.lhs] = z3.URem(a, bv)
            elif inst.op == "zext":
                assert inst.src_ty is not None
                sw = _ty_bits(inst.src_ty)
                env[inst.lhs] = z3.ZeroExt(w - sw, eval_tok(inst.args[0], inst.src_ty))
            elif inst.op == "trunc":
                assert inst.src_ty is not None
                env[inst.lhs] = z3.Extract(w - 1, 0, eval_tok(inst.args[0], inst.src_ty))
            elif inst.op == "icmp":
                assert inst.src_ty is not None and inst.pred is not None
                a = eval_tok(inst.args[0], inst.src_ty)
                bv = eval_tok(inst.args[1], inst.src_ty)
                pred = inst.pred
                if pred == "eq":
                    cond = a == bv
                elif pred == "ne":
                    cond = a != bv
                elif pred == "ult":
                    cond = z3.ULT(a, bv)
                elif pred == "ule":
                    cond = z3.ULE(a, bv)
                elif pred == "ugt":
                    cond = z3.UGT(a, bv)
                elif pred == "uge":
                    cond = z3.UGE(a, bv)
                elif pred == "slt":
                    cond = a < bv
                elif pred == "sle":
                    cond = a <= bv
                elif pred == "sgt":
                    cond = a > bv
                elif pred == "sge":
                    cond = a >= bv
                else:
                    raise ValueError(f"Unbekanntes icmp-Praedikat: {pred!r}")
                env[inst.lhs] = z3.If(
                    cond, z3.BitVecVal(1, 1, ctx=ctx), z3.BitVecVal(0, 1, ctx=ctx)
                )
            elif inst.op == "select":
                c1 = eval_tok(inst.args[0], "i1") == z3.BitVecVal(1, 1, ctx=ctx)
                env[inst.lhs] = z3.If(
                    c1, eval_tok(inst.args[1], inst.ty), eval_tok(inst.args[2], inst.ty)
                )
            else:
                raise ValueError(f"Unbekannte Operation fuer Z3: {inst.op!r}")

        if b.term_op == "br_uncond":
            reach_edge[(lbl, b.term_args[0])] = rb
        elif b.term_op == "br_cond":
            c1 = eval_tok(b.term_args[0], "i1") == z3.BitVecVal(1, 1, ctx=ctx)
            t_lbl, f_lbl = b.term_args[1], b.term_args[2]
            reach_edge[(lbl, t_lbl)] = z3.And(rb, c1)
            reach_edge[(lbl, f_lbl)] = z3.And(rb, z3.Not(c1))
        elif b.term_op == "ret":
            ret_terms.append((rb, eval_tok(b.term_args[0], b.term_ty)))

    assert ret_terms
    ret_expr = ret_terms[-1][1]
    for rb, rval in reversed(ret_terms[:-1]):
        ret_expr = z3.If(rb, rval, ret_expr)
    return ret_expr


def prove_ir_equivalence(fn_before: IRFunc, fn_after: IRFunc) -> dict[str, Any]:
    """Beweist `before == after` ueber alle Bitvektoren in einem frischen `z3.Context()`."""
    import z3

    t0 = time.perf_counter()
    if fn_before.params != fn_after.params or fn_before.ret_ty != fn_after.ret_ty:
        raise ValueError("Signatur-Mismatch zwischen before und after.")
    ctx = z3.Context()
    solver = z3.SolverFor("QF_BV", ctx=ctx)
    solver.set("timeout", Z3_TIMEOUT_MS)

    syms = {
        name: z3.BitVec(name.lstrip("%"), _ty_bits(ty), ctx=ctx)
        for ty, name in fn_before.params
    }
    e_before = _encode_ir_to_z3(fn_before, ctx, syms)
    e_after = _encode_ir_to_z3(fn_after, ctx, syms)
    solver.add(e_before != e_after)
    res = solver.check()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    out: dict[str, Any] = {
        "status": str(res),
        "unsat": res == z3.unsat,
        "elapsed_ms": round(elapsed_ms, 3),
    }
    if res == z3.sat:
        model = solver.model()
        args_cex = {
            name: hex(model.evaluate(sym, model_completion=True).as_long())
            for name, sym in syms.items()
        }
        out["counterexample"] = {
            "args": args_cex,
            "before": hex(model.evaluate(e_before, model_completion=True).as_long()),
            "after": hex(model.evaluate(e_after, model_completion=True).as_long()),
        }
    return out


def prove_knownbits_soundness_z3(fn: IRFunc, analysis: AnalysisResult) -> dict[str, Any]:
    """Beweist per struktureller Induktion, dass jeder Transfer-Schritt sound ist."""
    import z3

    t0 = time.perf_counter()
    worst_status = "unsat"
    checked_facts = 0
    all_unsat = True
    first_cex: Optional[dict[str, Any]] = None

    def constrain_abs(solver: Any, expr: Any, av: AbsVal, ctx: Any) -> None:
        """Schraenkt ein freies Z3-Symbol auf die bewiesenen Invarianten von `av` ein."""
        w = av.kb.width
        m = _mask(w)
        if av.kb.known_zero:
            solver.add((expr & z3.BitVecVal(av.kb.known_zero, w, ctx=ctx)) == z3.BitVecVal(0, w, ctx=ctx))
        if av.kb.known_one:
            solver.add((expr & z3.BitVecVal(av.kb.known_one, w, ctx=ctx)) == z3.BitVecVal(av.kb.known_one, w, ctx=ctx))
        if av.iv.u_lo > 0:
            solver.add(z3.UGE(expr, z3.BitVecVal(av.iv.u_lo, w, ctx=ctx)))
        if av.iv.u_hi < m:
            solver.add(z3.ULE(expr, z3.BitVecVal(av.iv.u_hi, w, ctx=ctx)))
        if av.iv.s_lo > _s_min(w):
            solver.add(expr >= z3.BitVecVal(_to_u(av.iv.s_lo, w), w, ctx=ctx))
        if av.iv.s_hi < _s_max(w):
            solver.add(expr <= z3.BitVecVal(_to_u(av.iv.s_hi, w), w, ctx=ctx))

    def violation_clauses(expr: Any, av: AbsVal, ctx: Any) -> list[Any]:
        """Liefert alle Negationsklauseln fuer `KnownBits` sowie unsigned/signed `Interval`."""
        w = av.kb.width
        m = _mask(w)
        bad: list[Any] = []
        if av.kb.known_zero:
            bad.append((expr & z3.BitVecVal(av.kb.known_zero, w, ctx=ctx)) != z3.BitVecVal(0, w, ctx=ctx))
        if av.kb.known_one:
            bad.append((expr & z3.BitVecVal(av.kb.known_one, w, ctx=ctx)) != z3.BitVecVal(av.kb.known_one, w, ctx=ctx))
        if av.iv.u_lo > 0:
            bad.append(z3.ULT(expr, z3.BitVecVal(av.iv.u_lo, w, ctx=ctx)))
        if av.iv.u_hi < m:
            bad.append(z3.UGT(expr, z3.BitVecVal(av.iv.u_hi, w, ctx=ctx)))
        if av.iv.s_lo > _s_min(w):
            bad.append(expr < z3.BitVecVal(_to_u(av.iv.s_lo, w), w, ctx=ctx))
        if av.iv.s_hi < _s_max(w):
            bad.append(expr > z3.BitVecVal(_to_u(av.iv.s_hi, w), w, ctx=ctx))
        return bad

    def check_step(label: str, build_fn: Any) -> None:
        """Prueft einen einzelnen Transfer-Schritt in einem frischen `z3.Context()`."""
        nonlocal all_unsat, worst_status, first_cex
        ctx = z3.Context()
        solver = z3.SolverFor("QF_BV", ctx=ctx)
        solver.set("timeout", Z3_TIMEOUT_MS)
        bad = build_fn(solver, ctx)
        if not bad:
            return
        solver.add(z3.Or(*bad))
        res = solver.check()
        if res != z3.unsat:
            all_unsat = False
            worst_status = str(res)
            if first_cex is None:
                first_cex = {"step": label, "status": str(res)}

    def sym_for(tok: str, ty: str, solver: Any, ctx: Any, cache: dict[str, Any]) -> Any:
        """Erzeugt oder liefert ein durch `analysis` eingeschraenktes Symbol fuer `tok`."""
        w = _ty_bits(ty)
        if _is_const(tok):
            return z3.BitVecVal(_parse_const(tok, w), w, ctx=ctx)
        if tok not in cache:
            sv = z3.BitVec(tok.lstrip("%"), w, ctx=ctx)
            constrain_abs(solver, sv, analysis.vals[tok], ctx)
            cache[tok] = sv
        return cache[tok]

    for lbl in fn.order:
        if lbl not in analysis.exec_blocks:
            continue
        b = fn.blocks[lbl]

        for phi in b.phis:
            res_av = analysis.vals[phi.lhs]
            checked_facts += 1
            for src_val, pred_lbl in phi.incoming:
                if (pred_lbl, lbl) not in analysis.exec_edges:
                    continue

                def _build_phi(solver: Any, ctx: Any, sv: str = src_val, pty: str = phi.ty, rav: AbsVal = res_av) -> list[Any]:
                    """Kodiert einen eingehenden `phi`-Zweig gegen das Join-Ergebnis."""
                    cache: dict[str, Any] = {}
                    expr = sym_for(sv, pty, solver, ctx, cache)
                    return violation_clauses(expr, rav, ctx)

                check_step(f"{lbl}:{phi.lhs}<-{pred_lbl}", _build_phi)

        for inst in b.insts:
            res_av = analysis.vals[inst.lhs]
            checked_facts += 1

            def _build_inst(solver: Any, ctx: Any, ins: IRInst = inst, rav: AbsVal = res_av) -> list[Any]:
                """Kodiert eine einzelne SSA-Instruktion lokal mit Operanden-Invarianten."""
                cache: dict[str, Any] = {}
                w = _ty_bits(ins.ty)
                if ins.op in SUPPORTED_BINOPS:
                    a = sym_for(ins.args[0], ins.ty, solver, ctx, cache)
                    bv = sym_for(ins.args[1], ins.ty, solver, ctx, cache)
                    ops = {
                        "add": lambda x, y: x + y,
                        "sub": lambda x, y: x - y,
                        "mul": lambda x, y: x * y,
                        "and": lambda x, y: x & y,
                        "or": lambda x, y: x | y,
                        "xor": lambda x, y: x ^ y,
                        "shl": lambda x, y: x << y,
                        "lshr": lambda x, y: z3.LShR(x, y),
                        "ashr": lambda x, y: x >> y,
                        "urem": lambda x, y: z3.URem(x, y),
                    }
                    expr = ops[ins.op](a, bv)
                elif ins.op == "zext":
                    assert ins.src_ty is not None
                    src = sym_for(ins.args[0], ins.src_ty, solver, ctx, cache)
                    expr = z3.ZeroExt(w - _ty_bits(ins.src_ty), src)
                elif ins.op == "trunc":
                    assert ins.src_ty is not None
                    src = sym_for(ins.args[0], ins.src_ty, solver, ctx, cache)
                    expr = z3.Extract(w - 1, 0, src)
                elif ins.op == "icmp":
                    assert ins.src_ty is not None and ins.pred is not None
                    a = sym_for(ins.args[0], ins.src_ty, solver, ctx, cache)
                    bv = sym_for(ins.args[1], ins.src_ty, solver, ctx, cache)
                    pred_map = {
                        "eq": a == bv, "ne": a != bv,
                        "ult": z3.ULT(a, bv), "ule": z3.ULE(a, bv),
                        "ugt": z3.UGT(a, bv), "uge": z3.UGE(a, bv),
                        "slt": a < bv, "sle": a <= bv, "sgt": a > bv, "sge": a >= bv,
                    }
                    expr = z3.If(pred_map[ins.pred], z3.BitVecVal(1, 1, ctx=ctx), z3.BitVecVal(0, 1, ctx=ctx))
                elif ins.op == "select":
                    cv = sym_for(ins.args[0], "i1", solver, ctx, cache)
                    tv = sym_for(ins.args[1], ins.ty, solver, ctx, cache)
                    fv = sym_for(ins.args[2], ins.ty, solver, ctx, cache)
                    expr = z3.If(cv == z3.BitVecVal(1, 1, ctx=ctx), tv, fv)
                else:
                    raise ValueError(f"Unbekannte Operation fuer Soundness-Beweis: {ins.op!r}")
                return violation_clauses(expr, rav, ctx)

            check_step(f"{lbl}:{inst.lhs}", _build_inst)

    out: dict[str, Any] = {
        "status": worst_status,
        "unsat": all_unsat,
        "mode": "inductive_local_steps",
        "checked_values": checked_facts,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }
    if first_cex is not None:
        out["failure"] = first_cex
    return out


# ---------------------------------------------------------------------------
# Synthetische Benchmarks, Live-enc_vm-IR & Negativtests
# ---------------------------------------------------------------------------


SYNTHETIC_FIXTURES: dict[str, str] = {
    "synth_redundant_masks": """\
; Synthetisches Fixture: redundante and/or/xor-Masken und Identitaeten
define i32 @synth_redundant_masks(i8 %b0, i32 %x0) {
entry:
  %z = zext i8 %b0 to i32
  %m1 = and i32 %z, 255
  %m2 = and i32 %m1, 15
  %m3 = and i32 %m2, 255
  %sh = shl i32 %x0, 4
  %sh_m = and i32 %sh, 4294967280
  %or0 = or i32 %sh_m, 0
  %or1 = or i32 %or0, 48
  %or_red = or i32 %or1, 16
  %or_nar = or i32 %or_red, 96
  %xz = xor i32 %or_nar, 0
  %xn1 = xor i32 %xz, 15
  %xn2 = xor i32 %xn1, 15
  %xm = xor i32 %m3, 3840
  %xm_clean = and i32 %xm, 255
  %self_x = xor i32 %x0, %x0
  %self_s = sub i32 %x0, %x0
  %t1 = add i32 %xn2, %xm_clean
  %t2 = add i32 %t1, %self_x
  %t3 = add i32 %t2, %self_s
  ret i32 %t3
}
""",
    "synth_sccp_interval_branch": """\
; Synthetisches Fixture: (arg0 & 15) <u 16 -> SCCP faltet Branch & Phi, entfernt toten Block
define i32 @synth_sccp_interval_branch(i32 %arg0, i32 %arg1) {
entry:
  %m = and i32 %arg0, 15
  %c = icmp ult i32 %m, 16
  br i1 %c, label %live, label %dead
live:
  %lv = add i32 %m, %arg1
  br label %merge
dead:
  %d1 = mul i32 %arg0, 3735928559
  %d2 = xor i32 %d1, 2246822519
  br label %merge
merge:
  %res = phi i32 [ %lv, %live ], [ %d2, %dead ]
  ret i32 %res
}
""",
    "synth_urem_and_signed_interval": """\
; Synthetisches Fixture: urem i32 x, 7 -> [0, 6] unsigned & signed -> redundante Maske & toter Block
define i32 @synth_urem_and_signed_interval(i32 %arg0, i32 %arg1) {
entry:
  %r = urem i32 %arg0, 7
  %r_mask = and i32 %r, 7
  %c_u = icmp ult i32 %r_mask, 7
  %c_s = icmp slt i32 %r_mask, 10
  %c_nn = icmp sge i32 %r_mask, 0
  %c1 = and i1 %c_u, %c_s
  %c2 = and i1 %c1, %c_nn
  br i1 %c2, label %ok, label %trap
ok:
  %sv = select i1 %c_u, i32 %r_mask, i32 %arg1
  %ov = add i32 %sv, %arg1
  br label %exit
trap:
  %tv = xor i32 %arg0, 305419896
  br label %exit
exit:
  %phi = phi i32 [ %ov, %ok ], [ %tv, %trap ]
  ret i32 %phi
}
""",
    "synth_ashr_sign_and_select": """\
; Synthetisches Fixture: ashr (or x, 0x80000000), 31 == 0xFFFFFFFF (-1) -> select & branch weg
define i32 @synth_ashr_sign_and_select(i32 %arg0, i32 %arg1) {
entry:
  %neg = or i32 %arg0, 2147483648
  %sgn = ashr i32 %neg, 31
  %is_m1 = icmp eq i32 %sgn, 4294967295
  %is_neg = icmp slt i32 %sgn, 0
  %sel = select i1 %is_neg, i32 %arg1, i32 %arg0
  br i1 %is_m1, label %yes, label %no
yes:
  %out = xor i32 %sel, %sgn
  br label %done
no:
  %bad = add i32 %arg0, 12345
  br label %done
done:
  %ret = phi i32 [ %out, %yes ], [ %bad, %no ]
  ret i32 %ret
}
""",
}

NEGATIVE_MASK_BEFORE_IR = """\
; Negativtest: Bit 8 von %a ist NICHT known_zero (0x1FF hat Bit 8 = ?).
define i32 @neg_unsound_mask_drop(i32 %arg0) {
entry:
  %a = and i32 %arg0, 511
  %b = and i32 %a, 255
  ret i32 %b
}
"""

NEGATIVE_MASK_UNSOUND_IR = """\
; Injizierter unsound-Rewrite: `and %a, 255` faelschlich gestrichen!
define i32 @neg_unsound_mask_drop(i32 %arg0) {
entry:
  %a = and i32 %arg0, 511
  ret i32 %a
}
"""


def _run_negative_tests() -> dict[str, Any]:
    """Prueft, dass Z3 eine unsounde Masken-Streichung & Transfer-Verletzung als `sat` ablehnt."""
    import z3

    fn_before = parse_llvm_ir(NEGATIVE_MASK_BEFORE_IR)
    fn_unsound = parse_llvm_ir(NEGATIVE_MASK_UNSOUND_IR)
    mask_proof = prove_ir_equivalence(fn_before, fn_unsound)

    # Zweiter Negativtest: faelschlich behauptetes `known_zero` auf Bit 8 von `arg0 & 0x1FF`
    ctx = z3.Context()
    solver = z3.SolverFor("QF_BV", ctx=ctx)
    solver.set("timeout", Z3_TIMEOUT_MS)
    arg0 = z3.BitVec("arg0", 32, ctx=ctx)
    val = arg0 & z3.BitVecVal(0x1FF, 32, ctx=ctx)
    fake_kz = 0xFFFFFF00  # behauptet faelschlich, Bit 8 (0x100) sei immer 0
    solver.add((val & z3.BitVecVal(fake_kz, 32, ctx=ctx)) != z3.BitVecVal(0, 32, ctx=ctx))
    tr_res = solver.check()
    tr_cex = None
    if tr_res == z3.sat:
        m = solver.model()
        tr_cex = {
            "arg0": hex(m.evaluate(arg0, model_completion=True).as_long()),
            "val": hex(m.evaluate(val, model_completion=True).as_long()),
            "claimed_known_zero": hex(fake_kz),
        }

    mask_rejected = mask_proof["status"] == "sat" and "counterexample" in mask_proof
    transfer_rejected = tr_res == z3.sat and tr_cex is not None
    return {
        "passed": mask_rejected and transfer_rejected,
        "unsound_mask_drop": {
            "z3_status": mask_proof["status"],
            "rejected_as_sat": mask_rejected,
            "counterexample": mask_proof.get("counterexample"),
            "elapsed_ms": mask_proof["elapsed_ms"],
        },
        "unsound_transfer_claim": {
            "z3_status": str(tr_res),
            "rejected_as_sat": transfer_rejected,
            "counterexample": tr_cex,
        },
    }


def _collect_live_enc_vm_irs() -> list[tuple[str, str]]:
    """Erzeugt optional live Encrypted-VM-IR rein im Speicher (ohne Dateien zu schreiben)."""
    if str(LAB_DIR) not in sys.path:
        sys.path.insert(0, str(LAB_DIR))
    import capstone  # type: ignore[import-not-found]
    import enc_vm_devirt_lifter as evl  # type: ignore[import-not-found]
    import unicorn_enc_vm_extractor as uex  # type: ignore[import-not-found]
    from win_pe_emu_harness import load_pe64_image  # type: ignore[import-not-found]

    ext = uex.extract_encrypted_vm()
    hub_rva = int(ext["dispatcher_hubs"][0]["rva"], 16)
    hits_map = {int(h["handler_rva"], 16): int(h["hits"]) for h in ext["handlers"]["observed"]}
    disasm = ext["disassembly"]
    pe = load_pe64_image(evl.TARGET_DLL, target_base=evl.LOAD_BASE)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    slices, zero_counts, ret_flags = evl._capture_handler_slices(
        pe, hub_rva, "enc_vm_mode_run", [0x11223344, 0x55667788, 1]
    )
    table = {
        hrva: evl._classify_enc_vm_handler(
            md,
            hrva,
            slices.get(hrva, []),
            zero_counts.get(hrva, 0),
            ret_flags.get(hrva, False),
            hits_map[hrva],
        )
        for hrva in sorted(hits_map.keys())
    }
    mode_info = evl._probe_initial_vregs(pe, hub_rva)
    ir_run = evl.lift_enc_vm_to_ir(
        disasm, table, "enc_vm_run_lifted", mode_info["m0_r2"], mode_info["m0_r3"], None
    )
    ir_mode = evl.lift_enc_vm_to_ir(
        disasm, table, "enc_vm_mode_run_lifted", 0, 0, mode_info
    )
    return [("live:enc_vm_run_lifted", ir_run), ("live:enc_vm_mode_run_lifted", ir_mode)]


def optimize_and_verify(label: str, source_ir: str, category: str) -> dict[str, Any]:
    """Parst, optimiert und beweist eine einzelne IR-Quelle mit Z3 `QF_BV`."""
    fn_before = parse_llvm_ir(source_ir)
    init_analysis = analyze_sccp_knownbits(fn_before)
    fn_after, stats = optimize_function(fn_before)
    snapshots = stats.pop("round_snapshots")

    eq_proof = prove_ir_equivalence(fn_before, fn_after)
    kb_proof = prove_knownbits_soundness_z3(fn_before, init_analysis)
    round_proofs = [prove_ir_equivalence(b, a) for b, a in snapshots]
    all_rounds_unsat = all(rp["unsat"] for rp in round_proofs)
    return {
        "label": label,
        "category": category,
        "func": fn_before.name,
        "ok": eq_proof["unsat"] and kb_proof["unsat"] and all_rounds_unsat,
        "stats": stats,
        "z3_equivalence": eq_proof,
        "z3_abstract_soundness": kb_proof,
        "z3_rounds_count": len(round_proofs),
        "z3_all_rounds_unsat": all_rounds_unsat,
        "ir_after": emit_llvm_ir(fn_after),
    }


def run_benchmark() -> dict[str, Any]:
    """Fuehrt die gesamte Benchmark-Suite (reale + Live-enc_vm + synthetische IRs + Negativtest) aus."""
    import z3

    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []

    for fname in REAL_BENCH_FILES:
        path = OUT_DIR / fname
        if path.exists():
            txt = path.read_text(encoding="utf-8")
            results.append(optimize_and_verify(f"re_lab/out/{fname}", txt, "real_out"))

    live_enc_error: Optional[str] = None
    try:
        for lbl, txt in _collect_live_enc_vm_irs():
            results.append(optimize_and_verify(lbl, txt, "live_enc_vm"))
    except Exception as exc:
        live_enc_error = str(exc)

    for name, txt in SYNTHETIC_FIXTURES.items():
        results.append(optimize_and_verify(name, txt, "synthetic"))

    neg = _run_negative_tests()
    all_ok = all(r["ok"] for r in results) and neg["passed"] and live_enc_error is None
    total_rewrites = sum(r["stats"]["rewrite_count"] for r in results)
    total_dead_blocks = sum(r["stats"]["dead_blocks_removed"] for r in results)
    total_rounds_verified = sum(r["z3_rounds_count"] for r in results)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "status": "ok",
        "all_ok": all_ok,
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round(elapsed_ms, 1),
        "case_count": len(results),
        "total_rewrites": total_rewrites,
        "total_dead_blocks_removed": total_dead_blocks,
        "total_z3_round_proofs": total_rounds_verified,
        "live_enc_vm_error": live_enc_error,
        "results": results,
        "negative_tests": neg,
    }


def _print_text_bench(rep: dict[str, Any]) -> None:
    """Gibt eine kompakte Textzusammenfassung des Benchmarks aus."""
    print(
        f"LLVM KnownBits+Interval+SCCP Optimizer | Z3 {rep['z3_version']} | "
        f"cases={rep['case_count']} rewrites={rep['total_rewrites']} "
        f"dead_blocks={rep['total_dead_blocks_removed']} "
        f"all_ok={rep['all_ok']} ({rep['elapsed_ms']} ms)"
    )
    for r in rep["results"]:
        st = r["stats"]
        eq = r["z3_equivalence"]
        kb = r["z3_abstract_soundness"]
        print(
            f"  [{r['category']:11s}] {r['label']:38s} "
            f"inst={st['insts_before']:2d}->{st['insts_after']:2d} "
            f"blk={st['blocks_before']}->{st['blocks_after']} "
            f"rw={st['rewrite_count']:2d} dce={st['dce_removed']:2d} "
            f"kb={st['known_bits_ratio']*100:5.1f}% "
            f"part_and={st['partial_redundant_and_bits']:2d} "
            f"eq={eq['status']}({eq['elapsed_ms']}ms) "
            f"abs={kb['status']}({kb['elapsed_ms']}ms)"
        )
    neg = rep["negative_tests"]
    print(
        f"  [negative   ] passed={neg['passed']} "
        f"mask_drop={neg['unsound_mask_drop']['z3_status']} "
        f"transfer={neg['unsound_transfer_claim']['z3_status']}"
    )


def main() -> int:
    """CLI-Einstiegspunkt fuer `--bench`, `--ir`, `--json` und `--no-venv`."""
    ap = argparse.ArgumentParser(
        description="LLVM-style KnownBits + Interval + SCCP Optimizer mit Z3-QF_BV-Soundness-Beweis."
    )
    ap.add_argument("--bench", action="store_true", help="Fuehrt die vollstaendige Benchmark-Suite aus.")
    ap.add_argument("--ir", type=Path, help="Optimiert und beweist eine einzelne SSA-LLVM-IR-Datei (.ll).")
    ap.add_argument("--json", action="store_true", help="Gibt strukturiertes JSON aus.")
    ap.add_argument("--no-venv", action="store_true", help="Keine automatische Delegation an .venv/bin/python.")
    args = ap.parse_args()

    has_z3 = _ensure_venv(args.no_venv)
    if not has_z3:
        payload = {
            "status": "unavailable",
            "reason": "z3_not_installed",
            "hint": "Fuehre das Skript ohne --no-venv oder mit .venv/bin/python -B aus.",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"status=unavailable reason={payload['reason']}")
        return 0

    if args.ir is not None:
        src = args.ir.read_text(encoding="utf-8")
        res = optimize_and_verify(str(args.ir), src, "single_ir")
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            st = res["stats"]
            eq = res["z3_equivalence"]
            print(
                f"{res['label']}: inst={st['insts_before']}->{st['insts_after']} "
                f"blk={st['blocks_before']}->{st['blocks_after']} "
                f"rw={st['rewrite_count']} dce={st['dce_removed']} "
                f"z3_eq={eq['status']}({eq['elapsed_ms']}ms) "
                f"z3_abs={res['z3_abstract_soundness']['status']}"
            )
            print(res["ir_after"])
        return 0 if res["ok"] else 1

    rep = run_benchmark()
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        _print_text_bench(rep)
    return 0 if rep["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
