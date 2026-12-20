#!/usr/bin/env python3
"""SiMBA-artiger Linear-MBA-Synthesizer (Zhou et al. / {0, 1}^n-Basis-Satz).

Rein mit der Python-3-Standardbibliothek (ohne Muster-/Regex-Tabelle fuer die
Zielformel, ohne externes z3). Importiert equiv_checker_smt2.py rein lesend
fuer SMT-LIB2-Export (QF_BV) und S-Expression-/Sort-Validierung.

Funktionsweise:
  1. Sicheres Recursive-Descent-Parsing in einen unveraenderlichen AST.
  2. Syntaktische Linearitaetspruefung (erkennt z. B. var*var, var<<var).
  3. Auswertung auf allen 2^n Ecken des booleschen Hyperwuerfels {0, -1}^n
     (entspricht {0, 1}^n pro Bitposition; -1 = 2^w - 1).
  4. Eindeutige Moebius-/Konjunktions-Basiszerlegung mod 2^w sowie Suche
     nach der kuerzesten (sparsesten) Linearkombination aus einer per BFS
     generierten kanonischen Bool-Basis (keine Zielformel-Mustertabelle!).
  5. Automatische Verifikation (BV8-exhaustiv 65.536 Paare bei 2 Variablen,
     BV4-exhaustiv + 10.000 BV{w}-Zufallsvektoren bei 3+ Variablen).
     Stimmt ein nicht-linearer Ausdruck (z. B. x * y) nur auf den Ecken
     ueberein, liefert der Verifier sofort ein Gegenbeispiel und markiert
     den Fall ehrlich als `non_linear_mba` / `fallback_needed`.
  6. Optionaler Export eines validierten QF_BV-SMT-LIB2-Miters (`--smt2`).
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import math
from pathlib import Path
import random
import stat
import sys
from typing import Any, Callable, Optional, Union

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq_smt  # noqa: E402


# ---------------------------------------------------------------------------
# 1. AST & sicheres Recursive-Descent-Parsing
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Const:
    value: int


@dataclass(frozen=True)
class Var:
    name: str


@dataclass(frozen=True)
class Unary:
    op: str  # "neg" | "not"
    arg: "Expr"


@dataclass(frozen=True)
class Binary:
    op: str  # "add" | "sub" | "mul" | "and" | "or" | "xor" | "shl" | "lshr"
    lhs: "Expr"
    rhs: "Expr"


Expr = Union[Const, Var, Unary, Binary]

_OP_SYMBOL = {
    "add": "+",
    "sub": "-",
    "mul": "*",
    "and": "&",
    "or": "|",
    "xor": "^",
    "shl": "<<",
    "lshr": ">>",
}

_OP_PREC = {
    "or": 1,
    "xor": 2,
    "and": 3,
    "shl": 4,
    "lshr": 4,
    "add": 5,
    "sub": 5,
    "mul": 6,
}


class ParseError(ValueError):
    """Syntaxfehler in einem MBA-Ausdruck."""


def _tokenize(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in "()~+-*&|^":
            tokens.append(("OP", ch))
            i += 1
            continue
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            tokens.append(("OP", "<<"))
            i += 2
            continue
        if ch == ">" and i + 1 < n and text[i + 1] == ">":
            tokens.append(("OP", ">>"))
            i += 2
            continue
        if ch.isdigit():
            j = i
            if text[j] == "0" and j + 1 < n and text[j + 1] in "xXbBoO":
                j += 2
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
            else:
                while j < n and (text[j].isdigit() or text[j] == "_"):
                    j += 1
            tokens.append(("NUM", text[i:j].replace("_", "")))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append(("ID", text[i:j]))
            i = j
            continue
        raise ParseError(f"Unerwartetes Zeichen {ch!r} an Position {i}")
    return tokens


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> Optional[tuple[str, str]]:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _eat(self, kind: Optional[str] = None, val: Optional[str] = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ParseError("Unerwartetes Ende des Ausdrucks")
        if kind is not None and tok[0] != kind:
            raise ParseError(f"Erwartet {kind}, erhalten {tok}")
        if val is not None and tok[1] != val:
            raise ParseError(f"Erwartet {val!r}, erhalten {tok[1]!r}")
        self.pos += 1
        return tok

    def parse(self) -> Expr:
        if not self.tokens:
            raise ParseError("Leerer Ausdruck")
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise ParseError(f"Unerwartetes Token {self.tokens[self.pos]!r}")
        return node

    def _parse_bin_left(
        self,
        next_fn: Callable[[], Expr],
        ops: dict[str, str],
    ) -> Expr:
        lhs = next_fn()
        while True:
            tok = self._peek()
            if tok is not None and tok[0] == "OP" and tok[1] in ops:
                self._eat()
                rhs = next_fn()
                lhs = Binary(ops[tok[1]], lhs, rhs)
            else:
                break
        return lhs

    def _parse_or(self) -> Expr:
        return self._parse_bin_left(self._parse_xor, {"|": "or"})

    def _parse_xor(self) -> Expr:
        return self._parse_bin_left(self._parse_and, {"^": "xor"})

    def _parse_and(self) -> Expr:
        return self._parse_bin_left(self._parse_shift, {"&": "and"})

    def _parse_shift(self) -> Expr:
        return self._parse_bin_left(self._parse_add, {"<<": "shl", ">>": "lshr"})

    def _parse_add(self) -> Expr:
        return self._parse_bin_left(self._parse_mul, {"+": "add", "-": "sub"})

    def _parse_mul(self) -> Expr:
        return self._parse_bin_left(self._parse_unary, {"*": "mul"})

    def _parse_unary(self) -> Expr:
        tok = self._peek()
        if tok is not None and tok[0] == "OP" and tok[1] in ("+", "-", "~"):
            self._eat()
            arg = self._parse_unary()
            if tok[1] == "+":
                return arg
            return Unary("neg" if tok[1] == "-" else "not", arg)
        return self._parse_primary()

    def _parse_primary(self) -> Expr:
        tok = self._peek()
        if tok is None:
            raise ParseError("Operanden erwartet, Ende erreicht")
        if tok[0] == "NUM":
            self._eat()
            try:
                return Const(int(tok[1], 0))
            except ValueError as exc:
                raise ParseError(f"Ungueltige Konstante {tok[1]!r}") from exc
        if tok[0] == "ID":
            self._eat()
            return Var(tok[1])
        if tok[0] == "OP" and tok[1] == "(":
            self._eat("OP", "(")
            node = self._parse_or()
            self._eat("OP", ")")
            return node
        raise ParseError(f"Unerwartetes Token {tok!r}")


def parse_expr(text: str) -> Expr:
    return _Parser(_tokenize(text)).parse()


def collect_vars(node: Expr) -> list[str]:
    found: set[str] = set()

    def walk(n: Expr) -> None:
        if isinstance(n, Var):
            found.add(n.name)
        elif isinstance(n, Unary):
            walk(n.arg)
        elif isinstance(n, Binary):
            walk(n.lhs)
            walk(n.rhs)

    walk(node)
    return sorted(found)


def has_var(node: Expr) -> bool:
    if isinstance(node, Const):
        return False
    if isinstance(node, Var):
        return True
    if isinstance(node, Unary):
        return has_var(node.arg)
    return has_var(node.lhs) or has_var(node.rhs)


def ast_node_count(node: Expr) -> int:
    if isinstance(node, (Const, Var)):
        return 1
    if isinstance(node, Unary):
        return 1 + ast_node_count(node.arg)
    return 1 + ast_node_count(node.lhs) + ast_node_count(node.rhs)


def op_cost(node: Expr) -> int:
    if isinstance(node, (Const, Var)):
        return 0
    if isinstance(node, Unary):
        return 1 + op_cost(node.arg)
    return 1 + op_cost(node.lhs) + op_cost(node.rhs)


def format_expr(node: Expr, parent_prec: int = 0, is_rhs: bool = False) -> str:
    if isinstance(node, Const):
        return str(node.value)
    if isinstance(node, Var):
        return node.name
    if isinstance(node, Unary):
        if node.op == "not":
            if isinstance(node.arg, Binary):
                return f"~({format_expr(node.arg, 0)})"
            return f"~{format_expr(node.arg, 7)}"
        if isinstance(node.arg, Binary):
            return f"-({format_expr(node.arg, 0)})"
        return f"-{format_expr(node.arg, 7)}"
    prec = _OP_PREC[node.op]
    ls = format_expr(node.lhs, prec, False)
    rs = format_expr(node.rhs, prec, True)
    body = f"{ls} {_OP_SYMBOL[node.op]} {rs}"
    need_paren = (
        prec < parent_prec
        or (is_rhs and prec == parent_prec and node.op in ("sub", "add", "shl", "lshr"))
        or (parent_prec in (1, 2, 3) and prec > parent_prec and node.op in ("add", "sub", "mul"))
        or (node.op in ("and", "or", "xor") and parent_prec in (1, 2, 3) and prec != parent_prec)
    )
    return f"({body})" if need_paren else body


def count_additive_terms(node: Expr, bits: int) -> int:
    """Zaehlt die Terme der expandierten additiven Linearkombination."""
    mask = (1 << bits) - 1

    def flatten(n: Expr) -> int:
        if isinstance(n, Unary) and n.op == "neg":
            return flatten(n.arg)
        if isinstance(n, Binary) and n.op in ("add", "sub"):
            return flatten(n.lhs) + flatten(n.rhs)
        if isinstance(n, Binary) and n.op == "mul":
            if not has_var(n.lhs):
                c = eval_expr(n.lhs, {}, bits)
                return 0 if (c & mask) == 0 else flatten(n.rhs)
            if not has_var(n.rhs):
                c = eval_expr(n.rhs, {}, bits)
                return 0 if (c & mask) == 0 else flatten(n.lhs)
        return 1

    return max(1, flatten(node))


# ---------------------------------------------------------------------------
# 2. Auswertung & schneller Closure-Compiler (kein eval())
# ---------------------------------------------------------------------------

def eval_expr(node: Expr, env: dict[str, int], bits: int) -> int:
    mask = (1 << bits) - 1
    if isinstance(node, Const):
        return node.value & mask
    if isinstance(node, Var):
        return env[node.name] & mask
    if isinstance(node, Unary):
        a = eval_expr(node.arg, env, bits)
        if node.op == "neg":
            return (-a) & mask
        return (~a) & mask
    l = eval_expr(node.lhs, env, bits)
    r = eval_expr(node.rhs, env, bits)
    op = node.op
    if op == "add":
        return (l + r) & mask
    if op == "sub":
        return (l - r) & mask
    if op == "mul":
        return (l * r) & mask
    if op == "and":
        return l & r
    if op == "or":
        return l | r
    if op == "xor":
        return l ^ r
    if op == "shl":
        sh = r & (bits - 1) if (bits & (bits - 1)) == 0 else r % bits
        return (l << sh) & mask
    if op == "lshr":
        sh = r & (bits - 1) if (bits & (bits - 1)) == 0 else r % bits
        return (l >> sh) & mask
    raise ValueError(f"Unbekannter Operator: {op}")


def compile_expr_fn(node: Expr, var_names: list[str], bits: int) -> Callable[[tuple[int, ...]], int]:
    """Kompiliert den AST in verschachtelte Python-Closures fuer schnelle Checks."""
    mask = (1 << bits) - 1
    var_idx = {v: i for i, v in enumerate(var_names)}
    pow2 = (bits & (bits - 1)) == 0
    sh_mask = bits - 1

    def comp(n: Expr) -> Callable[[tuple[int, ...]], int]:
        if isinstance(n, Const):
            cv = n.value & mask
            return lambda _t, _c=cv: _c
        if isinstance(n, Var):
            idx = var_idx[n.name]
            return lambda t, _i=idx: t[_i]
        if isinstance(n, Unary):
            a = comp(n.arg)
            if n.op == "neg":
                return lambda t, _a=a: (-_a(t)) & mask
            return lambda t, _a=a: (~_a(t)) & mask
        l = comp(n.lhs)
        r = comp(n.rhs)
        op = n.op
        if op == "add":
            return lambda t, _l=l, _r=r: (_l(t) + _r(t)) & mask
        if op == "sub":
            return lambda t, _l=l, _r=r: (_l(t) - _r(t)) & mask
        if op == "mul":
            return lambda t, _l=l, _r=r: (_l(t) * _r(t)) & mask
        if op == "and":
            return lambda t, _l=l, _r=r: _l(t) & _r(t)
        if op == "or":
            return lambda t, _l=l, _r=r: _l(t) | _r(t)
        if op == "xor":
            return lambda t, _l=l, _r=r: _l(t) ^ _r(t)
        if op == "shl":
            if pow2:
                return lambda t, _l=l, _r=r: (_l(t) << (_r(t) & sh_mask)) & mask
            return lambda t, _l=l, _r=r: (_l(t) << (_r(t) % bits)) & mask
        if pow2:
            return lambda t, _l=l, _r=r: (_l(t) >> (_r(t) & sh_mask)) & mask
        return lambda t, _l=l, _r=r: (_l(t) >> (_r(t) % bits)) & mask

    return comp(node)


# ---------------------------------------------------------------------------
# 3. Syntaktische Linearitaetspruefung
# ---------------------------------------------------------------------------

def analyze_syntactic_linearity(node: Expr, bits: int) -> tuple[bool, list[str]]:
    """Prueft, ob der AST syntaktisch eine reine lineare MBA-Form besitzt."""
    mask = (1 << bits) - 1
    reasons: list[str] = []

    def check_pure_bool(n: Expr) -> None:
        if isinstance(n, Const):
            v = n.value & mask
            if v not in (0, mask):
                reasons.append("non_uniform_bitmask")
        elif isinstance(n, Var):
            return
        elif isinstance(n, Unary):
            if n.op == "not":
                check_pure_bool(n.arg)
            else:
                reasons.append("arith_inside_bitwise")
        elif isinstance(n, Binary):
            if n.op in ("and", "or", "xor"):
                check_pure_bool(n.lhs)
                check_pure_bool(n.rhs)
            else:
                reasons.append("arith_inside_bitwise")

    def check_linear(n: Expr) -> None:
        if isinstance(n, (Const, Var)):
            return
        if isinstance(n, Unary):
            if n.op == "neg":
                check_linear(n.arg)
            else:
                check_pure_bool(n.arg)
            return
        op = n.op
        if op in ("add", "sub"):
            check_linear(n.lhs)
            check_linear(n.rhs)
        elif op == "mul":
            lv = has_var(n.lhs)
            rv = has_var(n.rhs)
            if lv and rv:
                reasons.append("non_constant_mul")
            elif lv:
                check_linear(n.lhs)
            elif rv:
                check_linear(n.rhs)
        elif op in ("and", "or", "xor"):
            check_pure_bool(n.lhs)
            check_pure_bool(n.rhs)
        elif op == "shl":
            if has_var(n.rhs):
                reasons.append("non_constant_shift")
            else:
                check_linear(n.lhs)
        elif op == "lshr":
            reasons.append("right_shift_non_linear")

    check_linear(node)
    uniq = sorted(set(reasons))
    return (len(uniq) == 0, uniq)


# ---------------------------------------------------------------------------
# 4. Generische Bool-Basis per BFS & SiMBA / Moebius-Zerlegung auf {0, -1}^n
# ---------------------------------------------------------------------------

def _to_signed(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    v = val & mask
    half = 1 << (bits - 1)
    return v - (1 << bits) if v >= half else v


def _vec_mod(vals: list[int], bits: int) -> tuple[int, ...]:
    mask = (1 << bits) - 1
    return tuple(v & mask for v in vals)


def evaluate_hypercube_signature(node: Expr, var_names: list[str], bits: int) -> tuple[int, ...]:
    """Wertet E auf allen 2^n Ecken {0, 2^w-1}^n aus und liefert F[s] = -E(corner_s) mod 2^w.

    Fuer jede rein bitweise Bool-Funktion B gilt B(corner_s) in {0, -1},
    sodass F_B[s] exakt in {0, 1} liegt (SiMBA-Signaturvektor).
    Eine Konstante c liefert F_c[s] = -c mod 2^w.
    """
    n = len(var_names)
    mask = (1 << bits) - 1
    sig: list[int] = []
    for s in range(1 << n):
        env = {var_names[i]: (mask if (s & (1 << i)) else 0) for i in range(n)}
        val = eval_expr(node, env, bits)
        sig.append((-val) & mask)
    return tuple(sig)


def _mobius_coeffs(sig: tuple[int, ...], n: int, bits: int) -> tuple[int, list[tuple[int, int]]]:
    """Eindeutige Moebius-/ANF-Inversion auf {0, 1}^n modulo 2^w.

    Rueckgabe: (const_offset_mod, [(subset_mask, coeff_mod), ...]) mit subset_mask > 0.
    """
    mask = (1 << bits) - 1
    a = list(sig)
    size = 1 << n
    for bit in range(n):
        step = 1 << bit
        for s in range(size):
            if s & step:
                a[s] = (a[s] - a[s ^ step]) & mask
    c0 = (-a[0]) & mask
    terms = [(s, a[s]) for s in range(1, size) if a[s] != 0]
    return c0, terms


def _subset_conj_expr(subset_mask: int, var_names: list[str]) -> Expr:
    idxs = [i for i in range(len(var_names)) if subset_mask & (1 << i)]
    expr: Expr = Var(var_names[idxs[0]])
    for i in idxs[1:]:
        expr = Binary("and", expr, Var(var_names[i]))
    return expr


def _tt_to_vec(tt: int, size: int) -> tuple[int, ...]:
    return tuple((tt >> s) & 1 for s in range(size))


@dataclass(frozen=True)
class BasisElem:
    tt: int
    vec: tuple[int, ...]
    expr: Expr
    cost: int
    label: str


_BASIS_CACHE: dict[tuple[str, ...], tuple[dict[int, BasisElem], list[BasisElem]]] = {}


def _build_boolean_basis(var_names: tuple[str, ...]) -> tuple[dict[int, BasisElem], list[BasisElem]]:
    """Generiert die kuerzesten Bool-Basis-Ausdruecke rein per BFS (ohne Mustertabelle)."""
    if var_names in _BASIS_CACHE:
        return _BASIS_CACHE[var_names]

    n = len(var_names)
    size = 1 << n
    full = (1 << size) - 1

    tt_map: dict[int, BasisElem] = {}
    if n == 0:
        _BASIS_CACHE[var_names] = (tt_map, [])
        return _BASIS_CACHE[var_names]

    # Ebene 0: Variablen
    frontier: list[BasisElem] = []
    for i, name in enumerate(var_names):
        tt = 0
        for s in range(size):
            if s & (1 << i):
                tt |= 1 << s
        e = Var(name)
        elem = BasisElem(tt=tt, vec=_tt_to_vec(tt, size), expr=e, cost=0, label=format_expr(e))
        tt_map[tt] = elem
        frontier.append(elem)

    # Anzahl nicht-konstanter Bool-Funktionen: 2 (n=1), 14 (n=2), 254 (n=3)
    target_count = full - 1 if n <= 3 else 180
    max_depth = 3 if n <= 2 else (4 if n == 3 else 2)

    def try_add(tt: int, expr: Expr, depth: int, next_layer: list[BasisElem]) -> None:
        if tt == 0 or tt == full or tt in tt_map:
            return
        if n >= 4 and len(tt_map) >= target_count:
            return
        elem = BasisElem(
            tt=tt,
            vec=_tt_to_vec(tt, size),
            expr=expr,
            cost=op_cost(expr),
            label=format_expr(expr),
        )
        tt_map[tt] = elem
        next_layer.append(elem)

    all_so_far: list[BasisElem] = list(frontier)
    for depth in range(1, max_depth + 1):
        if len(tt_map) >= target_count:
            break
        # Kompakte Pool-Groesse bei n=3/4 fuer schnelle BFS-Laufzeit
        pool = sorted(all_so_far, key=lambda b: (b.cost, b.label))
        if n >= 3:
            pool = pool[:28]
        next_layer: list[BasisElem] = []

        # Negation ~a
        for a in frontier:
            try_add(full ^ a.tt, Unary("not", a.expr), depth, next_layer)

        # Binaere Operatoren &, |, ^ (bevorzugt einfache Paare)
        op_specs = (("and", lambda x, y: x & y), ("or", lambda x, y: x | y), ("xor", lambda x, y: x ^ y))
        for op_name, fn in op_specs:
            for i, a in enumerate(pool):
                for b in pool[i + 1 :]:
                    tt = fn(a.tt, b.tt)
                    if tt != 0 and tt != full and tt not in tt_map:
                        try_add(tt, Binary(op_name, a.expr, b.expr), depth, next_layer)
                if len(tt_map) >= target_count and n >= 4:
                    break
            if len(tt_map) >= target_count and n >= 4:
                break

        if not next_layer:
            break
        all_so_far.extend(next_layer)
        frontier = next_layer

    # Fuer n>=3 sicherstellen, dass 3-/4-Wege-&/|/^ immer enthalten sind
    if n >= 3:
        for op_name, fn in (("and", lambda x, y: x & y), ("or", lambda x, y: x | y), ("xor", lambda x, y: x ^ y)):
            acc_expr: Expr = Var(var_names[0])
            acc_tt = tt_map[sum(1 << s for s in range(size) if s & 1)].tt
            for i in range(1, n):
                vi_tt = sum(1 << s for s in range(size) if s & (1 << i))
                acc_tt = fn(acc_tt, vi_tt)
                acc_expr = Binary(op_name, acc_expr, Var(var_names[i]))
                if acc_tt != 0 and acc_tt != full and acc_tt not in tt_map:
                    tt_map[acc_tt] = BasisElem(
                        tt=acc_tt,
                        vec=_tt_to_vec(acc_tt, size),
                        expr=acc_expr,
                        cost=op_cost(acc_expr),
                        label=format_expr(acc_expr),
                    )
                neg_tt = full ^ acc_tt
                if neg_tt != 0 and neg_tt != full and neg_tt not in tt_map:
                    ne = Unary("not", acc_expr)
                    tt_map[neg_tt] = BasisElem(
                        tt=neg_tt,
                        vec=_tt_to_vec(neg_tt, size),
                        expr=ne,
                        cost=op_cost(ne),
                        label=format_expr(ne),
                    )

    ordered = sorted(tt_map.values(), key=lambda b: (b.cost, b.label))
    _BASIS_CACHE[var_names] = (tt_map, ordered)
    return _BASIS_CACHE[var_names]


# ---------------------------------------------------------------------------
# 5. Sparseste lineare Zerlegung (0 / 1 / 2 / 3 Terme + exakter Moebius-Fallback)
# ---------------------------------------------------------------------------

def _signed_norm(c_mod: int, bits: int) -> int:
    return abs(_to_signed(c_mod, bits))


def _repr_score(
    c0_mod: int,
    terms: list[tuple[int, BasisElem]],
    bits: int,
) -> tuple[int, int, int, str]:
    mask = (1 << bits) - 1
    c0 = c0_mod & mask
    nz = [(c & mask, b) for c, b in terms if (c & mask) != 0]
    n_terms = len(nz) + (1 if c0 != 0 else 0)
    abs_sum = _signed_norm(c0, bits) + sum(_signed_norm(c, bits) for c, _ in nz)
    cost_sum = sum(b.cost for _, b in nz)
    # Kuerzeste Termanzahl, dann geringste Op-Kosten (vermeidet unnoetige ~-Umschreibungen), dann Koeffizienten-Norm
    label = _repr_to_str(c0, nz, bits)
    return (n_terms, cost_sum, abs_sum, label)


def _scale_term_expr(coeff_abs: int, base: Expr) -> Expr:
    if coeff_abs == 1:
        return base
    return Binary("mul", Const(coeff_abs), base)


def _repr_to_ast(c0_mod: int, terms: list[tuple[int, BasisElem]], bits: int) -> Expr:
    """Baut einen kanonischen, gut lesbaren AST aus (c0, [(c_j, BasisElem), ...])."""
    mask = (1 << bits) - 1
    c0 = c0_mod & mask
    nz = [(_to_signed(c & mask, bits), b) for c, b in terms if (c & mask) != 0]

    if not nz:
        if c0 == 0:
            return Const(0)
        sc0 = _to_signed(c0, bits)
        return Unary("neg", Const(-sc0)) if sc0 < 0 else Const(sc0)

    # Sortiere positive Terme zuerst, dann nach Kosten & Name
    nz.sort(key=lambda item: (0 if item[0] > 0 else 1, abs(item[0]), item[1].cost, item[1].label))

    # Faktorisiere gemeinsamen positiven gcd > 1 heraus (z. B. 5*x + 5*y -> 5 * (x + y))
    if c0 == 0 and len(nz) >= 2:
        g = math.gcd(*(abs(c) for c, _ in nz))
        if g > 1 and nz[0][0] > 0:
            inner_terms = [((c // g) & mask, b) for c, b in nz]
            inner_ast = _repr_to_ast(0, inner_terms, bits)
            return Binary("mul", Const(g), inner_ast)

    # Startterm
    c_first, b_first = nz[0]
    if c_first > 0:
        acc: Expr = _scale_term_expr(c_first, b_first.expr)
    else:
        acc = Unary("neg", _scale_term_expr(-c_first, b_first.expr))

    for c, b in nz[1:]:
        if c > 0:
            acc = Binary("add", acc, _scale_term_expr(c, b.expr))
        else:
            acc = Binary("sub", acc, _scale_term_expr(-c, b.expr))

    if c0 != 0:
        sc0 = _to_signed(c0, bits)
        if sc0 > 0:
            acc = Binary("add", acc, Const(sc0))
        else:
            acc = Binary("sub", acc, Const(-sc0))
    return acc


def _repr_to_str(c0_mod: int, terms: list[tuple[int, BasisElem]], bits: int) -> str:
    return format_expr(_repr_to_ast(c0_mod, terms, bits))


def _solve_one_term(
    sig: tuple[int, ...],
    tt_map: dict[int, BasisElem],
    size: int,
    bits: int,
) -> Optional[tuple[int, list[tuple[int, BasisElem]]]]:
    """Prueft exakt 0 / const / c*B / c0 + c*B ueber die Wertemenge von sig."""
    mask = (1 << bits) - 1
    uniq = set(sig)
    if len(uniq) == 1:
        v = next(iter(uniq))
        return ((-v) & mask, [])
    if len(uniq) != 2:
        return None

    v0, v1 = tuple(uniq)
    tt1 = 0
    for s in range(size):
        if sig[s] == v1:
            tt1 |= 1 << s
    tt0 = ((1 << size) - 1) ^ tt1

    candidates: list[tuple[int, list[tuple[int, BasisElem]]]] = []
    if tt1 in tt_map:
        c0 = (-v0) & mask
        c1 = (v1 - v0) & mask
        candidates.append((c0, [(c1, tt_map[tt1])]))
    if tt0 in tt_map:
        c0 = (-v1) & mask
        c1 = (v0 - v1) & mask
        candidates.append((c0, [(c1, tt_map[tt0])]))
    if not candidates:
        return None
    return min(candidates, key=lambda r: _repr_score(r[0], r[1], bits))


def _solve_two_terms_zero_const(
    sig: tuple[int, ...],
    pool: list[BasisElem],
    size: int,
    bits: int,
) -> Optional[tuple[int, list[tuple[int, BasisElem]]]]:
    """Kollisionssichere exakte 2-Term-Suche c1*B1 + c2*B2 mod 2^w."""
    mask = (1 << bits) - 1
    if len(set(sig)) > 4:
        return None

    # Vorfiltern: welche Basis-Vektoren haben mindestens einen 0-Anteil wo sig != 0?
    best: Optional[tuple[int, list[tuple[int, BasisElem]]]] = None
    best_score: Optional[tuple[int, int, int, str]] = None

    m = len(pool)
    for i in range(m):
        b1 = pool[i]
        tt1 = b1.tt
        for j in range(i + 1, m):
            b2 = pool[j]
            tt2 = b2.tt
            c1: Optional[int] = None
            c2: Optional[int] = None
            c12: Optional[int] = None
            ok = True
            for s in range(size):
                val = sig[s]
                in1 = (tt1 >> s) & 1
                in2 = (tt2 >> s) & 1
                if in1 == 0 and in2 == 0:
                    if val != 0:
                        ok = False
                        break
                elif in1 == 1 and in2 == 0:
                    if c1 is None:
                        c1 = val
                    elif c1 != val:
                        ok = False
                        break
                elif in1 == 0 and in2 == 1:
                    if c2 is None:
                        c2 = val
                    elif c2 != val:
                        ok = False
                        break
                else:
                    if c12 is None:
                        c12 = val
                    elif c12 != val:
                        ok = False
                        break
            if not ok or c1 is None or c2 is None:
                continue
            if c12 is not None and ((c1 + c2) & mask) != c12:
                continue
            cand = (0, [(c1, b1), (c2, b2)])
            sc = _repr_score(0, cand[1], bits)
            if best_score is None or sc < best_score:
                best = cand
                best_score = sc
                if sc[0] == 1:
                    return best
    return best


def _candidate_coeffs(sig: tuple[int, ...], n: int, bits: int) -> list[int]:
    """Extrahiert wahrscheinliche Koeffizienten direkt aus Differenzen & Moebius-Vektor."""
    mask = (1 << bits) - 1
    size = 1 << n
    counts: Counter[int] = Counter()
    # Kleine Standardkoeffizienten
    for c in (1, -1, 2, -2, 3, -3, 4, -4):
        counts[c & mask] += 10
    # Echte Differenzen entlang jeder Variable (erfasst beliebige 32-Bit-Konstanten)
    for bit in range(n):
        step = 1 << bit
        for s in range(size):
            if (s & step) == 0:
                d = (sig[s | step] - sig[s]) & mask
                if d != 0:
                    counts[d] += 3
                    counts[(-d) & mask] += 1
    # Direkte Werte & Moebius-Koeffizienten
    for v in sig:
        if v != 0:
            counts[v] += 2
    _, mob = _mobius_coeffs(sig, n, bits)
    for _, mc in mob:
        if mc != 0:
            counts[mc] += 2
    counts.pop(0, None)
    return [c for c, _ in counts.most_common(18)]


def synthesize_sparse_linear(
    sig: tuple[int, ...],
    var_names: list[str],
    bits: int,
) -> tuple[Expr, str, int, list[dict[str, Any]]]:
    """Findet die kuerzeste Linearkombination fuer sig auf {0, 1}^n mod 2^w."""
    mask = (1 << bits) - 1
    n = len(var_names)
    size = 1 << n
    vtuple = tuple(var_names)
    tt_map, ordered = _build_boolean_basis(vtuple)

    # 1. Eindeutige Moebius-/ANF-Zerlegung als garantierte obere Schranke
    mob_c0, mob_raw = _mobius_coeffs(sig, n, bits)
    mob_terms: list[tuple[int, BasisElem]] = []
    for subset, coeff in mob_raw:
        if subset in tt_map:
            b = tt_map[subset]
        else:
            e = _subset_conj_expr(subset, var_names)
            b = BasisElem(tt=subset, vec=_tt_to_vec(subset, size), expr=e, cost=op_cost(e), label=format_expr(e))
        mob_terms.append((coeff, b))

    mobius_summary = [
        {"basis": format_expr(_subset_conj_expr(s, var_names)), "coeff": _to_signed(c, bits)}
        for s, c in mob_raw
    ]
    if mob_c0 != 0:
        mobius_summary.insert(0, {"basis": "1", "coeff": _to_signed(mob_c0, bits)})

    best: tuple[int, list[tuple[int, BasisElem]]] = (mob_c0, mob_terms)
    best_score = _repr_score(best[0], best[1], bits)
    best_method = "mobius_anf"

    def consider(cand: Optional[tuple[int, list[tuple[int, BasisElem]]]], method: str) -> None:
        nonlocal best, best_score, best_method
        if cand is None:
            return
        sc = _repr_score(cand[0], cand[1], bits)
        if sc < best_score:
            best = cand
            best_score = sc
            best_method = method

    # 2. Exakter 0- / Konstanten- / 1-Term-(+Konstante)-Check
    one = _solve_one_term(sig, tt_map, size, bits)
    consider(one, "sparse_1term")
    if best_score[0] <= 1:
        ast = _repr_to_ast(best[0], best[1], bits)
        return ast, best_method, best_score[0], mobius_summary

    # 3. Kollisionssicherer 2-Term-Check (c0 = 0 und c0 != 0)
    pair_pool = ordered if n <= 2 else ordered[:42]
    uniq_vals = sorted(set(sig), key=lambda v: _signed_norm(v, bits))
    if len(uniq_vals) <= 4:
        consider(_solve_two_terms_zero_const(sig, pair_pool, size, bits), "sparse_2term")
        if best_score[0] == 2 and best[0] == 0:
            ast = _repr_to_ast(best[0], best[1], bits)
            return ast, best_method, best_score[0], mobius_summary
        # Optional c0 + c1*B1 + c2*B2 (z. B. x + y + 5)
        if best_score[0] >= 3:
            for base_v in uniq_vals:
                if base_v == 0:
                    continue
                shifted = tuple((x - base_v) & mask for x in sig)
                res = _solve_two_terms_zero_const(shifted, pair_pool[:24], size, bits)
                if res is not None:
                    consider(((-base_v) & mask, res[1]), "sparse_2term_const")

    # 4. 3-Term-Residualsuche (nur falls bisher > 2 Terme und kompakte Wertemenge)
    if best_score[0] >= 3 and len(uniq_vals) <= 8:
        res_primary = ordered[:16] if n <= 2 else ordered[:18]
        res_pair = ordered if n <= 2 else ordered[:24]
        coeffs = _candidate_coeffs(sig, n, bits)
        for b1 in res_primary:
            v1 = b1.vec
            for c1 in coeffs:
                rem = tuple((sig[s] - (c1 if v1[s] else 0)) & mask for s in range(size))
                if len(set(rem)) > 4:
                    continue
                sub1 = _solve_one_term(rem, tt_map, size, bits)
                if sub1 is not None:
                    consider((sub1[0], [(c1, b1), *sub1[1]]), "sparse_residual_2term")
                sub2 = _solve_two_terms_zero_const(rem, res_pair, size, bits)
                if sub2 is not None:
                    consider((0, [(c1, b1), *sub2[1]]), "sparse_residual_3term")
            if best_score[0] <= 2:
                break

    ast = _repr_to_ast(best[0], best[1], bits)
    return ast, best_method, best_score[0], mobius_summary


# ---------------------------------------------------------------------------
# 6. Automatische Verifikation & SMT-LIB2-Miter-Export
# ---------------------------------------------------------------------------

def _edge_values(bits: int) -> list[int]:
    mask = (1 << bits) - 1
    vals = [
        0,
        1,
        2,
        3,
        mask,
        mask - 1,
        1 << (bits - 1),
        (1 << (bits - 1)) - 1,
    ]
    # Alternierende Muster auf jede Breite zugeschnitten
    p5 = 0
    pa = 0
    for i in range(0, bits, 4):
        p5 |= 0x5 << i
        pa |= 0xA << i
    vals.extend([p5 & mask, pa & mask])
    out: list[int] = []
    for v in vals:
        vm = v & mask
        if vm not in out:
            out.append(vm)
    return out


def verify_equivalence(
    orig: Expr,
    cand: Expr,
    var_names: list[str],
    bits: int,
    seed: int = 20261220,
) -> dict[str, Any]:
    """Verifiziert orig == cand exhaustiv (BV8/BV4) plus Zufallsvektoren auf BV{bits}."""
    n = len(var_names)
    rng = random.Random(seed)
    mask = (1 << bits) - 1
    checked = 0
    modes: list[str] = []

    def check_width(w: int, vec_iter: Any) -> Optional[dict[str, Any]]:
        nonlocal checked
        f_orig = compile_expr_fn(orig, var_names, w)
        f_cand = compile_expr_fn(cand, var_names, w)
        for tup in vec_iter:
            checked += 1
            vo = f_orig(tup)
            vc = f_cand(tup)
            if vo != vc:
                return {
                    "bits": w,
                    "inputs": {var_names[i]: hex(tup[i]) for i in range(n)},
                    "orig": hex(vo),
                    "candidate": hex(vc),
                }
        return None

    # 1) Exhaustiver Check auf schmalerer Breite (Ring-Homomorphismus mod 2^w)
    if n == 0:
        modes.append(f"exhaustive_const_bv{bits}")
        ce = check_width(bits, [()])
        if ce is not None:
            return {"ok": False, "checked_vectors": checked, "modes": modes, "counterexample": ce}
    elif n == 1:
        w_ex = min(bits, 8)
        modes.append(f"exhaustive_bv{w_ex}")
        ce = check_width(w_ex, ((a,) for a in range(1 << w_ex)))
        if ce is not None:
            return {"ok": False, "checked_vectors": checked, "modes": modes, "counterexample": ce}
    elif n == 2:
        w_ex = min(bits, 8)
        modes.append(f"exhaustive_bv{w_ex}")
        rng_max = 1 << w_ex
        ce = check_width(w_ex, ((a, b) for a in range(rng_max) for b in range(rng_max)))
        if ce is not None:
            return {"ok": False, "checked_vectors": checked, "modes": modes, "counterexample": ce}
    elif n == 3:
        w_ex = min(bits, 4)
        modes.append(f"exhaustive_bv{w_ex}")
        rng_max = 1 << w_ex
        ce = check_width(
            w_ex,
            ((a, b, c) for a in range(rng_max) for b in range(rng_max) for c in range(rng_max)),
        )
        if ce is not None:
            return {"ok": False, "checked_vectors": checked, "modes": modes, "counterexample": ce}

    # 2) Zielbreite BV{bits}: Kantenfaelle + deterministische Zufallsvektoren
    if n >= 1:
        edges = _edge_values(bits)
        edge_vecs: list[tuple[int, ...]] = []
        # Alle {0, mask}-Ecken + typische Nicht-Ecken-Paare
        for s in range(1 << n):
            edge_vecs.append(tuple(mask if (s & (1 << i)) else 0 for i in range(n)))
        for idx in range(min(len(edges), 6)):
            e = edges[idx]
            edge_vecs.append(tuple(edges[(idx + i) % len(edges)] for i in range(n)))
            edge_vecs.append(tuple(e for _ in range(n)))
        n_rand = 10000 if n >= 3 else (2000 if n == 2 else 1000)
        modes.append(f"edges_plus_{n_rand}_rand_bv{bits}")
        rand_vecs = (
            tuple(rng.getrandbits(bits) for _ in range(n))
            for _ in range(n_rand)
        )
        ce = check_width(bits, edge_vecs)
        if ce is not None:
            return {"ok": False, "checked_vectors": checked, "modes": modes, "counterexample": ce}
        ce = check_width(bits, rand_vecs)
        if ce is not None:
            return {"ok": False, "checked_vectors": checked, "modes": modes, "counterexample": ce}

    return {"ok": True, "checked_vectors": checked, "modes": modes, "counterexample": None}


def expr_to_sym(node: Expr, bits: int) -> eq_smt.SymNode:
    mask = (1 << bits) - 1
    if isinstance(node, Const):
        return eq_smt.SymConst(node.value & mask, bits)
    if isinstance(node, Var):
        return eq_smt.SymVar(node.name, bits)
    if isinstance(node, Unary):
        a = expr_to_sym(node.arg, bits)
        if node.op == "not":
            return eq_smt.SymUn("not", bits, a)
        return eq_smt.SymBin("sub", bits, eq_smt.SymConst(0, bits), a)
    l = expr_to_sym(node.lhs, bits)
    r = expr_to_sym(node.rhs, bits)
    return eq_smt.SymBin(node.op, bits, l, r)


def build_smt2_miter(
    orig: Expr,
    simp: Expr,
    var_names: list[str],
    bits: int,
    title: str = "SiMBA Linear-MBA Equivalence Miter",
) -> tuple[str, dict[str, Any]]:
    """Erzeugt eine QF_BV-SMT-LIB2-Miter-Datei und validiert sie mit equiv_checker_smt2."""
    sym_orig = expr_to_sym(orig, bits)
    sym_simp = expr_to_sym(simp, bits)
    sort_str = eq_smt.smt_sort(bits)
    lines = [
        f"; {title}",
        f"; Orig: {format_expr(orig)}",
        f"; Simp: {format_expr(simp)}",
        "(set-logic QF_BV)",
        '(set-info :source "re_lab/mba_linear_solver.py")',
        "(set-info :status unsat)",
        "",
    ]
    for vn in var_names:
        lines.append(f"(declare-const {vn} {sort_str})")
    if var_names:
        lines.append("")
    lines.append(f"(define-fun mba_orig () {sort_str}")
    lines.append(f"  {eq_smt.sym_to_smt2_let(sym_orig)})")
    lines.append(f"(define-fun mba_simp () {sort_str}")
    lines.append(f"  {eq_smt.sym_to_smt2_let(sym_simp)})")
    lines.append("")
    lines.append("(assert (not (= mba_orig mba_simp)))")
    lines.append("(check-sat)")
    smt_text = "\n".join(lines) + "\n"
    check = eq_smt.validate_smt2(smt_text)
    return smt_text, check


# ---------------------------------------------------------------------------
# 7. Haupt-API: solve_mba()
# ---------------------------------------------------------------------------

def solve_mba(
    expr_text: str,
    var_names: Optional[list[str]] = None,
    bits: int = 32,
    emit_smt2: bool = False,
    max_vars: int = 4,
    seed: int = 20261220,
) -> dict[str, Any]:
    """Synthetisiert einen linearen MBA-Ausdruck ueber {0, 1}^n ohne Mustertabelle."""
    if bits < 1:
        raise ValueError(f"Ungueltige Bitbreite: {bits}")
    orig_ast = parse_expr(expr_text)
    detected_vars = collect_vars(orig_ast)
    if var_names is not None:
        clean_vars = [v.strip() for v in var_names if v.strip()]
        extra = set(detected_vars) - set(clean_vars)
        if extra:
            raise ValueError(f"Unbekannte Variablen im Ausdruck (nicht in --vars): {sorted(extra)}")
        vars_used = clean_vars
    else:
        vars_used = detected_vars

    if len(vars_used) > max_vars:
        raise ValueError(f"Zu viele Variablen ({len(vars_used)} > {max_vars}) fuer Hyperwuerfel-Basis")

    raw_terms = count_additive_terms(orig_ast, bits)
    raw_nodes = ast_node_count(orig_ast)
    syn_linear, syn_reasons = analyze_syntactic_linearity(orig_ast, bits)

    sig = evaluate_hypercube_signature(orig_ast, vars_used, bits)
    cand_ast, method, cand_terms, mobius_summary = synthesize_sparse_linear(sig, vars_used, bits)
    cand_str = format_expr(cand_ast)
    cand_nodes = ast_node_count(cand_ast)
    verif = verify_equivalence(orig_ast, cand_ast, vars_used, bits, seed=seed)

    result: dict[str, Any] = {
        "expr": expr_text,
        "vars": vars_used,
        "bits": bits,
        "hypercube_points": 1 << len(vars_used),
        "raw_terms": raw_terms,
        "raw_nodes": raw_nodes,
        "syntactic_linear": syn_linear,
        "syntactic_flags": syn_reasons,
        "signature_mod_2w": [_to_signed(v, bits) for v in sig],
        "mobius_basis": mobius_summary,
        "method": method,
        "corner_candidate": cand_str,
        "verified": verif["ok"],
        "verified_vectors": verif["checked_vectors"],
        "verification_modes": verif["modes"],
    }

    if not verif["ok"]:
        result.update(
            {
                "status": "non_linear_mba",
                "fallback_needed": True,
                "simplified": None,
                "simplified_terms": None,
                "simplified_nodes": None,
                "term_reduction_pct": 0.0,
                "node_reduction_pct": 0.0,
                "counterexample": verif["counterexample"],
                "reason": syn_reasons[0] if syn_reasons else "counterexample_found",
            }
        )
        return result

    term_red = round(100.0 * (raw_terms - cand_terms) / raw_terms, 2) if raw_terms else 0.0
    node_red = round(100.0 * (raw_nodes - cand_nodes) / raw_nodes, 2) if raw_nodes else 0.0
    result.update(
        {
            "status": "linear_mba_solved",
            "fallback_needed": False,
            "simplified": cand_str,
            "simplified_terms": cand_terms,
            "simplified_nodes": cand_nodes,
            "term_reduction_pct": term_red,
            "node_reduction_pct": node_red,
            "counterexample": None,
            "reason": "exact_linear_hypercube_synthesis",
        }
    )

    if emit_smt2:
        smt_text, smt_check = build_smt2_miter(
            orig_ast,
            cand_ast,
            vars_used,
            bits,
            title=f"SiMBA-Check: {expr_text} == {cand_str}",
        )
        result["smt2"] = smt_text
        result["smt2_check"] = smt_check
    return result


# ---------------------------------------------------------------------------
# 8. Benchmark-Suite (Klassische MBAs + 20 zufaellige 5-12-Term-MBAs + Negativtests)
# ---------------------------------------------------------------------------

CLASSIC_BENCHMARKS: list[dict[str, Any]] = [
    {"id": "add_xor_2and", "vars": ["x", "y"], "expr": "(x ^ y) + 2 * (x & y)", "expected": "x + y"},
    {"id": "add_2or_xor", "vars": ["x", "y"], "expr": "2 * (x | y) - (x ^ y)", "expected": "x + y"},
    {"id": "hackyboiz_xor_or_and", "vars": ["x", "y"], "expr": "(x | y) - (x & y)", "expected": "x ^ y"},
    {"id": "hackyboiz_xor_add_2and", "vars": ["x", "y"], "expr": "(x + y) - 2 * (x & y)", "expected": "x ^ y"},
    {"id": "demorgan_and", "vars": ["x", "y"], "expr": "~(~x | ~y)", "expected": "x & y"},
    {"id": "demorgan_or", "vars": ["x", "y"], "expr": "~(~x & ~y)", "expected": "x | y"},
    {"id": "add_3and_2xor_or", "vars": ["x", "y"], "expr": "3 * (x & y) + 2 * (x ^ y) - (x | y)", "expected": "x + y"},
    {"id": "scaled_xor_3", "vars": ["x", "y"], "expr": "3 * (x | y) - 3 * (x & y)", "expected": "3 * (x ^ y)"},
    {"id": "sub_comp_identity", "vars": ["x", "y"], "expr": "x + ~y + 1", "expected": "x - y"},
    {"id": "not_from_neg", "vars": ["x"], "expr": "-x - 1", "expected": "~x"},
    {
        "id": "xor_3var_full_adder",
        "vars": ["x", "y", "z"],
        "expr": "(x ^ y ^ z) + 2 * ((x & y) | ((x ^ y) & z))",
        "expected": "x + y + z",
    },
    {
        "id": "collapse_3var_to_z",
        "vars": ["x", "y", "z"],
        "expr": "(x & y) + (x | y) + z - (x ^ y) - 2 * (x & y)",
        "expected": "z",
    },
    {
        "id": "cancel_3var_sub",
        "vars": ["x", "y", "z"],
        "expr": "((x | z) + (x & z)) - ((y | z) + (y & z))",
        "expected": "x - y",
    },
    {
        "id": "mixed_3var_add_xor",
        "vars": ["x", "y", "z"],
        "expr": "2 * (x | y) - (x ^ y) + (y | z) - (y & z)",
        "expected": "x + y + (y ^ z)",
    },
]

NONLINEAR_BENCHMARKS: list[dict[str, Any]] = [
    {"id": "nl_mul_xy", "vars": ["x", "y"], "expr": "x * y"},
    {"id": "nl_xor_mul_or", "vars": ["x", "y"], "expr": "(x ^ y) * (x | y)"},
    {"id": "nl_add_masked_z", "vars": ["x", "y", "z"], "expr": "(x + y) & z"},
    {"id": "nl_var_shift", "vars": ["x", "y"], "expr": "x << y"},
]


def _format_signed_combo(coeffs: dict[str, int]) -> str:
    """Baut eine zufaellig geordnete lineare Summe aus {term_str: signed_coeff}."""
    items = [(term, c) for term, c in coeffs.items() if c != 0]
    if not items:
        return "0"
    parts: list[str] = []
    for idx, (term, c) in enumerate(items):
        mag = abs(c)
        if term == "1":
            body = str(mag)
        elif mag == 1:
            body = term
        else:
            body = f"{mag} * {term}"
        if idx == 0:
            parts.append(f"-{body}" if c < 0 else body)
        else:
            parts.append(f" - {body}" if c < 0 else f" + {body}")
    return "".join(parts)


def generate_random_linear_mbas(count: int = 20, seed: int = 1337042) -> list[dict[str, Any]]:
    """Erzeugt deterministisch komplexe 5-12-Term-Linear-MBAs via Nullraum-Identitaeten."""
    rng = random.Random(seed)

    def zero_identities(vs: list[str]) -> list[dict[str, int]]:
        ids: list[dict[str, int]] = []
        pairs = [(vs[i], vs[j]) for i in range(len(vs)) for j in range(i + 1, len(vs))]
        for a, b in pairs:
            ids.append({f"({a} | {b})": 1, f"({a} & {b})": -1, f"({a} ^ {b})": -1})
            ids.append({a: 1, b: 1, f"({a} ^ {b})": -1, f"({a} & {b})": -2})
            ids.append({a: 1, b: 1, f"({a} | {b})": -1, f"({a} & {b})": -1})
            ids.append({f"({a} & ~{b})": 1, f"(~{a} & {b})": 1, f"({a} ^ {b})": -1})
            ids.append({f"({a} | {b})": 1, f"({a} & ~{b})": -1, b: -1})
            ids.append({f"~({a} & {b})": 1, f"~({a} | {b})": 1, f"~{a}": -1, f"~{b}": -1})
            ids.append({f"~({a} | {b})": 1, f"({a} | {b})": 1, "1": 1})
            ids.append({f"~({a} ^ {b})": 1, f"({a} ^ {b})": 1, "1": 1})
        for a in vs:
            ids.append({a: 1, f"~{a}": 1, "1": 1})
        if len(vs) == 3:
            a, b, c = vs
            ids.append({a: 1, b: 1, c: 1, f"({a} ^ {b} ^ {c})": -1, f"(({a} & {b}) | (({a} ^ {b}) & {c}))": -2})
            ids.append({f"({a} | {b} | {c})": 1, f"({a} & {b} & {c})": -1, f"({a} & {b})": 1, f"({a} & {c})": 1, f"({b} & {c})": 1, a: -1, b: -1, c: -1})
        # Jede Nullraum-Identitaet mathematisch gegen {0, -1}^n absichern
        zero_sig = (0,) * (1 << len(vs))
        for zid in ids:
            assert evaluate_hypercube_signature(parse_expr(_format_signed_combo(zid)), vs, 32) == zero_sig, zid
        return ids

    targets_2v = [
        {"x": 1, "y": 1},
        {"x": 1, "y": -1},
        {"(x ^ y)": 1},
        {"(x | y)": 1},
        {"(x & y)": 1},
        {"~x": 1},
        {"x": 3, "y": -2},
        {"(x ^ y)": 2, "1": 5},
    ]
    targets_3v = [
        {"x": 1, "y": 1, "z": 1},
        {"x": 1, "y": -1, "z": 2},
        {"(x ^ y ^ z)": 1},
        {"(x & y)": 1, "z": 1},
        {"x": 2, "(y ^ z)": 1},
        {"y": 1, "z": -1},
    ]

    cases: list[dict[str, Any]] = []
    for idx in range(count):
        use_3v = (idx % 3 == 2)
        vs = ["x", "y", "z"] if use_3v else ["x", "y"]
        base_map = dict(rng.choice(targets_3v if use_3v else targets_2v))
        target_expr = _format_signed_combo(base_map)
        zid_pool = zero_identities(vs)
        desired_terms = rng.randint(5, 12)

        # Mische zufaellige Nullraum-Identitaeten bis desired_terms (5..12) erreicht ist
        acc: dict[str, int] = dict(base_map)
        for _attempt in range(30):
            if len(acc) >= desired_terms:
                break
            zid = rng.choice(zid_pool)
            scale = rng.choice([-4, -3, -2, -1, 1, 2, 3, 4])
            trial = dict(acc)
            for k, v in zid.items():
                trial[k] = trial.get(k, 0) + scale * v
            trial = {k: v for k, v in trial.items() if v != 0}
            if len(trial) <= 12:
                acc = trial

        # Bei Bedarf gezielt auf >= 5 und <= 12 Terme auffuellen
        for _pad in range(20):
            if 5 <= len(acc) <= 12:
                break
            zid = rng.choice(zid_pool)
            scale = rng.choice([-3, -2, -1, 1, 2, 3])
            trial = dict(acc)
            for k, v in zid.items():
                trial[k] = trial.get(k, 0) + scale * v
            trial = {k: v for k, v in trial.items() if v != 0}
            if len(trial) > len(acc) and len(trial) <= 12:
                acc = trial

        keys = list(acc.keys())
        rng.shuffle(keys)
        shuffled = {k: acc[k] for k in keys}
        obf_expr = _format_signed_combo(shuffled)
        cases.append(
            {
                "id": f"rand_{idx + 1:02d}_{len(vs)}v_{len(acc)}t",
                "vars": vs,
                "target": target_expr,
                "expr": obf_expr,
                "generator_terms": len(acc),
            }
        )
    return cases


def run_benchmark(bits: int = 32, emit_smt2: bool = True, rand_count: int = 20) -> dict[str, Any]:
    classic_rows: list[dict[str, Any]] = []
    for c in CLASSIC_BENCHMARKS:
        res = solve_mba(c["expr"], var_names=c["vars"], bits=bits, emit_smt2=emit_smt2)
        exp_ast = parse_expr(c["expected"])
        sim_ast = parse_expr(res["simplified"]) if res["simplified"] is not None else None
        exact_match = res["simplified"] == format_expr(exp_ast)
        # Auch semantisch pruefen, falls eine aequivalente gleich kurze Schreibweise existiert
        sem_match = (
            sim_ast is not None
            and verify_equivalence(exp_ast, sim_ast, c["vars"], bits)["ok"]
        )
        classic_rows.append(
            {
                "id": c["id"],
                "vars": c["vars"],
                "expr": c["expr"],
                "expected": c["expected"],
                "simplified": res["simplified"],
                "exact_expected_match": exact_match,
                "semantic_expected_match": sem_match,
                "raw_terms": res["raw_terms"],
                "simplified_terms": res["simplified_terms"],
                "raw_nodes": res["raw_nodes"],
                "simplified_nodes": res["simplified_nodes"],
                "term_reduction_pct": res["term_reduction_pct"],
                "node_reduction_pct": res["node_reduction_pct"],
                "method": res["method"],
                "verified": res["verified"],
                "verified_vectors": res["verified_vectors"],
                "status": res["status"],
                "smt2_valid": bool(res.get("smt2_check", {}).get("valid", False)) if emit_smt2 else None,
            }
        )

    rand_cases = generate_random_linear_mbas(count=rand_count)
    rand_rows: list[dict[str, Any]] = []
    for rc in rand_cases:
        res = solve_mba(rc["expr"], var_names=rc["vars"], bits=bits, emit_smt2=emit_smt2)
        tgt_ast = parse_expr(rc["target"])
        tgt_terms = count_additive_terms(tgt_ast, bits)
        rand_rows.append(
            {
                "id": rc["id"],
                "vars": rc["vars"],
                "target": rc["target"],
                "target_terms": tgt_terms,
                "expr": rc["expr"],
                "simplified": res["simplified"],
                "raw_terms": res["raw_terms"],
                "simplified_terms": res["simplified_terms"],
                "raw_nodes": res["raw_nodes"],
                "simplified_nodes": res["simplified_nodes"],
                "term_reduction_pct": res["term_reduction_pct"],
                "node_reduction_pct": res["node_reduction_pct"],
                "at_most_target_terms": (
                    res["simplified_terms"] is not None and res["simplified_terms"] <= tgt_terms
                ),
                "method": res["method"],
                "verified": res["verified"],
                "verified_vectors": res["verified_vectors"],
                "status": res["status"],
                "smt2_valid": bool(res.get("smt2_check", {}).get("valid", False)) if emit_smt2 else None,
            }
        )

    nl_rows: list[dict[str, Any]] = []
    for nc in NONLINEAR_BENCHMARKS:
        res = solve_mba(nc["expr"], var_names=nc["vars"], bits=bits, emit_smt2=False)
        nl_rows.append(
            {
                "id": nc["id"],
                "vars": nc["vars"],
                "expr": nc["expr"],
                "status": res["status"],
                "fallback_needed": res["fallback_needed"],
                "reason": res["reason"],
                "corner_candidate": res["corner_candidate"],
                "counterexample": res["counterexample"],
                "verified": res["verified"],
            }
        )

    lin_rows = classic_rows + rand_rows
    total_raw_t = sum(r["raw_terms"] for r in lin_rows)
    total_simp_t = sum(r["simplified_terms"] for r in lin_rows if r["simplified_terms"] is not None)
    total_raw_n = sum(r["raw_nodes"] for r in lin_rows)
    total_simp_n = sum(r["simplified_nodes"] for r in lin_rows if r["simplified_nodes"] is not None)

    return {
        "bits": bits,
        "classic_total": len(classic_rows),
        "classic_passed": sum(1 for r in classic_rows if r["verified"] and r["semantic_expected_match"]),
        "classic_exact": sum(1 for r in classic_rows if r["exact_expected_match"]),
        "random_total": len(rand_rows),
        "random_passed": sum(1 for r in rand_rows if r["verified"] and r["status"] == "linear_mba_solved"),
        "random_optimal_or_shorter": sum(1 for r in rand_rows if r["at_most_target_terms"]),
        "nonlinear_total": len(nl_rows),
        "nonlinear_rejected": sum(1 for r in nl_rows if r["status"] == "non_linear_mba" and r["fallback_needed"]),
        "total_raw_terms": total_raw_t,
        "total_simplified_terms": total_simp_t,
        "overall_term_reduction_pct": round(100.0 * (total_raw_t - total_simp_t) / total_raw_t, 2) if total_raw_t else 0.0,
        "total_raw_nodes": total_raw_n,
        "total_simplified_nodes": total_simp_n,
        "overall_node_reduction_pct": round(100.0 * (total_raw_n - total_simp_n) / total_raw_n, 2) if total_raw_n else 0.0,
        "classic": classic_rows,
        "random": rand_rows,
        "nonlinear": nl_rows,
    }


def _print_bench_text(bench: dict[str, Any]) -> None:
    print(f"=== SiMBA Linear-MBA Benchmark (BV{bench['bits']}) ===")
    print(
        f"Klassisch: {bench['classic_passed']}/{bench['classic_total']} verifiziert "
        f"(davon {bench['classic_exact']} exakt wie Referenz-Notation)"
    )
    for r in bench["classic"]:
        print(
            f"  [OK={r['verified']}] {r['id']:<24} {r['raw_terms']:2d}t->{r['simplified_terms']:2d}t "
            f"({r['raw_nodes']:2d}n->{r['simplified_nodes']:2d}n) | {r['simplified']}  [{r['method']}]"
        )
    print(
        f"\nZufaellige 5-12-Term-MBAs: {bench['random_passed']}/{bench['random_total']} verifiziert, "
        f"{bench['random_optimal_or_shorter']}/{bench['random_total']} <= Ziel-Termanzahl"
    )
    for r in bench["random"]:
        print(
            f"  [OK={r['verified']}] {r['id']:<14} {r['raw_terms']:2d}t->{r['simplified_terms']:2d}t "
            f"({r['term_reduction_pct']:5.1f}%) | ziel={r['target']} | synth={r['simplified']}"
        )
    print(f"\nNicht-lineare Negativtests: {bench['nonlinear_rejected']}/{bench['nonlinear_total']} sauber abgelehnt")
    for r in bench["nonlinear"]:
        print(
            f"  [{r['status']}] {r['id']:<18} expr={r['expr']} | "
            f"eck-kandidat={r['corner_candidate']} | ce={r['counterexample']}"
        )
    print(
        f"\nGesamt (Linear): {bench['total_raw_terms']} -> {bench['total_simplified_terms']} Terme "
        f"(-{bench['overall_term_reduction_pct']:.2f}%), "
        f"{bench['total_raw_nodes']} -> {bench['total_simplified_nodes']} AST-Knoten "
        f"(-{bench['overall_node_reduction_pct']:.2f}%)"
    )


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="SiMBA-artiger Linear-MBA-Synthesizer (ohne Mustertabelle).")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--expr", type=str, help="Zu vereinfachender MBA-Ausdruck")
    group.add_argument("--bench", action="store_true", help="Fuehrt die vollstaendige Benchmark-Suite aus")
    ap.add_argument("--vars", type=str, default=None, help="Kommagetrennte Variablenliste, z. B. x,y,z")
    ap.add_argument("--bits", type=int, default=32, help="Bitbreite (Standard: 32)")
    ap.add_argument("--smt2", action="store_true", help="Erzeugt validierten QF_BV SMT-LIB2-Miter")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    if args.bench:
        bench = run_benchmark(bits=args.bits, emit_smt2=True)
        if args.json:
            print(json.dumps(bench, indent=2, ensure_ascii=False))
        else:
            _print_bench_text(bench)
        ok = (
            bench["classic_passed"] == bench["classic_total"]
            and bench["random_passed"] == bench["random_total"]
            and bench["nonlinear_rejected"] == bench["nonlinear_total"]
        )
        return 0 if ok else 1

    var_list = [v.strip() for v in args.vars.split(",") if v.strip()] if args.vars else None
    res = solve_mba(args.expr, var_names=var_list, bits=args.bits, emit_smt2=args.smt2)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.smt2 and res.get("smt2"):
        print(res["smt2"], end="")
    else:
        print(f"status={res['status']} fallback_needed={res['fallback_needed']}")
        print(f"expr={res['expr']}")
        print(f"vars={','.join(res['vars'])} bits={res['bits']} hypercube={res['hypercube_points']}")
        if res["status"] == "linear_mba_solved":
            print(
                f"simplified={res['simplified']} "
                f"(terms {res['raw_terms']}->{res['simplified_terms']}, "
                f"nodes {res['raw_nodes']}->{res['simplified_nodes']}, "
                f"method={res['method']}, verified_vectors={res['verified_vectors']})"
            )
        else:
            print(
                f"corner_candidate={res['corner_candidate']} reason={res['reason']} "
                f"counterexample={res['counterexample']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
