#!/usr/bin/env python3
"""Strikt black-box Lifter: gelerntes VM-Disassembly (`78_`) -> SSA-LLVM-IR -> C11 -> Z3.

Schliesst die vollstaendige Black-Box-Kette (`69_ -> 78_ -> 81_`):
  - Einzige Lift-Quelle ist das von `auto_vm_handler_semantics.py` (`78_`,
    rein lesend!) gelernte VM-Disassembly (`learned_mnemonic`, `operands`,
    `pc_rdata_off`, `raw_bytes`, `delta_stack_rw`) samt Operandenbytes aus
    `.rdata`.
  - KEIN Lesen/Importieren von `toy_*.{c,h}` und KEIN Import der Trace-Lifter
    (`toy_vm_x64_devirt.py`, `reg_vm_x64_devirt.py`, `nested_vm_x64_devirt.py`).
  - Simplifiziert offen gelegte MBAs via `mba_linear_solver.py` /
    `poly_mba_and_affine_solver.py` (SiMBA, rein lesend!), emittiert
    SSA-LLVM-IR, laesst `ssa_mba_optimizer.py` laufen, dekompiliert nach C11
    (`gcc -std=c11 -Wall -Wextra -Werror -Wpedantic`) und beweist formale
    Gleichheit gegen die bestehenden Trace-Referenzen (`re_lab/out/toy_*_x64_*.ll`,
    rein lesend!) per **Z3 `QF_BV` `unsat`** plus live Unicorn-2-DLL-Paritaet.

Alle Zwischenartefakte liegen standardmaessig im `TemporaryDirectory` (optional
`--out-dir <dir>`); `re_lab/out/`, Altmodule, DLLs und `.venv/` bleiben
unveraendert. Delegiert unter System-`python3` automatisch an
`.venv/bin/python -B` (abschaltbar per `--no-venv`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional, Union

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
OUT_DIR_READONLY = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import unicorn  # type: ignore  # noqa: F401
    import z3  # type: ignore

    BACKEND_AVAILABLE = True
except ImportError:
    z3 = None  # type: ignore
    BACKEND_AVAILABLE = False

import auto_vm_handler_semantics as avs  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import mba_linear_solver as simba  # noqa: E402
import poly_mba_and_affine_solver as poly_mba  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
U32_MASK = 0xFFFFFFFF
TARGETS = ("stack-vm", "reg-vm")
MIX_INPUT = [0x12345678]
BW_INPUTS = (
    (0, [0xF0F0AA55, 0x0FF055AA, 0]),
    (1, [0xF0F0AA55, 0x0FF055AA, 1]),
    (2, [0xF0F0AA55, 0x0FF055AA, 2]),
)
SUPPORTED_MNEMONICS = {
    "LOAD_ARG", "LOAD_LOCAL", "STORE_LOCAL", "PUSH_IMM", "LOAD_IMM",
    "DUP", "POP", "ADD", "SUB", "MUL", "XOR", "AND", "OR", "NOT", "NEG",
    "ROL", "ROR", "SHL", "SHR", "CMP_EQ", "BRANCH_COND", "JMP", "JMP_NEXT",
    "RET_HALT",
}


# ---------------------------------------------------------------------------
# 1. Einfacher symbolischer 32-Bit-AST (unabhaengig von Trace-Devirtualizern)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SymConst:
    """32-Bit-Konstante im symbolischen VM-Ausdruck."""

    val: int


@dataclass(frozen=True)
class SymArg:
    """32-Bit-Eingangsparameter (`arg0`, `arg1`, `arg2`)."""

    index: int


@dataclass(frozen=True)
class SymUnary:
    """Unaere 32-Bit-Operation (`not`, `neg`)."""

    op: str
    arg: SymExpr


@dataclass(frozen=True)
class SymBin:
    """Binaere 32-Bit-Operation (`add`, `sub`, `mul`, `xor`, `and`, `or`, `rol`, ...)."""

    op: str
    left: SymExpr
    right: SymExpr


SymExpr = Union[SymConst, SymArg, SymUnary, SymBin]


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und Z3 zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _fold_expr(expr: SymExpr) -> SymExpr:
    """Faltet reine Konstanten-Teilbaeume deterministisch auf 32 Bit."""
    if isinstance(expr, (SymConst, SymArg)):
        return expr
    if isinstance(expr, SymUnary):
        a = _fold_expr(expr.arg)
        if isinstance(a, SymConst):
            if expr.op == "not":
                return SymConst((~a.val) & U32_MASK)
            if expr.op == "neg":
                return SymConst((-a.val) & U32_MASK)
        return SymUnary(expr.op, a)
    lv = _fold_expr(expr.left)
    rv = _fold_expr(expr.right)
    if isinstance(lv, SymConst) and isinstance(rv, SymConst):
        a, b = lv.val & U32_MASK, rv.val & U32_MASK
        if expr.op == "add":
            return SymConst((a + b) & U32_MASK)
        if expr.op == "sub":
            return SymConst((a - b) & U32_MASK)
        if expr.op == "mul":
            return SymConst((a * b) & U32_MASK)
        if expr.op == "xor":
            return SymConst((a ^ b) & U32_MASK)
        if expr.op == "and":
            return SymConst((a & b) & U32_MASK)
        if expr.op == "or":
            return SymConst((a | b) & U32_MASK)
        if expr.op == "rol":
            s = b & 31
            return SymConst((((a << s) | (a >> (32 - s))) & U32_MASK) if s else a)
        if expr.op == "ror":
            s = b & 31
            return SymConst((((a >> s) | (a << (32 - s))) & U32_MASK) if s else a)
        if expr.op == "shl":
            return SymConst((a << (b & 31)) & U32_MASK)
        if expr.op == "shr":
            return SymConst((a >> (b & 31)) & U32_MASK)
    return SymBin(expr.op, lv, rv)


def _expr_to_infix(expr: SymExpr, opaque_map: dict[str, SymExpr], opaque_rev: dict[SymExpr, str]) -> str:
    """Serialisiert einen symbolischen AST fuer SiMBA (abstrakt fuer `rol`/grosse Konstanten)."""
    if isinstance(expr, SymConst):
        v = expr.val & U32_MASK
        if v <= 4 or v == U32_MASK:
            return str(v)
        # Grosse 32-Bit-Konstanten als symbolische Platzhalter abstrahieren (z. B. c0 = 0xa3c59ac3)
        if expr not in opaque_rev:
            tok = f"c{len(opaque_map)}"
            opaque_rev[expr] = tok
            opaque_map[tok] = expr
        return opaque_rev[expr]
    if isinstance(expr, SymArg):
        return f"arg{expr.index}"
    if isinstance(expr, SymUnary):
        inner = _expr_to_infix(expr.arg, opaque_map, opaque_rev)
        if expr.op == "not":
            return f"(~({inner}))"
        return f"(-({inner}))"
    if expr.op in ("rol", "ror", "shl", "shr"):
        # Nicht-MBA-Rotationen als opake Platzhaltervariablen fuer SiMBA abstrahieren
        if expr not in opaque_rev:
            tok = f"t{len(opaque_map)}"
            opaque_rev[expr] = tok
            opaque_map[tok] = expr
        return opaque_rev[expr]
    if expr.op == "mul":
        # Kleinen Skalar-Faktor immer nach links stellen (`2 * (a & b)`) fuer SiMBA-Linearitaet
        if isinstance(expr.right, SymConst) and (expr.right.val & U32_MASK) <= 16:
            return f"({expr.right.val & U32_MASK} * ({_expr_to_infix(expr.left, opaque_map, opaque_rev)}))"
        if isinstance(expr.left, SymConst) and (expr.left.val & U32_MASK) <= 16:
            return f"({expr.left.val & U32_MASK} * ({_expr_to_infix(expr.right, opaque_map, opaque_rev)}))"
    op_sym = {"add": "+", "sub": "-", "mul": "*", "xor": "^", "and": "&", "or": "|"}[expr.op]
    ls = _expr_to_infix(expr.left, opaque_map, opaque_rev)
    rs = _expr_to_infix(expr.right, opaque_map, opaque_rev)
    return f"(({ls}) {op_sym} ({rs}))"


def _simba_expr_to_sym(node: Any, opaque_map: dict[str, SymExpr]) -> SymExpr:
    """Konvertiert einen SiMBA-`mba_linear_solver.Expr` zurueck in unseren `SymExpr`."""
    cls_name = type(node).__name__
    if cls_name == "Const":
        return SymConst(int(node.value) & U32_MASK)
    if cls_name == "Var":
        name = node.name
        if name in opaque_map:
            return opaque_map[name]
        if name.startswith("arg") and name[3:].isdigit():
            return SymArg(int(name[3:]))
        raise ValueError(f"Unerwartete SiMBA-Variable: {name}")
    if cls_name == "Unary":
        op = "not" if node.op in ("~", "not") else "neg"
        arg_node = node.arg if hasattr(node, "arg") else node.operand
        return SymUnary(op, _simba_expr_to_sym(arg_node, opaque_map))
    if cls_name == "Binary":
        op_map = {"+": "add", "-": "sub", "*": "mul", "^": "xor", "&": "and", "|": "or",
                  "add": "add", "sub": "sub", "mul": "mul", "xor": "xor", "and": "and", "or": "or"}
        return _fold_expr(SymBin(op_map[node.op], _simba_expr_to_sym(node.lhs, opaque_map), _simba_expr_to_sym(node.rhs, opaque_map)))
    if cls_name == "BinOp":
        op_map = {"+": "add", "-": "sub", "*": "mul", "^": "xor", "&": "and", "|": "or"}
        return _fold_expr(SymBin(op_map[node.op], _simba_expr_to_sym(node.left, opaque_map), _simba_expr_to_sym(node.right, opaque_map)))
    if cls_name == "MulConst":
        return _fold_expr(SymBin("mul", SymConst(int(node.coeff) & U32_MASK), _simba_expr_to_sym(node.expr, opaque_map)))
    if cls_name == "Neg":
        return _fold_expr(SymUnary("neg", _simba_expr_to_sym(node.expr, opaque_map)))
    if cls_name == "Not":
        return _fold_expr(SymUnary("not", _simba_expr_to_sym(node.expr, opaque_map)))
    if cls_name == "Add":
        # Linearer MBA-Summenknoten: terms = [(coeff, expr), ...], const
        acc: SymExpr = SymConst(int(node.const) & U32_MASK)
        for coeff, term_e in node.terms:
            t_sym = _simba_expr_to_sym(term_e, opaque_map)
            c = int(coeff)
            if c == 1:
                piece: SymExpr = t_sym
            elif c == -1:
                piece = SymUnary("neg", t_sym)
            else:
                piece = SymBin("mul", SymConst(c & U32_MASK), t_sym)
            acc = piece if (isinstance(acc, SymConst) and acc.val == 0) else SymBin("add", acc, piece)
        return _fold_expr(acc)
    raise ValueError(f"Unbekannter SiMBA-AST-Knoten: {cls_name}")


def _parse_simba_output(text: str, opaque_map: dict[str, SymExpr]) -> SymExpr:
    """Parst die von SiMBA formatierte Infix-Gleichung zurueck in `SymExpr`."""
    parsed = simba.parse_expr(text)
    return _fold_expr(_simba_expr_to_sym(parsed, opaque_map))


def _simplify_with_simba(expr: SymExpr) -> tuple[SymExpr, bool]:
    """Simplifiziert einen symbolischen VM-Ausdruck bottom-up via SiMBA (ohne Formula-Tabelle)."""
    expr = _fold_expr(expr)
    if isinstance(expr, (SymConst, SymArg)):
        return expr, False
    if isinstance(expr, SymUnary):
        inner, ch = _simplify_with_simba(expr.arg)
        return _fold_expr(SymUnary(expr.op, inner)), ch
    if expr.op in ("rol", "ror", "shl", "shr"):
        lv, ch1 = _simplify_with_simba(expr.left)
        rv, ch2 = _simplify_with_simba(expr.right)
        return _fold_expr(SymBin(expr.op, lv, rv)), (ch1 or ch2)

    lv, ch_l = _simplify_with_simba(expr.left)
    rv, ch_r = _simplify_with_simba(expr.right)
    rebuilt = _fold_expr(SymBin(expr.op, lv, rv))
    if isinstance(rebuilt, (SymConst, SymArg)):
        return rebuilt, True

    # Nicht-trivialen Baum an SiMBA (über opake Platzhalter fuer `rol`/`ror`) uebergeben
    opaque_map: dict[str, SymExpr] = {}
    opaque_rev: dict[SymExpr, str] = {}
    infix = _expr_to_infix(rebuilt, opaque_map, opaque_rev)
    changed = ch_l or ch_r
    try:
        res = poly_mba.simplify_nested_mba(infix, bits=32)
        if res.get("verified") or res.get("verified_unsat") or res.get("ok"):
            simp_txt = res.get("simplified") or res.get("simplified_expr")
            if simp_txt:
                cand = _parse_simba_output(simp_txt, opaque_map)
                if _ast_size(cand) < _ast_size(rebuilt):
                    return cand, True
    except Exception:
        pass
    try:
        # Konstanten-Multiplikation `(2 * (a & b))` wird von `solve_mba` direkt geloest
        sres = simba.solve_mba(infix, bits=32)
        if sres.get("verified") and sres.get("simplified"):
            cand = _parse_simba_output(sres["simplified"], opaque_map)
            if _ast_size(cand) < _ast_size(rebuilt):
                return cand, True
    except Exception:
        pass
    return rebuilt, changed


def _ast_size(expr: SymExpr) -> int:
    """Zaehlt die Knotenanzahl eines `SymExpr`-ASTs."""
    if isinstance(expr, (SymConst, SymArg)):
        return 1
    if isinstance(expr, SymUnary):
        return 1 + _ast_size(expr.arg)
    return 1 + _ast_size(expr.left) + _ast_size(expr.right)


def _format_sym(expr: SymExpr) -> str:
    """Formatiert einen `SymExpr` kompakt fuer Berichte und Diagnosen."""
    if isinstance(expr, SymConst):
        return f"0x{expr.val & U32_MASK:x}"
    if isinstance(expr, SymArg):
        return f"arg{expr.index}"
    if isinstance(expr, SymUnary):
        return f"{expr.op}({_format_sym(expr.arg)})"
    return f"({_format_sym(expr.left)} {expr.op} {_format_sym(expr.right)})"


# ---------------------------------------------------------------------------
# 2. Symbolisches Liften des gelernten Disassembly (strikt black-box!)
# ---------------------------------------------------------------------------

def _parse_reg_operands(op_text: str) -> dict[str, int]:
    """Parst `rd=r1, rs1=r0, rs2=r4, imm=0x...` aus dem gelernten Disassembly."""
    out: dict[str, int] = {}
    for m in re.finditer(r"(rd|rs1|rs2|rs|target_rel|imm)=(?:r([0-9]+)|0x([0-9a-fA-F]+)|([0-9]+))", op_text):
        key = m.group(1)
        if m.group(2) is not None:
            out[key] = int(m.group(2))
        elif m.group(3) is not None:
            out[key] = int(m.group(3), 16)
        elif m.group(4) is not None:
            out[key] = int(m.group(4))
    return out


def lift_disassembly_to_expr(
    disassembly: list[dict[str, Any]],
    arch_label: str,
    rdata_bytes: Optional[bytes] = None,
) -> tuple[SymExpr, int, int, list[tuple[SymExpr, SymExpr]]]:
    """Hebt ausschliesslich das gelernte VM-Disassembly (`78_`) symbolisch auf einen `SymExpr`.

    Wirft bei unbekanntem Mnemonic (z. B. `UNKNOWN_COMPLEX`) sofort `ValueError`,
    statt fehlerhaftes IR zu erzeugen.
    """
    is_stack = arch_label.startswith("STACK_VM")
    stack: list[SymExpr] = []
    locals_map: dict[int, SymExpr] = {}
    regs: dict[int, SymExpr] = {0: SymArg(0), 1: SymArg(1), 2: SymArg(2)}
    last_cmp: Optional[tuple[SymExpr, SymExpr]] = None
    guards: list[tuple[SymExpr, SymExpr]] = []
    ret_expr: Optional[SymExpr] = None
    raw_nodes_before = 0

    for idx, line in enumerate(disassembly):
        mn = line["learned_mnemonic"]
        if mn not in SUPPORTED_MNEMONICS:
            raise ValueError(
                f"Unbekanntes/nicht liftbares VM-Mnemonic an Zeile {idx}: {mn!r} — Lift abgebrochen."
            )

        if is_stack:
            pc_hex = line.get("pc_rdata_off")
            pc = int(pc_hex, 16) if pc_hex is not None else None
            dvsp = int(line.get("delta_stack_rw", 0))
            if mn == "LOAD_ARG":
                slot = rdata_bytes[pc + 1] if (rdata_bytes is not None and pc is not None) else 0
                stack.append(SymArg(slot))
            elif mn == "PUSH_IMM":
                if rdata_bytes is None or pc is None:
                    raise ValueError(f"PUSH_IMM an Zeile {idx} ohne .rdata-Offset")
                imm = struct.unpack_from("<I", rdata_bytes, pc + 1)[0]
                stack.append(SymConst(imm))
            elif mn == "LOAD_LOCAL":
                slot = rdata_bytes[pc + 1] if (rdata_bytes is not None and pc is not None) else 0
                stack.append(locals_map.get(slot, SymConst(0)))
            elif mn == "STORE_LOCAL":
                slot = rdata_bytes[pc + 1] if (rdata_bytes is not None and pc is not None) else 0
                locals_map[slot] = stack.pop()
            elif mn == "DUP":
                stack.append(stack[-1])
            elif mn == "POP":
                if stack:
                    stack.pop()
            elif mn in ("ADD", "SUB", "MUL", "XOR", "AND", "OR", "ROL", "ROR", "SHL", "SHR"):
                b = stack.pop()
                a = stack.pop()
                stack.append(_fold_expr(SymBin(mn.lower(), a, b)))
            elif mn == "NOT":
                a = stack.pop()
                stack.append(_fold_expr(SymUnary("not", a)))
            elif mn == "NEG":
                a = stack.pop()
                stack.append(_fold_expr(SymUnary("neg", a)))
            elif mn == "BRANCH_COND":
                # Zwei Operanden vor `BRANCH_COND` (dvsp == -2) repraesentieren den Vergleichs-Guard
                if dvsp <= -2 and len(stack) >= 2:
                    b = stack.pop()
                    a = stack.pop()
                    guards.append((a, b))
                elif stack:
                    stack.pop()
            elif mn in ("JMP", "JMP_NEXT"):
                continue
            elif mn == "RET_HALT":
                ret_expr = stack.pop()
                break
        else:
            ops = _parse_reg_operands(line.get("operands", ""))
            if mn == "LOAD_IMM":
                regs[ops["rd"]] = SymConst(ops["imm"] & U32_MASK)
            elif mn in ("ADD", "SUB", "MUL", "XOR", "AND", "OR", "ROL", "ROR", "SHL", "SHR"):
                lv = regs[ops["rs1"]]
                rv = regs[ops["rs2"]]
                regs[ops["rd"]] = _fold_expr(SymBin(mn.lower(), lv, rv))
            elif mn == "NOT":
                regs[ops["rd"]] = _fold_expr(SymUnary("not", regs[ops["rs"]]))
            elif mn == "NEG":
                regs[ops["rd"]] = _fold_expr(SymUnary("neg", regs[ops["rs"]]))
            elif mn == "CMP_EQ":
                last_cmp = (regs[ops["rs1"]], regs[ops["rs2"]])
            elif mn == "BRANCH_COND":
                if last_cmp is not None:
                    guards.append(last_cmp)
                    last_cmp = None
            elif mn in ("JMP", "JMP_NEXT"):
                continue
            elif mn == "RET_HALT":
                ret_expr = regs[ops["rs"]]
                break

    if ret_expr is None:
        raise ValueError("Gelerntes Disassembly enthaelt kein abschliessendes RET_HALT.")

    raw_nodes_before = _ast_size(ret_expr)
    simp_expr, _ch = _simplify_with_simba(ret_expr)
    return simp_expr, raw_nodes_before, _ast_size(simp_expr), guards


# ---------------------------------------------------------------------------
# 3. SSA-LLVM-IR-Emitter, Opt, C11, Z3-Beweis & Live-Unicorn-Paritaet
# ---------------------------------------------------------------------------

def _emit_sym_to_ir(expr: SymExpr, emit_fn: Any) -> str:
    """Serialisiert einen vereinfachten 32-Bit-`SymExpr` rekursiv in SSA-LLVM-IR."""
    if isinstance(expr, SymConst):
        return str(expr.val & U32_MASK)
    if isinstance(expr, SymArg):
        return emit_fn("trunc", f"i64 %arg{expr.index} to i32")
    if isinstance(expr, SymUnary):
        sub = _emit_sym_to_ir(expr.arg, emit_fn)
        if expr.op == "not":
            return emit_fn("xor", f"i32 {sub}, 4294967295")
        return emit_fn("sub", f"i32 0, {sub}")
    lv = _emit_sym_to_ir(expr.left, emit_fn)
    rv = _emit_sym_to_ir(expr.right, emit_fn)
    if expr.op == "rol":
        if isinstance(expr.right, SymConst):
            s = expr.right.val & 31
            if s == 0:
                return lv
            t1 = emit_fn("shl", f"i32 {lv}, {s}")
            t2 = emit_fn("lshr", f"i32 {lv}, {32 - s}")
            return emit_fn("or", f"i32 {t1}, {t2}")
    if expr.op in ("add", "sub", "mul", "xor", "and", "or", "shl"):
        return emit_fn(expr.op, f"i32 {lv}, {rv}")
    if expr.op == "shr":
        return emit_fn("lshr", f"i32 {lv}, {rv}")
    raise ValueError(f"IR-Emitter unterstuetzt Operation {expr.op!r} nicht")


def _emit_pure_mix_ir(func_name: str, expr: SymExpr, source_dll: str) -> str:
    """Emittiert sauberes SSA-LLVM-IR fuer eine `pure_mix`-Funktion (1 Parameter)."""
    lines: list[str] = []
    counter = [0]

    def emit(op: str, rest: str) -> str:
        """Allokiert ein SSA-Register `%tN` und haengt die Instruktion an."""
        name = f"%t{counter[0]}"
        counter[0] += 1
        lines.append(f"  {name} = {op} {rest}")
        return name

    ret_val = _emit_sym_to_ir(expr, emit)
    header = [
        f"; learned_vm_ir_lifter.py (black-box 69_ -> 78_ -> 81_) aus {source_dll}",
        f"define i32 @{func_name}(i64 %arg0) {{",
        "entry:",
    ]
    return "\n".join(header + lines + [f"  ret i32 {ret_val}", "}"]) + "\n"


def _emit_bitwise_merged_ir(
    func_name: str,
    expr_f0: SymExpr,
    expr_f1: SymExpr,
    expr_f2: SymExpr,
    source_dll: str,
) -> str:
    """Emittiert zusammengeführtes SSA-LLVM-IR fuer die 3 Zweige (`f==0`, `f==1`, `else`)."""
    lines: list[str] = []
    counter = [0]

    def emit(op: str, rest: str) -> str:
        """Allokiert ein SSA-Register `%tN` und haengt die Instruktion an."""
        name = f"%t{counter[0]}"
        counter[0] += 1
        lines.append(f"  {name} = {op} {rest}")
        return name

    # Gemeinsames `f = trunc i64 %arg2 to i32` + Branch-Kette (kompatibel mit ir_to_c & equiv_checker)
    f_reg = emit("trunc", "i64 %arg2 to i32")
    cmp0 = emit("icmp eq", f"i32 {f_reg}, 0")
    lines.append(f"  br i1 {cmp0}, label %then0, label %else0")
    lines.append("then0:")
    r0 = _emit_sym_to_ir(expr_f0, emit)
    lines.append(f"  ret i32 {r0}")
    lines.append("else0:")
    cmp1 = emit("icmp eq", f"i32 {f_reg}, 1")
    lines.append(f"  br i1 {cmp1}, label %then1, label %else1")
    lines.append("then1:")
    r1 = _emit_sym_to_ir(expr_f1, emit)
    lines.append(f"  ret i32 {r1}")
    lines.append("else1:")
    r2 = _emit_sym_to_ir(expr_f2, emit)
    lines.append(f"  ret i32 {r2}")

    header = [
        f"; learned_vm_ir_lifter.py (black-box 69_ -> 78_ -> 81_) aus {source_dll}",
        f"define i32 @{func_name}(i64 %arg0, i64 %arg1, i64 %arg2) {{",
        "entry:",
    ]
    return "\n".join(header + lines + ["}"]) + "\n"


def _verify_against_ref_ll_z3(lifted_ir: str, ref_ll_path: Path) -> dict[str, Any]:
    """Beweist formale Aequivalenz `lifted_ir == ref_ll` ueber alle BV32/BV64 via Z3 `QF_BV`."""
    ref_text = ref_ll_path.read_text(encoding="utf-8")
    fn_lifted = ir2c.parse_llvm_ir(lifted_ir)
    fn_ref = ir2c.parse_llvm_ir(ref_text)
    sym_l = eq.ir_func_to_sym(fn_lifted)
    sym_r = eq.ir_func_to_sym(fn_ref)

    s_ret = eq.smt_sort(eq.TY_BITS[fn_lifted.ret_ty])
    lines = ["(set-logic QF_BV)"]
    for pty, pname in fn_lifted.params:
        lines.append(f"(declare-const {pname.lstrip('%')} {eq.smt_sort(eq.TY_BITS[pty])})")
    lines.append(f"(define-fun spec_fn () {s_ret} {eq.sym_to_smt2_let(sym_r)})")
    lines.append(f"(define-fun impl_fn () {s_ret} {eq.sym_to_smt2_let(sym_l)})")
    lines.append("(assert (not (= spec_fn impl_fn)))")
    lines.append("(check-sat)")
    smt_text = "\n".join(lines) + "\n"

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)
    solver.from_string(smt_text)
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "ref_ll": ref_ll_path.name,
        "z3_result": str(res),
        "z3_unsat": (res == z3.unsat),
        "z3_ms": round(dt_ms, 2),
        "ast_eq_ref": (sym_l == sym_r),
    }


def _compile_and_live_check(
    func_name: str,
    kind: str,
    ll_path: Path,
    c_path: Path,
    dll_path: Path,
    export_name: str,
    work_dir: Path,
    rng: random.Random,
) -> dict[str, Any]:
    """Kompiliert das C11-Artefakt mit `-Wpedantic` und prueft live Unicorn-2-DLL-Paritaet."""
    obj_path = work_dir / f"{func_name}.o"
    harness_path = work_dir / f"{func_name}_h.c"
    bin_path = work_dir / f"{func_name}_chk"
    p_obj = subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(c_path), "-o", str(obj_path)],
        capture_output=True,
        text=True,
    )
    if p_obj.returncode != 0:
        return {"gcc_ok": False, "gcc_error": p_obj.stderr.strip(), "live_parity_ok": False, "vectors": 0}

    if kind == "pure_mix":
        vecs = [[0], [1], [0xFFFFFFFF], [0x80000000], [0x12345678]] + [[rng.getrandbits(32)] for _ in range(19)]
        h_src = (
            f"#include <stdint.h>\n#include <stdio.h>\nextern uint32_t {func_name}(uint64_t a);\n"
            f"int main(void){{unsigned long long a; while(scanf(\"%llx\",&a)==1) printf(\"%x\\n\",{func_name}((uint64_t)a)); return 0;}}\n"
        )
        inp = "\n".join(f"{v[0]:x}" for v in vecs) + "\n"
    else:
        vecs = [
            [0xF0F0AA55, 0x0FF055AA, 0],
            [0xF0F0AA55, 0x0FF055AA, 1],
            [0xF0F0AA55, 0x0FF055AA, 2],
            [0xF0F0AA55, 0x0FF055AA, 9],
        ] + [[rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 0xFFFFFFFF])] for _ in range(20)]
        h_src = (
            f"#include <stdint.h>\n#include <stdio.h>\nextern uint32_t {func_name}(uint64_t a,uint64_t b,uint64_t c);\n"
            f"int main(void){{unsigned long long a,b,c; while(scanf(\"%llx %llx %llx\",&a,&b,&c)==3) printf(\"%x\\n\",{func_name}((uint64_t)a,(uint64_t)b,(uint64_t)c)); return 0;}}\n"
        )
        inp = "\n".join(f"{v[0]:x} {v[1]:x} {v[2]:x}" for v in vecs) + "\n"

    harness_path.write_text(h_src, encoding="utf-8")
    subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", str(harness_path), str(obj_path), "-o", str(bin_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    p_run = subprocess.run([str(bin_path)], input=inp, capture_output=True, text=True, check=True)
    c_out = [int(ln.strip(), 16) for ln in p_run.stdout.splitlines() if ln.strip()]

    pe = load_pe64_image(dll_path, target_base=LOAD_BASE)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    entry = pe.exports[export_name]
    uc_out: list[int] = []
    for vec in vecs:
        ucb._reset_uc_state(mu, pe, vec, rmap)
        mu.emu_start(entry, pe.ret_sentinel, count=50000)
        uc_out.append(mu.reg_read(rmap["rax"]) & U32_MASK)

    _ = ll_path
    return {"gcc_ok": True, "live_parity_ok": (c_out == uc_out), "vectors": len(vecs)}


def _process_vm(
    group: str,
    work_dir: Path,
    rng: random.Random,
) -> list[dict[str, Any]]:
    """Fuehrt den gesamten Black-Box-Liften-Pipeline-Durchlauf (`78_ -> SiMBA -> IR -> C11 -> Z3`) aus."""
    if group == "stack-vm":
        dll_path = LAB_DIR / "toy_stack_vm.dll"
        mix_exp, bw_exp = "vm_pure_mix", "vm_bitwise_func"
        mix_fn, bw_fn = "learned_stack_vm_pure_mix", "learned_stack_vm_bitwise_merged"
        ref_mix, ref_bw = "toy_vm_x64_pure_mix.ll", "toy_vm_x64_bitwise_merged.ll"
    else:
        dll_path = LAB_DIR / "toy_reg_vm.dll"
        mix_exp, bw_exp = "reg_vm_pure_mix", "reg_vm_bitwise_func"
        mix_fn, bw_fn = "learned_reg_vm_pure_mix", "learned_reg_vm_bitwise_merged"
        ref_mix, ref_bw = "toy_reg_vm_x64_pure_mix.ll", "toy_reg_vm_x64_bitwise_merged.ll"

    pe = load_pe64_image(dll_path, target_base=LOAD_BASE)
    rdata_bytes = next(bytes(r.data) for r in pe.mem.regions if r.name == ".rdata")

    # 1) Gelerntes Disassembly aus auto_vm_handler_semantics.py (`78_`, read-only!) holen
    sem_mix = avs._analyze_vm_export(dll_path, mix_exp, MIX_INPUT, group)
    expr_mix, mix_raw_n, mix_simp_n, _g_m = lift_disassembly_to_expr(
        sem_mix["disassembly"], sem_mix["arch_label"], rdata_bytes=rdata_bytes
    )

    bw_exprs: list[SymExpr] = []
    bw_raw_n = 0
    bw_simp_n = 0
    bw_dis_len = 0
    for _flag, bargs in BW_INPUTS:
        sem_bw = avs._analyze_vm_export(dll_path, bw_exp, bargs, group)
        e_bw, rn, sn, _g_b = lift_disassembly_to_expr(
            sem_bw["disassembly"], sem_bw["arch_label"], rdata_bytes=rdata_bytes
        )
        bw_exprs.append(e_bw)
        bw_raw_n += rn
        bw_simp_n += sn
        bw_dis_len += len(sem_bw["disassembly"])

    # 2) SSA-LLVM-IR emittieren -> SSA-Opt -> C11 -> Z3 -> GCC + Live-DLL-Paritaet
    raw_mix_ir = _emit_pure_mix_ir(mix_fn, expr_mix, dll_path.name)
    raw_bw_ir = _emit_bitwise_merged_ir(bw_fn, bw_exprs[0], bw_exprs[1], bw_exprs[2], dll_path.name)

    specs = [
        ("pure_mix", mix_fn, mix_exp, raw_mix_ir, OUT_DIR_READONLY / ref_mix, len(sem_mix["disassembly"]), mix_raw_n, mix_simp_n, _format_sym(expr_mix)),
        ("bitwise", bw_fn, bw_exp, raw_bw_ir, OUT_DIR_READONLY / ref_bw, bw_dis_len, bw_raw_n, bw_simp_n, " | ".join(_format_sym(e) for e in bw_exprs)),
    ]
    rows: list[dict[str, Any]] = []
    for kind, fn_name, exp_name, raw_ir, ref_path, dis_len, ast_raw, ast_simp, expr_str in specs:
        fn_opt, opt_ir, pass_stats = ssa_opt.run_pipeline(raw_ir, validate_each=True)
        opt_changes = sum(int(st.get("changes", 0)) for st in pass_stats)
        final_ir = opt_ir if opt_changes > 0 else raw_ir
        ir_path = work_dir / f"{fn_name}.ll"
        ir_path.write_text(final_ir, encoding="utf-8")

        ir_fn = ir2c.parse_llvm_ir(final_ir)
        c_text, c_stats = ir2c.IrToCDecompiler(ir_fn, inline=True).decompile(str(ir_path))
        c_path = work_dir / f"{fn_name}.c"
        c_path.write_text(c_text, encoding="utf-8")

        z3_res = _verify_against_ref_ll_z3(final_ir, ref_path)
        chk_res = _compile_and_live_check(fn_name, kind, ir_path, c_path, dll_path, exp_name, work_dir, rng)

        rows.append({
            "vm": group,
            "dll": dll_path.name,
            "export": exp_name,
            "func": fn_name,
            "kind": kind,
            "disasm_insns": dis_len,
            "ast_nodes_raw": ast_raw,
            "ast_nodes_simba": ast_simp,
            "simplified_expr": expr_str,
            "ir_insts": fn_opt.inst_count(),
            "c_body_lines": c_stats["c_body_lines"],
            "ref_ll": z3_res["ref_ll"],
            "z3_result": z3_res["z3_result"],
            "z3_unsat": z3_res["z3_unsat"],
            "z3_ms": z3_res["z3_ms"],
            "gcc_ok": chk_res["gcc_ok"],
            "live_parity_ok": chk_res["live_parity_ok"],
            "live_vectors": chk_res["vectors"],
        })
    return rows


def run_negative_unknown_mnemonic_test() -> dict[str, Any]:
    """Negativtest: `UNKNOWN_COMPLEX` im Disassembly bricht sauber mit `ValueError` ab."""
    bad_disasm = [
        {"pc_rdata_off": "0x240", "raw_bytes": "ff000000", "learned_mnemonic": "UNKNOWN_COMPLEX", "operands": ""},
        {"pc_rdata_off": "0x244", "raw_bytes": "23000000", "learned_mnemonic": "RET_HALT", "operands": "rs=r0"},
    ]
    raised = False
    err_msg = ""
    try:
        lift_disassembly_to_expr(bad_disasm, "REG_VM_4B")
    except ValueError as exc:
        raised = True
        err_msg = str(exc)
    return {
        "name": "reject_unknown_complex_mnemonic",
        "raised_value_error": raised,
        "error_message": err_msg,
        "passed": (raised and "UNKNOWN_COMPLEX" in err_msg),
    }


def run_lifter(target: str = "all", out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Fuehrt den gesamten `78_ -> SiMBA -> SSA-IR -> C11 -> Z3`-Workflow aus."""
    selected = list(TARGETS) if target == "all" else [target]
    ctx_mgr = tempfile.TemporaryDirectory(prefix="vmp_learned_lift_") if out_dir is None else None
    work_dir = Path(ctx_mgr.name) if ctx_mgr is not None else out_dir
    assert work_dir is not None
    work_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261228)
    t0 = time.perf_counter()

    rows: list[dict[str, Any]] = []
    try:
        for grp in selected:
            rows.extend(_process_vm(grp, work_dir, rng))
        neg = run_negative_unknown_mnemonic_test()
    finally:
        if ctx_mgr is not None:
            ctx_mgr.cleanup()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    all_ok = (
        all(r["z3_unsat"] and r["gcc_ok"] and r["live_parity_ok"] for r in rows)
        and neg["passed"]
    )
    return {
        "status": "ok",
        "all_ok": all_ok,
        "black_box_mode": True,
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round(elapsed_ms, 1),
        "function_count": len(rows),
        "functions": rows,
        "negative_test": neg,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Zusammenfassung auf stdout aus."""
    print(f"Learned-VM-IR-Lifter (69_->78_->81_) | Z3 {report['z3_version']} | all_ok={report['all_ok']} ({report['elapsed_ms']} ms)")
    for r in report["functions"]:
        print(
            f"[{r['vm']:8s}] {r['func']:32s} | dis={r['disasm_insns']:2d} AST={r['ast_nodes_raw']:2d}->{r['ast_nodes_simba']:2d} "
            f"IR={r['ir_insts']:2d} C={r['c_body_lines']}L | Z3={r['z3_result']}({r['z3_ms']}ms) vs {r['ref_ll']} | "
            f"gcc={r['gcc_ok']} live={r['live_vectors']}({r['live_parity_ok']})"
        )
        print(f"    expr: {r['simplified_expr']}")
    neg = report["negative_test"]
    print(f"[negtest ] {neg['name']}: raised_value_error={neg['raised_value_error']} passed={neg['passed']}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Black-Box Learned-VM-Disassembly -> SSA-LLVM-IR -> Z3 Lifter")
    parser.add_argument("--target", choices=("all",) + TARGETS, default="all", help="Ziel-VM")
    parser.add_argument("--out-dir", type=Path, default=None, help="Ausgabeverzeichnis (Default: TemporaryDirectory)")
    parser.add_argument("--json", action="store_true", help="JSON-Ausgabe statt Textbericht")
    parser.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    args = parser.parse_args(argv)

    if not BACKEND_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            cmd = [str(VENV_PYTHON), "-B", str(Path(__file__).resolve())]
            cmd.extend(sys.argv[1:] if argv is None else argv)
            proc = subprocess.run(cmd, check=False)
            return proc.returncode
        fallback = {
            "status": "unavailable",
            "reason": "unicorn/capstone/z3 nicht im aktuellen Interpreter verfuegbar (--no-venv gesetzt oder .venv fehlt)",
            "backend_python": str(find_backend_python() or ""),
        }
        if args.json:
            print(json.dumps(fallback, indent=2))
        else:
            print(f"[unavailable] {fallback['reason']}")
        return 0

    report = run_lifter(target=args.target, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
