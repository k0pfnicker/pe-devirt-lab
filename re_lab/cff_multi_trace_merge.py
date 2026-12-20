#!/usr/bin/env python3
"""Multi-Trace-Merge fuer CFF+MBA-x64-Traces -> einheitliches Multi-Branch SSA LLVM IR & Pseudo-C.

Fuehrt alle Pfade einer verzweigten CFF+MBA-Funktion aus re_lab/obf_bench.dll
(Standard: cff_bitwise mit flag=0, 1, 2) live ueber emu_obf_trace.py aus,
deobfuskiert jeden Pfad ueber mba_trace_deobf.py, extrahiert die nicht-konstanten,
nicht-opaken symbolischen Pfadbedingungen (cmp/test + Jcc) rein generisch ohne
Funktionsnamen-Hardcoding, verschmilzt sie zu einem binaeren Entscheidungsbaum
und emittiert typisiertes SSA LLVM IR sowie optional rekonstruiertes Pseudo-C.

Nur Python-3-Standardbibliothek + Read-only-Importe aus emu_obf_trace.py,
win_pe_emu_harness.py und mba_trace_deobf.py.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Optional, Union

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
DEFAULT_DLL = LAB_DIR / "obf_bench.dll"
DEFAULT_OUT_LL = OUT_DIR / "obf_cff_bitwise_merged.ll"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import mba_trace_deobf as md  # noqa: E402
from emu_obf_trace import ObfBenchEmulator  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Datenstrukturen fuer symbolische Pfadbedingungen & Entscheidungsbaum
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GuardKey:
    """Kanonische Verzweigungsbedingung (ohne Jcc-Polaritaet)."""

    jcc_addr: int
    cmp_addr: int
    pred: str  # "eq" | "ult"
    lhs: md.Expr
    rhs: md.Expr

    def format_expr(self, negated: bool = False) -> str:
        if self.pred == "eq":
            op = "!=" if negated else "=="
        elif self.pred == "ult":
            op = ">=" if negated else "<"
        else:
            raise ValueError(f"Unbekanntes Praedikat: {self.pred!r}")
        return f"{self.lhs} {op} {self.rhs}"


@dataclass(frozen=True)
class BranchDecision:
    key: GuardKey
    outcome: bool
    raw_cmp: str
    raw_jcc: str

    def format(self) -> str:
        return f"{self.key.format_expr(negated=not self.outcome)} (@ 0x{self.key.jcc_addr:x})"


@dataclass(frozen=True)
class OpaqueSite:
    addr: int
    mnemonic: str
    reason: str
    raw_text: str


@dataclass
class PathInfo:
    flag: int
    label_hint: str
    args_vals: list[int]
    metrics: dict
    deobf: md.DeobfResult
    decisions: list[BranchDecision]
    opaque_sites: list[OpaqueSite]
    raw_tree_nodes: int
    raw_dag_nodes: int
    simp_tree_nodes: int
    simp_dag_nodes: int


@dataclass
class CfgLeaf:
    path: PathInfo


@dataclass
class CfgBranch:
    key: GuardKey
    true_branch: CfgNode
    false_branch: CfgNode


CfgNode = Union[CfgLeaf, CfgBranch]


# ---------------------------------------------------------------------------
# 2. Generische Extraktion symbolischer Guards & opaker Praedikat-Stellen
# ---------------------------------------------------------------------------

def _is_trivial_const_cmp(kind: str, sa: md.Expr, sb: md.Expr) -> bool:
    if isinstance(sa, md.Const) and isinstance(sb, md.Const):
        return True
    if sa == sb:
        return True
    if kind == "cmp" and md._is_square_mod4_ne2(sa, sb):
        return True
    return False


def _normalize_jcc(
    mn: str,
    taken: bool,
    kind: str,
    cmp_addr: int,
    jcc_addr: int,
    sa: md.Expr,
    sb: md.Expr,
) -> Optional[tuple[GuardKey, bool]]:
    """Normalisiert cmp/test + Jcc auf (GuardKey(eq|ult), outcome)."""
    if kind == "test":
        if sa != sb:
            return None
        lhs = sa
        rhs: md.Expr = md.Const(sa.width, 0)
        if mn == "je":
            return GuardKey(jcc_addr, cmp_addr, "eq", lhs, rhs), taken
        if mn == "jne":
            return GuardKey(jcc_addr, cmp_addr, "eq", lhs, rhs), not taken
        return None

    if kind != "cmp":
        return None
    if mn == "je":
        return GuardKey(jcc_addr, cmp_addr, "eq", sa, sb), taken
    if mn == "jne":
        return GuardKey(jcc_addr, cmp_addr, "eq", sa, sb), not taken
    if mn == "jb":
        return GuardKey(jcc_addr, cmp_addr, "ult", sa, sb), taken
    if mn == "jae":
        return GuardKey(jcc_addr, cmp_addr, "ult", sa, sb), not taken
    if mn == "ja":
        # a > b  <=>  b < a
        return GuardKey(jcc_addr, cmp_addr, "ult", sb, sa), taken
    if mn == "jbe":
        # a <= b <=> !(b < a)
        return GuardKey(jcc_addr, cmp_addr, "ult", sb, sa), not taken
    return None


def extract_symbolic_guards(
    trace: md.ParsedTrace,
    pe_mem=None,
) -> tuple[list[BranchDecision], list[OpaqueSite]]:
    """Spielt einen x64-Trace ohne Argument-Spezialisierung ab und sammelt Guards."""
    init_r = trace.steps[0].rb
    regs: dict[str, md.Expr] = {r: md.Const(64, init_r.get(r, 0)) for r in init_r}
    for i, r in enumerate(md.MS_X64_ARGS):
        regs[r] = md.Arg(64, i)
    sym_mem: dict[int, md.Expr] = {}
    flags_sym: Optional[tuple[str, int, str, md.Expr, md.Expr]] = None
    call_depth = 0
    decisions: list[BranchDecision] = []
    opaque_sites: list[OpaqueSite] = []

    def read_reg(name: str) -> md.Expr:
        canon, w = md.REG_MAP[name]
        cur = regs[canon]
        return cur if w == 64 else md.Trunc(w, cur)

    def write_reg(name: str, val: md.Expr) -> None:
        canon, w = md.REG_MAP[name]
        if w == 64:
            regs[canon] = val
        elif w == 32:
            regs[canon] = md.ZExt(64, val)
        elif w == 8:
            cleared = md.BinOp(64, "and", regs[canon], md.Const(64, 0xFFFFFFFFFFFFFF00))
            regs[canon] = md.BinOp(64, "or", cleared, md.ZExt(64, val))
        else:
            raise md.UnsupportedOpError(f"Nicht unterstuetzte Schreibbreite: {name}")

    def resolve_op_read(op: str, rb: dict[str, int], default_w: int) -> tuple[md.Expr, int]:
        if op in md.REG_MAP:
            return read_reg(op), md.REG_MAP[op][1]
        if md.IMM_RE.match(op):
            return md.Const(default_w, int(op, 0)), default_w
        m = md.MEM_RE.match(op)
        if m:
            w = md.SIZE_PREFIX[m.group(1)] if m.group(1) else default_w
            ea = md._eval_ea(m.group(2), rb)
            if ea in sym_mem:
                e = sym_mem[ea]
                if e.width == w:
                    return e, w
                if e.width > w:
                    return md.Trunc(w, e), w
                return md.ZExt(w, e), w
            if pe_mem is not None and 0x200000000 <= ea < 0x200100000:
                raw = pe_mem.read_raw(ea, w // 8)
                return md.Const(w, int.from_bytes(raw, "little", signed=False)), w
            raise md.UnsupportedOpError(f"Unbekannter Speicher-Read: {op!r} @ 0x{ea:x}")
        raise md.UnsupportedOpError(f"Unbekannter Operand: {op!r}")

    def resolve_op_write(op: str, rb: dict[str, int], val: md.Expr) -> None:
        if op in md.REG_MAP:
            write_reg(op, val)
            return
        m = md.MEM_RE.match(op)
        if m:
            w = md.SIZE_PREFIX[m.group(1)] if m.group(1) else val.width
            ea = md._eval_ea(m.group(2), rb)
            v = val if val.width == w else (md.Trunc(w, val) if val.width > w else md.ZExt(w, val))
            sym_mem[ea] = v
            return
        raise md.UnsupportedOpError(f"Unbekanntes Schreibziel: {op!r}")

    def classify_flags() -> tuple[Optional[bool], Optional[str]]:
        if flags_sym is None:
            return None, None
        kind, _caddr, _ctext, a, b = flags_sym
        raw_has_arg = bool(md.collect_args(a) or md.collect_args(b))
        sa, _ = md.simplify_expr(a)
        sb, _ = md.simplify_expr(b)
        if kind == "cmp":
            if isinstance(sa, md.Const) and isinstance(sb, md.Const):
                return sa.value == sb.value, ("const_folded_from_sym" if raw_has_arg else None)
            if sa == sb:
                return True, "self_eq_tautology"
            if md._is_square_mod4_ne2(sa, sb):
                return False, "sq_mod4_ne2"
        elif kind == "test":
            if isinstance(sa, md.Const) and isinstance(sb, md.Const):
                res = ((sa.value & sb.value) & md.mask_of(sa.width)) == 0
                return res, ("const_folded_from_sym" if raw_has_arg else None)
        return None, None

    def classify_cf() -> tuple[Optional[bool], Optional[str]]:
        if flags_sym is None:
            return None, None
        kind, _caddr, _ctext, a, b = flags_sym
        raw_has_arg = bool(md.collect_args(a) or md.collect_args(b))
        sa, _ = md.simplify_expr(a)
        sb, _ = md.simplify_expr(b)
        if kind == "cmp" and isinstance(sa, md.Const) and isinstance(sb, md.Const):
            return sa.value < sb.value, ("const_folded_from_sym" if raw_has_arg else None)
        if kind == "test":
            return False, None
        return None, None

    for st in trace.steps:
        mn = st.mn
        ops = st.ops

        if mn in ("nop", "jmp"):
            continue
        if mn == "push" and len(ops) == 1:
            sym_mem[st.ra["rsp"]] = read_reg(ops[0])
            continue
        if mn == "pop" and len(ops) == 1:
            write_reg(ops[0], sym_mem.get(st.rb["rsp"], md.Const(64, st.ra[ops[0]])))
            continue
        if mn == "call" and len(ops) == 1:
            call_depth += 1
            sym_mem[st.ra["rsp"]] = md.Const(64, st.ra.get("rsp", 0))
            continue
        if mn == "ret":
            if call_depth > 0:
                call_depth -= 1
                continue
            break
        if mn == "mov" and len(ops) == 2:
            m_dst = md.MEM_RE.match(ops[0])
            if ops[0] in md.REG_MAP:
                dw = md.REG_MAP[ops[0]][1]
            elif m_dst and m_dst.group(1):
                dw = md.SIZE_PREFIX[m_dst.group(1)]
            else:
                dw = 64
            src_v, _ = resolve_op_read(ops[1], st.rb, dw)
            resolve_op_write(ops[0], st.rb, src_v)
            continue
        if mn == "movabs" and len(ops) == 2:
            write_reg(ops[0], md.Const(64, int(ops[1], 0)))
            continue
        if mn == "movsxd" and len(ops) == 2:
            sv, sw = resolve_op_read(ops[1], st.rb, 32)
            ss, _ = md.simplify_expr(sv)
            if isinstance(ss, md.Const):
                write_reg(ops[0], md.Const(64, md.sign_ext(ss.value, sw)))
            else:
                raise md.UnsupportedOpError(f"Nicht-konstantes movsxd: {st.raw_text}")
            continue
        if mn == "movzx" and len(ops) == 2:
            sv, _ = resolve_op_read(ops[1], st.rb, 8)
            _, dw = md.REG_MAP[ops[0]]
            write_reg(ops[0], md.ZExt(dw, sv))
            continue
        if mn == "lea" and len(ops) == 2:
            m = md.MEM_RE.match(ops[1])
            assert m is not None
            rhs_txt = m.group(2)
            if "rip" in rhs_txt:
                write_reg(ops[0], md.Const(64, st.ra[md.REG_MAP[ops[0]][0]]))
            else:
                write_reg(ops[0], md._parse_ea_sym(rhs_txt, read_reg))
            continue
        if mn == "not" and len(ops) == 1:
            sv, sw = resolve_op_read(ops[0], st.rb, 64)
            resolve_op_write(ops[0], st.rb, md.Not(sw, sv))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr") and len(ops) == 2:
            if ops[0] == "rsp":
                write_reg("rsp", md.Const(64, st.ra["rsp"]))
                continue
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            if rv.width != lw:
                rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
            ir_op = "lshr" if mn == "shr" else mn
            resolve_op_write(ops[0], st.rb, md.BinOp(lw, ir_op, lv, rv))
            continue
        if mn == "imul":
            if len(ops) == 2:
                lv, lw = resolve_op_read(ops[0], st.rb, 64)
                rv, _ = resolve_op_read(ops[1], st.rb, lw)
                if rv.width != lw:
                    rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
                resolve_op_write(ops[0], st.rb, md.BinOp(lw, "mul", lv, rv))
            elif len(ops) == 3:
                _, lw = md.REG_MAP[ops[0]]
                rv1, _ = resolve_op_read(ops[1], st.rb, lw)
                rv2, _ = resolve_op_read(ops[2], st.rb, lw)
                resolve_op_write(ops[0], st.rb, md.BinOp(lw, "mul", rv1, rv2))
            else:
                raise md.UnsupportedOpError(f"Nicht unterstuetztes imul: {st.raw_text}")
            continue
        if mn == "mul" and len(ops) == 1:
            a = read_reg("rax")
            b, _ = resolve_op_read(ops[0], st.rb, 64)
            write_reg("rax", md.BinOp(64, "mul", a, b))
            write_reg("rdx", md.BinOp(64, "mulhi_u64", a, b))
            continue
        if mn == "sbb" and len(ops) == 2:
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            cf_sym, opq_reason = classify_cf()
            if opq_reason is not None:
                opaque_sites.append(OpaqueSite(st.addr, mn, opq_reason, st.raw_text))
            cf_bit = (1 if cf_sym else 0) if cf_sym is not None else (st.fb & 1)
            resolve_op_write(
                ops[0],
                st.rb,
                md.BinOp(lw, "sub", md.BinOp(lw, "sub", lv, rv), md.Const(lw, cf_bit)),
            )
            continue
        if mn == "cmp" and len(ops) == 2:
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            if rv.width != lw:
                rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
            flags_sym = ("cmp", st.addr, st.raw_text, lv, rv)
            continue
        if mn == "test" and len(ops) == 2:
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            flags_sym = ("test", st.addr, st.raw_text, lv, rv)
            continue
        if mn in ("sete", "setne") and len(ops) == 1:
            zf_sym, opq_reason = classify_flags()
            if opq_reason is not None:
                opaque_sites.append(OpaqueSite(st.addr, mn, opq_reason, st.raw_text))
            zf = zf_sym if zf_sym is not None else bool((st.fb >> 6) & 1)
            bit = (1 if zf else 0) if mn == "sete" else (0 if zf else 1)
            resolve_op_write(ops[0], st.rb, md.Const(8, bit))
            continue
        if mn == "cmove" and len(ops) == 2:
            zf_sym, opq_reason = classify_flags()
            if opq_reason is not None:
                opaque_sites.append(OpaqueSite(st.addr, mn, opq_reason, st.raw_text))
            zf = zf_sym if zf_sym is not None else bool((st.fb >> 6) & 1)
            if zf:
                sv, _ = resolve_op_read(ops[1], st.rb, md.REG_MAP[ops[0]][1])
                resolve_op_write(ops[0], st.rb, sv)
            continue
        if mn in ("je", "jne", "ja", "jae", "jb", "jbe"):
            if flags_sym is None:
                continue
            taken = "taken=1" in st.note
            kind, cmp_addr, cmp_text, a, b = flags_sym
            raw_has_arg = bool(md.collect_args(a) or md.collect_args(b))
            sa, _ = md.simplify_expr(a)
            sb, _ = md.simplify_expr(b)
            if _is_trivial_const_cmp(kind, sa, sb):
                if raw_has_arg:
                    reason = (
                        "sq_mod4_ne2"
                        if kind == "cmp" and md._is_square_mod4_ne2(sa, sb)
                        else ("self_eq_tautology" if sa == sb else "const_folded_from_sym")
                    )
                    opaque_sites.append(OpaqueSite(st.addr, mn, reason, st.raw_text))
                continue
            norm = _normalize_jcc(mn, taken, kind, cmp_addr, st.addr, sa, sb)
            if norm is not None:
                key, outcome = norm
                decisions.append(BranchDecision(key, outcome, cmp_text, st.raw_text))
            continue
        raise md.UnsupportedOpError(f"Unbekannte Trace-Instruktion @ 0x{st.addr:x}: {st.raw_text}")

    return decisions, opaque_sites


# ---------------------------------------------------------------------------
# 3. Multi-Trace-Entscheidungsbaum (CFG-Merge)
# ---------------------------------------------------------------------------

def build_decision_tree(paths: list[PathInfo]) -> CfgNode:
    """Verschmilzt mehrere deobfuskierte Pfade anhand ihrer GuardKey-Sequenzen."""
    if not paths:
        raise ValueError("Keine Pfade zum Mergen uebergeben")

    def build(group: list[PathInfo]) -> CfgNode:
        if len(group) == 1:
            return CfgLeaf(group[0])

        # Pruefe zuerst, ob alle Pfade ohnehin exakt denselben Ausdruck liefern
        first_expr = group[0].deobf.simp_expr
        if all(p.deobf.simp_expr == first_expr for p in group):
            return CfgLeaf(group[0])

        # Suche den fruehesten GuardKey, der in allen Pfaden vorkommt und echt teilt
        maps: list[dict[GuardKey, bool]] = []
        order_maps: list[dict[GuardKey, int]] = []
        for p in group:
            dmap: dict[GuardKey, bool] = {}
            omap: dict[GuardKey, int] = {}
            for idx, dec in enumerate(p.decisions):
                if dec.key in dmap and dmap[dec.key] != dec.outcome:
                    raise ValueError(
                        f"Widerspruechliche Entscheidung fuer {dec.key.format_expr()} "
                        f"in Pfad flag={p.flag}"
                    )
                dmap.setdefault(dec.key, dec.outcome)
                omap.setdefault(dec.key, idx)
            maps.append(dmap)
            order_maps.append(omap)

        common_keys = set.intersection(*(set(m.keys()) for m in maps))
        split_candidates: list[tuple[int, int, GuardKey]] = []
        for k in common_keys:
            outcomes = {m[k] for m in maps}
            if outcomes == {True, False}:
                avg_pos = sum(o[k] for o in order_maps)
                split_candidates.append((avg_pos, k.jcc_addr, k))

        if not split_candidates:
            summary = [(p.flag, [d.format() for d in p.decisions], str(p.deobf.simp_expr)) for p in group]
            raise ValueError(f"Pfade nicht eindeutig durch gemeinsamen Guard trennbar: {summary}")

        split_candidates.sort(key=lambda item: (item[0], item[1]))
        chosen = split_candidates[0][2]
        true_group = [p for p, m in zip(group, maps) if m[chosen] is True]
        false_group = [p for p, m in zip(group, maps) if m[chosen] is False]
        return CfgBranch(chosen, build(true_group), build(false_group))

    return build(paths)


# ---------------------------------------------------------------------------
# 4. SSA LLVM-IR- & Pseudo-C-Emitter ueber beliebigen Entscheidungsbaum
# ---------------------------------------------------------------------------

def _collect_live_args_and_widths(node: CfgNode) -> tuple[list[int], int]:
    arg_indices: set[int] = set()
    ret_widths: set[int] = set()

    def walk(n: CfgNode) -> None:
        if isinstance(n, CfgLeaf):
            arg_indices.update(md.collect_args(n.path.deobf.simp_expr))
            ret_widths.add(n.path.deobf.ret_width)
        else:
            arg_indices.update(md.collect_args(n.key.lhs))
            arg_indices.update(md.collect_args(n.key.rhs))
            walk(n.true_branch)
            walk(n.false_branch)

    walk(node)
    if len(ret_widths) != 1:
        raise ValueError(f"Inkonsistente Return-Breiten zwischen Pfaden: {sorted(ret_widths)}")
    return sorted(arg_indices), next(iter(ret_widths))


def _collect_hoistable_arg_casts(node: CfgNode) -> list[md.Expr]:
    """Sammelt alle trunc/zext direkt auf Arg-Knoten fuer gemeinsames Entry-CSE."""
    found: dict[md.Expr, None] = {}

    def walk_expr(e: md.Expr) -> None:
        if isinstance(e, (md.Trunc, md.ZExt)) and isinstance(e.x, md.Arg):
            found.setdefault(e, None)
            return
        if isinstance(e, (md.Not, md.Trunc, md.ZExt)):
            walk_expr(e.x)
        elif isinstance(e, md.BinOp):
            walk_expr(e.lhs)
            walk_expr(e.rhs)

    def walk_node(n: CfgNode) -> None:
        if isinstance(n, CfgLeaf):
            walk_expr(n.path.deobf.simp_expr)
        else:
            walk_expr(n.key.lhs)
            walk_expr(n.key.rhs)
            walk_node(n.true_branch)
            walk_node(n.false_branch)

    walk_node(node)
    return sorted(
        found.keys(),
        key=lambda e: (e.x.index, e.width) if isinstance(e, (md.Trunc, md.ZExt)) and isinstance(e.x, md.Arg) else (999, e.width),
    )


def _label_for_key_leaf(key: GuardKey, fallback_idx: int, used: set[str]) -> str:
    if key.pred == "eq" and isinstance(key.rhs, md.Const):
        base = f"if_eq{key.rhs.value}"
    elif key.pred == "ult" and isinstance(key.rhs, md.Const):
        base = f"if_lt{key.rhs.value}"
    else:
        base = f"then_{fallback_idx}"
    lbl = base
    n = 1
    while lbl in used:
        lbl = f"{base}_{n}"
        n += 1
    used.add(lbl)
    return lbl


def _label_for_key_chk(key: GuardKey, fallback_idx: int, used: set[str]) -> str:
    if key.pred == "eq" and isinstance(key.rhs, md.Const):
        base = f"chk_eq{key.rhs.value}"
    elif key.pred == "ult" and isinstance(key.rhs, md.Const):
        base = f"chk_lt{key.rhs.value}"
    else:
        base = f"chk_{fallback_idx}"
    lbl = base
    n = 1
    while lbl in used:
        lbl = f"{base}_{n}"
        n += 1
    used.add(lbl)
    return lbl


def _label_for_else(used: set[str]) -> str:
    base = "else"
    lbl = base
    n = 1
    while lbl in used:
        lbl = f"{base}_{n}"
        n += 1
    used.add(lbl)
    return lbl


def emit_merged_llvm_ir(
    tree: CfgNode,
    func_name: str,
    target_func: str,
    dll_name: str,
    paths: list[PathInfo],
) -> tuple[str, int]:
    """Emittiert streng typisiertes SSA LLVM IR aus dem Entscheidungsbaum."""
    live_args, ret_width = _collect_live_args_and_widths(tree)
    hoisted_casts = _collect_hoistable_arg_casts(tree)
    total_steps = sum(p.deobf.steps for p in paths)

    used_labels: set[str] = {"entry", "merge"}
    blk_counter = 0
    ssa_counters: dict[str, int] = {"t": 0, "c": 0, "v": 0}
    dom_env: dict[md.Expr, str] = {}
    blocks: list[tuple[str, str, list[str]]] = []  # (label, comment, lines)
    leaf_incomings: list[tuple[str, str]] = []  # (ssa_val, label)
    path_comments: list[str] = []

    def fresh(prefix: str) -> str:
        idx = ssa_counters[prefix]
        ssa_counters[prefix] += 1
        return f"%{prefix}{idx}"

    def emit_expr(e: md.Expr, local_memo: dict[md.Expr, str], out_lines: list[str]) -> str:
        if e in dom_env:
            return dom_env[e]
        if e in local_memo:
            return local_memo[e]
        if isinstance(e, md.Arg):
            v = f"%arg{e.index}"
            local_memo[e] = v
            return v
        if isinstance(e, md.Const):
            v = str(e.value)
            local_memo[e] = v
            return v
        if isinstance(e, md.Not):
            x = emit_expr(e.x, local_memo, out_lines)
            r = fresh("v")
            out_lines.append(f"  {r} = xor i{e.width} {x}, {md.mask_of(e.width)}")
            local_memo[e] = r
            return r
        if isinstance(e, md.ZExt):
            x = emit_expr(e.x, local_memo, out_lines)
            r = fresh("v")
            out_lines.append(f"  {r} = zext i{e.x.width} {x} to i{e.width}")
            local_memo[e] = r
            return r
        if isinstance(e, md.Trunc):
            x = emit_expr(e.x, local_memo, out_lines)
            r = fresh("v")
            out_lines.append(f"  {r} = trunc i{e.x.width} {x} to i{e.width}")
            local_memo[e] = r
            return r
        assert isinstance(e, md.BinOp)
        a = emit_expr(e.lhs, local_memo, out_lines)
        b = emit_expr(e.rhs, local_memo, out_lines)
        if e.op == "mulhi_u64":
            a128, b128, p128, hi128, hi64 = (fresh("v") for _ in range(5))
            out_lines.append(f"  {a128} = zext i64 {a} to i128")
            out_lines.append(f"  {b128} = zext i64 {b} to i128")
            out_lines.append(f"  {p128} = mul i128 {a128}, {b128}")
            out_lines.append(f"  {hi128} = lshr i128 {p128}, 64")
            out_lines.append(f"  {hi64} = trunc i128 {hi128} to i64")
            local_memo[e] = hi64
            return hi64
        r = fresh("v")
        out_lines.append(f"  {r} = {e.op} i{e.width} {a}, {b}")
        local_memo[e] = r
        return r

    def emit_node(
        node: CfgNode,
        cur_label: str,
        prelude_lines: list[str],
        cond_chain: list[str],
    ) -> None:
        nonlocal blk_counter
        if isinstance(node, CfgLeaf):
            local_memo: dict[md.Expr, str] = {}
            lines = list(prelude_lines)
            rv = emit_expr(node.path.deobf.simp_expr, local_memo, lines)
            if isinstance(tree, CfgLeaf):
                lines.append(f"  ret i{ret_width} {rv}")
                blocks.append((cur_label, f"flag={node.path.flag}", lines))
            else:
                lines.append("  br label %merge")
                leaf_incomings.append((rv, cur_label))
                seq = " -> ".join(node.path.metrics.get("cff_state_names", []))
                comment = f"flag={node.path.flag} ({node.path.deobf.steps} Schritte) | {seq}"
                blocks.append((cur_label, comment, lines))
            cond_txt = " && ".join(cond_chain) if cond_chain else "unbedingt"
            seq_txt = " -> ".join(node.path.metrics.get("cff_state_names", []))
            path_comments.append(
                f"  {cur_label}: {cond_txt} -> {node.path.deobf.simp_expr} [{seq_txt}]"
            )
            return

        blk_counter += 1
        k = node.key
        local_memo = {}
        lines = list(prelude_lines)
        lhs_v = emit_expr(k.lhs, local_memo, lines)
        rhs_v = emit_expr(k.rhs, local_memo, lines)
        cmp_v = fresh("c")
        lines.append(f"  {cmp_v} = icmp {k.pred} i{k.lhs.width} {lhs_v}, {rhs_v}")

        if isinstance(node.true_branch, CfgLeaf):
            t_lbl = _label_for_key_leaf(k, blk_counter, used_labels)
        else:
            t_lbl = _label_for_key_chk(node.true_branch.key, blk_counter, used_labels)

        if isinstance(node.false_branch, CfgLeaf):
            f_lbl = _label_for_else(used_labels)
        else:
            f_lbl = _label_for_key_chk(node.false_branch.key, blk_counter, used_labels)

        lines.append(f"  br i1 {cmp_v}, label %{t_lbl}, label %{f_lbl}")
        comment = f"Guard @ 0x{k.jcc_addr:x} (cmp @ 0x{k.cmp_addr:x}): {k.format_expr(False)}"
        blocks.append((cur_label, comment, lines))

        emit_node(node.true_branch, t_lbl, [], cond_chain + [k.format_expr(False)])
        emit_node(node.false_branch, f_lbl, [], cond_chain + [k.format_expr(True)])

    entry_lines: list[str] = []
    for cast_e in hoisted_casts:
        assert isinstance(cast_e, (md.Trunc, md.ZExt)) and isinstance(cast_e.x, md.Arg)
        op_name = "trunc" if isinstance(cast_e, md.Trunc) else "zext"
        reg = fresh("t")
        entry_lines.append(
            f"  {reg} = {op_name} i{cast_e.x.width} %arg{cast_e.x.index} to i{cast_e.width}"
        )
        dom_env[cast_e] = reg

    emit_node(tree, "entry", entry_lines, [])

    if not isinstance(tree, CfgLeaf):
        incoming_str = ", ".join(f"[ {val}, %{lbl} ]" for val, lbl in leaf_incomings)
        blocks.append(
            (
                "merge",
                f"gemeinsamer Exit-Join ({len(leaf_incomings)} Pfade)",
                [f"  %ret = phi i{ret_width} {incoming_str}", f"  ret i{ret_width} %ret"],
            )
        )

    params_sig = ", ".join(f"i64 %arg{i}" for i in live_args)
    path_summary = ", ".join(f"flag={p.flag} ({p.deobf.steps})" for p in paths)
    ir_insts = sum(len(lines) for _, _, lines in blocks)
    header = [
        f"; Multi-Trace-Merge von re_lab/cff_multi_trace_merge.py aus {dll_name} ({target_func})",
        f"; Pfade: {path_summary} -> gesamt {total_steps} x64-Schritte -> {ir_insts} LLVM-IR-Instruktionen",
        "; Pipeline: Live-Traces -> mba_trace_deobf -> Guard-Decision-Tree -> CSE/SSA LLVM IR",
        "; Pfadbedingungen:",
    ]
    header.extend(f";{line}" for line in path_comments)
    header.append(f"define i{ret_width} @{func_name}({params_sig}) {{")

    body: list[str] = []
    for lbl, comment, lines in blocks:
        body.append(f"{lbl}: ; {comment}" if comment else f"{lbl}:")
        body.extend(lines)
    body.append("}")
    body.append("")
    return "\n".join(header + body), ir_insts


def _expr_to_c(e: md.Expr) -> str:
    if isinstance(e, md.Arg):
        return f"arg{e.index}"
    if isinstance(e, md.Const):
        suffix = "u" if e.width <= 32 else "ULL"
        if e.value < 10:
            return f"{e.value}{suffix}"
        return f"0x{e.value:x}{suffix}"
    if isinstance(e, md.Not):
        return f"(~{_expr_to_c(e.x)})"
    if isinstance(e, md.Trunc):
        return f"(uint{e.width}_t){_expr_to_c(e.x)}"
    if isinstance(e, md.ZExt):
        return f"(uint{e.width}_t){_expr_to_c(e.x)}"
    assert isinstance(e, md.BinOp)
    op_map = {
        "add": "+",
        "sub": "-",
        "mul": "*",
        "xor": "^",
        "and": "&",
        "or": "|",
        "shl": "<<",
        "lshr": ">>",
    }
    if e.op == "mulhi_u64":
        return f"(uint64_t)(((__uint128_t){_expr_to_c(e.lhs)} * (__uint128_t){_expr_to_c(e.rhs)}) >> 64)"
    c_op = op_map[e.op]
    return f"({_expr_to_c(e.lhs)} {c_op} {_expr_to_c(e.rhs)})"


def _strip_outer_parens(s: str) -> str:
    if not (s.startswith("(") and s.endswith(")")):
        return s
    depth = 0
    for i, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i < len(s) - 1:
                return s
    return s[1:-1]


def emit_pseudo_c(
    tree: CfgNode,
    func_name: str,
    target_func: str,
    dll_name: str,
    paths: list[PathInfo],
    ir_insts: int,
) -> str:
    """Emittiert lesbares, kompilierbares C11-Pseudo-C aus dem Entscheidungsbaum."""
    live_args, ret_width = _collect_live_args_and_widths(tree)
    total_steps = sum(p.deobf.steps for p in paths)
    params_sig = ", ".join(f"uint64_t arg{i}" for i in live_args)
    path_summary = ", ".join(f"flag={p.flag}: {p.deobf.steps}" for p in paths)

    lines = [
        f"/* Rekonstruiertes Pseudo-C von re_lab/cff_multi_trace_merge.py aus {dll_name} ({target_func}) */",
        f"/* Quelle: {len(paths)} Live-Traces ({path_summary}; gesamt {total_steps} x64-Schritte -> {ir_insts} LLVM-IR-Insts) */",
        "#include <stdint.h>",
        "",
        f"uint{ret_width}_t {func_name}({params_sig}) {{",
    ]

    def cond_c(k: GuardKey) -> str:
        op = "==" if k.pred == "eq" else "<"
        return f"{_expr_to_c(k.lhs)} {op} {_expr_to_c(k.rhs)}"

    # Kompaktes else-if-Ketten-Layout (vermeidet doppelte schliessende Klammern)
    def emit_chain(node: CfgNode, indent: int) -> None:
        pad = " " * indent
        if isinstance(node, CfgLeaf):
            ret_expr = _strip_outer_parens(_expr_to_c(node.path.deobf.simp_expr))
            lines.append(f"{pad}return {ret_expr};")
            return
        cur: CfgNode = node
        first = True
        while isinstance(cur, CfgBranch):
            kw = "if" if first else "} else if"
            lines.append(f"{pad}{kw} ({cond_c(cur.key)}) {{")
            if isinstance(cur.true_branch, CfgLeaf):
                ret_expr = _strip_outer_parens(_expr_to_c(cur.true_branch.path.deobf.simp_expr))
                lines.append(f"{pad}    return {ret_expr};")
            else:
                emit_chain(cur.true_branch, indent + 4)
            cur = cur.false_branch
            first = False
        ret_expr = _strip_outer_parens(_expr_to_c(cur.path.deobf.simp_expr))
        lines.append(f"{pad}}} else {{")
        lines.append(f"{pad}    return {ret_expr};")
        lines.append(f"{pad}}}")

    emit_chain(tree, 4)
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 5. Live-Orchestrierung & CLI
# ---------------------------------------------------------------------------

def merge_live_function(
    dll_path: Path = DEFAULT_DLL,
    target_func: str = "cff_bitwise",
    arg_a: int = 0xF0F0AA55,
    arg_b: int = 0x0FF055AA,
    flags: tuple[int, ...] = (0, 1, 2),
    out_func_name: str = "obf_cff_bitwise_merged",
) -> dict:
    """Fuehrt alle Live-Traces aus, deobfuskiert, merged CFG und erzeugt IR + Pseudo-C."""
    pe = load_pe64_image(dll_path, target_base=0x200000000)
    emu = ObfBenchEmulator(pe)

    paths: list[PathInfo] = []
    for flag in flags:
        args_vals = [arg_a, arg_b, flag]
        metrics_obj, emu_res = emu.run_obf(target_func, args_vals, record_trace=True)
        metrics_dict = vars(metrics_obj) if hasattr(metrics_obj, "__dict__") else dict(metrics_obj)
        trace_text = emu_res.format_trace()
        source_name = f"live:{target_func}_f{flag}"
        parsed = md.parse_trace_text(trace_text, source_name)
        deobf = md.deobfuscate_trace(parsed, f"{target_func}_f{flag}", pe_mem=pe.mem)
        decisions, opaque_sites = extract_symbolic_guards(parsed, pe_mem=pe.mem)
        paths.append(
            PathInfo(
                flag=flag,
                label_hint=f"f{flag}",
                args_vals=args_vals,
                metrics=metrics_dict,
                deobf=deobf,
                decisions=decisions,
                opaque_sites=opaque_sites,
                raw_tree_nodes=md.tree_node_count(deobf.raw_expr),
                raw_dag_nodes=md.dag_node_count(deobf.raw_expr),
                simp_tree_nodes=md.tree_node_count(deobf.simp_expr),
                simp_dag_nodes=md.dag_node_count(deobf.simp_expr),
            )
        )

    tree = build_decision_tree(paths)
    dll_label = f"re_lab/{dll_path.name}" if dll_path.parent == LAB_DIR else str(dll_path)
    ir_text, ir_insts = emit_merged_llvm_ir(tree, out_func_name, target_func, dll_label, paths)
    c_text = emit_pseudo_c(tree, out_func_name, target_func, dll_label, paths, ir_insts)

    total_steps = sum(p.deobf.steps for p in paths)
    total_raw_tree = sum(p.raw_tree_nodes for p in paths)
    total_raw_dag = sum(p.raw_dag_nodes for p in paths)
    total_simp_tree = sum(p.simp_tree_nodes for p in paths)
    total_simp_dag = sum(p.simp_dag_nodes for p in paths)
    total_cff_iters = sum(p.deobf.cff_iters for p in paths)
    total_jt = sum(p.deobf.jt_dispatches for p in paths)
    total_opaque_mba = sum(p.deobf.opaque_folded for p in paths)
    total_opaque_sites = sum(len(p.opaque_sites) for p in paths)

    guards_recovered: list[dict] = []

    def collect_guards(node: CfgNode) -> None:
        if isinstance(node, CfgBranch):
            guards_recovered.append(
                {
                    "jcc_addr": f"0x{node.key.jcc_addr:x}",
                    "cmp_addr": f"0x{node.key.cmp_addr:x}",
                    "pred": node.key.pred,
                    "condition": node.key.format_expr(False),
                }
            )
            collect_guards(node.true_branch)
            collect_guards(node.false_branch)

    collect_guards(tree)

    return {
        "function": out_func_name,
        "target_func": target_func,
        "dll": dll_label,
        "flags": list(flags),
        "args_ab": [f"0x{arg_a:x}", f"0x{arg_b:x}"],
        "total_steps": total_steps,
        "merged_ir_insts": ir_insts,
        "reduction_pct": round((1.0 - (ir_insts / total_steps)) * 100.0, 2) if total_steps else 0.0,
        "total_cff_iters": total_cff_iters,
        "total_jt_dispatches": total_jt,
        "total_opaque_folded_mba_deobf": total_opaque_mba,
        "total_opaque_sites_detected": total_opaque_sites,
        "total_raw_tree_nodes": total_raw_tree,
        "total_raw_dag_nodes": total_raw_dag,
        "total_simp_tree_nodes": total_simp_tree,
        "total_simp_dag_nodes": total_simp_dag,
        "all_match": all(p.deobf.match for p in paths),
        "guards_recovered": guards_recovered,
        "paths": [
            {
                "flag": p.flag,
                "source": p.deobf.source_name,
                "steps": p.deobf.steps,
                "unique_addrs": p.metrics.get("unique_addrs", 0),
                "helper_calls": p.metrics.get("helper_calls", 0),
                "cff_state_seq": p.metrics.get("cff_state_seq", []),
                "cff_state_names": p.metrics.get("cff_state_names", []),
                "cff_iters": p.deobf.cff_iters,
                "jt_dispatches": p.deobf.jt_dispatches,
                "opaque_folded_mba_deobf": p.deobf.opaque_folded,
                "opaque_sites_detected": [
                    {
                        "addr": f"0x{s.addr:x}",
                        "mnemonic": s.mnemonic,
                        "reason": s.reason,
                    }
                    for s in p.opaque_sites
                ],
                "raw_tree_nodes": p.raw_tree_nodes,
                "raw_dag_nodes": p.raw_dag_nodes,
                "simp_tree_nodes": p.simp_tree_nodes,
                "simp_dag_nodes": p.simp_dag_nodes,
                "simplify_iters": p.deobf.simplify_iters,
                "simplified_expr": str(p.deobf.simp_expr),
                "guards_mba_deobf": p.deobf.guards,
                "guards_extracted": [d.format() for d in p.decisions],
                "expected_rax": f"0x{p.deobf.expected_rax:x}",
                "eval_rax": f"0x{p.deobf.eval_rax:x}",
                "match": p.deobf.match,
            }
            for p in paths
        ],
        "ir_text": ir_text,
        "c_text": c_text,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-Trace-Merge fuer CFF+MBA-x64-Traces")
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--func", default="cff_bitwise")
    parser.add_argument("--name", default="obf_cff_bitwise_merged")
    parser.add_argument("--a", type=lambda s: int(s, 0), default=0xF0F0AA55)
    parser.add_argument("--b", type=lambda s: int(s, 0), default=0x0FF055AA)
    parser.add_argument("--flags", default="0,1,2")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--out-c", type=Path, default=None)
    parser.add_argument("--emit-c", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)

    flags = tuple(int(tok.strip(), 0) for tok in args.flags.split(",") if tok.strip())
    result = merge_live_function(
        dll_path=args.dll,
        target_func=args.func,
        arg_a=args.a,
        arg_b=args.b,
        flags=flags,
        out_func_name=args.name,
    )

    out_ll = args.out
    if out_ll is None and not args.no_write and not args.emit_c and not args.json:
        out_ll = DEFAULT_OUT_LL
    if out_ll is not None and not args.no_write:
        out_ll.parent.mkdir(parents=True, exist_ok=True)
        out_ll.write_text(result["ir_text"], encoding="utf-8")
    if args.out_c is not None and not args.no_write:
        args.out_c.parent.mkdir(parents=True, exist_ok=True)
        args.out_c.write_text(result["c_text"], encoding="utf-8")

    if args.json:
        payload = {k: v for k, v in result.items() if k not in ("ir_text", "c_text")}
        payload["output_ll"] = str(out_ll) if (out_ll is not None and not args.no_write) else None
        payload["output_c"] = str(args.out_c) if (args.out_c is not None and not args.no_write) else None
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif args.emit_c:
        print(result["c_text"], end="")
    else:
        dest = str(out_ll) if (out_ll is not None and not args.no_write) else "(nicht geschrieben)"
        print(
            f"[+] {result['function']} -> {dest} | Pfade={result['flags']} | "
            f"Steps={result['total_steps']} -> IR={result['merged_ir_insts']} insts "
            f"(-{result['reduction_pct']}%) | Guards={len(result['guards_recovered'])} | "
            f"OpaqueSites={result['total_opaque_sites_detected']} | match={result['all_match']}"
        )
    return 0 if result["all_match"] else 1


if __name__ == "__main__":
    sys.exit(main())
