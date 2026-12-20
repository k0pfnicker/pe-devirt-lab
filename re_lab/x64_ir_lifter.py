#!/usr/bin/env python3
"""Natives Windows-x64 -> SSA-LLVM-IR Lifting fuer unsere eigenen ungeschuetzten DLLs.

Parst `x86_64-w64-mingw32-objdump -d --disassemble=<func> <dll>`, zerlegt die
Funktion in Basic Blocks, wendet eine explizite x86-64-Semantik-Tabelle an
(inkl. 32-Bit-Zero-Extension, 128-Bit-`mul`, `cmovb`, `lea`, `movzbl`, `rol`,
`CF`/`ZF`-Flags), konstruiert minimales SSA mit Braun-et-al.-Trivial-Phi-
Elimination sowie Dead-Code-Elimination und gibt modernes LLVM IR (`.ll`) aus.

Rein Python-3-Stdlib + mingw-objdump, kein pip-Install, kein VMProtect-Disassembly.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Optional


REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
DEFAULT_DLL = REPO_ROOT / "vmp_c_demo_sdk.dll"

# Microsoft x64 ABI (Integer-/Pointer-Argumente)
MS_X64_ARGS = ("rcx", "rdx", "r8", "r9")
CALLEE_SAVED = frozenset({"rbp", "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15"})

# Register-Alias-Tabelle: Name -> (kanonisches 64-Bit-Register, Bitbreite)
REG_MAP: dict[str, tuple[str, int]] = {}
for _r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
    REG_MAP[_r] = (_r, 64)
    REG_MAP["e" + _r[1:]] = (_r, 32)
for _pair in (("al", "rax"), ("bl", "rbx"), ("cl", "rcx"), ("dl", "rdx")):
    REG_MAP[_pair[0]] = (_pair[1], 8)
for _i in range(8, 16):
    _r = f"r{_i}"
    REG_MAP[_r] = (_r, 64)
    REG_MAP[f"{_r}d"] = (_r, 32)
    REG_MAP[f"{_r}b"] = (_r, 8)


class UnsupportedInstructionError(ValueError):
    """Wird bei unbekanntem Opcode oder nicht unterstuetzter Operandenform ausgeloest."""


# ---------------------------------------------------------------------------
# 1. objdump-Parser (AT&T-Syntax, inkl. Fortsetzungszeilen)
# ---------------------------------------------------------------------------

@dataclass
class AsmInsn:
    addr: int
    raw_bytes: str
    mnemonic: str
    operands: list[str]
    raw_text: str


INSN_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s*)+?)\s{2,}([a-z][a-z0-9]*)(?:\s+(.*))?$"
)
CONT_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s*)+)\s*$")
TARGET_ADDR_RE = re.compile(r"^([0-9a-fA-F]+)(?:\s+<[^>]+>)?$")


def _split_operands(op_str: str) -> list[str]:
    if not op_str:
        return []
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def disassemble_function(dll_path: Path, func_name: str, objdump: str = "x86_64-w64-mingw32-objdump") -> list[AsmInsn]:
    proc = subprocess.run(
        [objdump, "-d", f"--disassemble={func_name}", str(dll_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"objdump fehlgeschlagen ({proc.returncode}): {proc.stderr.strip()}")

    insns: list[AsmInsn] = []
    in_func = False
    header_re = re.compile(rf"^[0-9a-fA-F]+\s+<{re.escape(func_name)}>:\s*$")

    for line in proc.stdout.splitlines():
        if header_re.match(line):
            in_func = True
            continue
        if not in_func:
            continue
        m = INSN_LINE_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            raw_bytes = m.group(2).strip()
            mnemonic = m.group(3)
            rest = (m.group(4) or "").split("#", 1)[0].strip()
            ops = _split_operands(rest)
            raw_text = f"{mnemonic} {rest}".strip()
            insns.append(AsmInsn(addr, raw_bytes, mnemonic, ops, raw_text))
            continue
        cm = CONT_LINE_RE.match(line)
        if cm and insns:
            insns[-1].raw_bytes += " " + cm.group(2).strip()
            continue
        if line.strip() == "":
            continue
        if re.match(r"^[0-9a-fA-F]+\s+<[^>]+>:\s*$", line):
            break

    if not insns:
        raise RuntimeError(f"Funktion {func_name!r} nicht in {dll_path} gefunden")
    return insns


# ---------------------------------------------------------------------------
# 2. CFG-Zerlegung in Basic Blocks
# ---------------------------------------------------------------------------

COND_JMPS = frozenset({"je", "jne", "jb", "jae", "ja", "jbe"})


@dataclass
class BasicBlock:
    label: str
    start_addr: int
    insns: list[AsmInsn] = field(default_factory=list)
    preds: list[str] = field(default_factory=list)
    succs: list[str] = field(default_factory=list)


def _parse_branch_target(operand: str) -> int:
    m = TARGET_ADDR_RE.match(operand.strip())
    if not m:
        raise UnsupportedInstructionError(f"Nicht unterstuetztes Sprungziel: {operand!r}")
    return int(m.group(1), 16)


def build_basic_blocks(insns: list[AsmInsn]) -> tuple[list[BasicBlock], dict[str, BasicBlock]]:
    addr_set = {i.addr for i in insns}
    leaders: set[int] = {insns[0].addr}
    for idx, insn in enumerate(insns):
        if insn.mnemonic in COND_JMPS or insn.mnemonic == "jmp":
            tgt = _parse_branch_target(insn.operands[0])
            if tgt not in addr_set:
                raise UnsupportedInstructionError(f"Sprungziel 0x{tgt:x} ausserhalb der Funktion")
            leaders.add(tgt)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].addr)
        elif insn.mnemonic == "ret":
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].addr)

    ordered_leaders = sorted(leaders)
    blocks: list[BasicBlock] = []
    addr_to_label: dict[int, str] = {}
    for pos, start in enumerate(ordered_leaders):
        lbl = "entry" if pos == 0 else f"bb_{start:x}"
        addr_to_label[start] = lbl

    cur_blk: Optional[BasicBlock] = None
    for insn in insns:
        if insn.addr in addr_to_label:
            cur_blk = BasicBlock(label=addr_to_label[insn.addr], start_addr=insn.addr)
            blocks.append(cur_blk)
        assert cur_blk is not None
        cur_blk.insns.append(insn)

    block_map = {b.label: b for b in blocks}
    for pos, blk in enumerate(blocks):
        last = blk.insns[-1]
        if last.mnemonic == "ret":
            succ_lbls: list[str] = []
        elif last.mnemonic == "jmp":
            succ_lbls = [addr_to_label[_parse_branch_target(last.operands[0])]]
        elif last.mnemonic in COND_JMPS:
            tgt_lbl = addr_to_label[_parse_branch_target(last.operands[0])]
            fall_lbl = blocks[pos + 1].label if pos + 1 < len(blocks) else tgt_lbl
            succ_lbls = [tgt_lbl] if tgt_lbl == fall_lbl else [tgt_lbl, fall_lbl]
        else:
            succ_lbls = [blocks[pos + 1].label] if pos + 1 < len(blocks) else []
        blk.succs = succ_lbls
        for s in succ_lbls:
            if blk.label not in block_map[s].preds:
                block_map[s].preds.append(blk.label)

    return blocks, block_map


# ---------------------------------------------------------------------------
# 3. SSA-IR-Repraesentation & x86-64-Semantik-Lifter
# ---------------------------------------------------------------------------

@dataclass
class SsaInst:
    lhs: Optional[str]
    ty: str
    op: str
    args: tuple[str, ...]
    comment: str = ""
    side_effect: bool = False  # True fuer load/icmp/br/ret/phi


@dataclass
class SsaPhi:
    lhs: str
    ty: str
    reg: str
    incomings: list[tuple[str, str]]  # (value_str, pred_label)


@dataclass
class SsaBlock:
    label: str
    start_addr: int
    phis: list[SsaPhi] = field(default_factory=list)
    insts: list[SsaInst] = field(default_factory=list)
    term: Optional[SsaInst] = None
    preds: list[str] = field(default_factory=list)
    succs: list[str] = field(default_factory=list)
    exit_regs: dict[str, str] = field(default_factory=dict)


@dataclass
class LiftedX64Func:
    name: str
    param_types: list[tuple[str, str]]  # [(ty, "%arg0"), ...]
    ret_type: str
    blocks: list[SsaBlock]
    insn_count: int
    opcode_hist: dict[str, int]
    uses_fshl_i64: bool


@dataclass
class FlagState:
    kind: str  # "cmp" | "test"
    lhs: str
    rhs: str
    width: int


def _parse_reg(op: str) -> Optional[tuple[str, int]]:
    if op.startswith("%"):
        key = op[1:]
        if key not in REG_MAP:
            raise UnsupportedInstructionError(f"Unbekanntes Register: {op!r}")
        return REG_MAP[key]
    return None


def _parse_imm(op: str) -> Optional[int]:
    if op.startswith("$"):
        return int(op[1:], 0)
    return None


MEM_RE = re.compile(r"^(-?(?:0x[0-9a-fA-F]+|\d+))?\((%[^,)]+)(?:,(%[^,)]+)(?:,(\d+))?)?\)$")


def _parse_mem(op: str) -> Optional[tuple[int, str, Optional[str], int]]:
    m = MEM_RE.match(op)
    if not m:
        return None
    disp = int(m.group(1), 0) if m.group(1) else 0
    base = m.group(2)
    idx = m.group(3)
    scale = int(m.group(4)) if m.group(4) else 1
    return (disp, base, idx, scale)


def _norm_imm(val: int, width: int) -> int:
    mask = (1 << width) - 1
    return val & mask


def _is_noop_insn(insn: AsmInsn) -> bool:
    return insn.mnemonic in ("nop", "nopl", "nopw")


def _is_callee_frame_insn(insn: AsmInsn) -> bool:
    if insn.mnemonic in ("push", "pop"):
        r = _parse_reg(insn.operands[0])
        return r is not None and r[0] in CALLEE_SAVED and r[1] == 64
    if insn.mnemonic == "lea" and insn.operands == ["(%rsp)", "%rbp"]:
        return True
    return False


def _compute_liveness(blocks: list[BasicBlock], block_map: dict[str, BasicBlock]) -> tuple[dict[str, set[str]], set[str]]:
    """Berechnet Live-In-Register pro Block sowie Zeiger-Argumente (via movzbl)."""
    def_sets: dict[str, set[str]] = {}
    use_sets: dict[str, set[str]] = {}
    ptr_origin: dict[str, set[str]] = {r: {r} for r in MS_X64_ARGS}
    mem_base_regs: set[str] = set()

    for blk in blocks:
        defs: set[str] = set()
        uses: set[str] = set()
        cur_origin: dict[str, set[str]] = {r: {r} for r in MS_X64_ARGS}

        def mark_use(canon: str) -> None:
            if canon not in defs:
                uses.add(canon)

        for insn in blk.insns:
            if _is_noop_insn(insn) or _is_callee_frame_insn(insn):
                continue
            mn = insn.mnemonic
            ops = insn.operands
            if mn == "ret":
                mark_use("rax")
                continue
            if mn in ("jmp", *COND_JMPS):
                continue
            if mn == "mov" and len(ops) == 2:
                src_r = _parse_reg(ops[0])
                dst_r = _parse_reg(ops[1])
                if dst_r is not None:
                    if src_r is not None:
                        mark_use(src_r[0])
                        cur_origin[dst_r[0]] = set(cur_origin.get(src_r[0], set()))
                    else:
                        cur_origin[dst_r[0]] = set()
                    if dst_r[1] in (32, 64):
                        defs.add(dst_r[0])
                    else:
                        mark_use(dst_r[0])
                continue
            if mn == "movabs" and len(ops) == 2:
                dst_r = _parse_reg(ops[1])
                assert dst_r is not None
                cur_origin[dst_r[0]] = set()
                defs.add(dst_r[0])
                continue
            if mn == "movzbl" and len(ops) == 2:
                mem = _parse_mem(ops[0])
                dst_r = _parse_reg(ops[1])
                assert mem is not None and dst_r is not None
                _, base, idx, _ = mem
                br = _parse_reg(base)
                assert br is not None
                mark_use(br[0])
                mem_base_regs.update(cur_origin.get(br[0], {br[0]}))
                if idx is not None:
                    ir = _parse_reg(idx)
                    assert ir is not None
                    mark_use(ir[0])
                cur_origin[dst_r[0]] = set()
                defs.add(dst_r[0])
                continue
            if mn == "mul" and len(ops) == 1:
                sr = _parse_reg(ops[0])
                assert sr is not None
                mark_use("rax")
                mark_use(sr[0])
                defs.add("rax")
                defs.add("rdx")
                continue
            if mn in ("cmp", "test") and len(ops) == 2:
                for op in ops:
                    r = _parse_reg(op)
                    if r is not None:
                        mark_use(r[0])
                continue
            if mn == "cmovb" and len(ops) == 2:
                sr = _parse_reg(ops[0])
                dr = _parse_reg(ops[1])
                assert sr is not None and dr is not None
                mark_use(sr[0])
                mark_use(dr[0])
                defs.add(dr[0])
                continue
            if mn == "lea" and len(ops) == 2:
                mem = _parse_mem(ops[0])
                dr = _parse_reg(ops[1])
                assert mem is not None and dr is not None
                _, base, idx, _ = mem
                br = _parse_reg(base)
                assert br is not None
                mark_use(br[0])
                if idx is not None:
                    ir = _parse_reg(idx)
                    assert ir is not None
                    mark_use(ir[0])
                cur_origin[dr[0]] = set()
                defs.add(dr[0])
                continue
            if mn == "imul" and len(ops) == 3:
                sr = _parse_reg(ops[1])
                dr = _parse_reg(ops[2])
                assert sr is not None and dr is not None
                mark_use(sr[0])
                defs.add(dr[0])
                continue
            if mn in ("add", "sub", "xor", "and", "or", "imul", "shl", "shr", "rol") and len(ops) == 2:
                sr = _parse_reg(ops[0])
                dr = _parse_reg(ops[1])
                assert dr is not None
                if sr is not None:
                    mark_use(sr[0])
                mark_use(dr[0])
                defs.add(dr[0])
                continue
            raise UnsupportedInstructionError(f"Unbekannte Instruktion in Liveness: {insn.raw_text}")

        def_sets[blk.label] = defs
        use_sets[blk.label] = uses
        for r in MS_X64_ARGS:
            ptr_origin[r].update(cur_origin.get(r, set()))

    # Globale Register-Herkunft ueber Block-Grenzen verfolgen (fuer ptr-Signatur-Erkennung)
    block_origin_in: dict[str, dict[str, set[str]]] = {
        b.label: ({r: {r} for r in MS_X64_ARGS} if b.label == "entry" else {}) for b in blocks
    }
    origin_changed = True
    while origin_changed:
        origin_changed = False
        for blk in blocks:
            cur_o = {k: set(v) for k, v in block_origin_in[blk.label].items()}
            for insn in blk.insns:
                if _is_noop_insn(insn) or _is_callee_frame_insn(insn):
                    continue
                mn, ops = insn.mnemonic, insn.operands
                if mn == "mov" and len(ops) == 2:
                    sr, dr = _parse_reg(ops[0]), _parse_reg(ops[1])
                    if dr is not None:
                        cur_o[dr[0]] = set(cur_o.get(sr[0], set())) if sr is not None else set()
                elif mn == "movzbl" and len(ops) == 2:
                    mem = _parse_mem(ops[0])
                    dr = _parse_reg(ops[1])
                    if mem is not None:
                        br = _parse_reg(mem[1])
                        if br is not None:
                            mem_base_regs.update(cur_o.get(br[0], set()))
                    if dr is not None:
                        cur_o[dr[0]] = set()
                elif mn in ("movabs", "lea") and len(ops) == 2:
                    dr = _parse_reg(ops[1])
                    if dr is not None:
                        cur_o[dr[0]] = set()
                elif mn == "mul" and len(ops) == 1:
                    cur_o["rax"] = set()
                    cur_o["rdx"] = set()
                elif mn == "cmovb" and len(ops) == 2:
                    sr, dr = _parse_reg(ops[0]), _parse_reg(ops[1])
                    if sr is not None and dr is not None:
                        cur_o[dr[0]] = cur_o.get(dr[0], set()) | cur_o.get(sr[0], set())
                elif mn in ("add", "sub", "xor", "and", "or", "imul", "shl", "shr", "rol") and ops:
                    dr = _parse_reg(ops[-1])
                    if dr is not None:
                        cur_o[dr[0]] = set()
            for s in blk.succs:
                so = block_origin_in[s]
                for rk, rvals in cur_o.items():
                    if not rvals:
                        continue
                    prev = so.get(rk, set())
                    if not rvals.issubset(prev):
                        so[rk] = prev | rvals
                        origin_changed = True

    live_in: dict[str, set[str]] = {b.label: set(use_sets[b.label]) for b in blocks}
    changed = True
    while changed:
        changed = False
        for blk in reversed(blocks):
            live_out: set[str] = set()
            for s in blk.succs:
                live_out |= live_in[s]
            new_in = use_sets[blk.label] | (live_out - def_sets[blk.label])
            if new_in != live_in[blk.label]:
                live_in[blk.label] = new_in
                changed = True

    # Nur dann als ptr typisieren, wenn das Argument in einem Memory-Base-Register landet
    # und nie in reiner Arithmetik ausserhalb von test/cmp/movzbl verwendet wird
    ptr_args = {r for r in MS_X64_ARGS if r in mem_base_regs}
    return live_in, ptr_args, block_origin_in


def _determine_argc(entry_live_in: set[str]) -> int:
    highest = -1
    for i, r in enumerate(MS_X64_ARGS):
        if r in entry_live_in:
            highest = i
    return highest + 1


def _detect_return_width(blocks: list[BasicBlock]) -> int:
    """Heuristik: 32-Bit-Return, falls alle letzten Schreibzugriffe auf eax vor ret 32-Bit sind."""
    widths: set[int] = set()
    for blk in blocks:
        last_w: Optional[int] = None
        for insn in blk.insns:
            if _is_noop_insn(insn) or _is_callee_frame_insn(insn):
                continue
            if insn.mnemonic == "ret":
                if last_w is not None:
                    widths.add(last_w)
                continue
            if not insn.operands:
                continue
            dst = _parse_reg(insn.operands[-1])
            if dst is not None and dst[0] == "rax":
                last_w = dst[1]
            elif insn.mnemonic == "mul":
                last_w = 64
    return 32 if widths and widths == {32} else 64


def lift_function_x64(
    dll_path: Path,
    func_name: str,
    rotate_mode: str = "fshl",
    objdump: str = "x86_64-w64-mingw32-objdump",
) -> LiftedX64Func:
    if rotate_mode not in ("fshl", "shifts"):
        raise ValueError(f"Unbekannter rotate_mode: {rotate_mode}")

    insns = disassemble_function(dll_path, func_name, objdump=objdump)
    blocks, block_map = build_basic_blocks(insns)
    live_in, ptr_args, block_origin_in = _compute_liveness(blocks, block_map)
    argc = _determine_argc(live_in[blocks[0].label])
    ret_width = _detect_return_width(blocks)

    param_types: list[tuple[str, str]] = []
    param_reg_map: dict[str, str] = {}
    for i in range(argc):
        r = MS_X64_ARGS[i]
        ty = "ptr" if r in ptr_args else "i64"
        pname = f"%arg{i}"
        param_types.append((ty, pname))
        param_reg_map[r] = pname

    # Tracke callee-saved Push/Pop-Tiefe (einfache ABI-Kontrolle)
    push_depth = 0
    pop_depth = 0
    opcode_hist: dict[str, int] = {}
    for insn in insns:
        opcode_hist[insn.mnemonic] = opcode_hist.get(insn.mnemonic, 0) + 1
        if insn.mnemonic == "push" and _is_callee_frame_insn(insn):
            push_depth += 1
        elif insn.mnemonic == "pop" and _is_callee_frame_insn(insn):
            pop_depth += 1
    if push_depth != pop_depth:
        raise UnsupportedInstructionError(
            f"Unausgeglichenes push/pop-Framing: push={push_depth}, pop={pop_depth}"
        )

    ssa_counter = 0
    uses_fshl_i64 = False

    def fresh(prefix: str = "v") -> str:
        nonlocal ssa_counter
        name = f"%{prefix}{ssa_counter}"
        ssa_counter += 1
        return name

    # Block-SSA-Huellen vorab anlegen & Phi-Platzhalter fuer Live-In-Register erzeugen
    ssa_blocks: list[SsaBlock] = []
    ssa_map: dict[str, SsaBlock] = {}
    for blk in blocks:
        sb = SsaBlock(
            label=blk.label,
            start_addr=blk.start_addr,
            preds=list(blk.preds),
            succs=list(blk.succs),
        )
        ssa_blocks.append(sb)
        ssa_map[blk.label] = sb

    # Block-lokale Value-Typen mitverfolgen (ptr vs i64)
    val_types: dict[str, str] = {pname: ty for ty, pname in param_types}

    def emit(sb: SsaBlock, ty: str, op: str, args: tuple[str, ...], comment: str = "", side_effect: bool = False, prefix: str = "v") -> str:
        lhs = fresh(prefix)
        sb.insts.append(SsaInst(lhs, ty, op, args, comment=comment, side_effect=side_effect))
        val_types[lhs] = ty
        return lhs

    def as_i64(sb: SsaBlock, val: str) -> str:
        if val_types.get(val, "i64") == "ptr":
            return emit(sb, "i64", "ptrtoint", (val,))
        return val

    def as_ptr(sb: SsaBlock, val: str) -> str:
        if val_types.get(val, "i64") == "ptr":
            return val
        return emit(sb, "ptr", "inttoptr", (val,))

    def read_reg(sb: SsaBlock, regs: dict[str, str], reg_spec: tuple[str, int]) -> str:
        canon, width = reg_spec
        cur = regs.get(canon, "0")
        if width == 64:
            return cur
        cur64 = as_i64(sb, cur)
        if width == 32:
            return emit(sb, "i32", "trunc", (cur64,))
        if width == 8:
            return emit(sb, "i8", "trunc", (cur64,))
        raise UnsupportedInstructionError(f"Unbekannte Registerbreite: {width}")

    def write_reg(sb: SsaBlock, regs: dict[str, str], canon: str, width: int, val: str) -> None:
        if width == 64:
            regs[canon] = val
        elif width == 32:
            # x86-64: 32-Bit-Schreibzugriff zero-extended automatisch auf 64 Bit!
            regs[canon] = emit(sb, "i64", "zext_i32", (val,))
        else:
            raise UnsupportedInstructionError(f"Unbekannte Zielbreite: {width}")

    # Phase A: Jeden Block symbolisch heben; Multi-Pred-Bloecke starten mit Phi-Platzhaltern
    for blk in blocks:
        sb = ssa_map[blk.label]
        regs: dict[str, str] = {}
        if blk.label == "entry":
            for r, pname in param_reg_map.items():
                regs[r] = pname
        else:
            for r in sorted(live_in[blk.label]):
                orig = block_origin_in[blk.label].get(r, set())
                phi_ty = "ptr" if (orig and orig.issubset(ptr_args)) else "i64"
                lhs = fresh("phi")
                sb.phis.append(SsaPhi(lhs, phi_ty, r, []))
                regs[r] = lhs
                val_types[lhs] = phi_ty

        flags: Optional[FlagState] = None

        def read_src_val(op: str, width: int) -> str:
            imm = _parse_imm(op)
            if imm is not None:
                return str(_norm_imm(imm, width))
            r = _parse_reg(op)
            if r is not None:
                v = read_reg(sb, regs, r)
                if width == 64 and r[1] == 64:
                    return v
                if width == 32 and r[1] == 32:
                    return v
                if width == 8 and r[1] == 8:
                    return v
                raise UnsupportedInstructionError(f"Breitenkonflikt fuer Operand {op!r} vs {width}")
            raise UnsupportedInstructionError(f"Nicht unterstuetzter Quelloperand: {op!r}")

        for insn in blk.insns:
            if _is_noop_insn(insn) or _is_callee_frame_insn(insn):
                continue
            mn = insn.mnemonic
            ops = insn.operands
            cmt = insn.raw_text

            if mn == "mov" and len(ops) == 2:
                dr = _parse_reg(ops[1])
                assert dr is not None
                val = read_src_val(ops[0], dr[1])
                write_reg(sb, regs, dr[0], dr[1], val)
                continue

            if mn == "movabs" and len(ops) == 2:
                imm = _parse_imm(ops[0])
                dr = _parse_reg(ops[1])
                assert imm is not None and dr is not None and dr[1] == 64
                write_reg(sb, regs, dr[0], 64, str(_norm_imm(imm, 64)))
                continue

            if mn == "movzbl" and len(ops) == 2:
                mem = _parse_mem(ops[0])
                dr = _parse_reg(ops[1])
                assert mem is not None and dr is not None and dr[1] == 32
                disp, base, idx, scale = mem
                br = _parse_reg(base)
                assert br is not None
                base_ptr = as_ptr(sb, read_reg(sb, regs, br))
                if idx is not None:
                    ir = _parse_reg(idx)
                    assert ir is not None
                    idx_v = as_i64(sb, read_reg(sb, regs, ir))
                    if scale != 1:
                        idx_v = emit(sb, "i64", "mul", (idx_v, str(scale)))
                    if disp != 0:
                        idx_v = emit(sb, "i64", "add", (idx_v, str(disp)))
                    gep = emit(sb, "ptr", "gep_i8", (base_ptr, idx_v), comment=cmt)
                else:
                    gep = emit(sb, "ptr", "gep_i8", (base_ptr, str(disp)), comment=cmt)
                loaded = emit(sb, "i8", "load_i8", (gep,), side_effect=True)
                write_reg(sb, regs, dr[0], 32, emit(sb, "i32", "zext_i8_i32", (loaded,)))
                continue

            if mn == "lea" and len(ops) == 2:
                mem = _parse_mem(ops[0])
                dr = _parse_reg(ops[1])
                assert mem is not None and dr is not None and dr[1] == 64
                disp, base, idx, scale = mem
                br = _parse_reg(base)
                assert br is not None
                acc = as_i64(sb, read_reg(sb, regs, br))
                if idx is not None:
                    ir = _parse_reg(idx)
                    assert ir is not None
                    iv = as_i64(sb, read_reg(sb, regs, ir))
                    if scale != 1:
                        iv = emit(sb, "i64", "mul", (iv, str(scale)))
                    acc = emit(sb, "i64", "add", (acc, iv))
                if disp != 0:
                    acc = emit(sb, "i64", "add", (acc, str(disp)))
                write_reg(sb, regs, dr[0], 64, acc)
                continue

            if mn == "cmp" and len(ops) == 2:
                dr = _parse_reg(ops[1])
                assert dr is not None
                width = dr[1]
                rhs = read_src_val(ops[0], width)  # AT&T: cmp src, dst -> dst - src
                lhs = read_reg(sb, regs, dr)
                if width == 64:
                    lhs = as_i64(sb, lhs)
                    rhs = as_i64(sb, rhs)
                flags = FlagState("cmp", lhs, rhs, width)
                continue

            if mn == "test" and len(ops) == 2:
                dr = _parse_reg(ops[1])
                assert dr is not None
                width = dr[1]
                src = read_src_val(ops[0], width)
                dst = read_reg(sb, regs, dr)
                # Pointer-Nulltest direkt auf ptr bewahren (sauberes `icmp eq ptr %arg0, null`)
                if ops[0] == ops[1] and val_types.get(dst, "i64") == "ptr":
                    flags = FlagState("test_ptr", dst, "null", 64)
                else:
                    if width == 64:
                        src = as_i64(sb, src)
                        dst = as_i64(sb, dst)
                    flags = FlagState("test", dst, src, width)
                continue

            if mn == "cmovb" and len(ops) == 2:
                if flags is None or flags.kind != "cmp":
                    raise UnsupportedInstructionError(f"cmovb ohne vorangehendes cmp: {cmt}")
                sr = _parse_reg(ops[0])
                dr = _parse_reg(ops[1])
                assert sr is not None and dr is not None and sr[1] == dr[1]
                width = dr[1]
                f_ty = f"i{flags.width}"
                cond = emit(sb, "i1", f"icmp_ult_{f_ty}", (flags.lhs, flags.rhs), comment=cmt, prefix="cf")
                tv = as_i64(sb, read_reg(sb, regs, sr)) if width == 64 else read_reg(sb, regs, sr)
                fv = as_i64(sb, read_reg(sb, regs, dr)) if width == 64 else read_reg(sb, regs, dr)
                sel = emit(sb, f"i{width}", "select", (cond, tv, fv))
                write_reg(sb, regs, dr[0], width, sel)
                continue

            if mn in ("add", "sub", "xor", "and", "or") and len(ops) == 2:
                dr = _parse_reg(ops[1])
                assert dr is not None
                width = dr[1]
                rhs = read_src_val(ops[0], width)
                lhs = read_reg(sb, regs, dr)
                if width == 64:
                    lhs = as_i64(sb, lhs)
                    rhs = as_i64(sb, rhs)
                res = emit(sb, f"i{width}", mn, (lhs, rhs), comment=cmt)
                write_reg(sb, regs, dr[0], width, res)
                continue

            if mn == "imul" and len(ops) == 3:
                imm = _parse_imm(ops[0])
                sr = _parse_reg(ops[1])
                dr = _parse_reg(ops[2])
                assert imm is not None and sr is not None and dr is not None and sr[1] == dr[1]
                width = dr[1]
                lhs = as_i64(sb, read_reg(sb, regs, sr)) if width == 64 else read_reg(sb, regs, sr)
                res = emit(sb, f"i{width}", "mul", (lhs, str(_norm_imm(imm, width))), comment=cmt)
                write_reg(sb, regs, dr[0], width, res)
                continue

            if mn == "imul" and len(ops) == 2:
                dr = _parse_reg(ops[1])
                assert dr is not None
                width = dr[1]
                rhs = read_src_val(ops[0], width)
                lhs = read_reg(sb, regs, dr)
                if width == 64:
                    lhs = as_i64(sb, lhs)
                    rhs = as_i64(sb, rhs)
                res = emit(sb, f"i{width}", "mul", (lhs, rhs), comment=cmt)
                write_reg(sb, regs, dr[0], width, res)
                continue

            if mn == "mul" and len(ops) == 1:
                sr = _parse_reg(ops[0])
                assert sr is not None and sr[1] == 64
                a64 = as_i64(sb, read_reg(sb, regs, ("rax", 64)))
                b64 = as_i64(sb, read_reg(sb, regs, sr))
                a128 = emit(sb, "i128", "zext_i64_i128", (a64,), comment=cmt)
                b128 = emit(sb, "i128", "zext_i64_i128", (b64,))
                prod = emit(sb, "i128", "mul", (a128, b128))
                lo = emit(sb, "i64", "trunc_i128_i64", (prod,))
                hi128 = emit(sb, "i128", "lshr", (prod, "64"))
                hi = emit(sb, "i64", "trunc_i128_i64", (hi128,))
                write_reg(sb, regs, "rax", 64, lo)
                write_reg(sb, regs, "rdx", 64, hi)
                continue

            if mn in ("shl", "shr") and len(ops) == 2:
                dr = _parse_reg(ops[1])
                assert dr is not None
                width = dr[1]
                lhs = as_i64(sb, read_reg(sb, regs, dr)) if width == 64 else read_reg(sb, regs, dr)
                imm = _parse_imm(ops[0])
                if imm is not None:
                    amt = str(imm & (width - 1))
                elif ops[0] == "%cl":
                    cl8 = read_reg(sb, regs, ("rcx", 8))
                    clw = emit(sb, f"i{width}", f"zext_i8_i{width}", (cl8,))
                    amt = emit(sb, f"i{width}", "and", (clw, str(width - 1)))
                else:
                    raise UnsupportedInstructionError(f"Nicht unterstuetzter Shift-Operand: {cmt}")
                ir_op = "shl" if mn == "shl" else "lshr"
                res = emit(sb, f"i{width}", ir_op, (lhs, amt), comment=cmt)
                write_reg(sb, regs, dr[0], width, res)
                continue

            if mn == "rol" and len(ops) == 2:
                dr = _parse_reg(ops[1])
                imm = _parse_imm(ops[0])
                assert dr is not None and imm is not None
                width = dr[1]
                lhs = as_i64(sb, read_reg(sb, regs, dr)) if width == 64 else read_reg(sb, regs, dr)
                m = imm & (width - 1)
                if m == 0:
                    res = lhs
                elif rotate_mode == "fshl" and width == 64:
                    uses_fshl_i64 = True
                    res = emit(sb, "i64", "fshl_i64", (lhs, lhs, str(m)), comment=cmt)
                else:
                    lsh = emit(sb, f"i{width}", "shl", (lhs, str(m)), comment=cmt)
                    rsh = emit(sb, f"i{width}", "lshr", (lhs, str(width - m)))
                    res = emit(sb, f"i{width}", "or", (lsh, rsh))
                write_reg(sb, regs, dr[0], width, res)
                continue

            if mn == "jmp" and len(ops) == 1:
                tgt = f"bb_{_parse_branch_target(ops[0]):x}"
                sb.term = SsaInst(None, "void", "br_uncond", (tgt,), comment=cmt, side_effect=True)
                continue

            if mn in COND_JMPS and len(ops) == 1:
                if flags is None:
                    raise UnsupportedInstructionError(f"{mn} ohne vorangehende Flag-Instruktion: {cmt}")
                tgt = f"bb_{_parse_branch_target(ops[0]):x}"
                fall = [s for s in sb.succs if s != tgt]
                fall_lbl = fall[0] if fall else tgt
                if mn == "je":
                    if flags.kind == "test_ptr":
                        cond = emit(sb, "i1", "icmp_eq_ptr", (flags.lhs, "null"), comment=cmt, prefix="cmp")
                    elif flags.kind == "test":
                        if flags.lhs == flags.rhs:
                            cond = emit(sb, "i1", f"icmp_eq_i{flags.width}", (flags.lhs, "0"), comment=cmt, prefix="cmp")
                        else:
                            masked = emit(sb, f"i{flags.width}", "and", (flags.lhs, flags.rhs))
                            cond = emit(sb, "i1", f"icmp_eq_i{flags.width}", (masked, "0"), comment=cmt, prefix="cmp")
                    else:
                        cond = emit(sb, "i1", f"icmp_eq_i{flags.width}", (flags.lhs, flags.rhs), comment=cmt, prefix="cmp")
                elif mn == "jb":
                    cond = emit(sb, "i1", f"icmp_ult_i{flags.width}", (flags.lhs, flags.rhs), comment=cmt, prefix="cmp")
                else:
                    raise UnsupportedInstructionError(f"Nicht unterstuetzter bedingter Sprung: {cmt}")
                sb.term = SsaInst(None, "void", "br_cond", (cond, tgt, fall_lbl), comment=cmt, side_effect=True)
                continue

            if mn == "ret":
                raw_ret = read_reg(sb, regs, ("rax", ret_width))
                sb.term = SsaInst(None, f"i{ret_width}", "ret", (raw_ret,), comment=cmt, side_effect=True)
                continue

            raise UnsupportedInstructionError(f"Nicht unterstuetzte Instruktion: {cmt}")

        if sb.term is None:
            if len(sb.succs) != 1:
                raise UnsupportedInstructionError(f"Block {sb.label} endet ohne Terminator bei {len(sb.succs)} Nachfolgern")
            sb.term = SsaInst(None, "void", "br_uncond", (sb.succs[0],), side_effect=True)
        sb.exit_regs = regs

    # Phase B: Phi-Incomings verknuepfen
    for sb in ssa_blocks:
        for phi in sb.phis:
            phi.incomings = [(ssa_map[p].exit_regs.get(phi.reg, "0"), p) for p in sb.preds]

    # Phase C: Trivial-Phi-Elimination (Braun et al. 2013)
    def replace_all_uses(old: str, new: str) -> None:
        for sb in ssa_blocks:
            for phi in sb.phis:
                phi.incomings = [(new if v == old else v, p) for v, p in phi.incomings]
            for inst in sb.insts:
                inst.args = tuple(new if a == old else a for a in inst.args)
            if sb.term is not None:
                sb.term.args = tuple(new if a == old else a for a in sb.term.args)
            for k, v in list(sb.exit_regs.items()):
                if v == old:
                    sb.exit_regs[k] = new

    changed = True
    while changed:
        changed = False
        for sb in ssa_blocks:
            keep_phis: list[SsaPhi] = []
            for phi in sb.phis:
                unique = {v for v, _ in phi.incomings if v != phi.lhs}
                if len(unique) == 1:
                    repl = next(iter(unique))
                    # Nicht unnoetig ptr <-> i64 durch triviales Phi verlieren
                    replace_all_uses(phi.lhs, repl)
                    changed = True
                else:
                    keep_phis.append(phi)
            sb.phis = keep_phis

    # Phase C2: Soundes Peephole-Folding fuer redundante zext/trunc-Ketten & Konstanten
    def_inst: dict[str, SsaInst] = {}
    for sb in ssa_blocks:
        for inst in sb.insts:
            if inst.lhs is not None:
                def_inst[inst.lhs] = inst

    peep_changed = True
    while peep_changed:
        peep_changed = False
        for sb in ssa_blocks:
            for inst in sb.insts:
                if inst.lhs is None:
                    continue
                if inst.op == "zext_i32" and not inst.args[0].startswith("%"):
                    # zext i32 <imm> to i64 -> <imm & 0xFFFFFFFF>
                    repl = str(int(inst.args[0], 10) & 0xFFFFFFFF)
                    replace_all_uses(inst.lhs, repl)
                    inst.op = "dead"
                    peep_changed = True
                elif inst.op == "trunc" and inst.ty == "i32":
                    src = def_inst.get(inst.args[0])
                    if src is not None and src.op == "zext_i32":
                        # trunc i64 (zext i32 x to i64) to i32 == x
                        replace_all_uses(inst.lhs, src.args[0])
                        inst.op = "dead"
                        peep_changed = True
                elif inst.op == "trunc" and inst.ty == "i8":
                    src = def_inst.get(inst.args[0])
                    if src is not None and src.op == "zext_i32":
                        inner = def_inst.get(src.args[0])
                        if inner is not None and inner.op == "zext_i8_i32":
                            replace_all_uses(inst.lhs, inner.args[0])
                            inst.op = "dead"
                            peep_changed = True
                elif inst.op == "zext_i32":
                    src = def_inst.get(inst.args[0])
                    if src is not None and src.op == "zext_i8_i32":
                        # zext i32 (zext i8 x to i32) to i64 == zext i8 x to i64
                        inst.op = "zext_i8_i64"
                        inst.args = src.args
                        peep_changed = True
            sb.insts = [i for i in sb.insts if i.op != "dead"]

    # Phase D: Dead-Code-Elimination (entfernt z. B. unbenutzte mul-low / tote Zuweisungen)
    dce_changed = True
    while dce_changed:
        used: set[str] = set()
        for sb in ssa_blocks:
            for phi in sb.phis:
                for v, _ in phi.incomings:
                    if v.startswith("%"):
                        used.add(v)
            for inst in sb.insts:
                for a in inst.args:
                    if a.startswith("%"):
                        used.add(a)
            if sb.term is not None:
                for a in sb.term.args:
                    if a.startswith("%"):
                        used.add(a)

        dce_changed = False
        for sb in ssa_blocks:
            new_insts = []
            for inst in sb.insts:
                if inst.lhs is None or inst.lhs in used or inst.side_effect:
                    new_insts.append(inst)
                else:
                    dce_changed = True
            sb.insts = new_insts

    return LiftedX64Func(
        name=func_name,
        param_types=param_types,
        ret_type=f"i{ret_width}",
        blocks=ssa_blocks,
        insn_count=len(insns),
        opcode_hist=opcode_hist,
        uses_fshl_i64=uses_fshl_i64,
    )


# ---------------------------------------------------------------------------
# 4. LLVM-IR-Emitter (.ll)
# ---------------------------------------------------------------------------

def _fmt_inst(inst: SsaInst) -> str:
    op = inst.op
    a = inst.args
    t = inst.ty
    cmt = f" ; {inst.comment}" if inst.comment else ""
    if op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
        return f"  {inst.lhs} = {op} {t} {a[0]}, {a[1]}{cmt}"
    if op == "trunc":
        return f"  {inst.lhs} = trunc i64 {a[0]} to {t}{cmt}"
    if op == "trunc_i128_i64":
        return f"  {inst.lhs} = trunc i128 {a[0]} to i64{cmt}"
    if op == "zext_i32":
        return f"  {inst.lhs} = zext i32 {a[0]} to i64{cmt}"
    if op == "zext_i8_i32":
        return f"  {inst.lhs} = zext i8 {a[0]} to i32{cmt}"
    if op == "zext_i8_i64":
        return f"  {inst.lhs} = zext i8 {a[0]} to i64{cmt}"
    if op == "zext_i64_i128":
        return f"  {inst.lhs} = zext i64 {a[0]} to i128{cmt}"
    if op == "ptrtoint":
        return f"  {inst.lhs} = ptrtoint ptr {a[0]} to i64{cmt}"
    if op == "inttoptr":
        return f"  {inst.lhs} = inttoptr i64 {a[0]} to ptr{cmt}"
    if op == "gep_i8":
        return f"  {inst.lhs} = getelementptr i8, ptr {a[0]}, i64 {a[1]}{cmt}"
    if op == "load_i8":
        return f"  {inst.lhs} = load i8, ptr {a[0]}{cmt}"
    if op == "fshl_i64":
        return f"  {inst.lhs} = call i64 @llvm.fshl.i64(i64 {a[0]}, i64 {a[1]}, i64 {a[2]}){cmt}"
    if op == "select":
        return f"  {inst.lhs} = select i1 {a[0]}, {t} {a[1]}, {t} {a[2]}{cmt}"
    if op.startswith("icmp_"):
        # icmp_ult_i64 / icmp_eq_i64 / icmp_eq_ptr
        _, pred, ity = op.split("_", 2)
        return f"  {inst.lhs} = icmp {pred} {ity} {a[0]}, {a[1]}{cmt}"
    if op == "br_uncond":
        return f"  br label %{a[0]}{cmt}"
    if op == "br_cond":
        return f"  br i1 {a[0]}, label %{a[1]}, label %{a[2]}{cmt}"
    if op == "ret":
        return f"  ret {t} {a[0]}{cmt}"
    raise UnsupportedInstructionError(f"Formatierung fehlt fuer IR-Op {op!r}")


def emit_llvm_ir(fn: LiftedX64Func, dll_name: str) -> str:
    lines: list[str] = [
        f"; Automatisch geliftet von re_lab/x64_ir_lifter.py aus {dll_name} ({fn.insn_count} x86-64-Instruktionen)",
        "; Pipeline: mingw-objdump -d -> Basic Blocks -> x64-Semantik -> SSA (Braun-Phi) -> DCE -> LLVM IR",
    ]
    if fn.uses_fshl_i64:
        lines.append("declare i64 @llvm.fshl.i64(i64, i64, i64)")
        lines.append("")

    params = ", ".join(f"{ty} {name}" for ty, name in fn.param_types)
    lines.append(f"define {fn.ret_type} @{fn.name}({params}) {{")
    for sb in fn.blocks:
        lines.append(f"{sb.label}: ; VA 0x{sb.start_addr:x}")
        for phi in sb.phis:
            inc = ", ".join(f"[ {val}, %{pred} ]" for val, pred in phi.incomings)
            lines.append(f"  {phi.lhs} = phi {phi.ty} {inc}")
        for inst in sb.insts:
            lines.append(_fmt_inst(inst))
        assert sb.term is not None
        lines.append(_fmt_inst(sb.term))
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def _default_jobs() -> list[tuple[Path, str, Path]]:
    return [
        (DEFAULT_DLL, "fn04_mix_disk_params", OUT_DIR / "fn04_mix_disk_params.ll"),
        (DEFAULT_DLL, "fn02_hash_hwid_param", OUT_DIR / "fn02_hash_hwid_param.ll"),
    ]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Natives Windows-x64 -> SSA-LLVM-IR Lifter")
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--func", type=str, help="Einzelne Funktion (benoetigt --out)")
    parser.add_argument("--out", type=Path, help="Ziel-.ll-Datei")
    parser.add_argument("--rotate-mode", choices=("fshl", "shifts"), default="fshl")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.func:
        if not args.out:
            parser.error("--out ist zusammen mit --func erforderlich")
        jobs = [(args.dll, args.func, args.out)]
    else:
        jobs = _default_jobs()

    summaries = []
    for dll_path, func_name, out_path in jobs:
        lifted = lift_function_x64(dll_path, func_name, rotate_mode=args.rotate_mode)
        ir_text = emit_llvm_ir(lifted, dll_path.name)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(ir_text, encoding="utf-8")
        summaries.append(
            {
                "function": lifted.name,
                "dll": str(dll_path),
                "output_ll": str(out_path),
                "x64_insns": lifted.insn_count,
                "blocks": len(lifted.blocks),
                "phis": sum(len(b.phis) for b in lifted.blocks),
                "ir_insts": sum(len(b.insts) + len(b.phis) + 1 for b in lifted.blocks),
                "params": [f"{ty} {name}" for ty, name in lifted.param_types],
                "ret_type": lifted.ret_type,
                "opcodes": sorted(lifted.opcode_hist.items()),
            }
        )

    if args.json:
        print(json.dumps(summaries, indent=2))
    else:
        for s in summaries:
            print(
                f"[+] {s['function']} -> {s['output_ll']} | "
                f"x64={s['x64_insns']} insns | blocks={s['blocks']} | "
                f"phis={s['phis']} | ir={s['ir_insts']} insts | "
                f"sig=({', '.join(s['params'])}) -> {s['ret_type']}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
