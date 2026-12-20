#!/usr/bin/env python3
"""Unicorn-2 Memory-Profiler (`UC_HOOK_MEM_READ`/`WRITE`) & Byte-Level-Taint-Tracker.

Nutzt `unicorn==2.1.4` und `capstone==5.0.9` (`detail=True`) aus der isolierten
Projekt-venv (`.venv/bin/python`, rein lesend). Wird das Skript unter
System-`python3` gestartet, delegiert es automatisch an `.venv/bin/python -B`
(abschaltbar per `--no-venv`).

Analysierte eigene Windows-PE64-DLLs @ `0x200000000` (Null-Page unmapped):
  - `fn02`     : `vmp_c_demo_sdk.dll:fn02_hash_hwid_param` (String-Buffer-Taint)
  - `cff`      : `obf_bench.dll:cff_bitwise` (`flag = 0`)
  - `stack-vm` : `toy_stack_vm.dll:vm_pure_mix` (Bytecode-Fetch vs. Virt-Stack vs. ALU)
  - `reg-vm`   : `toy_reg_vm.dll:reg_vm_pure_mix` (Bytecode-Fetch vs. Virt-Regfile)

Zusaetzlich:
  - Abgleich der Backward-Slices gegen `re_lab/14_backward_taint_slicing.md`
    (`win_pe_taint_slicer.py`, rein lesend),
  - Negativtest mit ungetainteter Konstanten-Hilfsberechnung im isolierten
    In-Memory-Codebereich (`taint_sources == []`, komplett aus dem Slice entfernt).

Alle bestehenden Module und DLLs werden ausschliesslich lesend verwendet.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore
    from capstone import x86 as cs_x86  # type: ignore
    import unicorn  # type: ignore
    from unicorn import x86_const as uc_x86  # type: ignore

    UC_CS_AVAILABLE = True
except ImportError:
    capstone = None  # type: ignore
    cs_x86 = None  # type: ignore
    unicorn = None  # type: ignore
    uc_x86 = None  # type: ignore
    UC_CS_AVAILABLE = False

from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
HEAP_STR_VA = ucb.HEAP_STR_VA
HWID_BYTES = ucb.HWID_BYTES
BW_A = ucb.BW_A
BW_B = ucb.BW_B
VM_TEST_INPUT = 0x12345678
FLAGS_TOKEN = "__eflags__"
FRAME_REGS = {"rsp", "rbp"}
TARGET_NAMES = ("fn02", "cff", "stack-vm", "reg-vm")

# Referenzwerte aus re_lab/14_backward_taint_slicing.md (win_pe_taint_slicer.py)
REF_14_BASELINES: dict[str, dict[str, Any]] = {
    "fn02": {"total": 229, "sliced": 186, "removed_pct": 18.78, "input_mem_bytes": 14, "input_regs": ["rcx", "rdx"]},
    "cff": {"total": 713, "sliced": 36, "removed_pct": 94.95, "input_mem_bytes": 0, "input_regs": ["rcx", "rdx"]},
}

# Register-Normalisierung: Name -> (kanonisches 64-Bit-Register, Start-Byte, Breite)
REG_LAYOUT: dict[str, tuple[str, int, int]] = {}
for _base, _aliases in [
    ("rax", (("rax", 0, 8), ("eax", 0, 4), ("ax", 0, 2), ("al", 0, 1), ("ah", 1, 1))),
    ("rbx", (("rbx", 0, 8), ("ebx", 0, 4), ("bx", 0, 2), ("bl", 0, 1), ("bh", 1, 1))),
    ("rcx", (("rcx", 0, 8), ("ecx", 0, 4), ("cx", 0, 2), ("cl", 0, 1), ("ch", 1, 1))),
    ("rdx", (("rdx", 0, 8), ("edx", 0, 4), ("dx", 0, 2), ("dl", 0, 1), ("dh", 1, 1))),
    ("rsi", (("rsi", 0, 8), ("esi", 0, 4), ("si", 0, 2), ("sil", 0, 1))),
    ("rdi", (("rdi", 0, 8), ("edi", 0, 4), ("di", 0, 2), ("dil", 0, 1))),
    ("rbp", (("rbp", 0, 8), ("ebp", 0, 4), ("bp", 0, 2), ("bpl", 0, 1))),
    ("rsp", (("rsp", 0, 8), ("esp", 0, 4), ("sp", 0, 2), ("spl", 0, 1))),
]:
    for _name, _lo, _w in _aliases:
        REG_LAYOUT[_name] = (_base, _lo, _w)
for _n in range(8, 16):
    _b = f"r{_n}"
    REG_LAYOUT[_b] = (_b, 0, 8)
    REG_LAYOUT[_b + "d"] = (_b, 0, 4)
    REG_LAYOUT[_b + "w"] = (_b, 0, 2)
    REG_LAYOUT[_b + "b"] = (_b, 0, 1)

ALU_MNEMONICS = {
    "add", "sub", "adc", "sbb", "and", "or", "xor", "not", "neg", "imul", "mul",
    "div", "idiv", "shl", "shr", "sar", "rol", "ror", "inc", "dec", "bswap",
}
CTRL_MNEMONICS = {"jmp", "call", "ret", "cmp", "test", "nop", "endbr64"}


@dataclass
class MemAccessEvent:
    """Ein einzelner dynamischer Speicherzugriff aus `UC_HOOK_MEM_READ`/`WRITE`."""

    kind: str
    addr: int
    size: int
    value: int
    region: str
    offset: int


@dataclass
class StepRecord:
    """Vollstaendiger Kontext einer ausgefuehrten x86-64-Instruktion."""

    step: int
    va: int
    size: int
    raw_bytes: bytes
    mnemonic: str
    op_str: str
    category: str
    rflags_before: int
    rflags_after: int
    rax_after: int
    reads: list[MemAccessEvent] = field(default_factory=list)
    writes: list[MemAccessEvent] = field(default_factory=list)
    taint_in_tags: set[str] = field(default_factory=set)
    taint_out_tags: set[str] = field(default_factory=set)
    tainted_output: bool = False
    is_cmov_taken: Optional[bool] = None
    explicit_reg_reads: list[str] = field(default_factory=list)
    explicit_reg_writes: list[str] = field(default_factory=list)
    implicit_reg_reads: list[str] = field(default_factory=list)
    implicit_reg_writes: list[str] = field(default_factory=list)
    mem_op_reads: list[tuple[str, int]] = field(default_factory=list)
    mem_op_writes: list[tuple[str, int]] = field(default_factory=list)
    has_imm_src: bool = False
    is_zeroing_idiom: bool = False
    is_lea: bool = False
    lea_base_regs: list[str] = field(default_factory=list)
    reads_flags: bool = False
    writes_flags: bool = False
    # Konkrete Def/Use-Mengen fuer den Backward-Slice (aus Unicorn-Events + Capstone)
    def_regs: set[str] = field(default_factory=set)
    use_regs: set[str] = field(default_factory=set)
    def_mem: set[int] = field(default_factory=set)
    use_mem: set[int] = field(default_factory=set)


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit installiertem Unicorn & Capstone zurueck."""
    if UC_CS_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def classify_region_name(raw_name: str) -> str:
    """Ordnet PE64-Regionen den 5 Analyse-Klassen (`stack`, `bytecode_or_rdata`, ...) zu."""
    if raw_name == "STACK":
        return "stack"
    if raw_name == ".rdata":
        return "bytecode_or_rdata"
    if raw_name in (".data", ".bss", ".tls", ".eh_frame"):
        return "data_bss"
    if raw_name == "HEAP":
        return "input_buffer"
    return "other"


def classify_insn_category(mnemonic: str) -> str:
    """Ordnet Mnemonics in `ALU`, `Control/Branch` oder `Stack/Mem-Move` ein."""
    mn = mnemonic.lower()
    if mn in CTRL_MNEMONICS or mn.startswith("j"):
        return "Control/Branch"
    if mn in ALU_MNEMONICS:
        return "ALU"
    return "Stack/Mem-Move"


def _reg_layout(name: str) -> Optional[tuple[str, int, int]]:
    """Liefert `(parent_reg, start_byte, width)` fuer einen x86-64-Register-Namen."""
    return REG_LAYOUT.get(name.lower())


def _eval_jcc(mnemonic: str, rflags: int) -> Optional[bool]:
    """Wertet Bedingungscodes (`cmov*`/`set*`) anhand realer `RFLAGS` aus."""
    cf = bool(rflags & 0x001)
    pf = bool(rflags & 0x004)
    zf = bool(rflags & 0x040)
    sf = bool(rflags & 0x080)
    of = bool(rflags & 0x800)
    if mnemonic.startswith("cmov"):
        cc = mnemonic[4:]
    elif mnemonic.startswith("set"):
        cc = mnemonic[3:]
    else:
        return None
    table = {
        "b": cf, "c": cf, "nae": cf,
        "nb": not cf, "nc": not cf, "ae": not cf,
        "e": zf, "z": zf,
        "ne": not zf, "nz": not zf,
        "be": cf or zf, "na": cf or zf,
        "a": (not cf) and (not zf), "nbe": (not cf) and (not zf),
        "s": sf, "ns": not sf,
        "p": pf, "pe": pf, "np": not pf, "po": not pf,
        "o": of, "no": not of,
        "l": sf != of, "nge": sf != of,
        "ge": sf == of, "nl": sf == of,
        "le": zf or (sf != of), "ng": zf or (sf != of),
        "g": (not zf) and (sf == of), "nle": (not zf) and (sf == of),
    }
    return table.get(cc)


def _decode_step_metadata(md: Any, step: StepRecord) -> None:
    """Reichert `StepRecord` per Capstone 5 (`detail=True`) mit Operanden- & Register-Infos an."""
    insns = list(md.disasm(step.raw_bytes, step.va, count=1))
    if not insns:
        step.mnemonic = "db"
        step.op_str = step.raw_bytes.hex()
        step.category = "Stack/Mem-Move"
        return

    ins = insns[0]
    mn = ins.mnemonic.lower()
    step.mnemonic = mn
    step.op_str = ins.op_str
    step.category = classify_insn_category(mn)

    # Explizite Operanden analysieren (CS_AC_READ / CS_AC_WRITE)
    op_regs_r: list[str] = []
    op_regs_w: list[str] = []
    reg_ops: list[str] = []
    for op in ins.operands:
        if op.type == cs_x86.X86_OP_REG:
            rname = ins.reg_name(op.reg).lower()
            reg_ops.append(rname)
            if op.access & capstone.CS_AC_READ:
                op_regs_r.append(rname)
            if op.access & capstone.CS_AC_WRITE:
                op_regs_w.append(rname)
        elif op.type == cs_x86.X86_OP_IMM:
            step.has_imm_src = True
        elif op.type == cs_x86.X86_OP_MEM:
            if mn == "lea":
                step.is_lea = True
                if op.mem.base != 0:
                    step.lea_base_regs.append(ins.reg_name(op.mem.base).lower())
                if op.mem.index != 0:
                    step.lea_base_regs.append(ins.reg_name(op.mem.index).lower())
            else:
                if op.access & capstone.CS_AC_READ:
                    step.mem_op_reads.append(("mem", int(op.size)))
                if op.access & capstone.CS_AC_WRITE:
                    step.mem_op_writes.append(("mem", int(op.size)))
                # Adress-Register als potenzielle Pointer-Quellen merken
                if op.mem.base != 0:
                    op_regs_r.append(ins.reg_name(op.mem.base).lower())
                if op.mem.index != 0:
                    op_regs_r.append(ins.reg_name(op.mem.index).lower())

    step.explicit_reg_reads = op_regs_r
    step.explicit_reg_writes = op_regs_w

    # Implizite Register & Flags aus Capstone `regs_access()`
    regs_r, regs_w = ins.regs_access()
    imp_r = [ins.reg_name(r).lower() for r in regs_r]
    imp_w = [ins.reg_name(r).lower() for r in regs_w]
    step.implicit_reg_reads = imp_r
    step.implicit_reg_writes = imp_w
    step.reads_flags = any(r in ("rflags", "eflags") for r in imp_r)
    step.writes_flags = any(r in ("rflags", "eflags") for r in imp_w)

    # Nullungs-Idiome erkennen (xor r, r / sub r, r)
    if mn in ("xor", "sub") and len(ins.operands) == 2 and len(reg_ops) == 2:
        if reg_ops[0] == reg_ops[1]:
            step.is_zeroing_idiom = True

    if mn.startswith("cmov"):
        step.is_cmov_taken = _eval_jcc(mn, step.rflags_before)
    elif mn.startswith("set"):
        step.is_cmov_taken = _eval_jcc(mn, step.rflags_before)

    # Konkrete Def/Use-Mengen fuer den exakten Backward-Slice zusammenbauen
    use_mem: set[int] = set()
    def_mem: set[int] = set()
    for ev in step.reads:
        use_mem.update(range(ev.addr, ev.addr + ev.size))
    for ev in step.writes:
        def_mem.update(range(ev.addr, ev.addr + ev.size))
    step.use_mem = use_mem
    step.def_mem = def_mem

    use_regs: set[str] = set()
    def_regs: set[str] = set()
    if step.is_zeroing_idiom:
        lay = _reg_layout(reg_ops[0])
        if lay:
            def_regs.add(lay[0])
        if step.writes_flags:
            def_regs.add(FLAGS_TOKEN)
    elif mn.startswith("cmov"):
        if step.is_cmov_taken:
            use_regs.add(FLAGS_TOKEN)
            if len(ins.operands) >= 2 and ins.operands[1].type == cs_x86.X86_OP_REG:
                lay = _reg_layout(ins.reg_name(ins.operands[1].reg))
                if lay and lay[0] not in FRAME_REGS:
                    use_regs.add(lay[0])
            if ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
                lay = _reg_layout(ins.reg_name(ins.operands[0].reg))
                if lay and lay[0] not in FRAME_REGS:
                    def_regs.add(lay[0])
        else:
            # Nicht ausgefuehrtes cmov erzeugt keinen Datenfluss ins Zielregister
            pass
    elif mn.startswith("set"):
        use_regs.add(FLAGS_TOKEN)
        if ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            lay = _reg_layout(ins.reg_name(ins.operands[0].reg))
            if lay and lay[0] not in FRAME_REGS:
                def_regs.add(lay[0])
    elif mn in ("push", "pop", "ret", "call", "jmp") or mn.startswith("j"):
        # Frame-Steuerung und Spruenge ziehen keine Datenfluss-Kanten ueber rsp
        if mn == "push" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            lay = _reg_layout(ins.reg_name(ins.operands[0].reg))
            if lay and lay[0] not in FRAME_REGS:
                use_regs.add(lay[0])
        elif mn == "pop" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            lay = _reg_layout(ins.reg_name(ins.operands[0].reg))
            if lay and lay[0] not in FRAME_REGS:
                def_regs.add(lay[0])
    elif mn == "lea":
        for br in step.lea_base_regs:
            lay = _reg_layout(br)
            if lay and lay[0] not in FRAME_REGS:
                use_regs.add(lay[0])
        if ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            lay = _reg_layout(ins.reg_name(ins.operands[0].reg))
            if lay and lay[0] not in FRAME_REGS:
                def_regs.add(lay[0])
    else:
        for rn in step.explicit_reg_reads + step.implicit_reg_reads:
            if rn in ("rflags", "eflags"):
                use_regs.add(FLAGS_TOKEN)
                continue
            if rn == "rip":
                continue
            lay = _reg_layout(rn)
            if lay and lay[0] not in FRAME_REGS:
                use_regs.add(lay[0])
        for rn in step.explicit_reg_writes + step.implicit_reg_writes:
            if rn in ("rflags", "eflags"):
                def_regs.add(FLAGS_TOKEN)
                continue
            if rn == "rip":
                continue
            lay = _reg_layout(rn)
            if lay and lay[0] not in FRAME_REGS:
                def_regs.add(lay[0])
        # Bei 2-Op ALU/MOV mit Memory-Store ist das Zielregister kein Def, nur Quelle
        if mn in ("cmp", "test"):
            def_regs = {FLAGS_TOKEN} if step.writes_flags else set()
            def_mem = set()
        elif mn == "mov" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_MEM:
            def_regs.clear()
        elif mn == "mov" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            # Bei mov reg, [base+idx*s+disp] fließt der Speicherwert; Basis-Reg bleibt bei Index-Zugriff im Use
            if ins.operands[1].type == cs_x86.X86_OP_MEM:
                # Reiner Adress-Basisregister-Taint wird nur bei nicht-Stack-Adressierung behalten
                mem_op = ins.operands[1].mem
                use_regs.clear()
                for reg_id in (mem_op.base, mem_op.index):
                    if reg_id != 0:
                        rn = ins.reg_name(reg_id).lower()
                        lay = _reg_layout(rn)
                        if lay and lay[0] not in FRAME_REGS:
                            use_regs.add(lay[0])
        # Reiner Frame-Speicher-Store/Load haengt nicht am Register `rsp`
        if step.def_mem and mn in ("mov", "movzx", "movsx", "movsxd") and ins.operands:
            if ins.operands[0].type == cs_x86.X86_OP_MEM and ins.operands[1].type == cs_x86.X86_OP_IMM:
                use_regs.clear()
    step.use_regs = use_regs
    step.def_regs = def_regs


def _bytes_union(lanes: list[set[str]]) -> set[str]:
    """Vereinigt alle Taint-Quellmengen einer Register-Byte-Liste."""
    out: set[str] = set()
    for s in lanes:
        out.update(s)
    return out


def _read_reg_taint(reg_taint: dict[str, list[set[str]]], rname: str) -> set[str]:
    """Liest die vereinigte Taint-Menge eines Registers (inkl. Subregister-Lanes)."""
    low = rname.lower()
    if low in ("rflags", "eflags"):
        return set(reg_taint.get(FLAGS_TOKEN, [set()])[0])
    lay = _reg_layout(low)
    if lay is None or lay[0] in FRAME_REGS:
        return set()
    base, lo, width = lay
    lanes = reg_taint.setdefault(base, [set() for _ in range(8)])
    out: set[str] = set()
    for i in range(lo, lo + width):
        out.update(lanes[i])
    return out


def _write_reg_taint(
    reg_taint: dict[str, list[set[str]]],
    rname: str,
    tags: set[str],
    preserve_upper_on_32: bool = False,
) -> None:
    """Schreibt Byte-Level-Taint in ein Register (mit 32-Bit-Zero-Extension)."""
    low = rname.lower()
    if low in ("rflags", "eflags"):
        reg_taint[FLAGS_TOKEN] = [set(tags)]
        return
    lay = _reg_layout(low)
    if lay is None or lay[0] in FRAME_REGS:
        return
    base, lo, width = lay
    lanes = reg_taint.setdefault(base, [set() for _ in range(8)])
    if width == 8:
        for i in range(8):
            lanes[i] = set(tags)
    elif width == 4 and not preserve_upper_on_32:
        # x86-64: 32-Bit-Schreibzugriff setzt Bytes 4..7 deterministisch auf 0 (cleart Taint)
        for i in range(4):
            lanes[i] = set(tags)
        for i in range(4, 8):
            lanes[i] = set()
    else:
        for i in range(lo, lo + width):
            lanes[i] = set(tags)


def run_forward_taint(
    steps: list[StepRecord],
    initial_reg_taint: dict[str, str],
    initial_mem_taint: dict[int, str],
) -> dict[str, Any]:
    """Propagiert Byte-Level-Taint vorwaerts ueber Register, `EFLAGS` und konkrete Speicheradressen."""
    reg_taint: dict[str, list[set[str]]] = {
        rn: [set() for _ in range(8)] for rn in (
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        )
    }
    reg_taint[FLAGS_TOKEN] = [set()]
    for rn, tag in initial_reg_taint.items():
        _write_reg_taint(reg_taint, rn, {tag})

    mem_taint: dict[int, set[str]] = {addr: {tag} for addr, tag in initial_mem_taint.items()}
    tainted_steps = 0
    tainted_mem_writes = 0

    for st in steps:
        mn = st.mnemonic
        # 1) Eingangs-Taint sammeln (nur relevante Quellen — ohne Frame-Register rsp/rbp)
        in_tags: set[str] = set()
        if st.is_zeroing_idiom:
            in_tags = set()
        elif mn == "lea":
            for br in st.lea_base_regs:
                in_tags.update(_read_reg_taint(reg_taint, br))
        elif mn.startswith("cmov"):
            if st.is_cmov_taken:
                in_tags.update(_read_reg_taint(reg_taint, "rflags"))
                for rn in st.explicit_reg_reads:
                    in_tags.update(_read_reg_taint(reg_taint, rn))
                for ev in st.reads:
                    for b in range(ev.addr, ev.addr + ev.size):
                        in_tags.update(mem_taint.get(b, set()))
            else:
                in_tags = set()
        elif mn.startswith("set"):
            in_tags.update(_read_reg_taint(reg_taint, "rflags"))
        elif mn in ("mov", "movzx", "movsx", "movsxd") and st.reads and not st.writes:
            # Daten kommen exakt aus den gelesenen Speicherbytes (Pointer-Taint nur separat beachtet)
            for ev in st.reads:
                for b in range(ev.addr, ev.addr + ev.size):
                    in_tags.update(mem_taint.get(b, set()))
        else:
            for rn in st.explicit_reg_reads + st.implicit_reg_reads:
                if rn in ("rflags", "eflags") and mn in ("mov", "movzx", "movsx", "movsxd", "lea", "push", "pop"):
                    continue
                if rn == "rip":
                    continue
                in_tags.update(_read_reg_taint(reg_taint, rn))
            for ev in st.reads:
                for b in range(ev.addr, ev.addr + ev.size):
                    in_tags.update(mem_taint.get(b, set()))

        # Sonderfall `mov mem, reg` vs. `mov mem, imm`: nur Quellen-Wertpropagierung in Speicher
        if mn == "mov" and st.writes and not st.reads:
            src_tags: set[str] = set()
            if st.explicit_reg_reads:
                # Nur der Daten-Quelloperand (erster Nicht-Adress-Register-Operand, falls vorhanden)
                # Bei `mov [rsp+disp], eax` ist `rsp` durch FRAME_REGS ausgeschlossen.
                for rn in st.explicit_reg_reads:
                    lay = _reg_layout(rn)
                    if lay and lay[0] not in FRAME_REGS:
                        src_tags.update(_read_reg_taint(reg_taint, rn))
            in_tags = src_tags

        st.taint_in_tags = set(in_tags)

        # 2) Ausgangs-Taint fortschreiben
        out_tags: set[str] = set()
        if st.is_zeroing_idiom:
            for rn in st.explicit_reg_writes:
                _write_reg_taint(reg_taint, rn, set())
            if st.writes_flags:
                _write_reg_taint(reg_taint, "rflags", set())
        elif mn.startswith("cmov"):
            if st.is_cmov_taken:
                for rn in st.explicit_reg_writes:
                    _write_reg_taint(reg_taint, rn, in_tags)
                out_tags.update(in_tags)
        elif mn.startswith("set"):
            for rn in st.explicit_reg_writes:
                _write_reg_taint(reg_taint, rn, in_tags)
            for ev in st.writes:
                for b in range(ev.addr, ev.addr + ev.size):
                    if in_tags:
                        mem_taint[b] = set(in_tags)
                    else:
                        mem_taint.pop(b, None)
            out_tags.update(in_tags)
        elif mn in ("cmp", "test"):
            if st.writes_flags:
                _write_reg_taint(reg_taint, "rflags", in_tags)
            out_tags.update(in_tags)
        elif mn in ("push", "pop"):
            if mn == "push":
                for ev in st.writes:
                    for b in range(ev.addr, ev.addr + ev.size):
                        if in_tags:
                            mem_taint[b] = set(in_tags)
                        else:
                            mem_taint.pop(b, None)
            else:
                for rn in st.explicit_reg_writes:
                    _write_reg_taint(reg_taint, rn, in_tags)
            out_tags.update(in_tags)
        elif mn in ("jmp", "call", "ret", "nop", "endbr64") or mn.startswith("j"):
            pass
        else:
            # Normale ALU-/MOV-/LEA-Befehle
            for ev in st.writes:
                for b in range(ev.addr, ev.addr + ev.size):
                    if in_tags:
                        mem_taint[b] = set(in_tags)
                        tainted_mem_writes += 1
                    else:
                        mem_taint.pop(b, None)
            if not (mn == "mov" and st.writes and not st.explicit_reg_writes):
                for rn in st.explicit_reg_writes:
                    _write_reg_taint(reg_taint, rn, in_tags)
                for rn in st.implicit_reg_writes:
                    if rn in ("rflags", "eflags", "rip"):
                        continue
                    _write_reg_taint(reg_taint, rn, in_tags)
            if st.writes_flags:
                _write_reg_taint(reg_taint, "rflags", in_tags)
            out_tags.update(in_tags)

        st.taint_out_tags = out_tags
        st.tainted_output = bool(out_tags)
        if st.tainted_output:
            tainted_steps += 1

    rax_tags = sorted(_bytes_union(reg_taint["rax"]))
    input_buf_tags = sorted(t for t in rax_tags if t.startswith("input_buf["))
    reg_src_tags = sorted(t for t in rax_tags if not t.startswith("input_buf["))
    total = len(steps)
    return {
        "rax_taint_sources": rax_tags,
        "rax_reg_sources": reg_src_tags,
        "rax_input_buf_bytes": len(input_buf_tags),
        "tainted_step_count": tainted_steps,
        "total_steps": total,
        "taint_ratio": round(tainted_steps / total, 4) if total else 0.0,
        "tainted_mem_byte_writes": tainted_mem_writes,
    }


def compute_backward_slice(
    steps: list[StepRecord],
    target_reg: str = "rax",
) -> dict[str, Any]:
    """Berechnet den rueckwaertigen Def-Use-Slice ab `ret` mithilfe konkreter Unicorn-Adressen."""
    live_regs: set[str] = {target_reg}
    live_mem: set[int] = set()
    kept_indices: list[int] = []
    soundness_violations = 0

    for idx in range(len(steps) - 1, -1, -1):
        st = steps[idx]
        if st.is_zeroing_idiom:
            hit_r = st.def_regs & live_regs
            if hit_r:
                kept_indices.append(idx)
                live_regs -= hit_r
            continue

        hit_r = st.def_regs & live_regs
        hit_m = st.def_mem & live_mem
        if hit_r or hit_m:
            kept_indices.append(idx)
            # Defs konsumieren, dann Uses aktivieren
            live_regs -= st.def_regs
            live_mem -= st.def_mem
            live_regs |= st.use_regs
            live_mem |= st.use_mem
        else:
            if (st.def_regs & live_regs) or (st.def_mem & live_mem):
                soundness_violations += 1

    kept_indices.reverse()
    total = len(steps)
    kept = len(kept_indices)
    removed = total - kept
    return {
        "target_reg": target_reg,
        "total_steps": total,
        "sliced_steps": kept,
        "removed_steps": removed,
        "removed_pct": round(100.0 * removed / total, 2) if total else 0.0,
        "remaining_input_regs": sorted(r for r in live_regs if r != FLAGS_TOKEN),
        "remaining_input_mem_bytes": len(live_mem),
        "soundness_violations": soundness_violations,
        "kept_indices": kept_indices,
    }


def _analyze_rdata_clusters(rdata_events: list[tuple[int, int, int]]) -> dict[str, Any]:
    """Trennt `.rdata`-Lesezugriffe dynamisch nach Bytebreite und zusammenhaengenden Offsets."""
    by_size: dict[int, list[tuple[int, int]]] = {}
    for off, size, rip in rdata_events:
        by_size.setdefault(size, []).append((off, rip))

    clusters: list[dict[str, Any]] = []
    for sz in sorted(by_size.keys()):
        entries = by_size[sz]
        offs = [o for o, _ in entries]
        rips = Counter(hex(r) for _, r in entries)
        cnt = Counter(offs)
        uniq = sorted(cnt.keys())
        # Zusammenhaengende Teilbereiche (Luecke > 16 B oeffnet neuen Cluster)
        spans: list[dict[str, Any]] = []
        if uniq:
            start = prev = uniq[0]
            group = [uniq[0]]
            for o in uniq[1:]:
                if o - prev <= 16:
                    group.append(o)
                else:
                    hits = sum(cnt[g] for g in group)
                    spans.append({
                        "start_off": hex(start),
                        "end_off": hex(prev),
                        "unique_offsets": len(group),
                        "reads": hits,
                        "role_guess": "bytecode_stream" if sz == 1 and len(group) >= 16 else (
                            "bytecode_words" if sz == 4 and len(group) >= 12 and hits <= len(group) * 2 else "jump_table_or_const"
                        ),
                    })
                    start = o
                    group = [o]
                prev = o
            hits = sum(cnt[g] for g in group)
            spans.append({
                "start_off": hex(start),
                "end_off": hex(prev),
                "unique_offsets": len(group),
                "reads": hits,
                "role_guess": "bytecode_stream" if sz == 1 and len(group) >= 16 else (
                    "bytecode_words" if sz == 4 and len(group) >= 12 and hits <= len(group) * 2 else "jump_table_or_const"
                ),
            })
        clusters.append({
            "access_size_bytes": sz,
            "total_reads": len(entries),
            "unique_offsets": len(uniq),
            "top_offsets": [{"off": hex(k), "reads": v} for k, v in cnt.most_common(6)],
            "top_fetch_rips": [{"rip": k, "reads": v} for k, v in rips.most_common(4)],
            "spans": spans,
        })
    return {"clusters": clusters}


def profile_pe_export(
    target_key: str,
    dll_path: Path,
    export_name: str,
    args: list[int],
    ret_bits: int,
    initial_reg_taint: dict[str, str],
    write_hwid: bool = False,
    max_steps: int = 50000,
) -> dict[str, Any]:
    """Profiliert einen Export mit `UC_HOOK_MEM_READ`/`WRITE`, Capstone 5 (`detail=True`) und Taint."""
    pe: LoadedPE64 = load_pe64_image(dll_path, target_base=LOAD_BASE)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    ucb._reset_uc_state(mu, pe, args, rmap)

    initial_mem_taint: dict[int, str] = {}
    if write_hwid:
        mu.mem_write(HEAP_STR_VA, HWID_BYTES)
        for i in range(len(HWID_BYTES)):
            initial_mem_taint[HEAP_STR_VA + i] = f"input_buf[{i}]"

    regions = [(r.base, r.base + r.size, r.name) for r in pe.mem.regions]

    def resolve_region(addr: int) -> tuple[str, str, int]:
        """Liefert `(raw_name, category, offset)` fuer eine virtuelle Speicheradresse."""
        for base, end, rname in regions:
            if base <= addr < end:
                return rname, classify_region_name(rname), addr - base
        return "unmapped", "other", addr

    steps: list[StepRecord] = []
    pending: list[StepRecord] = []
    read_by_cat: Counter[str] = Counter()
    write_by_cat: Counter[str] = Counter()
    read_bytes_by_cat: Counter[str] = Counter()
    write_bytes_by_cat: Counter[str] = Counter()
    stack_read_addrs: set[int] = set()
    stack_write_addrs: set[int] = set()
    rdata_events: list[tuple[int, int, int]] = []

    def finalize_pending(uc: Any) -> None:
        """Schliesst die zuletzt gestartete Instruktion mit Post-`RFLAGS`/`RAX` ab."""
        if not pending:
            return
        cur = pending.pop()
        cur.rflags_after = uc.reg_read(rmap["rflags"])
        cur.rax_after = uc.reg_read(rmap["rax"])
        steps.append(cur)

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Zeichnet jede Instruktion vor ihrer Ausfuehrung samt `RFLAGS` auf."""
        finalize_pending(uc)
        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        rec = StepRecord(
            step=len(steps),
            va=address,
            size=size,
            raw_bytes=raw,
            mnemonic="",
            op_str="",
            category="",
            rflags_before=uc.reg_read(rmap["rflags"]),
            rflags_after=0,
            rax_after=0,
        )
        pending.append(rec)

    def hook_mem(uc: Any, access: int, address: int, size: int, value: int, _user: Any) -> None:
        """Protokolliert jeden realen Speicher-Lese- und Schreibzugriff aus Unicorn."""
        _raw_name, cat, off = resolve_region(address)
        ev = MemAccessEvent(
            kind="read" if access == unicorn.UC_MEM_READ else "write",
            addr=address,
            size=size,
            value=value,
            region=cat,
            offset=off,
        )
        if pending:
            if ev.kind == "read":
                pending[-1].reads.append(ev)
            else:
                pending[-1].writes.append(ev)
        if ev.kind == "read":
            read_by_cat[cat] += 1
            read_bytes_by_cat[cat] += size
            if cat == "stack":
                stack_read_addrs.add(address)
            elif cat == "bytecode_or_rdata":
                rip_cur = pending[-1].va if pending else 0
                rdata_events.append((off, size, rip_cur))
        else:
            write_by_cat[cat] += 1
            write_bytes_by_cat[cat] += size
            if cat == "stack":
                stack_write_addrs.add(address)

    h_code = mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    h_mem = mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hook_mem)
    t0 = time.perf_counter()
    mu.emu_start(pe.exports[export_name], pe.ret_sentinel, count=max_steps)
    finalize_pending(mu)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    mu.hook_del(h_code)
    mu.hook_del(h_mem)

    mask = (1 << ret_bits) - 1
    rax_val = mu.reg_read(rmap["rax"]) & mask
    callee_ok = (
        all(mu.reg_read(rmap[k]) == v for k, v in ucb.CALLEE_INIT.items())
        and mu.reg_read(rmap["rsp"]) == pe.initial_rsp + 8
    )

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    cat_counts: Counter[str] = Counter()
    for st in steps:
        _decode_step_metadata(md, st)
        cat_counts[st.category] += 1

    fwd = run_forward_taint(steps, initial_reg_taint, initial_mem_taint)
    bwd = compute_backward_slice(steps, target_reg="rax")
    bwd_summary = {k: v for k, v in bwd.items() if k != "kept_indices"}
    rdata_info = _analyze_rdata_clusters(rdata_events)

    regions_out: dict[str, dict[str, int]] = {}
    for cat in ("stack", "bytecode_or_rdata", "data_bss", "input_buffer", "other"):
        regions_out[cat] = {
            "reads": read_by_cat[cat],
            "writes": write_by_cat[cat],
            "read_bytes": read_bytes_by_cat[cat],
            "write_bytes": write_bytes_by_cat[cat],
        }

    result: dict[str, Any] = {
        "target": target_key,
        "dll": dll_path.name,
        "export": export_name,
        "entry_va": hex(pe.exports[export_name]),
        "rax_hex": f"0x{rax_val:0{ret_bits // 4}x}",
        "callee_saved_ok": callee_ok,
        "steps": len(steps),
        "elapsed_ms": round(elapsed_ms, 2),
        "insn_categories": dict(cat_counts),
        "total_reads": sum(read_by_cat.values()),
        "total_writes": sum(write_by_cat.values()),
        "stack_rw_total": read_by_cat["stack"] + write_by_cat["stack"],
        "stack_unique_read_addrs": len(stack_read_addrs),
        "stack_unique_write_addrs": len(stack_write_addrs),
        "regions": regions_out,
        "rdata_analysis": rdata_info,
        "forward_taint": fwd,
        "backward_slice": bwd_summary,
    }
    if target_key in REF_14_BASELINES:
        result["ref_14_comparison"] = {
            "doc_14": REF_14_BASELINES[target_key],
            "delta_sliced_steps": bwd_summary["sliced_steps"] - REF_14_BASELINES[target_key]["sliced"],
            "exact_step_match": (bwd_summary["total_steps"] == REF_14_BASELINES[target_key]["total"]),
        }
    return result


def run_untainted_constant_negative_test() -> dict[str, Any]:
    """Negativtest: ungetaintete Konstanten-Hilfsberechnung im isolierten RAM liefert leeren Taint."""
    # Synthetischer x86-64-Snippet @ 0x200001000 (Null-Page bleibt unmapped):
    #   mov r10d, 0x12345678
    #   imul r10d, r10d, 0x1f
    #   xor r10d, 0x0badf00d
    #   mov dword ptr [rsp+0x20], r10d
    #   mov eax, ecx
    #   xor eax, edx
    #   ret
    code = (
        b"\x41\xba\x78\x56\x34\x12"        # mov r10d, 0x12345678
        b"\x45\x6b\xd2\x1f"                # imul r10d, r10d, 0x1f
        b"\x41\x81\xf2\x0d\xf0\xad\x0b"    # xor r10d, 0x0badf00d
        b"\x44\x89\x54\x24\x20"            # mov dword ptr [rsp+0x20], r10d
        b"\x89\xc8"                        # mov eax, ecx
        b"\x31\xd0"                        # xor eax, edx
        b"\xc3"                            # ret
    )
    code_va = 0x200001000
    stack_va = 0x7000000000
    stack_sz = 0x10000
    rsp0 = stack_va + stack_sz - 0x40
    ret_va = 0x7fff00010000

    mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    mu.mem_map(code_va, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    mu.mem_write(code_va, code)
    mu.mem_map(stack_va, stack_sz, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    mu.mem_write(rsp0, ret_va.to_bytes(8, "little"))
    mu.mem_map(ret_va, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    mu.mem_write(ret_va, b"\x90" * 16)

    rmap = ucb._uc_reg_map()
    mu.reg_write(rmap["rcx"], 0x11223344)
    mu.reg_write(rmap["rdx"], 0x55667788)
    mu.reg_write(rmap["rsp"], rsp0)
    mu.reg_write(rmap["rflags"], 0x202)

    steps: list[StepRecord] = []
    pending: list[StepRecord] = []

    def finalize_pending(uc: Any) -> None:
        """Schliesst die zuletzt gestartete Instruktion mit Post-`RFLAGS`/`RAX` ab."""
        if not pending:
            return
        cur = pending.pop()
        cur.rflags_after = uc.reg_read(rmap["rflags"])
        cur.rax_after = uc.reg_read(rmap["rax"])
        steps.append(cur)

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Zeichnet Instruktionen des Negativtests auf."""
        finalize_pending(uc)
        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        pending.append(StepRecord(
            step=len(steps),
            va=address,
            size=size,
            raw_bytes=raw,
            mnemonic="",
            op_str="",
            category="",
            rflags_before=uc.reg_read(rmap["rflags"]),
            rflags_after=0,
            rax_after=0,
        ))

    def hook_mem(_uc: Any, access: int, address: int, size: int, value: int, _user: Any) -> None:
        """Zeichnet Stack-Zugriffe des Negativtests auf."""
        if pending:
            ev = MemAccessEvent("read" if access == unicorn.UC_MEM_READ else "write", address, size, value, "stack", address - stack_va)
            if ev.kind == "read":
                pending[-1].reads.append(ev)
            else:
                pending[-1].writes.append(ev)

    mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hook_mem)
    mu.emu_start(code_va, ret_va, count=64)
    finalize_pending(mu)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for st in steps:
        _decode_step_metadata(md, st)

    fwd = run_forward_taint(steps, {"rcx": "rcx", "rdx": "rdx"}, {})
    bwd = compute_backward_slice(steps, target_reg="rax")
    kept_set = set(bwd["kept_indices"])
    const_steps = steps[:4]
    const_taint_sources = sorted({t for st in const_steps for t in st.taint_out_tags})
    const_in_slice = [st.step for st in const_steps if st.step in kept_set]

    return {
        "name": "untainted_constant_helper",
        "total_steps": len(steps),
        "sliced_steps": bwd["sliced_steps"],
        "removed_steps": bwd["removed_steps"],
        "const_helper_steps": len(const_steps),
        "const_taint_sources": const_taint_sources,
        "const_steps_in_slice": const_in_slice,
        "rax_hex": f"0x{mu.reg_read(rmap['rax']) & 0xFFFFFFFF:08x}",
        "rax_taint_sources": fwd["rax_taint_sources"],
        "passed": (const_taint_sources == [] and const_in_slice == [] and fwd["rax_taint_sources"] == ["rcx", "rdx"]),
    }


def _target_specs() -> list[dict[str, Any]]:
    """Definiert die 4 eigenen PE64-Zielkonfigurationen fuer Welle 23."""
    return [
        {
            "key": "fn02",
            "dll": ROOT_DIR / "vmp_c_demo_sdk.dll",
            "export": "fn02_hash_hwid_param",
            "args": [HEAP_STR_VA, len(HWID_BYTES)],
            "bits": 64,
            "taint": {"rcx": "rcx", "rdx": "rdx"},
            "write_hwid": True,
        },
        {
            "key": "cff",
            "dll": LAB_DIR / "obf_bench.dll",
            "export": "cff_bitwise",
            "args": [BW_A, BW_B, 0],
            "bits": 32,
            "taint": {"rcx": "rcx", "rdx": "rdx", "r8": "r8"},
            "write_hwid": False,
        },
        {
            "key": "stack-vm",
            "dll": LAB_DIR / "toy_stack_vm.dll",
            "export": "vm_pure_mix",
            "args": [VM_TEST_INPUT],
            "bits": 32,
            "taint": {"rcx": "rcx"},
            "write_hwid": False,
        },
        {
            "key": "reg-vm",
            "dll": LAB_DIR / "toy_reg_vm.dll",
            "export": "reg_vm_pure_mix",
            "args": [VM_TEST_INPUT],
            "bits": 32,
            "taint": {"rcx": "rcx"},
            "write_hwid": False,
        },
    ]


def run_analysis(target: str = "all") -> dict[str, Any]:
    """Fuehrt Memory-Profiling, Byte-Level-Taint, Backward-Slices und Negativtest aus."""
    specs = _target_specs() if target == "all" else [s for s in _target_specs() if s["key"] == target]
    results: list[dict[str, Any]] = []
    for sp in specs:
        results.append(
            profile_pe_export(
                target_key=sp["key"],
                dll_path=sp["dll"],
                export_name=sp["export"],
                args=sp["args"],
                ret_bits=sp["bits"],
                initial_reg_taint=sp["taint"],
                write_hwid=sp["write_hwid"],
            )
        )

    by_key = {r["target"]: r for r in results}
    vm_compare: Optional[dict[str, Any]] = None
    if "stack-vm" in by_key and "reg-vm" in by_key:
        s_rw = by_key["stack-vm"]["stack_rw_total"]
        r_rw = by_key["reg-vm"]["stack_rw_total"]
        vm_compare = {
            "stack_vm_stack_rw": s_rw,
            "reg_vm_stack_rw": r_rw,
            "ratio_stack_over_reg": round(s_rw / r_rw, 2) if r_rw else 0.0,
            "stack_vm_reads": by_key["stack-vm"]["regions"]["stack"]["reads"],
            "reg_vm_reads": by_key["reg-vm"]["regions"]["stack"]["reads"],
            "stack_vm_writes": by_key["stack-vm"]["regions"]["stack"]["writes"],
            "reg_vm_writes": by_key["reg-vm"]["regions"]["stack"]["writes"],
            "stack_vm_higher": (s_rw > r_rw),
        }

    neg = run_untainted_constant_negative_test()
    return {
        "status": "ok",
        "unicorn_version": unicorn.__version__,
        "capstone_version": capstone.__version__,
        "load_base": hex(LOAD_BASE),
        "targets": results,
        "vm_stack_vs_reg": vm_compare,
        "negative_test": neg,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Zusammenfassung auf stdout aus."""
    print(f"Unicorn {report['unicorn_version']} + Capstone {report['capstone_version']} @ {report['load_base']}")
    for r in report["targets"]:
        reg = r["regions"]
        fwd = r["forward_taint"]
        bwd = r["backward_slice"]
        print(
            f"[{r['target']:8s}] {r['dll']}:{r['export']} | steps={r['steps']:4d} rax={r['rax_hex']} "
            f"callee_ok={r['callee_saved_ok']} | R={r['total_reads']:3d} W={r['total_writes']:3d} "
            f"stack(R/W)={reg['stack']['reads']}/{reg['stack']['writes']} "
            f"rdata_R={reg['bytecode_or_rdata']['reads']} heap_R={reg['input_buffer']['reads']} "
            f"data_bss_R={reg['data_bss']['reads']} | "
            f"taint_ratio={fwd['taint_ratio']:.3f} buf_bytes={fwd['rax_input_buf_bytes']} "
            f"slice={bwd['sliced_steps']}/{bwd['total_steps']} (-{bwd['removed_pct']:.2f}%)"
        )
        for cl in r["rdata_analysis"]["clusters"]:
            span_txt = ", ".join(
                f"{sp['start_off']}..{sp['end_off']}({sp['role_guess']},{sp['reads']}r)" for sp in cl["spans"]
            )
            print(f"    .rdata {cl['access_size_bytes']}B: {cl['total_reads']}r/{cl['unique_offsets']}u [{span_txt}]")
    if report["vm_stack_vs_reg"]:
        vc = report["vm_stack_vs_reg"]
        print(
            f"[vm-cmp ] stack-vm R/W={vc['stack_vm_stack_rw']} vs. reg-vm R/W={vc['reg_vm_stack_rw']} "
            f"({vc['ratio_stack_over_reg']}x) | higher={vc['stack_vm_higher']}"
        )
    neg = report["negative_test"]
    print(
        f"[negtest] {neg['name']}: const_taint={neg['const_taint_sources']} "
        f"const_in_slice={neg['const_steps_in_slice']} rax_taint={neg['rax_taint_sources']} passed={neg['passed']}"
    )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Unicorn-2 Memory-Profiler & Byte-Level-Taint-Tracker")
    parser.add_argument("--target", choices=("all",) + TARGET_NAMES, default="all", help="Analyse-Ziel")
    parser.add_argument("--json", action="store_true", help="JSON-Ausgabe statt Textbericht")
    parser.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    args = parser.parse_args(argv)

    if not UC_CS_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            cmd = [str(VENV_PYTHON), "-B", str(Path(__file__).resolve())]
            if argv is None:
                cmd.extend(sys.argv[1:])
            else:
                cmd.extend(argv)
            proc = subprocess.run(cmd, check=False)
            return proc.returncode
        fallback = {
            "status": "unavailable",
            "reason": "unicorn/capstone nicht im aktuellen Interpreter verfuegbar (--no-venv gesetzt oder .venv fehlt)",
            "backend_python": str(find_backend_python() or ""),
        }
        if args.json:
            print(json.dumps(fallback, indent=2))
        else:
            print(f"[unavailable] {fallback['reason']}")
        return 0

    report = run_analysis(target=args.target)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
