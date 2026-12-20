#!/usr/bin/env python3
"""Strikt black-box VM-Architektur-Detektor, Bytecode-Dumper & Handler-Extraktor.

Analysiert ausschliesslich das Laufzeitverhalten eigener Windows-PE64-DLLs in
**Unicorn 2.1.4** (`UC_HOOK_CODE`, `UC_HOOK_BLOCK`, `UC_HOOK_MEM_READ`/`WRITE`)
kombiniert mit **Capstone 5.0.9** (`detail=True`). Es werden keinerlei
Quell-/Headerdateien (`*.c`/`*.h`) gelesen und keinerlei Opcodes, Handler-RVAs,
Dispatcher-Adressen oder Bytecode-Offsets festverdrahtet.

Erkannte Architektur-Labels:
  - `STACK_VM_1B`           : Depth-1 VM mit 1-Byte-Bytecode-Stream & hoher Stack-R/W-Rate
  - `REG_VM_4B`             : Depth-1 VM mit 4-Byte-Befehlswort-Stream & kompakter Stack-Rate
  - `NESTED_2L_REG_STACK`   : Depth-2 verschachtelte VM (zwei aktive Call-Depth-Ebenen)
  - `NOT_A_VM`              : Keine VM (inkl. ehrlicher Diagnose bei CFF-Switch-Dispatchern)

Wird das Skript unter System-`python3` gestartet, delegiert es automatisch an
`.venv/bin/python -B` (abschaltbar per `--no-venv`). Alle Altmodule und DLLs
werden rein lesend genutzt.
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

    UC_CS_AVAILABLE = True
except ImportError:
    capstone = None  # type: ignore
    cs_x86 = None  # type: ignore
    unicorn = None  # type: ignore
    UC_CS_AVAILABLE = False

from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
BW_A = ucb.BW_A
BW_B = ucb.BW_B
DISK_ARGS = ucb.DISK_ARGS
VM_INPUT = 0x12345678
TARGET_GROUPS = ("stack-vm", "reg-vm", "nested-vm", "negatives")


@dataclass
class DispatchEvent:
    """Ein dynamisch beobachteter indirekter `jmp reg`-Dispatch-Ereignisschritt."""

    index: int
    hub_rva: int
    call_depth: int
    target_rva: int
    jt_rdata_off: Optional[int]
    jt_fetch_rip_rva: Optional[int]
    bytecode_reads: list[tuple[int, int, bytes, int]] = field(default_factory=list)
    handler_insns: int = 0
    handler_stack_rw: int = 0
    handler_classes: Counter[str] = field(default_factory=Counter)


@dataclass
class RdataReadEvent:
    """Ein protokollierter Lesezugriff auf den read-only `.rdata`-Abschnitt."""

    offset: int
    size: int
    raw_bytes: bytes
    fetch_rip_rva: int
    call_depth: int
    step_idx: int


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit installiertem Unicorn & Capstone zurueck."""
    if UC_CS_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _abstract_insn_class(mnemonic: str) -> str:
    """Mappt ein x86-64-Mnemonic auf eine abstrakte Handler-Signaturklasse."""
    mn = mnemonic.lower()
    if mn in ("add", "sub", "adc", "sbb", "imul", "mul", "div", "idiv", "inc", "dec", "neg"):
        return "ALU"
    if mn in ("and", "or", "xor", "not"):
        return "BIT"
    if mn in ("shl", "shr", "sar", "rol", "ror"):
        return "SHIFT"
    if mn.startswith("cmov") or mn.startswith("set"):
        return "CMOV"
    if mn in ("cmp", "test") or mn.startswith("j"):
        return "BR"
    if mn in ("call", "ret"):
        return "CTRL"
    if mn in ("mov", "movzx", "movsx", "movsxd", "lea", "push", "pop", "xchg"):
        return "MEM"
    return "OTHER"


def _cluster_rdata_spans(reads: list[RdataReadEvent], jt_fetch_rips: set[int]) -> list[dict[str, Any]]:
    """Gruppiert `.rdata`-Lesezugriffe dynamisch in Bytecode-Puffer vs. Sprungtabellen."""
    by_kind: dict[tuple[bool, int], list[RdataReadEvent]] = {}
    for ev in reads:
        is_jt = ev.fetch_rip_rva in jt_fetch_rips
        by_kind.setdefault((is_jt, ev.size), []).append(ev)

    spans: list[dict[str, Any]] = []
    for (is_jt, sz), evs in sorted(by_kind.items(), key=lambda item: (item[0][0], item[0][1])):
        cnt = Counter(e.offset for e in evs)
        uniq = sorted(cnt.keys())
        if not uniq:
            continue
        start = prev = uniq[0]
        group = [uniq[0]]
        gap_limit = 8 if sz == 1 else 16

        def emit_span(st: int, en: int, grp: list[int]) -> None:
            """Speichert einen zusammenhaengenden `.rdata`-Offsetbereich samt Rollenklassifikation."""
            hit_total = sum(cnt[g] for g in grp)
            end_excl = en + sz
            rips = Counter(hex(e.fetch_rip_rva) for e in evs if st <= e.offset <= en)
            depths = sorted({e.call_depth for e in evs if st <= e.offset <= en})
            if is_jt:
                role = "jump_table"
            elif sz == 1 and len(grp) >= 4:
                role = "bytecode_stream"
            elif sz == 4 and len(grp) >= 4 and hit_total <= len(grp) * 2:
                role = "bytecode_words"
            else:
                role = "const_or_table"
            spans.append({
                "role": role,
                "access_size_bytes": sz,
                "start_off": hex(st),
                "end_off": hex(end_excl),
                "span_bytes": end_excl - st,
                "unique_offsets": len(grp),
                "total_reads": hit_total,
                "call_depths": depths,
                "top_fetch_rips": [{"rva": k, "reads": v} for k, v in rips.most_common(3)],
            })

        for off in uniq[1:]:
            if off - prev <= gap_limit:
                group.append(off)
            else:
                emit_span(start, prev, group)
                start = off
                group = [off]
            prev = off
        emit_span(start, prev, group)

    return spans


def _dump_rdata_region(pe: LoadedPE64, start_off: int, end_off: int, max_bytes: int = 64) -> str:
    """Liest die extrahierten Rohbytes einer `.rdata`-Bytecode-Region als Hex-String."""
    for reg in pe.mem.regions:
        if reg.name == ".rdata":
            lo = max(0, start_off)
            hi = min(len(reg.data), end_off, lo + max_bytes)
            return bytes(reg.data[lo:hi]).hex()
    return ""


def _classify_vm_architecture(
    hub_summaries: list[dict[str, Any]],
    bc_spans: list[dict[str, Any]],
    stack_rw_total: int,
    total_dispatches: int,
    active_depths: list[int],
) -> tuple[str, bool, str]:
    """Bestimmt das Architektur-Label strikt aus dynamischen Laufzeitmerkmalen."""
    bc_total_reads = sum(s["total_reads"] for s in bc_spans)
    bc_sizes = Counter()
    for s in bc_spans:
        bc_sizes[s["access_size_bytes"]] += s["total_reads"]
    dominant_stride = bc_sizes.most_common(1)[0][0] if bc_sizes else 0
    stack_per_dispatch = (stack_rw_total / total_dispatches) if total_dispatches else 0.0

    # Mindestanforderung an echte VM-Dispatch-Schleife: >= 4 indirekte Dispatches + Bytecode-Stream
    if total_dispatches < 4 or bc_total_reads < 4:
        if hub_summaries and stack_rw_total >= 50:
            reason = (
                f"CFF/Switch-Affinitaet erkannt ({len(hub_summaries)} jmp-reg-Hub, "
                f"{total_dispatches} Dispatches, {stack_rw_total} Stack-R/W), "
                f"aber kein zusammenhaengender .rdata-Bytecode-Stream ({bc_total_reads} Reads)."
            )
        else:
            reason = (
                f"Keine VM-Dispatch-Struktur ({total_dispatches} indirekte Dispatches, "
                f"{bc_total_reads} Bytecode-Reads)."
            )
        return "NOT_A_VM", False, reason

    # Verschachtelung ueber distinkte aktive Call-Depth-Ebenen mit eigenem Dispatch-Hub
    hub_depths = sorted({d for h in hub_summaries for d in h["call_depths"] if h["dispatch_count"] >= 4})
    if len(hub_depths) >= 2:
        reason = (
            f"Zwei distinkte aktive Dispatch-Ebenen (call_depths={hub_depths}), "
            f"dominant_stride={dominant_stride}B, {total_dispatches} Dispatches, "
            f"{stack_per_dispatch:.2f} Stack-R/W pro Dispatch."
        )
        return "NESTED_2L_REG_STACK", True, reason

    if dominant_stride == 1 and stack_per_dispatch >= 7.0:
        reason = (
            f"Depth-1 VM mit 1-Byte-Bytecode-Stream ({bc_total_reads} Reads), "
            f"hohem Stack-Verkehr ({stack_per_dispatch:.2f} R/W je Dispatch) und "
            f"{len(hub_summaries)} Dispatch-Hub(s)."
        )
        return "STACK_VM_1B", True, reason

    if dominant_stride == 4:
        reason = (
            f"Depth-1 VM mit 4-Byte-Befehlswort-Stream ({bc_total_reads} Reads) "
            f"und kompaktem Stack/Regfile-Verkehr ({stack_per_dispatch:.2f} R/W je Dispatch)."
        )
        return "REG_VM_4B", True, reason

    reason = (
        f"Depth-1 Bytecode-VM ({dominant_stride}B Stride, {bc_total_reads} Reads, "
        f"{stack_per_dispatch:.2f} Stack-R/W je Dispatch)."
    )
    return f"VM_{dominant_stride}B", True, reason


def analyze_export_blackbox(
    dll_path: Path,
    export_name: str,
    args: list[int],
    ret_bits: int = 32,
    expected_group: str = "",
    max_steps: int = 50000,
) -> dict[str, Any]:
    """Analysiert einen PE64-Export rein dynamisch und extrahiert Architektur, Bytecode & Handler."""
    pe: LoadedPE64 = load_pe64_image(dll_path, target_base=LOAD_BASE)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    ucb._reset_uc_state(mu, pe, args, rmap)

    regions = [(r.base, r.base + r.size, r.name) for r in pe.mem.regions]

    def resolve_region(addr: int) -> tuple[str, int]:
        """Liefert `(section_name, offset)` fuer eine virtuelle Adresse."""
        for base, end, rname in regions:
            if base <= addr < end:
                return rname, addr - base
        return "other", addr

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    steps = 0
    block_count = 0
    unique_blocks: set[int] = set()
    call_depth = 0
    cur_va = 0
    stack_reads = 0
    stack_writes = 0
    rdata_reads: list[RdataReadEvent] = []
    # Alle indirekten `jmp reg` Dispatches & aktive Handler-Buchfuehrung
    dispatches: list[DispatchEvent] = []
    pending_ind_jmp: Optional[tuple[int, int, Optional[int], Optional[int]]] = None
    last_rdata_read: Optional[RdataReadEvent] = None
    active_dispatch_stack: list[DispatchEvent] = []
    recent_bc_reads: list[RdataReadEvent] = []
    jt_fetch_rips: set[int] = set()
    ind_hub_rvas: Counter[int] = Counter()

    def hook_block(_uc: Any, address: int, _size: int, _user: Any) -> None:
        """Zaehlt Basic-Block-Eintritte via `UC_HOOK_BLOCK`."""
        nonlocal block_count
        block_count += 1
        unique_blocks.add(address - LOAD_BASE)

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Ueberwacht `call`/`ret`-Tiefe, indirekte `jmp reg`-Hubs und Handler-Signaturen."""
        nonlocal steps, call_depth, cur_va, pending_ind_jmp, last_rdata_read
        steps += 1
        cur_va = address
        cur_rva = address - LOAD_BASE

        # Wenn der vorige Schritt ein `jmp reg` war, landen wir jetzt im Handler-Einstieg
        if pending_ind_jmp is not None:
            hub_rva, d_depth, jt_off, jt_rip = pending_ind_jmp
            pending_ind_jmp = None
            if jt_rip is not None:
                jt_fetch_rips.add(jt_rip)
            # Nicht-JT `.rdata`-Reads unmittelbar vor diesem Dispatch diesem Ereignis zuordnen
            bc_evs = [
                (e.offset, e.size, e.raw_bytes, e.fetch_rip_rva)
                for e in recent_bc_reads
                if e.fetch_rip_rva not in jt_fetch_rips and e.call_depth == d_depth
            ]
            recent_bc_reads.clear()
            ev = DispatchEvent(
                index=len(dispatches),
                hub_rva=hub_rva,
                call_depth=d_depth,
                target_rva=cur_rva,
                jt_rdata_off=jt_off,
                jt_fetch_rip_rva=jt_rip,
                bytecode_reads=bc_evs,
            )
            dispatches.append(ev)
            # Laufende Handler auf derselben Tiefe schliessen, neuen Handler oeffnen
            while active_dispatch_stack and active_dispatch_stack[-1].call_depth >= d_depth:
                active_dispatch_stack.pop()
            active_dispatch_stack.append(ev)

        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        insns = list(md.disasm(raw, address, count=1))
        if not insns:
            return
        ins = insns[0]
        mn = ins.mnemonic.lower()
        cls_tok = _abstract_insn_class(mn)

        if active_dispatch_stack:
            active_dispatch_stack[-1].handler_insns += 1
            active_dispatch_stack[-1].handler_classes[cls_tok] += 1

        if mn == "call":
            call_depth += 1
        elif mn == "ret":
            while active_dispatch_stack and active_dispatch_stack[-1].call_depth >= call_depth:
                active_dispatch_stack.pop()
            call_depth = max(0, call_depth - 1)
        elif mn == "jmp" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            ind_hub_rvas[cur_rva] += 1
            jt_off: Optional[int] = None
            jt_rip: Optional[int] = None
            if last_rdata_read is not None and last_rdata_read.size in (4, 8):
                if last_rdata_read.call_depth == call_depth and (steps - last_rdata_read.step_idx) <= 8:
                    jt_off = last_rdata_read.offset
                    jt_rip = last_rdata_read.fetch_rip_rva
            pending_ind_jmp = (cur_rva, call_depth, jt_off, jt_rip)

    def hook_mem(uc: Any, access: int, address: int, size: int, _value: int, _user: Any) -> None:
        """Erfasst Stack-Verkehr sowie `.rdata`-Bytecode- und Sprungtabellen-Zugriffe."""
        nonlocal stack_reads, stack_writes, last_rdata_read
        sec_name, off = resolve_region(address)
        if sec_name == "STACK":
            if access == unicorn.UC_MEM_READ:
                stack_reads += 1
            else:
                stack_writes += 1
            if active_dispatch_stack:
                active_dispatch_stack[-1].handler_stack_rw += 1
        elif sec_name == ".rdata" and access == unicorn.UC_MEM_READ:
            raw_b = bytes(uc.mem_read(address, size))
            ev = RdataReadEvent(
                offset=off,
                size=size,
                raw_bytes=raw_b,
                fetch_rip_rva=cur_va - LOAD_BASE,
                call_depth=call_depth,
                step_idx=steps,
            )
            rdata_reads.append(ev)
            last_rdata_read = ev
            recent_bc_reads.append(ev)
            if len(recent_bc_reads) > 32:
                del recent_bc_reads[:-32]

    h_blk = mu.hook_add(unicorn.UC_HOOK_BLOCK, hook_block)
    h_code = mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    h_mem = mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hook_mem)
    t0 = time.perf_counter()
    mu.emu_start(pe.exports[export_name], pe.ret_sentinel, count=max_steps)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    mu.hook_del(h_blk)
    mu.hook_del(h_code)
    mu.hook_del(h_mem)

    mask = (1 << ret_bits) - 1
    rax_val = mu.reg_read(rmap["rax"]) & mask
    callee_ok = (
        all(mu.reg_read(rmap[k]) == v for k, v in ucb.CALLEE_INIT.items())
        and mu.reg_read(rmap["rsp"]) == pe.initial_rsp + 8
    )

    # Nachbearbeitung: JT-Reads sauber von Bytecode-Spans trennen
    spans = _cluster_rdata_spans(rdata_reads, jt_fetch_rips)
    bc_spans = [s for s in spans if s["role"] in ("bytecode_stream", "bytecode_words")]
    jt_spans = [s for s in spans if s["role"] == "jump_table"]

    # Hex-Dump der groessten beobachteten Bytecode-Regionen (max. 64 B Vorschau)
    bytecode_dumps: list[dict[str, Any]] = []
    for sp in bc_spans:
        st_off = int(sp["start_off"], 16)
        en_off = int(sp["end_off"], 16)
        bytecode_dumps.append({
            "role": sp["role"],
            "access_size_bytes": sp["access_size_bytes"],
            "start_off": sp["start_off"],
            "end_off": sp["end_off"],
            "span_bytes": sp["span_bytes"],
            "preview_hex": _dump_rdata_region(pe, st_off, en_off, max_bytes=48),
        })

    # Dispatch-Hub-Zusammenfassung
    hub_data: dict[int, list[DispatchEvent]] = {}
    for dv in dispatches:
        hub_data.setdefault(dv.hub_rva, []).append(dv)
    hub_summaries: list[dict[str, Any]] = []
    for hub_rva, evs in sorted(hub_data.items(), key=lambda item: -len(item[1])):
        targets = Counter(e.target_rva for e in evs)
        depths = sorted({e.call_depth for e in evs})
        hub_summaries.append({
            "hub_rva": hex(hub_rva),
            "dispatch_count": len(evs),
            "unique_handlers": len(targets),
            "call_depths": depths,
            "top_targets": [{"handler_rva": hex(t), "hits": c} for t, c in targets.most_common(5)],
        })

    # Dominanten Dispatcher-Fetch-RIP pro Hub ermitteln (letzter Nicht-JT-.rdata-Read vor jmp reg)
    hub_dominant_fetch_rip: dict[int, int] = {}
    hub_fetch_counts: dict[int, Counter[int]] = {}
    for dv in dispatches:
        clean_bc = [b for b in dv.bytecode_reads if b[3] not in jt_fetch_rips]
        if clean_bc:
            hub_fetch_counts.setdefault(dv.hub_rva, Counter())[clean_bc[-1][3]] += 1
    for hrva, cnt in hub_fetch_counts.items():
        hub_dominant_fetch_rip[hrva] = cnt.most_common(1)[0][0]

    # Observed Opcode/Handler-Map + kompaktes Pseudo-Disassembly
    handler_stats: dict[tuple[int, int], dict[str, Any]] = {}
    pseudo_disasm: list[dict[str, Any]] = []
    for dv in dispatches:
        # Nachtraeglich etwaige JT-Reads herausfiltern (falls erst spaeter erkannt)
        clean_bc = [b for b in dv.bytecode_reads if b[3] not in jt_fetch_rips]
        dom_rip = hub_dominant_fetch_rip.get(dv.hub_rva)
        dom_matches = [b for b in clean_bc if dom_rip is not None and b[3] == dom_rip]
        if dom_matches:
            op_read = dom_matches[-1]
            # Nur contiguous Bytes ab dem Instruction-Start-Offset (oder dem Opcode-Read) sammeln
            min_in_grp = min(b[0] for b in clean_bc if abs(b[0] - op_read[0]) <= 8)
            first_pc = op_read[0] if op_read[1] >= 4 else min_in_grp
            first_bytes = op_read[2].hex()
            if op_read[1] == 1 and first_pc < op_read[0]:
                # Compiler hat ggf. Struct-Felder innerhalb derselben Instruktion umgeordnet
                same_inst = sorted((b for b in clean_bc if first_pc <= b[0] <= first_pc + 7), key=lambda x: x[0])
                first_pc = same_inst[0][0]
                first_bytes = same_inst[0][2].hex()
                raw_stream = bytearray()
                cur_end = same_inst[0][0]
                for off, sz, rb, _rip in same_inst:
                    if off == cur_end:
                        raw_stream.extend(rb)
                        cur_end += sz
            else:
                # Forward ab op_read (verhindert Vermischung mit vorherigem Handler-Immediate)
                tail = [b for b in clean_bc if b[0] >= op_read[0]]
                raw_stream = bytearray()
                cur_end = op_read[0]
                for off, sz, rb, _rip in tail:
                    if off == cur_end:
                        raw_stream.extend(rb)
                        cur_end += sz
        else:
            first_pc = clean_bc[-1][0] if clean_bc else None
            first_bytes = clean_bc[-1][2].hex() if clean_bc else ""
            raw_stream = bytearray(clean_bc[-1][2]) if clean_bc else bytearray()
        if len(pseudo_disasm) < 40:
            pseudo_disasm.append({
                "idx": dv.index,
                "hub_rva": hex(dv.hub_rva),
                "depth": dv.call_depth,
                "pc_rdata_off": hex(first_pc) if first_pc is not None else None,
                "opcode_hex": first_bytes or None,
                "raw_bytes": raw_stream.hex() if raw_stream else None,
                "handler_rva": hex(dv.target_rva),
            })

        key = (dv.hub_rva, dv.target_rva)
        entry = handler_stats.setdefault(key, {
            "hub_rva": hex(dv.hub_rva),
            "handler_rva": hex(dv.target_rva),
            "call_depths": set(),
            "hits": 0,
            "jt_offsets": set(),
            "opcode_bytes_seen": set(),
            "total_insns": 0,
            "total_stack_rw": 0,
            "class_hist": Counter(),
        })
        entry["call_depths"].add(dv.call_depth)
        entry["hits"] += 1
        if dv.jt_rdata_off is not None:
            entry["jt_offsets"].add(hex(dv.jt_rdata_off))
        if first_bytes:
            entry["opcode_bytes_seen"].add(first_bytes)
        entry["total_insns"] += dv.handler_insns
        entry["total_stack_rw"] += dv.handler_stack_rw
        entry["class_hist"].update(dv.handler_classes)

    handler_map: list[dict[str, Any]] = []
    for _key, st in sorted(handler_stats.items(), key=lambda item: (-item[1]["hits"], item[1]["handler_rva"])):
        hits = max(1, st["hits"])
        sig = "+".join(f"{k}:{v}" for k, v in st["class_hist"].most_common(4))
        handler_map.append({
            "hub_rva": st["hub_rva"],
            "handler_rva": st["handler_rva"],
            "call_depths": sorted(st["call_depths"]),
            "hits": st["hits"],
            "observed_jt_offsets": sorted(st["jt_offsets"])[:4],
            "observed_fetch_bytes": sorted(st["opcode_bytes_seen"])[:6],
            "avg_insns": round(st["total_insns"] / hits, 1),
            "avg_stack_rw": round(st["total_stack_rw"] / hits, 1),
            "signature": sig,
        })

    stack_rw_total = stack_reads + stack_writes
    total_dispatches = len(dispatches)
    active_depths = sorted({dv.call_depth for dv in dispatches})
    arch_label, is_vm, arch_reason = _classify_vm_architecture(
        hub_summaries, bc_spans, stack_rw_total, total_dispatches, active_depths
    )

    return {
        "group": expected_group,
        "dll": dll_path.name,
        "export": export_name,
        "entry_rva": hex(pe.exports[export_name] - LOAD_BASE),
        "rax_hex": f"0x{rax_val:0{ret_bits // 4}x}",
        "callee_saved_ok": callee_ok,
        "steps": steps,
        "block_entries": block_count,
        "unique_blocks": len(unique_blocks),
        "elapsed_ms": round(elapsed_ms, 2),
        "stack_reads": stack_reads,
        "stack_writes": stack_writes,
        "stack_rw_total": stack_rw_total,
        "stack_rw_per_dispatch": round(stack_rw_total / total_dispatches, 2) if total_dispatches else 0.0,
        "rdata_read_count": len(rdata_reads),
        "total_dispatches": total_dispatches,
        "active_dispatch_depths": active_depths,
        "max_dispatch_depth": max(active_depths) if active_depths else 0,
        "architecture_label": arch_label,
        "is_vm": is_vm,
        "classification_reason": arch_reason,
        "dispatch_hubs": hub_summaries,
        "bytecode_spans": bc_spans,
        "jump_table_spans": jt_spans,
        "bytecode_dumps": bytecode_dumps,
        "handler_map": handler_map,
        "handler_count": len(handler_map),
        "pseudo_disasm_sample": pseudo_disasm[:20],
    }


def _target_specs() -> list[dict[str, Any]]:
    """Definiert die zu untersuchenden eigenen PE64-Exporte (rein als Black-Box-Eingaben)."""
    return [
        {"group": "stack-vm", "dll": LAB_DIR / "toy_stack_vm.dll", "export": "vm_pure_mix", "args": [VM_INPUT], "bits": 32},
        {"group": "stack-vm", "dll": LAB_DIR / "toy_stack_vm.dll", "export": "vm_bitwise_func", "args": [BW_A, BW_B, 0], "bits": 32},
        {"group": "reg-vm", "dll": LAB_DIR / "toy_reg_vm.dll", "export": "reg_vm_pure_mix", "args": [VM_INPUT], "bits": 32},
        {"group": "reg-vm", "dll": LAB_DIR / "toy_reg_vm.dll", "export": "reg_vm_bitwise_func", "args": [BW_A, BW_B, 0], "bits": 32},
        {"group": "nested-vm", "dll": LAB_DIR / "toy_nested_vm_demo.dll", "export": "nested_vm_mix", "args": [VM_INPUT], "bits": 32},
        {"group": "negatives", "dll": ROOT_DIR / "vmp_c_demo_sdk.dll", "export": "fn04_mix_disk_params", "args": DISK_ARGS, "bits": 32},
        {"group": "negatives", "dll": LAB_DIR / "obf_bench.dll", "export": "clean_mix", "args": DISK_ARGS, "bits": 32},
        {"group": "negatives", "dll": LAB_DIR / "obf_bench.dll", "export": "cff_bitwise", "args": [BW_A, BW_B, 0], "bits": 32},
    ]


def run_dumper(target: str = "all") -> dict[str, Any]:
    """Fuehrt die black-box VM-Erkennung und Bytecode-Extraktion ueber die gewaehlten Ziele aus."""
    specs = _target_specs() if target == "all" else [s for s in _target_specs() if s["group"] == target]
    results = [
        analyze_export_blackbox(
            dll_path=s["dll"],
            export_name=s["export"],
            args=s["args"],
            ret_bits=s["bits"],
            expected_group=s["group"],
        )
        for s in specs
    ]
    return {
        "status": "ok",
        "unicorn_version": unicorn.__version__,
        "capstone_version": capstone.__version__,
        "load_base": hex(LOAD_BASE),
        "black_box_mode": True,
        "count": len(results),
        "results": results,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Uebersicht auf stdout aus."""
    print(f"Black-Box VM-Dumper | Unicorn {report['unicorn_version']} + Capstone {report['capstone_version']}")
    for r in report["results"]:
        hub_txt = ", ".join(
            f"{h['hub_rva']}({h['dispatch_count']}x/{h['unique_handlers']}h@d{h['call_depths']})"
            for h in r["dispatch_hubs"]
        ) or "none"
        bc_txt = ", ".join(
            f"{b['start_off']}..{b['end_off']}({b['access_size_bytes']}B,{b['total_reads']}r)"
            for b in r["bytecode_spans"]
        ) or "none"
        print(
            f"[{r['architecture_label']:19s}] {r['dll']}:{r['export']} | steps={r['steps']:4d} "
            f"blks={r['unique_blocks']:3d} rax={r['rax_hex']} callee_ok={r['callee_saved_ok']} | "
            f"disp={r['total_dispatches']:2d} depths={r['active_dispatch_depths']} "
            f"stackRW={r['stack_rw_total']:3d}({r['stack_rw_per_dispatch']:.1f}/d) | "
            f"hubs=[{hub_txt}] | bc=[{bc_txt}]"
        )
        if not r["is_vm"] and r["total_dispatches"] > 0:
            print(f"    note: {r['classification_reason']}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Black-Box Unicorn-2 VM-Detektor & Bytecode-Dumper")
    parser.add_argument("--target", choices=("all",) + TARGET_GROUPS, default="all", help="Zielgruppe")
    parser.add_argument("--json", action="store_true", help="JSON-Ausgabe statt Textbericht")
    parser.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    args = parser.parse_args(argv)

    if not UC_CS_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            cmd = [str(VENV_PYTHON), "-B", str(Path(__file__).resolve())]
            cmd.extend(sys.argv[1:] if argv is None else argv)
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

    report = run_dumper(target=args.target)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
