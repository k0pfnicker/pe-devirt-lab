# 76 — Einheitlicher Unicorn-2 PE64-Lifecycle-Harness (TLS, Forward/Delay, SEH, `.rsrc`)

Diese Einheit bündelt die vier bisherigen Windows-PE64-Loader-Mechanismen aus den Wellen 16–19 (`46_`, `49_`, `52_`, `55_`) in **einem** gemeinsamen **Unicorn-2.1.4**-Harness (`UnicornPeLifecycleEngine`, `.venv/` gemäß [requirements-re.txt](requirements-re.txt)) und kreuzvalidiert alle `4/4` Szenarien bit-exakt gegen die vier bestehenden Pure-Python-Referenzen.

> **Abgrenzung:** Ausschließlich eigene Demo-DLLs, Altmodule und `.venv/` **rein lesend**, Null-Page in jedem Szenario unmapped, kein VMProtect-Disassembly, keine offensiven/Anti-Debug-APIs und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [unicorn_pe_lifecycle_lab.py](unicorn_pe_lifecycle_lab.py) | Gemeinsamer Unicorn-2-Loader (`UnicornPeLifecycleEngine`, `UnicornMemoryView`, `CpuFault`) + 4 Szenario-Runner + automatische `.venv/bin/python -B`-Delegation |
| [test_unicorn_pe_lifecycle.py](test_unicorn_pe_lifecycle.py) | Stdlib-`unittest`-Suite (`2` Tests: `4/4`-Parität inkl. Negativfälle sowie Einzelprofil `--no-venv --json`) |
| `76_unicorn_pe_loader_tls_eh_rsrc_fwd.md` | Dieser Bericht |

```bash
# Alle 4 Szenarien inkl. Kreuzvergleich gegen die Pure-Python-Referenzen
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_pe_lifecycle_lab.py --scenario all --compare-stdlib

# JSON-Bericht
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_pe_lifecycle_lab.py --scenario all --compare-stdlib --json

# Einzelszenario direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/unicorn_pe_lifecycle_lab.py --scenario seh --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_pe_lifecycle.py -v
```

## 2. Einheitliche Architektur (`UnicornPeLifecycleEngine`)

```mermaid
flowchart LR
    PE["load_pe64_image (win_pe_emu_harness.py, DIR64, Null-Page unmapped)"] --> ENG["UnicornPeLifecycleEngine (R/W/X, +optional Secondary DLL)"]
    ENG --> TLS["UC_X86_REG_GS_BASE -> natives gs:[0x58] (toy_tls_demo.dll)"]
    ENG --> IAT["UC_HOOK_CODE auf IAT_TRAP -> MockEnv (Tls/MultiDll/Rsrc)"]
    ENG --> FAULT["UC_HOOK_MEM_*_UNMAPPED (AV) & UC_HOOK_INTR #0 (Div0) -> RtlVirtualUnwind"]
```

Alle vier bestehenden Mock- bzw. Parser-Bausteine werden **read-only** wiederverwendet: [win_pe_emu_harness.py](win_pe_emu_harness.py), [emu_tls_loader.py](emu_tls_loader.py), [emu_multi_dll_loader.py](emu_multi_dll_loader.py), [emu_unwind_walker.py](emu_unwind_walker.py) und [pe_rsrc_parser_and_emu.py](pe_rsrc_parser_and_emu.py).

- **`tls` (natives `gs:[0x58]`):** Im Gegensatz zur Opcode-Interzeption im Python-Emulator wird `UC_X86_REG_GS_BASE` direkt auf eine gemappte TEB-Seite gesetzt, sodass `mov reg, gs:[0x58]` nativ in Unicorn über `TEB + 0x58 -> tls_array[0]` auf die `.tls`-Kopie zugreift.
- **`fwd-delay` (Dual-DLL-Adressraum):** [toy_fwd_proxy.dll](toy_fwd_proxy.dll) (`0x200000000`, `27` Relocs) und [toy_fwd_provider.dll](toy_fwd_provider.dll) (`0x210000000`, `24` Relocs) teilen denselben Unicorn-Adressraum; beim ersten Delay-Load-Aufruf patcht MinGWs `__delayLoadHelper2` die echte `hmod`-Zelle und den Delay-IAT-Slot live im Unicorn-RAM.
- **`seh` (reale Hardware-/Speicher-Faults):** Null-Dereferenz löst `UC_HOOK_MEM_READ_UNMAPPED` (`0xc0000005`), `div 0` löst `UC_HOOK_INTR` (`intno=0`, `0xc0000094`) aus. Die Engine führt `RtlLookupFunctionEntry` + `RtlVirtualUnwind` auf `.pdata`/`.xdata` aus, legt `EXCEPTION_RECORD`/`CONTEXT`/`DISPATCHER_CONTEXT` auf dem Unicorn-Heap an, führt den relozierten Handler live in Unicorn aus, lädt den aktualisierten `CONTEXT` zurück und setzt am Landing-Pad fort.
- **`rsrc` (`.rsrc`-Baum live):** `FindResourceA`/`SizeofResource`/`LoadResource`/`LockResource` bedienen den laufenden x86-64-Code ausschließlich aus dem geparsten `IMAGE_RESOURCE_DIRECTORY`-Baum von [toy_rsrc_demo.dll](toy_rsrc_demo.dll).

## 3. Szenario-Ergebnisse & 4/4-Parität

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_pe_lifecycle_lab.py --scenario all --compare-stdlib --json` (`all_parity_ok=True`, `null_page_mapped=False` in allen 4 Szenarien):

| Szenario | DLL(s) & Relocs | Zentrale Messwerte (Unicorn 2 == Pure-Python) | Callee-Saved OK | Parität |
|---|---|---|---|---|
| `tls` | [toy_tls_demo.dll](toy_tls_demo.dll) (`26`) | `tls_cb_stage1('1') -> tls_cb_stage2('12') -> __dyn_tls_init('12') -> __dyn_tls_dtor('12') -> DllMain('12M')`; `count=3`, `log='12M'`, `len=3` | `True` | `True` |
| `fwd-delay` | [toy_fwd_proxy.dll](toy_fwd_proxy.dll) (`27`) + [toy_fwd_provider.dll](toy_fwd_provider.dll) (`24`) | `fwd_hash_u32=0xf5e71c96`, `fwd_mix_u64=0x0d98b759dd4cf6a0`; `hmod: 0x0 -> 0x210000000`, `iat: 0x200001476 -> 0x210001450`; Cold `0xafbd46cc` (`2` Events), Warm `0xbc729cd9` (`0` Events) | `True` | `True` |
| `seh` | [toy_eh_demo.dll](toy_eh_demo.dll) (`24`) | Normal `0x00000159`; AV `0xc0000005` @ `0x200001479` → `0x31dd0005` (`3` Frames, `resumed=0x2000014e4`); Div0 `0xc0000094` @ `0x200001483` → `0x31dd0094` (`3` Frames); Negativ `UNHANDLED_EXCEPTION` (`0x00000000`, `2` Frames) | `True` *(alle 3 gefangenen Fälle)* | `True` |
| `rsrc` | [toy_rsrc_demo.dll](toy_rsrc_demo.dll) (`24`) | `size(101)=34` (`0x00000022`), `hash(101)=0xad1243b4`, `size(999)=0`, `hash(999)=0` (`4` Leaves, `8` API-Aufrufe) | `True` | `True` |

## 4. Ehrlicher Laufzeitvergleich (Unicorn 2 vs. Pure-Python)

| Szenario | Unicorn 2 | Pure-Python-Referenz | Faktor (`std / uc`) | Dominierender Kostenfaktor |
|---|---:|---:|---:|---|
| `tls` | `31.52 ms` | `27.25 ms` | `0.9x` | `x86_64-w64-mingw32-nm`-Aufruf (~25 ms) + Unicorn-Setup |
| `fwd-delay` | `8.67 ms` | `8.75 ms` | `1.0x` | Dual-DLL-Mapping in beiden Engines |
| `seh` | `6.60 ms` | `4.95 ms` | `0.7x` | Wenige Instruktionen; Unicorn `Uc()`/`mem_map`-Overhead |
| `rsrc` | `7.09 ms` | `5.68 ms` | `0.8x` | `.rsrc`-Tree-Parsing + `Uc()`-Setup |
| **Gesamt** | **`53.88 ms`** | **`46.63 ms`** | **`0.9x`** | **Einmal-Setup dominiert bei Kurzläufen** |

**Einordnung:** Im Gegensatz zu Schleifen-, Fuzzing- oder Unpacking-Workloads (bei denen Unicorn durch JIT-Übersetzung deutlich schneller ist) führen diese vier Loader-Proben jeweils nur wenige Dutzend bis Hundert Instruktionen aus. Der pro Szenario anfallende `Uc()`-Instanziierungs- und Mapping-Overhead liegt daher in derselben Größenordnung wie die gesamte Pure-Python-Ausführung.

## 5. Verifikation

- [test_unicorn_pe_lifecycle.py](test_unicorn_pe_lifecycle.py) prüft alle `4/4` Szenarien inkl. `hmod`/`iat`-Patch, Cold/Warm-Events, AV/Div0/`UNHANDLED_EXCEPTION`, `.rsrc`-Negativfall `999 -> 0` sowie `--scenario seh --no-venv --json`.
- Übersicht: [README.md](README.md).
