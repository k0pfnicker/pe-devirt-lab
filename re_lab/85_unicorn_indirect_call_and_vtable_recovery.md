# 85 — Statische `.rdata`-VTable-Erkennung & Unicorn-2 Indirect-Call-Auflösung

Diese Einheit zeigt an einer eigenen, harmlosen C11-VTable-Demo-DLL ([toy_vtable_demo.c](toy_vtable_demo.c) / [toy_vtable_demo.dll](toy_vtable_demo.dll)), wie sich Funktionszeiger-Tabellen (`2 × 3` Slots, `0` direkte Aufrufe der Leaf-Funktionen) **ohne Quellcode-Zugriff oder hartcodierte RVAs** statisch aus `.rdata`-`DIR64`-Relokationen und `.pdata` isolieren und dynamisch über **Unicorn 2.1.4 + Capstone 5.0.9** ([pe_vtable_and_icall_tracer.py](pe_vtable_and_icall_tracer.py), `.venv/` gemäß [requirements-re.txt](requirements-re.txt)) vollständig schließen lassen.

> **Abgrenzung:** Rein eigene harmlose Demo-DLL, kein Anti-Debug, keine Evasion, kein VMProtect-Disassembly und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_vtable_demo.c](toy_vtable_demo.c) | C11-Quelle (`OpsA`/`OpsB` × `3` `noinline`-Leaf-Funktionen, `ALL_VTABLES`, String-Pointer-Array `STATUS_LABELS` als Negativprobe) |
| [toy_vtable_demo.dll](toy_vtable_demo.dll) | Mit `x86_64-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x180000000` gebaute PE64-DLL (`106.798 B`, `CheckSum=0x00028ba5`, `clean=True`, `reloc_dir64=35`, `anomalies=[]`) |
| [pe_vtable_and_icall_tracer.py](pe_vtable_and_icall_tracer.py) | Homogener `.rdata`-`DIR64`-VTable-Scanner + Capstone-5 Indirect-Call-Finder + Unicorn-2 Live-Edge-Resolver, automatische `.venv/bin/python -B`-Delegation |
| [test_vtable_icall.py](test_vtable_icall.py) | Stdlib-`unittest`-Suite (`2` Tests: `2 × 3` VTables + `6/6` Closure + Negativproben, PE-Integrität + AST-Freiheit von RVAs + `--no-venv`) |
| `85_unicorn_indirect_call_and_vtable_recovery.md` | Dieser Bericht |

```bash
# Kompaktbericht (delegiert automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_vtable_and_icall_tracer.py --dll re_lab/toy_vtable_demo.dll

# JSON-Bericht inkl. aller 12 aufgelösten (export, callsite, target)-Kanten
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_vtable_and_icall_tracer.py --dll re_lab/toy_vtable_demo.dll --json

# Direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/pe_vtable_and_icall_tracer.py --dll re_lab/toy_vtable_demo.dll --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_vtable_icall.py -v
```

## 2. Statisch + Dynamisch (Architektur)

```mermaid
flowchart LR
    DLL["toy_vtable_demo.dll (35 DIR64-Relocs)"] --> ST["scan_rdata_vtables (.rdata DIR64 + .pdata)"]
    ST --> OK["2 VTables akzeptiert (0x40b0, 0x40d0 = 6 Slots)"]
    ST --> RJ["3 Nicht-Code-Tabellen verworfen (u. a. 0x4080 String-Array)"]
    DLL --> CAP["Capstone 5 detail=True (indirekte call-Sites)"]
    CAP --> UC["Unicorn 2.1.4 @ 0x200000000 (UC_HOOK_CODE)"]
    UC --> CL["Call-Graph-Abschluss: 6/6 Targets (100%), 12 Kanten"]
```

- **Wichtige Feinheit aus der echten `.rdata`-Belegung:** MinGW platziert `ALL_VTABLES` (`0x40a0..0x40a8`, `.rdata`-Zeiger) direkt ohne Padding vor `VTABLE_B` (`0x40b0..0x40c0`, `.text`/`.pdata`-Zeiger). Der Scanner teilt zusammenhängende `DIR64`-Läufe daher generisch in **homogene Sub-Runs** (`code+pdata` vs. `non-code`), sodass benachbarte Metadaten-Zeiger niemals eine echte VTable maskieren.
- **Kein Hardcoding:** Sowohl die VTable-Adressen als auch die beiden indirekten `call`-Sites (`0x14f4: call qword ptr [rax + r10*8]` in `vtable_dispatch` und `0x1535: call qword ptr [rdi + rbx*8]` in `vtable_chain_fold`) werden über [capstone_cfg_builder.py](capstone_cfg_builder.py) (read-only) und `Capstone 5` ermittelt. Der Live-Lauf nutzt [win_pe_emu_harness.py](win_pe_emu_harness.py) (`null_page_mapped=False`, `callee_saved_ok=True`).

## 3. Statische VTable-Erkennung vs. Negativproben

| Tabelle (RVA) | Slots | Ziel-Sektion(en) | Status | Detail / Beispiel |
|---|---:|---|---|---|
| `0x40b0` | `3` | `.text` (`is_pdata_start=True`) | **AKZEPTIERT** (`VTable`) | `0x14a0`, `0x14b0`, `0x14c0` |
| `0x40d0` | `3` | `.text` (`is_pdata_start=True`) | **AKZEPTIERT** (`VTable`) | `0x1460`, `0x1470`, `0x1480` |
| `0x4080` | `3` | `.rdata` | **VERWORFEN** | String-Pointer-Array (`"OPS_ALPHA_READY"`) |
| `0x40a0` | `2` | `.rdata` | **VERWORFEN** | Zeiger-auf-VTables-Array (`ALL_VTABLES`) |
| `0x4120` | `4` | `.bss`, `.rdata`, `.tls` | **VERWORFEN** | MinGW-CRT-TLS-Strukturzeiger |

## 4. Dynamische Call-Graph-Kanten & `6/6`-Abschluss

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_vtable_and_icall_tracer.py --dll re_lab/toy_vtable_demo.dll --json` (`all_checks_ok=True`, `wall_ms=47.33 ms`, `dispatch_checks=12`, `fold_checks=4`, `all_parity_ok=True`):

| Export | Indirekte `call`-Site | Aufgelöste Ziele (`RVA`) | Hits je Ziel |
|---|---|---|---:|
| `vtable_dispatch` | `0x14f4` (`call qword ptr [rax + r10*8]`) | `0x1460`, `0x1470`, `0x1480`, `0x14a0`, `0x14b0`, `0x14c0` | `2` (`12` gesamt) |
| `vtable_chain_fold` | `0x1535` (`call qword ptr [rdi + rbx*8]`) | `0x1460`, `0x1470`, `0x1480`, `0x14a0`, `0x14b0`, `0x14c0` | `2` (`12` gesamt) |

- **Abschluss (`closure`):** `static_slot_targets=6`, `dynamic_targets_hit=6`, `closed_targets=6`, **`coverage_ratio=1.0`**, `missing_static_targets=[]`, `extra_dynamic_targets=[]`.
- **Negativproben:** `vtable_dispatch(99, 0, ...)=0`, `vtable_dispatch(0, 99, ...)=0`, `vtable_chain_fold(99, ...)=0`, `vtable_label_len(0..2, 99)=[15, 14, 15, 0]`, `rejected_non_code_count=3`.

## 5. Verifikation

- [test_vtable_icall.py](test_vtable_icall.py) prüft `vtable_count == 2` (`[3, 3]`), String-Array-Ablehnung, `6/6` Closure (`12` Kanten), PE-`CheckSum` (`clean=True`, `anomalies=[]` via [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py)), AST-Freiheit von hartcodierten RVAs sowie `--no-venv --json`.
- Übersicht: [README.md](README.md).
