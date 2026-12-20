# 44 — Control-Dependence-Graph (CDG) & Statisches Backward-Slicing

Dieses Dokument beschreibt [pe_control_dep_and_slice.py](pe_control_dep_and_slice.py) und die zugehörige Testsuite [test_cdg_slice.py](test_cdg_slice.py). Das Werkzeug baut direkt auf [pe_disasm_cfg.py](pe_disasm_cfg.py) und [pe_cfg_dominator_and_loops.py](pe_cfg_dominator_and_loops.py) auf (beide *read-only* importiert, reine Python-3-Stdlib) und analysiert ausschließlich **unsere eigenen, ungeschützten Windows-x64-DLLs** (`vmp_c_demo_sdk.dll`, `obf_bench.dll`, `toy_stack_vm.dll`, `toy_reg_vm.dll`).

## 1. Methodik: CDG via Post-Dominance-Frontiers (FOW 1987)

1. **Hoisted-JT-Recovery (inkl. `0x0`-Displacement):** Zusätzlich zu `pe_cfg_dominator_and_loops._attach_hoisted_jt_edges` erkennt `_attach_hoisted_jt_edges_ext` auch `movslq 0x0(%r13,%rcx,4),%rcx` (mit `cmp $0x23, %al`), wodurch `reg_vm_exec` vollständig mit **`57/57`** Blöcken (`+15` Kanten) erschlossen wird.
2. **Post-Dominance-Frontiers (`PDF[y]`):** Aus dem invertierten CFG (Wurzel `VIRTUAL_EXIT = -1`) werden `ipdom` und `PDF` berechnet. Die exakte Ferrante–Ottenstein–Warren-Kontrollabhängigkeit lautet:
   $$x \to_{\text{CDG}} y \iff x \in PDF[y] \iff \bigl(\exists s \in \operatorname{succ}(x): y \operatorname{pdom} s\bigr) \land \neg(y \operatorname{spdom} x)$$
   Diese Äquivalenz wird in [test_cdg_slice.py](test_cdg_slice.py) über alle Paare $(x, y)$ sämtlicher 10 Zielfunktionen erschöpfend bestätigt (**0 Mismatches**).
3. **Statisches Backward-Slice:** Auf Block-Ebene werden `defs`, upward-exposed `ue_uses` (Register ohne `rsp`/`rbp` sowie einfache Frame-Stack-Slots `slot:rsp:0x...`/`slot:rbp:0x...` für CFF-Spills) und Vorwärts-*Reaching Definitions* bestimmt. Eine Rückwärts-Worklist ab `--slice-block` schließt sowohl über `cdg_preds` (Kontrollabhängigkeit) als auch über `RD_in` (Datenabhängigkeit) ab.

## 2. Gemessene CDG- & Slice-Metriken (10 reale PE64-Funktionen)

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_control_dep_and_slice.py --dll <DLL> --func <FUNC>
```

| DLL | Funktion | Blöcke (err./ges.) | Hoisted JT | CDG-Kanten (`self`) | Max Fan-out (Block) | CDG-Tiefe | Roots | Static Slice (`ret`-Block) |
|---|---|---:|---:|---:|---:|---:|---|---|
| `obf_bench.dll` | `clean_bitwise` | `3/3` | `0` | `1` (`0`) | `1` (`B0`) | `1` | `B0, B2` | `B2`: `3/3` (`100.0%`) |
| `obf_bench.dll` | `cff_bitwise` | `31/31` | `7` | `31` (`1`) | **`14`** (`B18`) | `5` | `B0, B1, B30` | `B30`: `29/31` (`93.5%`, exkl. `B21, B26`) |
| `obf_bench.dll` | `clean_mix` | `1/1` | `0` | `0` (`0`) | `0` (`B0`) | `0` | `B0` | `B0`: `1/1` (`100.0%`) |
| `obf_bench.dll` | `cff_mix` | `35/35` | `9` | `35` (`1`) | **`25`** (`B9`) | `5` | `B0, B1, B34` | `B34`: `31/35` (`88.6%`, exkl. `B11, B19, B20, B30`) |
| `vmp_c_demo_sdk.dll` | `fn02_hash_hwid_param` | `7/7` | `0` | `7` (`1`) | `4` (`B1`) | `2` | `B0, B5` | `B5`: `7/7` (`100.0%`) |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` | `1/1` | `0` | `0` (`0`) | `0` (`B0`) | `0` | `B0` | `B0`: `1/1` (`100.0%`) |
| `vmp_c_demo_sdk.dll` | `fn07_fold_hwid_and_disk` | `17/17` | `0` | `24` (`4`) | `9` (`B1`) | `4` | `B0, B14` | `B14`: `5/17` (`29.4%`) / `B12`: **`13/17` (`76.5%`)** |
| `vmp_c_demo_sdk.dll` | `fn10_update_session_state` | `14/15` | `0` | `14` (`2`) | `6` (`B0`) | `2` | `B0, B10` | `B10`: `9/14` (`64.3%`) |
| `toy_stack_vm.dll` | `vm_exec` | `123/123` | `0` | `195` (`2`) | **`16`** (`B77`) | `13` | `B0, B10` | `B10`: `95/123` (`77.2%`) |
| `toy_reg_vm.dll` | `reg_vm_exec` | `57/57` | `15` | `99` (`1`) | **`15`** (`B20`) | `5` | `B0, B56` | `B56`: `35/57` (`61.4%`) |

### Zentrale Beobachtungen

- **CFF- & VM-Dispatcher-Signatur im CDG:** Während `clean_bitwise` (`max_fan_out=1`, `max_depth=1`) und `clean_mix` (`0`/`0`) nahezu flach sind, konzentrieren **alle vier Dispatcher-Funktionen** ihre Kontrollabhängigkeit in einem zentralen Hub: `cff_bitwise` (`B18`, Fan-out `14`), `cff_mix` (`B9`, Fan-out `25`), `vm_exec` (`B77`, Fan-out `16`, Tiefe `13`) und `reg_vm_exec` (`B20`, Fan-out `15`, Tiefe `5`).
- **`fn07` — Zielblock entscheidet über Slice-Größe:** Das Rückwärts-Slice ab dem Return-Block `B14` (liefert konstant `0` oder `-1` in `eax`) enthält nur `5/17` Blöcke (`29.4%`). Sobald man ab `B12` (schreibt `*out_crc` und `*out_folded`) slicet, wächst es auf `13/17` Blöcke (`76.5%`), inklusive beider geschachtelter Schleifenpaare (`B4..B7`, `B8..B11`).

## 3. Mermaid-CDG: `clean_bitwise` vs. `cff_bitwise` (`--mermaid`)

### 3.1 `clean_bitwise`

```mermaid
flowchart TD
    ENTRY(["VIRTUAL_ENTRY"])
    B0["B0 [SLICE, FO=1]"]
    B1["B1 [SLICE]"]
    B2["B2 [TARGET]"]
    ENTRY --> B0
    ENTRY --> B2
    B0 --> B1
```

### 3.2 `cff_bitwise`

```mermaid
flowchart TD
    ENTRY(["VIRTUAL_ENTRY"])
    B0["B0 [SLICE]"]
    B1["B1 [SLICE]"]
    B2["B2 [SLICE]"]
    B3["B3 [SLICE]"]
    B4["B4 [SLICE]"]
    B5["B5 [SLICE]"]
    B6["B6 [SLICE]"]
    B7["B7 [SLICE]"]
    B8["B8 [SLICE]"]
    B9["B9 [SLICE]"]
    B10["B10 [SLICE]"]
    B11["B11 [SLICE]"]
    B12["B12 [SLICE]"]
    B13["B13 [SLICE]"]
    B14["B14 [SLICE]"]
    B15["B15 [SLICE]"]
    B16["B16 [SLICE]"]
    B17["B17 [SLICE]"]
    B18["B18 [SLICE, FO=14]"]
    B19["B19 [SLICE]"]
    B20["B20 [SLICE]"]
    B21["B21"]
    B22["B22 [SLICE]"]
    B23["B23 [SLICE]"]
    B24["B24 [SLICE]"]
    B25["B25 [SLICE]"]
    B26["B26"]
    B27["B27 [SLICE]"]
    B28["B28 [SLICE]"]
    B29["B29 [SLICE]"]
    B30["B30 [TARGET]"]
    ENTRY --> B0
    ENTRY --> B1
    ENTRY --> B30
    B1 --> B2
    B1 --> B15
    B1 --> B16
    B1 --> B17
    B3 --> B4
    B3 --> B5
    B3 --> B6
    B3 --> B7
    B8 --> B9
    B8 --> B10
    B8 --> B11
    B8 --> B12
    B15 -.->|loop| B15
    B15 --> B16
    B15 --> B17
    B17 --> B18
    B17 --> B29
    B18 --> B3
    B18 --> B8
    B18 --> B13
    B18 --> B14
    B18 --> B19
    B18 --> B20
    B18 --> B21
    B18 --> B22
    B18 --> B23
    B18 --> B24
    B18 --> B25
    B18 --> B26
    B18 --> B27
    B18 --> B28
```

## 4. Vergleich: Statisches CDG-Slice vs. dynamisches Taint-Slice ([14_backward_taint_slicing.md](14_backward_taint_slicing.md))

| Kriterium | Statisches Slice (`pe_control_dep_and_slice.py`) | Dynamisches Taint-Slice (`win_pe_taint_slicer.py`) |
|---|---|---|
| Pfadabdeckung | **Alle** statisch erreichbaren Pfade (konservative Über-Approximation) | **Ein** konkreter Ausführungspfad (präzise für diesen Input) |
| Aliasing / Speicher | Register + einfache `rsp`/`rbp`-Frame-Slots; kein allgemeines Heap-/Pointer-Aliasing | Exakte konkrete Byte-Adressen (`live_mem`) |
| `call`-Rückgabewerte | `pe_cfg.analyze_insn_reg_effects` modelliert `CALL_OPS` konservativ ohne implizites `def rax` | Exakte konkrete `rax`-Rückgabewerte |
| Typisches Ergebnis | `cff_bitwise`: `29/31` Blöcke (beide unbeteiligten `call mba_xor32`-Blöcke `B21`/`B26` ausgeschlossen — u. a. `B26` mit `0xcafebabe`!) | Eliminiert auch dynamisch unbeteiligte Switch-Cases und Dispatcher-Overhead auf Instruktionsebene |

**Ehrliche Grenze:** Weil `CALL_OPS` in `pe_cfg.analyze_insn_reg_effects` kein implizites `def rax` setzt, bricht die statische Def-Use-Kette an Blöcken wie `cff_bitwise:B21`/`B26` ab, die nur `call mba_xor32` enthalten und deren Ergebnis im Fallthrough-Block konsumiert wird. Für pfadgenaue Reduktion bleibt das dynamische Taint-Slicing (`14_*`) bzw. symbolisches Pruning (`30_*`/`34_*`) das schärfere Werkzeug; der CDG liefert dagegen den **vollständigen strukturellen Überblick** ohne jeden Trace.

## 5. Verifikation

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cdg_slice.py -v
```

Geprüft werden der synthetische Diamond- (`0 -> 1, 0 -> 2`, `3` unabhängig!) und Self-Loop-Test (`1 -> 1`), die erschöpfende FOW-Äquivalenz über alle 10 realen Zielfunktionen, Fan-out-Vergleiche (`cff` / `vm` vs. `clean`), `fn07` (`B14` vs. `B12`), `--mermaid` und `--json`.
