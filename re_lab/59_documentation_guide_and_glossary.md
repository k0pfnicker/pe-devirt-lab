# 59 — Handbuch, Wegweiser (`01`–`56`), CLI-Leitfaden & Glossar

Dieses Handbuch bündelt das gesamte Windows-PE64-Reverse-Engineering-, Emulations-, Lifting-, Deobfuskations- und Verifikations-Labor (`re_lab/`). Alle Werkzeuge arbeiten **ausschließlich auf eigenen, ungeschützten Demo-DLLs** — ohne VMProtect-Disassembly, ohne Anti-Debug-Bypasses und mit reiner Python-3-Standardbibliothek im Kern (optionale formale Z3-Beweise nutzen bei Bedarf eine isolierte `.venv/` im Projekt-Root).

## 1. Systemarchitektur & Datenfluss

```mermaid
flowchart LR
    DLL["Eigene PE64-DLLs"] --> STAT["Statische Analyse"]
    DLL --> EMU["PE64-Emulation (R/W/X, DIR64)"]
    STAT --> CFG["CFG, Dominators, CDG, Call-Graph"]
    STAT --> META["Triage, .pdata, .rsrc, Audit, Sigs"]
    CFG --> SCORE["Multi-Feature-Scorer"]
    META --> SCORE
    EMU --> TRC["x64-Traces & API-Timelines"]
    EMU --> DUMP["Memory-Dump & PE-Rebuild"]
    TRC --> LIFT["Black-Box-Lifter & Loop-Reroller"]
    TRC --> SYM["SymExec & UNSAT-Pruning"]
    LIFT --> OPT["SSA-Opt, SiMBA, Magic-Div"]
    SYM --> OPT
    OPT --> IR["SSA-LLVM-IR (.ll)"]
    IR --> C11["C11-Decompiler & gcc -Wpedantic"]
    IR --> SMT["QF_BV-SMT-LIB2-Beweise"]
```

## 2. Thematischer Wegweiser durch alle Berichte (`01`–`56`)

### 2.1 Architektur, Eigene Targets & Loader-Mechaniken
- **Konzept & Targets:** [01](01_hackyboiz_and_re_architecture.md) (Architekturabgleich), [02](02_custom_stack_vm_and_mba.md) (`toy_stack_vm.dll`), [07](07_opaque_predicates_and_cff_bench.md) (`obf_bench.dll`), [26](26_api_hashing_and_stack_strings.md) (`api_hash_demo.dll`), [31](31_register_vm_vs_stack_vm.md) (`toy_reg_vm.dll`).
- **Packer, Rebuilder & Speicher-Forensik:** [22](22_custom_winpe_packer_and_oep_dump.md) (`toy_packed_demo.dll`), [25](25_pe_memory_dump_to_rebuilt_dll.md) (`win_pe_rebuilder.py`), [28](28_dynamic_memory_forensics_and_iat_scan.md) (4-KB-Seiten-Diff & IAT-Scan).
- **Windows-PE-Laufzeit-Features:** [43](43_dynamic_api_resolution_emulation.md) (`LoadLibraryA`/`GetProcAddress`), [46](46_pe_tls_callbacks_and_dllmain_order.md) (TLS-Callbacks vor `DllMain`), [49](49_pe_export_forwarding_and_delay_load.md) (Export-Forwarder & `DelayImport`), [52](52_pe_seh_and_unwind_handler_emu.md) (SEH `UNW_FLAG_EHANDLER` & `RtlVirtualUnwind`), [55](55_pe_rsrc_tree_parsing_and_api_emu.md) (`.rsrc`-Baum & Win32-APIs).

### 2.2 Statische Struktur-, CFG- & Forensik-Analyse
- **CFG & Programmabhängigkeiten:** [04](04_windows_dll_cfg_and_deobf.md) (`pe_disasm_cfg.py`), [11](11_cff_unflattening_and_opaque_detection.md) (`deobf_cfg_analyzer.py`), [32](32_dominators_ssa_frontiers_and_loops.md) (CHK-Dominatoren, DF, Loops), [44](44_control_dependence_graph_and_static_slice.md) (FOW-CDG & statisches Slice).
- **Interprozedural, ABI & BinDiff:** [20](20_binary_diff_and_similarity.md) (`pe_patch_and_diff.py`), [35](35_winpe_callgraph_and_data_xrefs.md) (Call-Graph & RIP-XRefs), [38](38_pe_struct_layout_and_abi_recovery.md) (MS-x64-ABI & Struct-Layouts), [47](47_x64_unwind_info_and_stack_frames.md) (`.pdata`/`.xdata` `UNWIND_INFO`).
- **Triage, Audit & Signaturen:** [41](41_static_sig_and_pattern_matching.md) (Wildcard-/Entropie-Regeln, 0 FP), [50](50_pe_reloc_export_integrity_and_clones.md) (Integritätsaudit & Clone-Clustering), [53](53_pe_coff_metadata_rsrc_and_exports_db.md) (16 DataDirs, Overlay, Imphash), [56](56_multi_feature_obf_and_vm_scorer.md) (Multi-Feature-Scorer).

### 2.3 Emulation, Tracing & VM-Profiling
- **Harness & x64-Emulator:** [05](05_windows_pe_emulation_blueprint.md) (`win_pe_emu_harness.py`), [08](08_x64_winpe_emulation_trace.md) (`mini_x64_emu.py`), [10](10_emulating_obf_bench_and_t_ratio.md) (`T'/T`-Traces), [13](13_emulating_impure_win32_apis.md) (*impure* Win32), [16](16_full_10_function_winpe_emulation.md) (10/10-DLL-Emulation).
- **Slicing & VM-Ausführung:** [14](14_backward_taint_slicing.md) (dynamisches Taint-Slice), [18](18_emulating_toy_vm_x64_dll.md) (1L Stack-VM x64), [23](23_vm_interpreter_profiling_and_slice.md) (VM-Profiler), [33](33_emulating_toy_reg_vm_x64_dll.md) (1L Reg-VM x64), [37](37_hybrid_vm_and_api_tracing.md) (Hybrid-VM+API), [40](40_nested_two_layer_vm_emulation.md) (2L Nested-VM).

### 2.4 Lifting, Deobfuskation, Optimierung & Äquivalenzbeweise
- **Trace/CFG → SSA-LLVM-IR → C11:** [03](03_symbolic_mba_and_llvm_lifter.md), [06](06_native_x64_to_llvm_ir.md), [09](09_trace_driven_x64_lifting.md), [12](12_deobf_mba_cff_traces_to_ir.md), [15](15_multi_trace_cfg_and_llvm_merge.md), [19](19_llvm_ir_to_c_decompiler.md) (IR→C11), [54](54_trace_loop_rerolling_and_phi_recovery.md) (Loop-Rerolling & `phi`).
- **Black-Box-Devirtualisierung & Pipeline:** [21](21_blackbox_x64_vm_devirtualization.md) (1L Stack-VM), [36](36_blackbox_reg_vm_devirtualization.md) (1L Reg-VM), [48](48_nested_two_layer_vm_devirtualization.md) (2L Nested-VM), [51](51_unified_devirt_cli_and_bench.md) (`devirt_pipeline.py`).
- **Symbolik, Algebra & Beweise:** [24](24_formal_equivalence_and_smt2.md) (`QF_BV`-SMT-LIB2), [27](27_llvm_style_ssa_passes_and_opt.md) (`ssa_mba_optimizer.py`), [30](30_symbolic_path_exploration_mini_angr.md) (`mini_symexec.py`), [34](34_symexec_auto_cfg_to_llvm_ir.md) (`symexec_to_llvm_ir.py`), [39](39_linear_mba_simba_synthesis.md) (SiMBA), [42](42_nested_and_affine_mba_deobf.md) (Nested-MBA & Affine-Inversion), [45](45_magic_multiplier_and_const_recovery.md) (Magic-Multiplier).
- **Gesamt-Reports:** [17](17_end_to_end_pipeline_and_bench.md) (Welle-6-Pipeline), [29](29_complete_re_lab_master_report.md) (Live-Dashboard).

## 3. Kopierbare CLI-Beispiele (geprüfte Flags)

```bash
# Gesamte Testsuite (alle re_lab/test_*.py + Root test_analyze.py / test_protect.py)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root

# End-to-End Devirtualisierungs- & Deobfuskations-Pipeline (im TemporaryDirectory)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target all --json

# Statische CFG-, Dominator-, CDG- & Call-Graph-Analyse
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_cfg_dominator_and_loops.py --dll vmp_c_demo_sdk.dll --func fn07_fold_hwid_and_disk --mermaid
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_control_dep_and_slice.py --dll re_lab/obf_bench.dll --func cff_bitwise --mermaid
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_callgraph_and_xrefs.py --dll vmp_c_demo_sdk.dll --mermaid
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_struct_and_proto_recovery.py --dll vmp_c_demo_sdk.dll --emit-header

# PE64-Forensik, Integritaet, .pdata, Signaturen & Obfuskations-Scorer
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_exception_pdata_analyzer.py --dll vmp_c_demo_sdk.dll
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_integrity_and_clone_cluster.py --audit --clusters --threshold 0.75
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_metadata_triage.py --summary --imphash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_yara_style_rules.py --scan-repo
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_obf_heuristic_scorer.py --summary

# Algebraische Deobfuskation, Magic-Div, Loop-Rerolling & Ressourcen-Emulation
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mba_linear_solver.py --bench
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/poly_mba_and_affine_solver.py --bench
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/magic_div_and_const_pass.py --bench
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/trace_loop_reroller.py --target all --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_rsrc_parser_and_emu.py --json
```

## 4. Kompakt-Benchmark (verifizierte Kennzahlen)

Quellen: [18](18_emulating_toy_vm_x64_dll.md), [21](21_blackbox_x64_vm_devirtualization.md), [33](33_emulating_toy_reg_vm_x64_dll.md), [36](36_blackbox_reg_vm_devirtualization.md), [48](48_nested_two_layer_vm_devirtualization.md), [51](51_unified_devirt_cli_and_bench.md), [54](54_trace_loop_rerolling_and_phi_recovery.md).

| Szenario / Target | `x64`-Schritte (flach) | IR-Insts (`vor → nach Opt`) | C11-Body-Z. | Reduktion | Bemerkung / Äquivalenz |
|---|---:|---:|---:|---:|---|
| 1L Stack-VM `pure_mix` (`18`, `21`, `51`) | `3.436` | `5 → 5` | `2` | `99,85 %` | `T'/T = 1.145,3×`, `@llvm.fshl.i32` |
| 1L Stack-VM `bitwise` Merge (`18`, `21`, `51`) | `8.344` | `15 → 15` | `7` | `99,82 %` | `3` Pfade (`&`/`|`/`^`), `phi i32` |
| 1L Reg-VM `pure_mix` (`33`, `36`, `51`) | `758` | `5 → 5` | `2` | `99,34 %` | **`4,53×` schneller** als Stack-VM, AST-identisch |
| 1L Reg-VM `bitwise` Merge (`33`, `36`, `51`) | `1.194` | `15 → 15` | `7` | `98,74 %` | AST-identisch zu Stack-VM |
| 2L Nested-VM `pure_mix` (`48`, `51`) | `610` | `5 → 5` | `2` | `99,18 %` | AST-identisch zu 1L Stack & 1L Reg |
| 2L Nested-VM `bitwise` Merge (`48`, `51`) | `2.052` | `15 → 15` | `7` | `99,27 %` | AST-identisch zu 1L Stack & 1L Reg |
| CFF+MBA `obf_cff_bitwise` Merge (`51`) | `2.670` | `15 → 15` | `7` | `99,44 %` | AST-identisch zu VM-`bitwise` |
| CFF+MBA `obf_cff_mix` (`51`) | `2.486` | `37 → 36` | `6` | `98,55 %` | Magic-Div **`0xFFFFFFFB`** automatisch erkannt |
| **Pipeline Gesamt (`devirt_pipeline.py`)** | **`21.550`** | **`112 → 111`** | **`40`** | **`99,48 %`** | `8/8` Targets, `7/7` Cross-VM AST-äquivalent |
| Loop-Rerolling `fn02_hash_hwid_param` (`54`) | `229` (`196` Loop) | `62` (`30` Body) | — | `-92,86 %` Loop | `14 × 14 → 14` x64, `11/11` Längen generalisiert |
| Loop-Rerolling `demo_hash_fnv1a` (`54`) | `99` (`91` Loop) | `37` (`19` Body) | — | `-92,31 %` Loop | `13 × 7 → 7` x64, `9/9` Längen generalisiert |

## 5. Glossar (Windows-PE64 & Reverse Engineering)

| Begriff | Erklärung |
|---|---|
| **`PE32+`** | 64-Bit-Windows-Portable-Executable-Format (`OptionalHeader.Magic = 0x20B`, `ImageBase` 64 Bit). |
| **`RVA` / `VA`** | *Relative Virtual Address* (Offset ab `ImageBase`) vs. *Virtual Address* (`ImageBase + RVA` im Speicher). |
| **`DIR64`** | 64-Bit-Basis-Relocation-Typ (`10`) in `.reloc`; passt absolute 64-Bit-Zeiger beim Laden an eine neue `ImageBase` an. |
| **`IAT` / `ILT`** | *Import Address Table* (zur Laufzeit gepatchte Funktionszeiger) und *Import Lookup Table* (`OriginalFirstThunk`, unveränderte Import-Referenz). |
| **`Delay-Import`** | PE-DataDirectory `#13` (`.didat` / Deskriptor); verzögert `LoadLibrary`/`GetProcAddress` bis zum ersten tatsächlichen API-Aufruf. |
| **`Export-Forwarder`** | Export-Eintrag, dessen RVA **innerhalb** `[ExportDir.RVA, +Size)` auf einen ASCII-String wie `"target.func"` zeigt. |
| **`.pdata` / `.xdata` / `UNWIND_INFO`** | Windows-x64-Ausnahmetabellen: `RUNTIME_FUNCTION`-Intervalle (`.pdata`) verweisen auf `UNWIND_INFO` & `UNWIND_CODE`s (`.xdata`) für Stack-Größe und Non-Volatile-Register. |
| **`UNW_FLAG_EHANDLER`** | Flag `0x01` in `UNWIND_INFO`: signalisiert einen angehängten SEH-`ExceptionHandler` + `HandlerData`-Bereich für Fault-Recovery. |
| **`TLS-Callback`** | Funktion in `IMAGE_TLS_DIRECTORY64.AddressOfCallBacks`, die der Windows-Loader **vor** `DllMain(DLL_PROCESS_ATTACH)` ausführt. |
| **`.rsrc`** | 3-stufiger Ressourcenbaum (`Type → Name/ID → Language → DataEntry`), u. a. für `RT_VERSION`, `RT_MANIFEST` und `RT_RCDATA`. |
| **`SSA` / `phi`** | *Static Single Assignment*: Jede Variable wird genau einmal definiert; an CFG-Zusammenführungen vereint `phi` eingehende Werte. |
| **`MBA` / `SiMBA`** | *Mixed Boolean-Arithmetic* mischt `+`/`-`/`*` mit `^`/`&`/`|`/`~`; SiMBA zerlegt lineare MBAs exakt über die boolesche Basis `{0, -1}^n`. |
| **`Magic Multiplier`** | Compiler-Optimierung (Granlund–Montgomery), die Division/Modulo durch eine Konstante `d` mittels Multiplikation + Shift ersetzt. |
| **`CFF`** | *Control-Flow Flattening*: Verwandelt strukturierte Zweige in eine flache `while`-`switch`-Dispatcher-Schleife über eine Zustandsvariable. |
| **`CDG`** | *Control-Dependence Graph*: Aus *Post-Dominance-Frontiers* (`PDF`) berechnet; Kante `x → y` bedeutet, dass Block `y` von Branch `x` abhängt. |
| **`T'/T`** | Expansionsfaktor zwischen obfuskierten/virtualisierten Schritten (`T'`) und den minimalen semantischen Operationen (`T`). |
| **`vbraddr`** | Virtuelle Verzweigungsadresse (Bytecode-PC bzw. Dispatch-Sprungziel), an der ein Multi-Trace-Merge Pfadbedingungen trennt. |
| **`QF_BV` / `SMT-LIB2`** | Quantorenfreie Bitvektor-Logik im standardisierten SMT-LIB2-Format; `unsat` auf dem negierten Äquivalenz-Miter beweist Gleichheit für alle Eingaben. |
| **`Imphash`** | Mandiant-Import-Fingerprint: `MD5` über kommagetrennte `<dll_ohne_ext>.<func_lower>`-Paare in Importtabellen-Reihenfolge (Ordinals: `ord<N>`). |
| **`Code-Cave`** | Ungenutzter Null-Byte-Bereich (z. B. Alignment-Padding zwischen `VirtualSize` und `SizeOfRawData` in `.text`) für Detour-/Patch-Trampoline. |

## 6. Read-Only Docstring-Audit (`re_lab/*.py`, Stand Welle 19)

Ohne fremde `.py`-Dateien zu verändern wurde per `ast.get_docstring()` der komplette Bestand aus **`104` Python-Dateien** (`52` Produktivmodule + `52` Testsuiten, ohne neue W20-Dateien) geprüft:

- **Fehlende Modul-Docstrings:** **`0 / 104`** (alle 104 Module besitzen einen Docstring!).
- **Knappe einzeilige Modul-Docstrings (`< 90` Zeichen):** **`30 / 104`**, ausschließlich `test_*.py`-Suiten (z. B. `test_callgraph.py`, `test_cdg_slice.py`, `test_loop_reroller.py`, `test_pe_triage.py`, `test_obf_scorer.py`). Alle `52` Produktivmodule haben ausführliche Modul-Docstrings.
- **Öffentliche Funktionen ohne Funktions-Docstring in Produktivmodulen (Top-Level, exkl. `main()`):** `47 / 52` Produktivmodule enthalten mindestens eine öffentliche Hilfsfunktion ohne eigenen Funktions-Docstring (u. a. `mba_trace_deobf.py`, `mini_lifter.py`, `mba_linear_solver.py`, `equiv_checker_smt2.py`, `ir_to_c_decompiler.py`, `pe_callgraph_and_xrefs.py`). Verbesserungsempfehlung für künftige Wartungsrunden: gezielt zentrale API-Einstiegspunkte (`run_*`, `parse_*`, `analyze_*`) dokumentieren.
