# `re_lab/` — Windows PE64 (`x86-64`) & PE32 (`x86-32`) Reverse-Engineering-, Emulations- & Lifting-Labor

Dieses Verzeichnis bildet den vollständigen, abgeschlossenen Analyse-, Emulations-, Trace-, Lifting-, Slicing-, Diffing-, Profiling-, Packing-, Rebuilding- und Deobfuskations-Workflow **rein auf eigenen, ungeschützten `PE32+`- (`x86-64`) und `PE32`-Targets (`x86-32` / `i386`)** (`vmp_c_demo*.dll` sowie die Demo-DLLs in `re_lab/`) ab — ohne VMProtect-Disassembly und ohne Anti-Debug-Bypasses (**Endstand nach Welle 34: `96/96` Testsuiten, `342/342` Tests OK, `102` Berichte `01`–`102`**). Alle **Kernwerkzeuge** laufen rein mit Python-3-Stdlib und System-Compiler/Binutils; optionale Beschleuniger (`z3-solver`, `unicorn`, `capstone`, `pefile`, `lief`) nutzen eine isolierte `.venv/` im Projekt-Root.

## Wo anfangen? (Quickstart)

1. **Definitives Abschluss-Gesamthandbuch (`01`–`102`, `96/96` Suiten, `342/342` Tests OK):** Lies **[102_final_complete_project_handbook.md](102_final_complete_project_handbook.md)** (Gesamtarchitektur für `PE32+` & `PE32`, vollständiger Index aller `101` Vorberichte, `29`-DLL-Inventar, Architekturvergleich `x86-32 vs. x86-64`, Entscheidungsmatrix & technische Befunde). Frühere Meilensteine: [89_milestone_w30_complete_guide.md](89_milestone_w30_complete_guide.md) (`01`–`86`), [74_milestone_w25_master_handbook.md](74_milestone_w25_master_handbook.md) (`01`–`71`) und [59_documentation_guide_and_glossary.md](59_documentation_guide_and_glossary.md) (`01`–`56` + Glossar).
2. **Gesamte Testsuite ausführen (`96/96` Suiten, `342/342` Tests):**
   ```bash
   PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root
   ```
3. **Optionales `.venv/` für Z3 / Unicorn / Capstone / `pefile` / LIEF (Track B, kein `sudo`):**
   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -r re_lab/requirements-re.txt
   ```
4. **Schnelle Triage / Devirtualisierung starten:** Siehe Cheat-Sheet unten.

```mermaid
flowchart LR
    PE["Eigene PE64- & PE32-DLLs"] --> T["Triage, Audit, .pdata / COFF, Scorer"]
    PE --> C["CFG, Dom, CDG, abs-VA & RIP-rel JTs"]
    PE --> E["Emulation (IAT, TLS, .pdata & FS:0 SEH, .rsrc)"]
    E --> TR["x64- & x86-32-Traces, API-Timelines"]
    TR --> D["Black-Box-Devirt, Loop-Reroll, SymExec"]
    D --> O["SSA-Opt, SiMBA, CEGIS, KnownBits/SCCP"]
    O --> OUT["SSA-LLVM-IR -> C11 (x64 & -m32) / Z3 QF_BV"]
```

### CLI-Cheat-Sheet (häufigste Werkzeuge)

| Ziel | Kommando |
|---|---|
| End-to-End Devirt (`8` Targets) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target all --json` |
| Obfuskations-/VM-Scorer | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_obf_heuristic_scorer.py --summary` |
| PE-Integrität & Clone-Cluster | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_integrity_and_clone_cluster.py --audit --clusters` |
| Metadaten, Overlay & Imphash | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_metadata_triage.py --summary --imphash` |
| Wildcard-/Entropie-Signaturen | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_yara_style_rules.py --scan-repo` |
| `.pdata`/`.xdata` Stack-Frames | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_exception_pdata_analyzer.py --dll vmp_c_demo_sdk.dll` |
| MS-x64-ABI / C11-Header-Recovery | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_struct_and_proto_recovery.py --dll vmp_c_demo_sdk.dll --emit-header` |
| Loop-Rerolling (`fn02`/`fnv1a`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/trace_loop_reroller.py --target all --json` |
| SiMBA / Nested-MBA / Magic-Div | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mba_linear_solver.py --bench` |
| Z3-Äquivalenzbeweise (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_formal_verifier.py --proofs --mba --magic-div` |
| Z3-Opaque-Beweise & Witnesses (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_opaque_and_symexec.py --opaque --witnesses --verify-live` |
| Z3-CEGIS-MBA-Synthese (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_cegis_deobf.py --bench` |
| Z3-Affine/PermPoly/Hash-Inv (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_perm_poly_and_affine_prover.py --bench --invert-hash` |
| Capstone-5 WL-CFG-BinDiff (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_wl_cfg_diff.py --bench` |
| Auto-VM-Detektor & Bytecode-Dumper (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/auto_vm_dumper_and_disasm.py --target all` |
| Unicorn-2 Win32-Sandbox `fn01..fn10` (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_win32_sandbox.py --profile all --compare-stdlib` |
| Cross-DLL API-Surface & Mock-Coverage | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_api_surface_graph.py --summary --mocks --mermaid` |
| 15-DLL Entropie-, Chi²- & Cave-Atlas | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_section_entropy_atlas.py --summary --caves` |
| 16-DLL Gesundheits- & Regressions-Matrix | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all16_regression_matrix.py --summary` |
| Ein-Befehl-Triage-Dossier (beliebige DLL) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_one_shot_triage.py --dynamic --markdown` |
| 2-Layer Zero-Source Nested-VM → IR → Z3 (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/nested_vm_sem_lifter.py --target all` |
| VTable- & Indirect-Call-Recovery (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_vtable_and_icall_tracer.py` |
| 4-Signal-Funktionsgrenzen-Konsens | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_func_boundary_consensus.py --summary --strip-check` |
| 19-DLL Gesundheits-, Imphash- & COFF-Check | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all19_health_check.py --summary` |
| PE32-vs-PE32+ Dual-Format-Analyzer | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_static_analyzer.py --summary` |
| 32-Bit Black-Box-VM-Devirt & Z3 `x86 == x64` (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all --json` |
| 32-Bit `FS:[0]`-SEH-Chain & `call $+5` PIC (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_seh_pic_emulator.py --json` |
| Unicorn-2 PE32 Win32-Sandbox `fn01..fn10` (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_win32_sandbox_all10.py --profile all --compare-x64` |

## Dokumentations-Index

| Nr. | Dokument | Welle | Fokus |
|---|---|---|---|
| `01` | [01_hackyboiz_and_re_architecture.md](01_hackyboiz_and_re_architecture.md) | Welle 1 | Abgleich `hackyboiz`-Pipeline vs. eigene Werkzeuge & Tool-Inventar |
| `02` | [02_custom_stack_vm_and_mba.md](02_custom_stack_vm_and_mba.md) | Welle 1 | Eigene C-Stack-VM (`toy_stack_vm.dll`) & MBA-Testfunktionen |
| `03` | [03_symbolic_mba_and_llvm_lifter.md](03_symbolic_mba_and_llvm_lifter.md) | Welle 2 | Symbolischer Trace-Lifter, MBA-Simplifier & SSA-LLVM-IR (`mini_lifter.py`) |
| `04` | [04_windows_dll_cfg_and_deobf.md](04_windows_dll_cfg_and_deobf.md) | Welle 2 | Statische PE64-CFG-, Loop- & Jump-Table-Analyse (`pe_disasm_cfg.py`) |
| `05` | [05_windows_pe_emulation_blueprint.md](05_windows_pe_emulation_blueprint.md) | Welle 2 | PE64-Speicher-Loader, `DIR64`-Relocations, `IAT_TRAP` & Mocks (`win_pe_emu_harness.py`) |
| `06` | [06_native_x64_to_llvm_ir.md](06_native_x64_to_llvm_ir.md) | Welle 3 | Natives Windows-x64 → SSA-LLVM-IR-Lifting (`x64_ir_lifter.py`, `fn04`/`fn02`) |
| `07` | [07_opaque_predicates_and_cff_bench.md](07_opaque_predicates_and_cff_bench.md) | Welle 3 | Obfuskations-Benchmark Clean vs. MBA vs. CFF & Opaque Predicates (`obf_bench.dll`) |
| `08` | [08_x64_winpe_emulation_trace.md](08_x64_winpe_emulation_trace.md) | Welle 3 | Reiner Python-x64-Emulator auf reloziertem PE64 + `r:`/`i:`-Traces (`mini_x64_emu.py`) |
| `09` | [09_trace_driven_x64_lifting.md](09_trace_driven_x64_lifting.md) | Welle 4 | Dynamischer x64-Trace → symbolischer AST → SSA-LLVM-IR (`x64_trace_to_ir.py`) |
| `10` | [10_emulating_obf_bench_and_t_ratio.md](10_emulating_obf_bench_and_t_ratio.md) | Welle 4 | Windows-x64-Emulation & `T'/T`-Traces von `obf_bench.dll` (`emu_obf_trace.py`) |
| `11` | [11_cff_unflattening_and_opaque_detection.md](11_cff_unflattening_and_opaque_detection.md) | Welle 4 | Automatisierte CFF-Dispatcher-, Opaque-Predicate-Erkennung & Unflattening (`deobf_cfg_analyzer.py`) |
| `12` | [12_deobf_mba_cff_traces_to_ir.md](12_deobf_mba_cff_traces_to_ir.md) | Welle 5 | End-to-End Deobfuskation von MBA-/CFF-x64-Traces nach minimalem SSA-LLVM-IR (`mba_trace_deobf.py`) |
| `13` | [13_emulating_impure_win32_apis.md](13_emulating_impure_win32_apis.md) | Welle 5 | Emulation der *impure* Win32-API-Funktionen `fn01` → `fn03` → `fn08` → `fn10` (`emu_win32_impure.py`) |
| `14` | [14_backward_taint_slicing.md](14_backward_taint_slicing.md) | Welle 5 | Dynamisches Backward-Taint-/Def-Use-Slicing auf x64-Traces (`win_pe_taint_slicer.py`) |
| `15` | [15_multi_trace_cfg_and_llvm_merge.md](15_multi_trace_cfg_and_llvm_merge.md) | Welle 6 | Multi-Trace-Merge der 3 `cff_bitwise`-Pfade in 1 SSA-LLVM-IR + Pseudo-C (`cff_multi_trace_merge.py`) |
| `16` | [16_full_10_function_winpe_emulation.md](16_full_10_function_winpe_emulation.md) | Welle 6 | Vollständige 10/10-Windows-DLL-Emulation (`fn01..fn10`) in 3 Hardware-Profilen (`emu_all_10_win32.py`) |
| `17` | [17_end_to_end_pipeline_and_bench.md](17_end_to_end_pipeline_and_bench.md) | Welle 6 | Gesamt-Vergleichsmatrix, Toolchain-Diagramm & Test-Benchmark (`run_all_re_tests.py`) |
| `18` | [18_emulating_toy_vm_x64_dll.md](18_emulating_toy_vm_x64_dll.md) | Welle 7 | Echte x86-64-Interpreter-Emulation von `toy_stack_vm.dll` (`emu_toy_vm_x64.py`, 3-Stufen-Expansion) |
| `19` | [19_llvm_ir_to_c_decompiler.md](19_llvm_ir_to_c_decompiler.md) | Welle 7 | Allgemeiner SSA-LLVM-IR (`.ll`) → C11-Decompiler (`ir_to_c_decompiler.py`, `out/*.c`) |
| `20` | [20_binary_diff_and_similarity.md](20_binary_diff_and_similarity.md) | Welle 7 | BinDiff-ähnlicher PE64-Funktionsvergleich (`pe_patch_and_diff.py`, N-Gram/Konstanten/CFG) |
| `21` | [21_blackbox_x64_vm_devirtualization.md](21_blackbox_x64_vm_devirtualization.md) | Welle 8 | Black-Box-x64-VM-Interpreter (`toy_stack_vm.dll`) → SSA-LLVM-IR → C11 (`toy_vm_x64_devirt.py`) |
| `22` | [22_custom_winpe_packer_and_oep_dump.md](22_custom_winpe_packer_and_oep_dump.md) | Welle 8 | Eigener harmloser PE64-Packer + Emulations-Memory-Dumper (`win_pe_packer_sim.py`) |
| `23` | [23_vm_interpreter_profiling_and_slice.md](23_vm_interpreter_profiling_and_slice.md) | Welle 8 | VM-Interpreter-Execution-Profiler & Backward-Slice auf `toy_stack_vm.dll` (`vm_handler_profiler.py`) |
| `24` | [24_formal_equivalence_and_smt2.md](24_formal_equivalence_and_smt2.md) | Welle 9 | Formale / algebraische Äquivalenzprüfung & `QF_BV`-SMT-LIB2-Exporter (`equiv_checker_smt2.py`, `out/proofs/*.smt2`) |
| `25` | [25_pe_memory_dump_to_rebuilt_dll.md](25_pe_memory_dump_to_rebuilt_dll.md) | Welle 9 | Echter PE64-Memory-Dump-Rebuilder mit Reverse-`DIR64` & CheckSum (`win_pe_rebuilder.py`) |
| `26` | [26_api_hashing_and_stack_strings.md](26_api_hashing_and_stack_strings.md) | Welle 9 | Harmloses Stack-String- & API-Hash-Recovery-Lab (`api_hash_demo.dll`, `pe_strings_and_api_hash_lab.py`) |
| `27` | [27_llvm_style_ssa_passes_and_opt.md](27_llvm_style_ssa_passes_and_opt.md) | Welle 10 | Mini-LLVM-`opt`-SSA-Pass-Pipeline (`ssa_mba_optimizer.py`) |
| `28` | [28_dynamic_memory_forensics_and_iat_scan.md](28_dynamic_memory_forensics_and_iat_scan.md) | Welle 10 | 4-KB-Seiten-Diff, String-Carving & IAT-Hook-Scanner (`win_pe_mem_forensics.py`) |
| `29` | [29_complete_re_lab_master_report.md](29_complete_re_lab_master_report.md) | Welle 10 | Live generierter Master-Report & Gesamt-Dashboard (`re_dashboard.py`) |
| `30` | [30_symbolic_path_exploration_mini_angr.md](30_symbolic_path_exploration_mini_angr.md) | Welle 11 | Worklist-basierte symbolische Pfadexploration (`mini_symexec.py`, UNSAT-Pruning) |
| `31` | [31_register_vm_vs_stack_vm.md](31_register_vm_vs_stack_vm.md) | Welle 11 | Eigene 8-Register-3-Operanden-VM (`toy_reg_vm.dll`) vs. Stack-VM |
| `32` | [32_dominators_ssa_frontiers_and_loops.md](32_dominators_ssa_frontiers_and_loops.md) | Welle 11 | CHK-Dominatoren, Post-Dominatoren, Dominance Frontiers & Natural Loops (`pe_cfg_dominator_and_loops.py`) |
| `33` | [33_emulating_toy_reg_vm_x64_dll.md](33_emulating_toy_reg_vm_x64_dll.md) | Welle 12 | Echte x86-64-Interpreter-Emulation von `toy_reg_vm.dll` (`emu_toy_reg_vm_x64.py`) |
| `34` | [34_symexec_auto_cfg_to_llvm_ir.md](34_symexec_auto_cfg_to_llvm_ir.md) | Welle 12 | Vollautomatische Brücke `mini_symexec` → SSA-LLVM-IR → C11 (`symexec_to_llvm_ir.py`) |
| `35` | [35_winpe_callgraph_and_data_xrefs.md](35_winpe_callgraph_and_data_xrefs.md) | Welle 12 | Interprozeduraler PE64-Call-Graph & RIP-relative Daten-XRefs (`pe_callgraph_and_xrefs.py`) |
| `36` | [36_blackbox_reg_vm_devirtualization.md](36_blackbox_reg_vm_devirtualization.md) | Welle 13 | Black-Box-Devirtualisierung der Register-VM → kanonisches SSA-LLVM-IR (`reg_vm_x64_devirt.py`) |
| `37` | [37_hybrid_vm_and_api_tracing.md](37_hybrid_vm_and_api_tracing.md) | Welle 13 | Hybride Custom-VM mit `OP_CALL_API` & verzahntem Win32-API-Tracing (`toy_vm_with_api_demo.dll`) |
| `38` | [38_pe_struct_layout_and_abi_recovery.md](38_pe_struct_layout_and_abi_recovery.md) | Welle 13 | MS-x64-ABI Parameter-, Rückgabetyp- & Struct-Offset-Recovery (`pe_struct_and_proto_recovery.py`) |
| `39` | [39_linear_mba_simba_synthesis.md](39_linear_mba_simba_synthesis.md) | Welle 14 | SiMBA-artiger Linear-MBA-Synthesizer über `{0, -1}^n` (`mba_linear_solver.py`) |
| `40` | [40_nested_two_layer_vm_emulation.md](40_nested_two_layer_vm_emulation.md) | Welle 14 | 2-Layer Nested Custom-VM (`toy_nested_vm_demo.dll`, 4-Stufen-Expansion) |
| `41` | [41_static_sig_and_pattern_matching.md](41_static_sig_and_pattern_matching.md) | Welle 14 | Defensiver Wildcard-/Entropie-Signaturscanner (`pe_yara_style_rules.py`, 0 FP) |
| `42` | [42_nested_and_affine_mba_deobf.md](42_nested_and_affine_mba_deobf.md) | Welle 15 | Bottom-Up Nested-MBA & Mod-$2^w$-Affine-Inversion (`poly_mba_and_affine_solver.py`) |
| `43` | [43_dynamic_api_resolution_emulation.md](43_dynamic_api_resolution_emulation.md) | Welle 15 | Dynamische API-Auflösung (`LoadLibraryA` + `GetProcAddress`, `toy_dynload_demo.dll`) |
| `44` | [44_control_dependence_graph_and_static_slice.md](44_control_dependence_graph_and_static_slice.md) | Welle 15 | Control-Dependence-Graph (FOW-CDG) & Statisches Backward-Slicing (`pe_control_dep_and_slice.py`) |
| `45` | [45_magic_multiplier_and_const_recovery.md](45_magic_multiplier_and_const_recovery.md) | Welle 16 | Granlund-Montgomery Magic-Multiplier & Constant-Unfolding (`magic_div_and_const_pass.py`) |
| `46` | [46_pe_tls_callbacks_and_dllmain_order.md](46_pe_tls_callbacks_and_dllmain_order.md) | Welle 16 | PE64-TLS-Callbacks vor `DllMain` (`toy_tls_demo.dll`, `emu_tls_loader.py`) |
| `47` | [47_x64_unwind_info_and_stack_frames.md](47_x64_unwind_info_and_stack_frames.md) | Welle 16 | Windows-x64 `.pdata`/`.xdata` `UNWIND_INFO` & Stack-Frame-Reconstructor (`pe_exception_pdata_analyzer.py`) |
| `48` | [48_nested_two_layer_vm_devirtualization.md](48_nested_two_layer_vm_devirtualization.md) | Welle 17 | Black-Box 2-Layer-Nested-VM-Devirtualizer (`nested_vm_x64_devirt.py`) |
| `49` | [49_pe_export_forwarding_and_delay_load.md](49_pe_export_forwarding_and_delay_load.md) | Welle 17 | Multi-DLL Export-Forwarding & echtes `DelayImport` (`toy_fwd_*.dll`, `emu_multi_dll_loader.py`) |
| `50` | [50_pe_reloc_export_integrity_and_clones.md](50_pe_reloc_export_integrity_and_clones.md) | Welle 17 | PE64-Integritäts-/Anomalie-Audit & Cross-DLL Clone-Clustering (`pe_integrity_and_clone_cluster.py`) |
| `51` | [51_unified_devirt_cli_and_bench.md](51_unified_devirt_cli_and_bench.md) | Welle 18 | Einheitliche End-to-End Devirtualisierungs-CLI (`devirt_pipeline.py`) |
| `52` | [52_pe_seh_and_unwind_handler_emu.md](52_pe_seh_and_unwind_handler_emu.md) | Welle 18 | PE64 SEH (`UNW_FLAG_EHANDLER`), `RtlVirtualUnwind`-Walker & Fault-Recovery (`toy_eh_demo.dll`) |
| `53` | [53_pe_coff_metadata_rsrc_and_exports_db.md](53_pe_coff_metadata_rsrc_and_exports_db.md) | Welle 18 | PE64 Forensik-Metadaten, 16 DataDirectories, Overlay & Imphash-Triage (`pe_metadata_triage.py`) |
| `54` | [54_trace_loop_rerolling_and_phi_recovery.md](54_trace_loop_rerolling_and_phi_recovery.md) | Welle 19 | Dynamisches x64-Trace-Loop-Rerolling & `phi`/Induktionsvariablen-Recovery (`trace_loop_reroller.py`) |
| `55` | [55_pe_rsrc_tree_parsing_and_api_emu.md](55_pe_rsrc_tree_parsing_and_api_emu.md) | Welle 19 | PE64-`.rsrc`-Ressourcenbaum (`RT_VERSION`, `RT_MANIFEST`, `RT_RCDATA`) & API-Emulation (`toy_rsrc_demo.dll`) |
| `56` | [56_multi_feature_obf_and_vm_scorer.md](56_multi_feature_obf_and_vm_scorer.md) | Welle 19 | Erklärbarer Multi-Feature Obfuskations- & VM-Triage-Scorer (`pe_obf_heuristic_scorer.py`, 14 W18-DLLs) |
| `57` | [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md) | Welle 20 | Echte formale Z3-Äquivalenzbeweise (`QF_BV`/`QF_LIA`, 7 `.smt2`, 42 MBAs, Magic-Div) & Projekt-`.venv` |
| `58` | [58_pe_code_cave_detour_and_patch_verify.md](58_pe_code_cave_detour_and_patch_verify.md) | Welle 20 | PE64 Code-Cave- & `.patch`-Section-Detour-Patcher (`pe_detour_and_patcher.py`) mit Live-Re-Emulation |
| `59` | [59_documentation_guide_and_glossary.md](59_documentation_guide_and_glossary.md) | Welle 20 | **Handbuch, Wegweiser (`01`–`56`), CLI-Beispiele, Benchmarks, Glossar & Docstring-Audit** |
| `60` | [60_unicorn_capstone_vs_stdlib_bench.md](60_unicorn_capstone_vs_stdlib_bench.md) | Welle 21 | Unicorn-2-JIT & Capstone-5 vs. Pure-Python-Stdlib-Emulator (`18/18` Parität, `144×` Speedup) |
| `61` | [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md) | Welle 21 | Kreuzvalidierung aller 4 Stdlib-PE64-Parser gegen `pefile` & `LIEF` (`15/15` DLLs & Imphash) |
| `62` | [62_z3_symexec_and_opaque_proofs.md](62_z3_symexec_and_opaque_proofs.md) | Welle 21 | Formale Z3-Opaque-Predicate-Beweise (`BV32`/`BV64`, 19 `obf_bench`-Stellen), SymExec-Witnesses & Live-Verify |
| `63` | [63_unicorn_coverage_diff_and_oracle.md](63_unicorn_coverage_diff_and_oracle.md) | Welle 22 | Unicorn-2 Differential-Fuzzer (`65.000` Execs, `0` Mismatches), `UC_HOOK_BLOCK`-Coverage & Mutations-Orakel |
| `64` | [64_lief_vs_stdlib_pe_rebuild_and_diff.md](64_lief_vs_stdlib_pe_rebuild_and_diff.md) | Welle 22 | `LIEF 1.0.0` `PE.Builder` vs. Stdlib-PE64-Rebuild (`CheckSum`/`PtrToSymTab`/Unicorn-2 Re-Emulation) |
| `65` | [65_z3_cegis_mba_synthesis_and_index.md](65_z3_cegis_mba_synthesis_and_index.md) | Welle 22 | Z3-getriebene CEGIS-Synthese minimaler `BV32`-MBAs (`12/12 unsat`, `obf_mba_xor32` `233→3`) & Index |
| `66` | [66_unicorn_taint_and_mem_rw_trace.md](66_unicorn_taint_and_mem_rw_trace.md) | Welle 23 | Unicorn-2 `UC_HOOK_MEM_READ`/`WRITE`-Profiler & Byte-Level-Taint-Tracker (`8.36×` Stack-vs-Reg) |
| `67` | [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md) | Welle 23 | `objdump`-freier Capstone-5-PE64-CFG-, Loop-, JT- & XRef-Builder (`10/10 EXACT`, `4.9×` Speedup) |
| `68` | [68_z3_affine_and_modular_inv_proofs.md](68_z3_affine_and_modular_inv_proofs.md) | Welle 23 | Z3-Beweise für affine Abbildungen, Permutationspolynome (Hensel-Induktion) & Hash-Finalizer-Inversion |
| `69` | [69_auto_vm_bytecode_extraction.md](69_auto_vm_bytecode_extraction.md) | Welle 24 | Strikt black-box VM-Architektur-Detektor, Bytecode-Dumper & Handler-Extraktor (`Unicorn 2 + Capstone 5`) |
| `70` | [70_unicorn_pe_mini_sandbox_all10.md](70_unicorn_pe_mini_sandbox_all10.md) | Welle 24 | Unicorn-2 PE64 Win32-API Mini-Sandbox (`fn01..fn10` × 3 Profile, `30/30` bit-exakt, `3.8×` Speedup) |
| `71` | [71_capstone_bindiff_and_master_index.md](71_capstone_bindiff_and_master_index.md) | Welle 24 | `objdump`-freier Weisfeiler-Lehman CFG-BinDiff (`Capstone 5`, WL vs. N-Gram & Invarianz) |
| `72` | [72_unicorn_oep_unpack_and_rebuild_pipeline.md](72_unicorn_oep_unpack_and_rebuild_pipeline.md) | Welle 25 | End-to-End Unicorn-2 Unpack-, OEP-Dump-, PE64-Rebuild- & Re-Emu-Pipeline (`toy_packed_demo.dll`) |
| `73` | [73_capstone_unicorn_cff_unflatten_verify.md](73_capstone_unicorn_cff_unflatten_verify.md) | Welle 25 | Binärebene-CFF-Dead-Branch-`0xCC`-Trap-Patcher & Unicorn-2-Äquivalenz (`20.000` Runs, `0` Traps) |
| `74` | [74_milestone_w25_master_handbook.md](74_milestone_w25_master_handbook.md) | Welle 25 | **Meilenstein-Master-Handbuch (`01`–`71`), Track-A/B-Architektur, Entscheidungsmatrix & Docstring-Scorecard** |
| `75` | [75_unicorn_auto_dumped_vm_to_ir.md](75_unicorn_auto_dumped_vm_to_ir.md) | Welle 26 | End-to-End Unicorn-2 VM-Devirtualisierungs- & Z3-Verifikations-Bridge (`6/6 unsat`, 3-Wege-Äquivalenz) |
| `76` | [76_unicorn_pe_loader_tls_eh_rsrc_fwd.md](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) | Welle 26 | Einheitlicher Unicorn-2 PE64-Lifecycle-Harness (`tls`, `fwd-delay`, `seh`, `rsrc`, `4/4` Parität) |
| `77` | [77_pe_import_graph_and_api_surface.md](77_pe_import_graph_and_api_surface.md) | Welle 26 | Cross-DLL Import-/Delay-/Forwarder-Graph (`15` DLLs, `48` APIs) & Mock-Coverage-Matrix (`26/48`) |
| `78` | [78_z3_auto_vm_handler_semantics.md](78_z3_auto_vm_handler_semantics.md) | Welle 27 | Black-Box VM-Handler-Semantik-Klassifizierer & Z3-`QF_BV`-Bytecode-Disassembler (`50/50`, `32× unsat`) |
| `79` | [79_unicorn_smc_and_multistage_decrypt.md](79_unicorn_smc_and_multistage_decrypt.md) | Welle 27 | 2-Stage Rolling-Key-Entschlüsselung & Wipe-Epoch-Dumper (`toy_multistage_demo.dll`, `Unicorn 2`) |
| `80` | [80_pe_cross_dll_entropy_and_sections_atlas.md](80_pe_cross_dll_entropy_and_sections_atlas.md) | Welle 27 | 15-DLL Sliding-Window-Entropie-, Chi²-, Byte-Klassen- & Code-Cave-Atlas (`18` Caves / `3.942 B`) |
| `81` | [81_learned_vm_disasm_to_llvm_ir.md](81_learned_vm_disasm_to_llvm_ir.md) | Welle 28 | Black-Box-Kette `69_ → 78_ → 81_`: gelerntes VM-Disassembly → SiMBA → SSA-IR → C11 + Z3-`unsat` (`4/4`) |
| `82` | [82_pe_rolling_string_decrypt_auto_recovery.md](82_pe_rolling_string_decrypt_auto_recovery.md) | Welle 28 | 4-Idiom String-Obfuskation & blindes Unicorn-2 String-Harvesting (`toy_str_enc_demo.dll`, `5/5`, `0` Disk-Hits) |
| `83` | [83_pe_all16_dll_master_matrix_and_sync.md](83_pe_all16_dll_master_matrix_and_sync.md) | Welle 28 | 16-DLL Gesundheits-, Feature- & Regressions-Matrix (`16/16 clean`, `16/16` Imphash-Match) |
| `84` | [84_nested_vm_handler_semantics_to_ir.md](84_nested_vm_handler_semantics_to_ir.md) | Welle 29 | 2-Layer Nested-VM Zero-Source Semantik-Lifter (`69_ → 78_ → 81_ → 84_`, `27× unsat`, `48/48` Live) |
| `85` | [85_unicorn_indirect_call_and_vtable_recovery.md](85_unicorn_indirect_call_and_vtable_recovery.md) | Welle 29 | Statische `.rdata`-VTable-Erkennung & Unicorn-2 Indirect-Call-Recovery (`toy_vtable_demo.dll`, `6/6`) |
| `86` | [86_unified_pe_triage_cli_and_w29_sync.md](86_unified_pe_triage_cli_and_w29_sync.md) | Welle 29 | Ein-Befehl-Analysten-Triage-CLI (`pe_one_shot_triage.py`, 4 Archetypen, optional `--dynamic`) |
| `87` | [87_three_paradigm_devirt_comparison.md](87_three_paradigm_devirt_comparison.md) | Welle 30 | Meilenstein-Benchmark aller 3 Devirtualisierungs-Paradigmen (`A`/`B`/`C`, **`18/18` Z3-`unsat`**, `144/144` Live) |
| `88` | [88_encrypted_bytecode_vm_devirt.md](88_encrypted_bytecode_vm_devirt.md) | Welle 30 | Encrypted-Bytecode-VM & Black-Box Wipe-Epoch-Extractor (`toy_enc_vm_demo.dll`, `stride=4 B`, `0` Disk-/RAM-Leaks) |
| `89` | [89_milestone_w30_complete_guide.md](89_milestone_w30_complete_guide.md) | Welle 30 | **W30-Gesamthandbuch (`01`–`86`), 3-Track-Architektur, `18`-DLL-Inventar & Docstring-Scorecard** |
| `90` | [90_encrypted_vm_to_ir_and_z3.md](90_encrypted_vm_to_ir_and_z3.md) | Welle 31 | Encrypted-Bytecode-VM (`88_`) → SSA-IR → C11 + Z3-`unsat` (`9/9` Handler inkl. `HALT_WIPE`, `64/64` Live) |
| `91` | [91_pe_coff_symbols_and_dwarf_crosscheck.md](91_pe_coff_symbols_and_dwarf_crosscheck.md) | Welle 31 | Reiner Stdlib PE/COFF-Symbol-/Stringtabellen-Parser (`7/7` `nm`-Parität) & `strip`-Überlebensmatrix |
| `92` | [92_pe_func_boundary_consensus.md](92_pe_func_boundary_consensus.md) | Welle 31 | 4-Signal-Funktionsgrenzen-Konsens (`S1..S4`, P/R/F1, `strip --strip-all` **`Δ=0`**) |
| `93` | [93_z3_enc_vm_algebraic_simplifier.md](93_z3_enc_vm_algebraic_simplifier.md) | Welle 32 | LLVM-style `KnownBits` + `Interval` + `SCCP` Optimizer mit Z3-`QF_BV`-Soundness (`11/11`) |
| `94` | [94_pe_crc32_and_lookup_table_recovery.md](94_pe_crc32_and_lookup_table_recovery.md) | Welle 32 | `.rdata`-Lookup-Tabellen-, Konstanten-Scanner & Unicorn-2-Verify (`toy_tables_demo.dll`) |
| `95` | [95_pe_all19_health_and_doc_sync.md](95_pe_all19_health_and_doc_sync.md) | Welle 32 | 19-DLL Gesundheits-, `pefile`-Imphash- & COFF-Paritäts-Check (`19/19 clean`, `err_warn=0`) |
| `96` | [96_pe32_x86_mapper_and_calling_conventions.md](96_pe32_x86_mapper_and_calling_conventions.md) | Welle 33 | PE32-Mapper & Unicorn-`UC_MODE_32` Calling-Convention-Harness (`cdecl`/`stdcall`/`fastcall`/`thiscall`/`EDX:EAX`) |
| `97` | [97_x86_32_obf_bench_and_capstone_cfg.md](97_x86_32_obf_bench_and_capstone_cfg.md) | Welle 33 | 32-Bit `obf_bench_x86.dll`, `CS_MODE_32`-CFG, abs-VA-Jump-Tables & x86-32-vs-x64-Vergleich (`33/33` Live) |
| `98` | [98_x86_32_pe32_anatomy_and_readme.md](98_x86_32_pe32_anatomy_and_readme.md) | Welle 33 | 32-Bit x86 (`PE32`) vs. `PE32+` Anatomie (`HIGHLOW` vs. `DIR64`, `pefile`/`LIEF`-Check) |
| `99` | [99_x86_32_blackbox_vm_devirtualization.md](99_x86_32_blackbox_vm_devirtualization.md) | Welle 34 | Black-Box 32-Bit Stack-/Reg-VM-Devirtualisierung (`gcc -m32`, **`4/4` Cross-Arch Z3 `unsat` `x86-32 == x86-64`**) |
| `100` | [100_x86_32_fs0_seh_chain_and_pic_emu.md](100_x86_32_fs0_seh_chain_and_pic_emu.md) | Welle 34 | 32-Bit `FS:[0x00]`-SEH-Chain (GDT `FS=0x18 → TEB32`) & `call $+5; pop`-PIC-Emulation (`toy_seh_pic_x86.dll`) |
| `101` | [101_x86_32_win32_all10_and_century_guide.md](101_x86_32_win32_all10_and_century_guide.md) | Welle 34 | 32-Bit Win32-API-Sandbox `fn01..fn10` (`30/30` Calls, `stdcall`/`cdecl`/`libgcc`/`ST(0)`) & Century-Guide |
| `102` | [102_final_complete_project_handbook.md](102_final_complete_project_handbook.md) | Abschluss | **Definitives Abschluss-Gesamthandbuch (`01`–`101`, `96/96` Suiten, `342/342` Tests, `29`-DLL-Inventar, `PE32` vs. `PE32+`)** |

## 32-Bit x86 (PE32) Schwerpunkt (Wellen 33–34)

Die Wellen 33–34 decken **32-Bit Windows x86 (`PE32`, `Magic=0x010B`, `Machine=0x014C`)** mit `i686-w64-mingw32-*` vollständig ab: `OptionalHeader` (`96 B`/`224 B` inkl. `BaseOfData`), `4 B`-`ImageBase`/`Stack`/`Heap`-Felder & IAT-Thunks (Ordinal-Bit `0x80000000`), fehlendes `.pdata` zugunsten dynamischer **`FS:[0x00]`-Stack-SEH-Ketten** (via 32-Bit-GDT in `UC_MODE_32`), **`220..314 × HIGHLOW (3)`**-Basisrelokationen, `call $+5; pop`-PIC, führende `_`-Präfixe auf `cdecl`-COFF-Symbolen, `stdcall ret 4*N` / `fastcall` / `thiscall` / `EDX:EAX` / `libgcc`-`__udivdi3`/`__umoddi3` / x87-`ST(0)`-ABI sowie formale Cross-Arch-Z3-Äquivalenz (`x86-32 == x86-64`). Alle 6 Berichte: [96_pe32_x86_mapper_and_calling_conventions.md](96_pe32_x86_mapper_and_calling_conventions.md), [97_x86_32_obf_bench_and_capstone_cfg.md](97_x86_32_obf_bench_and_capstone_cfg.md), [98_x86_32_pe32_anatomy_and_readme.md](98_x86_32_pe32_anatomy_and_readme.md), [99_x86_32_blackbox_vm_devirtualization.md](99_x86_32_blackbox_vm_devirtualization.md), [100_x86_32_fs0_seh_chain_and_pic_emu.md](100_x86_32_fs0_seh_chain_and_pic_emu.md), [101_x86_32_win32_all10_and_century_guide.md](101_x86_32_win32_all10_and_century_guide.md) — zusammengefasst im Abschluss-Handbuch [102_final_complete_project_handbook.md](102_final_complete_project_handbook.md).

## Werkzeuge & Testsuiten

| Werkzeug / Artefakt | Zweck | Ausführen / Testen |
|---|---|---|
| [toy_stack_vm.c](toy_stack_vm.c) / [toy_stack_vm.h](toy_stack_vm.h) / [toy_vm_trace.c](toy_vm_trace.c) | Eigene Stack-VM (PE64-DLL + Trace-Generator) | Siehe [Makefile](Makefile) |
| [toy_reg_vm.h](toy_reg_vm.h) / [toy_reg_vm.c](toy_reg_vm.c) / [toy_reg_vm.dll](toy_reg_vm.dll) / [test_reg_vm.py](test_reg_vm.py) | Eigene 8-Register-3-Operanden-VM (PE64-DLL) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_reg_vm.py -v` |
| [toy_vm_with_api_demo.c](toy_vm_with_api_demo.c) / [toy_vm_with_api_demo.dll](toy_vm_with_api_demo.dll) / [emu_hybrid_vm_api.py](emu_hybrid_vm_api.py) / [test_hybrid_vm_api.py](test_hybrid_vm_api.py) | Hybride Stack-VM mit `OP_CALL_API` & verzahntem Win32-API-Tracing | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_hybrid_vm_api.py -v` |
| [toy_nested_vm_demo.c](toy_nested_vm_demo.c) / [toy_nested_vm_demo.dll](toy_nested_vm_demo.dll) / [emu_nested_vm.py](emu_nested_vm.py) / [test_nested_vm.py](test_nested_vm.py) | 2-Layer Nested VM (`Outer RegVM -> Inner StackVM`, 4-Stufen-Expansion) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_nested_vm.py -v` |
| [toy_dynload_demo.c](toy_dynload_demo.c) / [toy_dynload_demo.dll](toy_dynload_demo.dll) / [emu_dynload_demo.py](emu_dynload_demo.py) / [test_dynload_demo.py](test_dynload_demo.py) | Dynamische API-Auflösung (`LoadLibraryA`/`GetProcAddress`, `DYN_TRAP`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_dynload_demo.py -v` |
| [toy_tls_demo.c](toy_tls_demo.c) / [toy_tls_demo.dll](toy_tls_demo.dll) / [emu_tls_loader.py](emu_tls_loader.py) / [test_tls_loader.py](test_tls_loader.py) | PE64-TLS-Callbacks (`.CRT$XLB`/`.CRT$XLC`) & Loader-Startreihenfolge | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_tls_loader.py -v` |
| [toy_fwd_provider.c](toy_fwd_provider.c) / [toy_fwd_provider.dll](toy_fwd_provider.dll) / [toy_fwd_proxy.c](toy_fwd_proxy.c) / [toy_fwd_proxy.def](toy_fwd_proxy.def) / [toy_fwd_proxy.dll](toy_fwd_proxy.dll) / [emu_multi_dll_loader.py](emu_multi_dll_loader.py) / [test_multi_dll_loader.py](test_multi_dll_loader.py) | Multi-DLL Export-Forwarding & `DelayImport` (`Entry 13`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_multi_dll_loader.py -v` |
| [toy_eh_demo.c](toy_eh_demo.c) / [toy_eh_demo.dll](toy_eh_demo.dll) / [emu_unwind_walker.py](emu_unwind_walker.py) / [test_unwind_walker.py](test_unwind_walker.py) | PE64 SEH (`UNW_FLAG_EHANDLER`), `RtlVirtualUnwind` & Fault-Recovery | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unwind_walker.py -v` |
| [toy_rsrc_demo.rc](toy_rsrc_demo.rc) / [toy_rsrc_demo.c](toy_rsrc_demo.c) / [toy_rsrc_demo.dll](toy_rsrc_demo.dll) / [pe_rsrc_parser_and_emu.py](pe_rsrc_parser_and_emu.py) / [test_rsrc_parser_emu.py](test_rsrc_parser_emu.py) | PE64 `.rsrc`-Baum (`RT_VERSION`/`RT_MANIFEST`/`RT_RCDATA`) & API-Emulation | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_rsrc_parser_emu.py -v` |
| [toy_multistage_demo.c](toy_multistage_demo.c) / [toy_multistage_demo.dll](toy_multistage_demo.dll) / [unicorn_multistage_tracer.py](unicorn_multistage_tracer.py) / [test_multistage_tracer.py](test_multistage_tracer.py) | 2-Stage Rolling-Key-Entschlüsselung & Wipe-Epoch-Dumper (Unicorn 2, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_multistage_tracer.py -v` |
| [toy_str_enc_demo.c](toy_str_enc_demo.c) / [toy_str_enc_demo.dll](toy_str_enc_demo.dll) / [auto_string_decryptor_emu.py](auto_string_decryptor_emu.py) / [test_auto_string_decryptor.py](test_auto_string_decryptor.py) | 4-Idiom String-Obfuskation & blindes Unicorn-2 Harvesting (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_auto_string_decryptor.py -v` |
| [toy_vtable_demo.c](toy_vtable_demo.c) / [toy_vtable_demo.dll](toy_vtable_demo.dll) / [pe_vtable_and_icall_tracer.py](pe_vtable_and_icall_tracer.py) / [test_vtable_icall.py](test_vtable_icall.py) | `.rdata`-VTable-Erkennung & Unicorn-2 Indirect-Call-Recovery (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_vtable_icall.py -v` |
| [toy_enc_vm_demo.c](toy_enc_vm_demo.c) / [toy_enc_vm_demo.dll](toy_enc_vm_demo.dll) / [unicorn_enc_vm_extractor.py](unicorn_enc_vm_extractor.py) / [test_enc_vm_extractor.py](test_enc_vm_extractor.py) | Encrypted-Bytecode-VM & Black-Box Wipe-Epoch-Extractor (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_enc_vm_extractor.py -v` |
| [obf_bench.c](obf_bench.c) / [obf_bench.h](obf_bench.h) / [obf_bench.dll](obf_bench.dll) / [test_obf_bench.py](test_obf_bench.py) | Eigene Benchmark-DLL (`clean_*`, `mba_*`, `cff_*`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_obf_bench.py -v` |
| [toy_packed_demo.c](toy_packed_demo.c) / [toy_packed_demo.dll](toy_packed_demo.dll) / [win_pe_packer_sim.py](win_pe_packer_sim.py) / [test_toy_packer.py](test_toy_packer.py) | Harmloser PE64-Packer + In-Memory-Dumper (`.payld`, FNV-1a, SHA-256) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_toy_packer.py -v` |
| [win_pe_rebuilder.py](win_pe_rebuilder.py) / [test_pe_rebuilder.py](test_pe_rebuilder.py) | PE64-Memory-Dump → disk-aligned rebuilt DLL (Reverse-`DIR64`, CheckSum) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_rebuilder.py -v` |
| [unicorn_unpack_pipeline.py](unicorn_unpack_pipeline.py) / [test_unicorn_unpack_pipeline.py](test_unicorn_unpack_pipeline.py) | End-to-End Unicorn-2 Unpack-, Rebuild-, Capstone-CFG- & Re-Emu-Pipeline (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_unpack_pipeline.py -v` |
| [pe_detour_and_patcher.py](pe_detour_and_patcher.py) / [test_pe_detour.py](test_pe_detour.py) | PE64 Code-Cave-/`.patch`-Section-Detour-Patcher (`CheckSum`, Live-Re-Emu @ `0x200000000`/`0x300000000`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_detour.py -v` |
| [lief_pe_manipulator_lab.py](lief_pe_manipulator_lab.py) / [test_lief_pe_lab.py](test_lief_pe_lab.py) | `LIEF` `PE.Builder` vs. Stdlib-PE64-Rebuild & Unicorn-2 Re-Emulation (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_lief_pe_lab.py -v` |
| [api_hash_demo.h](api_hash_demo.h) / [api_hash_demo.c](api_hash_demo.c) / [api_hash_demo.dll](api_hash_demo.dll) / [pe_strings_and_api_hash_lab.py](pe_strings_and_api_hash_lab.py) / [test_api_hash_lab.py](test_api_hash_lab.py) | Harmlose Stack-Strings (plain/XOR) & API-Hash-Recovery (`FNV-1a`/`ROR13`/`DJB2`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_api_hash_lab.py -v` |
| [mini_lifter.py](mini_lifter.py) / [test_lifter.py](test_lifter.py) | VM-Trace → symbolisch → MBA → CFG → SSA-`.ll` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_lifter.py -v` |
| [pe_disasm_cfg.py](pe_disasm_cfg.py) | PE64-Disassembly, Basic Blocks, CC, Loops & Jump-Tables | `re_lab/pe_disasm_cfg.py --dll vmp_c_demo_sdk.dll --func fn07_fold_hwid_and_disk` |
| [capstone_cfg_builder.py](capstone_cfg_builder.py) / [test_capstone_cfg.py](test_capstone_cfg.py) | `objdump`-freier Capstone-5-PE64-CFG-, Loop-, JT- & XRef-Builder (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_capstone_cfg.py -v` |
| [pe_cfg_dominator_and_loops.py](pe_cfg_dominator_and_loops.py) / [test_cfg_loops.py](test_cfg_loops.py) | CHK-Dominatoren, Post-Dominatoren, Dominance Frontiers & Natural Loops | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cfg_loops.py -v` |
| [pe_control_dep_and_slice.py](pe_control_dep_and_slice.py) / [test_cdg_slice.py](test_cdg_slice.py) | Control-Dependence-Graph (PDF/FOW) & Statisches Backward-Slicing | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cdg_slice.py -v` |
| [pe_callgraph_and_xrefs.py](pe_callgraph_and_xrefs.py) / [test_callgraph.py](test_callgraph.py) | Interprozeduraler Call-Graph, IAT-Hubs & RIP-relative Daten-XRefs | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_callgraph.py -v` |
| [pe_struct_and_proto_recovery.py](pe_struct_and_proto_recovery.py) / [test_struct_recovery.py](test_struct_recovery.py) | MS-x64-ABI Parameter-, Rückgabetyp- & Struct-Offset-Recovery (`--emit-header`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_struct_recovery.py -v` |
| [pe_yara_style_rules.py](pe_yara_style_rules.py) / [test_sig_scanner.py](test_sig_scanner.py) | Defensiver Wildcard-/Entropie-Signaturscanner (`--scan-repo`, 0 FP) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_sig_scanner.py -v` |
| [pe_exception_pdata_analyzer.py](pe_exception_pdata_analyzer.py) / [test_pdata_unwind.py](test_pdata_unwind.py) | `.pdata`/`.xdata` `UNWIND_INFO`, Stack-Frames & symbolfreies Boundary-Recovery | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pdata_unwind.py -v` |
| [pe_func_boundary_consensus.py](pe_func_boundary_consensus.py) / [test_pe_func_boundary_consensus.py](test_pe_func_boundary_consensus.py) | 4-Signal-Funktionsgrenzen-Konsens (`S1..S4`, P/R/F1, `strip --strip-all`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_func_boundary_consensus.py -v` |
| [pe_coff_symtab_analyzer.py](pe_coff_symtab_analyzer.py) / [test_pe_coff_symtab.py](test_pe_coff_symtab.py) | Reiner Stdlib PE/COFF-Symboltabellen-Parser & `strip`-Matrix (`7/7 nm`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_coff_symtab.py -v` |
| [pe_all19_health_check.py](pe_all19_health_check.py) / [test_pe_all19_health.py](test_pe_all19_health.py) | 19-DLL Gesundheits-, `Imphash`- & COFF-Paritäts-Check (optional `pefile`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_all19_health.py -v` |
| [toy_tables_demo.c](toy_tables_demo.c) / [toy_tables_demo.dll](toy_tables_demo.dll) / [pe_rdata_table_scanner.py](pe_rdata_table_scanner.py) / [test_rdata_tables.py](test_rdata_tables.py) | `.rdata`-Lookup-Tabellen- (`CRC32`/`CRC32C`/`Base64`), Konstanten-Scanner & Unicorn-2-Verify (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_rdata_tables.py -v` |
| [toy_stack_vm_x86.dll](toy_stack_vm_x86.dll) / [vmp_c_demo_x86.dll](vmp_c_demo_x86.dll) / [pe32_static_analyzer.py](pe32_static_analyzer.py) / [test_pe32_static_analyzer.py](test_pe32_static_analyzer.py) | 32-Bit PE32-DLLs & Dual-Format PE32-vs-PE32+-Analyzer (optional `pefile`/`LIEF`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_static_analyzer.py -v` |
| [toy_cconv_x86.c](toy_cconv_x86.c) / [toy_cconv_x86.dll](toy_cconv_x86.dll) / [pe32_emu_harness.py](pe32_emu_harness.py) / [test_pe32_harness.py](test_pe32_harness.py) | PE32-Mapper (`HIGHLOW`, `4 B` IAT) & Unicorn-`UC_MODE_32` Calling-Convention-Harness (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_harness.py -v` |
| [obf_bench_x86.dll](obf_bench_x86.dll) / [pe32_cfg_and_arch_diff.py](pe32_cfg_and_arch_diff.py) / [test_pe32_cfg_diff.py](test_pe32_cfg_diff.py) | `objdump`-freier `CS_MODE_32`-CFG-, abs-VA-JT- & x86-32-vs-x64-Analyzer (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_cfg_diff.py -v` |
| [toy_reg_vm_x86.dll](toy_reg_vm_x86.dll) / [pe32_vm_blackbox_devirt.py](pe32_vm_blackbox_devirt.py) / [test_pe32_vm_devirt.py](test_pe32_vm_devirt.py) | Black-Box 32-Bit Stack-/Reg-VM-Devirtualisierer (`gcc -m32`, `4/4` Z3 `x86-32 == x86-64`, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_vm_devirt.py -v` |
| [toy_seh_pic_x86.c](toy_seh_pic_x86.c) / [toy_seh_pic_x86.dll](toy_seh_pic_x86.dll) / [pe32_seh_pic_emulator.py](pe32_seh_pic_emulator.py) / [test_pe32_seh_pic.py](test_pe32_seh_pic.py) | 32-Bit `FS:[0x00]`-SEH-Chain (GDT `TEB32`) & `call $+5; pop`-PIC-Emulator (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_seh_pic.py -v` |
| [pe32_win32_sandbox_all10.py](pe32_win32_sandbox_all10.py) / [test_pe32_win32_sandbox.py](test_pe32_win32_sandbox.py) | Unicorn-2 PE32 Win32-API-Sandbox (`fn01..fn10` × 3 Profile, `stdcall`/`cdecl`/`libgcc`/`ST(0)`, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_win32_sandbox.py -v` |
| [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py) / [test_pe_integrity.py](test_pe_integrity.py) | PE64-Integritäts-/Anomalie-Audit & Cross-DLL Clone-Clustering (11 W16-DLLs) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_integrity.py -v` |
| [pe_metadata_triage.py](pe_metadata_triage.py) / [test_pe_triage.py](test_pe_triage.py) | PE64-Metadaten, 16 DataDirectories, Overlay & Imphash-Triage (13 W17-DLLs) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_triage.py -v` |
| [pe_parsers_crosscheck.py](pe_parsers_crosscheck.py) / [test_pe_crosscheck.py](test_pe_crosscheck.py) | Kreuzvalidierung Stdlib-PE64-Parser vs. `pefile` & `LIEF` (15 DLLs, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_crosscheck.py -v` |
| [pe_api_surface_graph.py](pe_api_surface_graph.py) / [test_pe_api_surface.py](test_pe_api_surface.py) | Cross-DLL Import-/Delay-/Forwarder-Graph (`15` DLLs) & Mock-Coverage-Matrix | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_api_surface.py -v` |
| [pe_section_entropy_atlas.py](pe_section_entropy_atlas.py) / [test_pe_entropy_atlas.py](test_pe_entropy_atlas.py) | 15-DLL Sliding-Window-Entropie-, Chi²-, Byte-Klassen- & Code-Cave-Atlas (Stdlib) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_entropy_atlas.py -v` |
| [pe_all16_regression_matrix.py](pe_all16_regression_matrix.py) / [test_pe_all16_matrix.py](test_pe_all16_matrix.py) | 16-DLL Gesundheits-, Feature- & Regressions-Matrix (optional `pefile`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_all16_matrix.py -v` |
| [pe_one_shot_triage.py](pe_one_shot_triage.py) / [test_pe_one_shot_triage.py](test_pe_one_shot_triage.py) | Ein-Befehl-Analysten-Triage-CLI (`--dll`, `--dynamic`, `--markdown`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_one_shot_triage.py -v` |
| [pe_obf_heuristic_scorer.py](pe_obf_heuristic_scorer.py) / [test_obf_scorer.py](test_obf_scorer.py) | Multi-Feature Obfuskations- & VM-Triage-Scorer (14 W18-DLLs) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_obf_scorer.py -v` |
| [deobf_cfg_analyzer.py](deobf_cfg_analyzer.py) / [test_deobf_cfg.py](test_deobf_cfg.py) | Hoisted-JT-Recovery, CFF-/OPQ-Erkennung & Unflattening | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_deobf_cfg.py -v` |
| [pe_cff_dead_branch_patcher.py](pe_cff_dead_branch_patcher.py) / [test_cff_dead_patcher.py](test_cff_dead_patcher.py) | Binärebene-CFF-Dead-Branch-`0xCC`-Trap-Patcher & Unicorn-2-Verify (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cff_dead_patcher.py -v` |
| [pe_patch_and_diff.py](pe_patch_and_diff.py) / [test_pe_diff.py](test_pe_diff.py) | BinDiff-ähnlicher Funktionsvergleich (`--matrix`, `--json`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_diff.py -v` |
| [capstone_wl_cfg_diff.py](capstone_wl_cfg_diff.py) / [test_capstone_wl_diff.py](test_capstone_wl_diff.py) | `objdump`-freier Weisfeiler-Lehman CFG-BinDiff (`Capstone 5`, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_capstone_wl_diff.py -v` |
| [win_pe_emu_harness.py](win_pe_emu_harness.py) / [test_pe_harness.py](test_pe_harness.py) | PE32+-Loader (`R/W/X`, `DIR64`, `IAT_TRAP`, Mocks, optional Unicorn) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_harness.py -v` |
| [x64_ir_lifter.py](x64_ir_lifter.py) / [test_x64_lifter.py](test_x64_lifter.py) | Natives x64-Disassembly (`fn04`/`fn02`) → SSA-LLVM-IR | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_lifter.py -v` |
| [mini_x64_emu.py](mini_x64_emu.py) / [test_x64_emu.py](test_x64_emu.py) | Reiner Python-x64-Emulator über `win_pe_emu_harness.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_emu.py -v` |
| [unicorn_capstone_backend.py](unicorn_capstone_backend.py) / [test_unicorn_capstone.py](test_unicorn_capstone.py) | Unicorn-2-JIT & Capstone-5 Backend vs. Stdlib (`18/18` Parität, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_capstone.py -v` |
| [unicorn_diff_fuzzer.py](unicorn_diff_fuzzer.py) / [test_unicorn_diff_fuzzer.py](test_unicorn_diff_fuzzer.py) | Unicorn-2 Diff-Fuzzer (`65.000` Execs), `UC_HOOK_BLOCK`-Coverage & Mutations-Orakel (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_diff_fuzzer.py -v` |
| [unicorn_mem_taint_tracker.py](unicorn_mem_taint_tracker.py) / [test_unicorn_mem_taint.py](test_unicorn_mem_taint.py) | Unicorn-2 `UC_HOOK_MEM_READ`/`WRITE`-Profiler & Byte-Level-Taint-Tracker (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_mem_taint.py -v` |
| [auto_vm_dumper_and_disasm.py](auto_vm_dumper_and_disasm.py) / [test_auto_vm_dumper.py](test_auto_vm_dumper.py) | Strikt black-box VM-Detektor, Bytecode-Dumper & Handler-Extraktor (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_auto_vm_dumper.py -v` |
| [auto_vm_handler_semantics.py](auto_vm_handler_semantics.py) / [test_auto_vm_handler_semantics.py](test_auto_vm_handler_semantics.py) | Black-Box VM-Handler-Semantik & Z3-`QF_BV`-Bytecode-Disassembler (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_auto_vm_handler_semantics.py -v` |
| [learned_vm_ir_lifter.py](learned_vm_ir_lifter.py) / [test_learned_vm_ir_lifter.py](test_learned_vm_ir_lifter.py) | Black-Box gelerntes VM-Disassembly → SiMBA → SSA-IR → C11 + Z3-`unsat` (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_learned_vm_ir_lifter.py -v` |
| [nested_vm_sem_lifter.py](nested_vm_sem_lifter.py) / [test_nested_vm_sem_lifter.py](test_nested_vm_sem_lifter.py) | 2-Layer Nested-VM Zero-Source Semantik-Lifter → IR → C11 + Z3-`unsat` (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_nested_vm_sem_lifter.py -v` |
| [devirt_paradigm_bench.py](devirt_paradigm_bench.py) / [test_devirt_paradigm_bench.py](test_devirt_paradigm_bench.py) | Meilenstein-Benchmark aller 3 Devirt-Paradigmen (`18/18` Z3-`unsat`, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_devirt_paradigm_bench.py -v` |
| [enc_vm_devirt_lifter.py](enc_vm_devirt_lifter.py) / [test_enc_vm_devirt_lifter.py](test_enc_vm_devirt_lifter.py) | Black-Box Full-Devirtualizer für Encrypted-Bytecode-VM (`88_ → 90_`, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_enc_vm_devirt_lifter.py -v` |
| [unicorn_win32_sandbox.py](unicorn_win32_sandbox.py) / [test_unicorn_win32_sandbox.py](test_unicorn_win32_sandbox.py) | Unicorn-2 PE64 Win32-API Mini-Sandbox (`fn01..fn10` × 3 Profile, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_win32_sandbox.py -v` |
| [unicorn_pe_lifecycle_lab.py](unicorn_pe_lifecycle_lab.py) / [test_unicorn_pe_lifecycle.py](test_unicorn_pe_lifecycle.py) | Einheitlicher Unicorn-2 PE64-Lifecycle-Harness (`tls`, `fwd-delay`, `seh`, `rsrc`, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_pe_lifecycle.py -v` |
| [unicorn_vm_devirt_bridge.py](unicorn_vm_devirt_bridge.py) / [test_unicorn_vm_devirt_bridge.py](test_unicorn_vm_devirt_bridge.py) | End-to-End Unicorn-2 VM-Devirt- & Z3-`unsat`-Verifikations-Bridge (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_vm_devirt_bridge.py -v` |
| [x64_trace_to_ir.py](x64_trace_to_ir.py) / [test_x64_trace_lifter.py](test_x64_trace_lifter.py) | Dynamischer x64-Trace → symbolischer AST → SSA-`.ll` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_x64_trace_lifter.py -v` |
| [emu_obf_trace.py](emu_obf_trace.py) / [test_emu_obf.py](test_emu_obf.py) | Emulation & `T'/T`-Traces von `obf_bench.dll` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_obf.py -v` |
| [mba_trace_deobf.py](mba_trace_deobf.py) / [test_mba_trace_deobf.py](test_mba_trace_deobf.py) | MBA-/CFF-x64-Traces → minimales SSA-LLVM-IR | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mba_trace_deobf.py -v` |
| [cff_multi_trace_merge.py](cff_multi_trace_merge.py) / [test_cff_merge.py](test_cff_merge.py) | 3-Pfad-CFF-Merge → SSA-`.ll` + Pseudo-C (`--emit-c`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cff_merge.py -v` |
| [emu_win32_impure.py](emu_win32_impure.py) / [test_emu_win32.py](test_emu_win32.py) | *Impure* Win32-Emulation (`fn01 → fn03 → fn08 → fn10`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_win32.py -v` |
| [emu_all_10_win32.py](emu_all_10_win32.py) / [test_emu_all_10.py](test_emu_all_10.py) | Vollständige 10/10-DLL-Emulation (3 Hardware-Profile, SSE2) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_all_10.py -v` |
| [emu_toy_vm_x64.py](emu_toy_vm_x64.py) / [test_emu_toy_vm_x64.py](test_emu_toy_vm_x64.py) | Echte x86-64-Interpreter-Emulation von `toy_stack_vm.dll` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_toy_vm_x64.py -v` |
| [emu_toy_reg_vm_x64.py](emu_toy_reg_vm_x64.py) / [test_emu_reg_vm_x64.py](test_emu_reg_vm_x64.py) | Echte x86-64-Interpreter-Emulation von `toy_reg_vm.dll` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_reg_vm_x64.py -v` |
| [toy_vm_x64_devirt.py](toy_vm_x64_devirt.py) / [test_toy_vm_x64_devirt.py](test_toy_vm_x64_devirt.py) | Black-Box-x64-VM-Devirtualisierung → `.ll` → C11 | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_toy_vm_x64_devirt.py -v` |
| [reg_vm_x64_devirt.py](reg_vm_x64_devirt.py) / [test_reg_vm_x64_devirt.py](test_reg_vm_x64_devirt.py) | Black-Box-Register-VM-Devirtualisierung (`==` Stack-VM-Normalform) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_reg_vm_x64_devirt.py -v` |
| [nested_vm_x64_devirt.py](nested_vm_x64_devirt.py) / [test_nested_vm_devirt.py](test_nested_vm_devirt.py) | Black-Box 2-Layer-Nested-VM-Devirtualizer (`nested == stack == reg`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_nested_vm_devirt.py -v` |
| [devirt_pipeline.py](devirt_pipeline.py) / [test_devirt_pipeline.py](test_devirt_pipeline.py) | Einheitliche End-to-End Devirtualisierungs- & Deobfuskations-CLI | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_devirt_pipeline.py -v` |
| [trace_loop_reroller.py](trace_loop_reroller.py) / [test_loop_reroller.py](test_loop_reroller.py) | Dynamischer x64-Trace-Loop-Reroller (`phi` & Induktionsvariablen) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_loop_reroller.py -v` |
| [ir_to_c_decompiler.py](ir_to_c_decompiler.py) / [test_ir_to_c.py](test_ir_to_c.py) | Allgemeiner SSA-LLVM-IR → C11-Decompiler (`--inline`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_ir_to_c.py -v` |
| [equiv_checker_smt2.py](equiv_checker_smt2.py) / [test_equiv_checker.py](test_equiv_checker.py) | Formale Äquivalenzprüfung & `QF_BV`-SMT-LIB2-Exporter | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_equiv_checker.py -v` |
| [requirements-re.txt](requirements-re.txt) / [z3_formal_verifier.py](z3_formal_verifier.py) / [test_z3_formal.py](test_z3_formal.py) | Echter Z3-`QF_BV`/`QF_LIA`-Beweiser (`.smt2`, 42 MBAs, Magic-Div, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_formal.py -v` |
| [z3_opaque_and_symexec.py](z3_opaque_and_symexec.py) / [test_z3_symexec.py](test_z3_symexec.py) | Formale Z3-Opaque-Beweise (`BV32`/`BV64`), SymExec-Witnesses & Live-Verify (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_symexec.py -v` |
| [z3_cegis_deobf.py](z3_cegis_deobf.py) / [test_z3_cegis.py](test_z3_cegis.py) | Z3-CEGIS-Synthesizer minimaler `BV32`-MBAs (ohne Lookup-Regeln, `.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_cegis.py -v` |
| [z3_perm_poly_and_affine_prover.py](z3_perm_poly_and_affine_prover.py) / [test_z3_perm_poly.py](test_z3_perm_poly.py) | Z3-Beweiser für affine Maps, Permutationspolynome (Hensel) & Hash-Finalizer (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_perm_poly.py -v` |
| [mba_linear_solver.py](mba_linear_solver.py) / [test_mba_linear_solver.py](test_mba_linear_solver.py) | SiMBA-artiger Linear-MBA-Synthesizer (`{0,-1}^n`, `--bench`, `--smt2`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mba_linear_solver.py -v` |
| [poly_mba_and_affine_solver.py](poly_mba_and_affine_solver.py) / [test_poly_mba.py](test_poly_mba.py) | Bottom-Up Nested-MBA & Mod-$2^w$-Affine-Inverter (`--invert-affine`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_poly_mba.py -v` |
| [magic_div_and_const_pass.py](magic_div_and_const_pass.py) / [test_magic_div.py](test_magic_div.py) | Granlund-Montgomery Magic-Multiplier-Inverter & Constant-Unfolding | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_magic_div.py -v` |
| [mini_symexec.py](mini_symexec.py) / [test_mini_symexec.py](test_mini_symexec.py) | Worklist-basierte symbolische Pfadexploration (Mini-`angr`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mini_symexec.py -v` |
| [symexec_to_llvm_ir.py](symexec_to_llvm_ir.py) / [test_symexec_to_ir.py](test_symexec_to_ir.py) | Vollautomatische Brücke `mini_symexec` → SSA-`.ll` → C11 | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_symexec_to_ir.py -v` |
| [vm_handler_profiler.py](vm_handler_profiler.py) / [test_vm_profiler.py](test_vm_profiler.py) | VM-Overhead-Profiling & Backward-Slice auf `vm_exec` | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_vm_profiler.py -v` |
| [win_pe_taint_slicer.py](win_pe_taint_slicer.py) / [test_taint_slicer.py](test_taint_slicer.py) | Rückwärtiges Def-Use-/Byte-Speicher-Taint-Slicing | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_taint_slicer.py -v` |
| [ssa_mba_optimizer.py](ssa_mba_optimizer.py) / [test_ssa_mba_opt.py](test_ssa_mba_opt.py) | Mini-LLVM-`opt`-SSA-Pass-Pipeline | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_ssa_mba_opt.py -v` |
| [llvm_knownbits_optimizer.py](llvm_knownbits_optimizer.py) / [test_llvm_knownbits_opt.py](test_llvm_knownbits_opt.py) | LLVM-style `KnownBits` + `Interval` + `SCCP` Optimizer mit Z3-`QF_BV`-Soundness (`.venv/`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_llvm_knownbits_opt.py -v` |
| [win_pe_mem_forensics.py](win_pe_mem_forensics.py) / [test_mem_forensics.py](test_mem_forensics.py) | 4-KB-Seiten-Diff, String-Carving & IAT-Hook-Scanner | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mem_forensics.py -v` |
| [re_dashboard.py](re_dashboard.py) / [test_re_dashboard.py](test_re_dashboard.py) | Live-Metrik-Dashboard (`--out`, `--html`, `--json`) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_re_dashboard.py -v` |
| [run_all_re_tests.py](run_all_re_tests.py) | Dynamischer Test- & Benchmark-Runner (alle `test_*.py` + optional Root) | `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root` |

## Generierte Traces, LLVM-IR, C11 & SMT-LIB2-Beweise

- **VM-Traces (Welle 1):** [traces/pure_mix.trace](traces/pure_mix.trace), [traces/bitwise_f0.trace](traces/bitwise_f0.trace), [traces/bitwise_f1.trace](traces/bitwise_f1.trace), [traces/bitwise_f2.trace](traces/bitwise_f2.trace)
- **Native Windows-x64-Traces (Welle 3):** [traces/win_fn04_x64.trace](traces/win_fn04_x64.trace) (`42` Schritte, `0xb45b88f5`), [traces/win_fn02_x64.trace](traces/win_fn02_x64.trace) (`229` Schritte, `0x45e11f44aba47ae8`)
- **Obfuskations-Benchmark-Traces (Welle 4):** [traces/obf_clean_bitwise_f0.trace](traces/obf_clean_bitwise_f0.trace), [traces/obf_clean_bitwise_f1.trace](traces/obf_clean_bitwise_f1.trace), [traces/obf_clean_bitwise_f2.trace](traces/obf_clean_bitwise_f2.trace), [traces/obf_mba_bitwise_f0.trace](traces/obf_mba_bitwise_f0.trace), [traces/obf_cff_bitwise_f0.trace](traces/obf_cff_bitwise_f0.trace), [traces/obf_clean_mix.trace](traces/obf_clean_mix.trace), [traces/obf_mba_mix.trace](traces/obf_mba_mix.trace), [traces/obf_cff_mix.trace](traces/obf_cff_mix.trace)
- **Win32-API-Logs (Welle 5 & 6):** [traces/win_fn01_api.log](traces/win_fn01_api.log) (`11` Calls, `fn01 → fn03 → fn08 → fn10`), [traces/win_all10_api.json](traces/win_all10_api.json) (`3 × 36 = 108` API-Calls, 3 Profile)
- **x86-64-VM-Interpreter-Traces (Welle 7):** [traces/toy_vm_x64_pure_mix.trace](traces/toy_vm_x64_pure_mix.trace), [traces/toy_vm_x64_bitwise_f0.trace](traces/toy_vm_x64_bitwise_f0.trace), [traces/toy_vm_x64_bitwise_f1.trace](traces/toy_vm_x64_bitwise_f1.trace), [traces/toy_vm_x64_bitwise_f2.trace](traces/toy_vm_x64_bitwise_f2.trace)
- **x86-64-Register-VM-Traces (Welle 12):** [traces/toy_reg_vm_x64_pure_mix.trace](traces/toy_reg_vm_x64_pure_mix.trace), [traces/toy_reg_vm_x64_bitwise_f0.trace](traces/toy_reg_vm_x64_bitwise_f0.trace), [traces/toy_reg_vm_x64_bitwise_f1.trace](traces/toy_reg_vm_x64_bitwise_f1.trace), [traces/toy_reg_vm_x64_bitwise_f2.trace](traces/toy_reg_vm_x64_bitwise_f2.trace)
- **Hybride VM+API-Timeline (Welle 13):** [traces/hybrid_vm_api.json](traces/hybrid_vm_api.json)
- **Nested-2-Layer-VM-Profil (Welle 14):** [traces/nested_vm_summary.json](traces/nested_vm_summary.json)
- **Dynamische `GetProcAddress`-API-Timeline (Welle 15):** [traces/dynload_api.json](traces/dynload_api.json)
- **TLS-Callback- & `DllMain`-Timeline (Welle 16):** [traces/tls_init_timeline.json](traces/tls_init_timeline.json)
- **Multi-DLL Export-Forwarder- & Delay-Load-Timeline (Welle 17):** [traces/multi_dll_forward.json](traces/multi_dll_forward.json)
- **SEH-`RtlVirtualUnwind`- & Fault-Recovery-Trace (Welle 18):** [traces/seh_unwind_trace.json](traces/seh_unwind_trace.json)
- **`.rsrc`-Win32-API-Timeline (Welle 19):** [traces/rsrc_api_timeline.json](traces/rsrc_api_timeline.json)
- **Geliftete LLVM-IR-Dateien (Welle 2–17):** [out/pure_mix.ll](out/pure_mix.ll), [out/bitwise_func.ll](out/bitwise_func.ll), [out/fn04_mix_disk_params.ll](out/fn04_mix_disk_params.ll), [out/fn02_hash_hwid_param.ll](out/fn02_hash_hwid_param.ll), [out/win_fn04_from_trace.ll](out/win_fn04_from_trace.ll), [out/win_fn02_from_trace.ll](out/win_fn02_from_trace.ll), [out/obf_mba_bitwise_f0.ll](out/obf_mba_bitwise_f0.ll), [out/obf_cff_bitwise_f0.ll](out/obf_cff_bitwise_f0.ll), [out/obf_cff_mix.ll](out/obf_cff_mix.ll), [out/obf_cff_bitwise_merged.ll](out/obf_cff_bitwise_merged.ll), [out/toy_vm_x64_pure_mix.ll](out/toy_vm_x64_pure_mix.ll), [out/toy_vm_x64_bitwise_merged.ll](out/toy_vm_x64_bitwise_merged.ll), [out/symexec_bitwise_merged.ll](out/symexec_bitwise_merged.ll), [out/symexec_opaque_pruned.ll](out/symexec_opaque_pruned.ll), [out/toy_reg_vm_x64_pure_mix.ll](out/toy_reg_vm_x64_pure_mix.ll), [out/toy_reg_vm_x64_bitwise_merged.ll](out/toy_reg_vm_x64_bitwise_merged.ll), [out/toy_nested_vm_x64_pure_mix.ll](out/toy_nested_vm_x64_pure_mix.ll), [out/toy_nested_vm_x64_bitwise_merged.ll](out/toy_nested_vm_x64_bitwise_merged.ll)
- **Dekompiliertes C11 (Welle 7–17):** [out/pure_mix.c](out/pure_mix.c), [out/bitwise_func.c](out/bitwise_func.c), [out/fn04_mix_disk_params.c](out/fn04_mix_disk_params.c), [out/fn02_hash_hwid_param.c](out/fn02_hash_hwid_param.c), [out/win_fn04_from_trace.c](out/win_fn04_from_trace.c), [out/win_fn02_from_trace.c](out/win_fn02_from_trace.c), [out/obf_mba_bitwise_f0.c](out/obf_mba_bitwise_f0.c), [out/obf_cff_bitwise_f0.c](out/obf_cff_bitwise_f0.c), [out/obf_cff_mix.c](out/obf_cff_mix.c), [out/obf_cff_bitwise_merged.c](out/obf_cff_bitwise_merged.c), [out/toy_vm_x64_pure_mix.c](out/toy_vm_x64_pure_mix.c), [out/toy_vm_x64_bitwise_merged.c](out/toy_vm_x64_bitwise_merged.c), [out/toy_nested_vm_x64_pure_mix.c](out/toy_nested_vm_x64_pure_mix.c), [out/toy_nested_vm_x64_bitwise_merged.c](out/toy_nested_vm_x64_bitwise_merged.c)
- **SMT-LIB2-Beweise (`QF_BV`, Welle 9–17):** [out/proofs/pure_mix_equiv.smt2](out/proofs/pure_mix_equiv.smt2), [out/proofs/bitwise_merged_equiv.smt2](out/proofs/bitwise_merged_equiv.smt2), [out/proofs/cff_mix_vs_fn04.smt2](out/proofs/cff_mix_vs_fn04.smt2), [out/proofs/obf_cff_bitwise_f0_equiv.smt2](out/proofs/obf_cff_bitwise_f0_equiv.smt2), [out/proofs/mba_identities.smt2](out/proofs/mba_identities.smt2), [out/proofs/nested_vm_pure_mix_equiv.smt2](out/proofs/nested_vm_pure_mix_equiv.smt2), [out/proofs/nested_vm_bitwise_merged_equiv.smt2](out/proofs/nested_vm_bitwise_merged_equiv.smt2)

## Leitplanken

- **Keine** Analyse, Emulation oder Disassemblierung VMProtect-eigener Binaries (`vmprotect_con`, `vmprotect_gui`, geschützte VM-Runtimes).
- **Keine** Anti-Debug-, Anti-VM-, AV-Evasion- oder Lizenz-Bypasses.
- **Keine** systemweiten `pip`-/`pacman`-Installationen — alle Kernwerkzeuge laufen rein mit Standard-`python3` und vorhandenen System-Tools; optionale formale Verifikation (`z3-solver`) nutzt eine isolierte `.venv/` im Projekt-Root.
- Temporäre Python-Bytecodes werden konsequent via `PYTHONDONTWRITEBYTECODE=1 python3 -B` vermieden.
