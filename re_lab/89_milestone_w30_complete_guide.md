# 89 – Meilenstein-Gesamthandbuch (RE-Lab Welle 30, Berichte `01`–`86`, `18` DLLs)

Dieses Gesamthandbuch konsolidiert den **kompletten verifizierten Stand des `re_lab/`-Reverse-Engineering-Labors bis einschließlich Welle 29** (**`82/82` Testsuiten, `299/299` Tests OK**, **`86` Berichte `01`–`86`**, **`18` eigene Windows-PE64-DLLs**) und beschreibt die dreigleisige Zielarchitektur aus Stdlib-Kern, optionalem `.venv/`-Accelerator sowie der durchgängigen **Zero-Source Handler-Semantics-Devirtualisierung (`69_ → 78_ → 81_/84_`)**.

> [!NOTE]
> **Parallele Welle-30-Arbeiten (hier noch ohne Direktlinks):**
> - `87_three_paradigm_devirt_comparison.md` — Meilenstein-Benchmark der 3 Devirtualisierungs-Paradigmen (`A` vs. `B` vs. `C`, `18/18` Z3-`unsat`-Paarbeweise, in Arbeit, W30).
> - `88_encrypted_bytecode_vm_devirt.md` — Encrypted-Bytecode-VM & Wipe-Epoch-Extractor-Lab (`toy_enc_vm_demo.dll`, in Arbeit, W30).

---

## 1. Gesamtbild & Architektur (3 Tracks + Recovery + One-Shot-Triage)

```mermaid
flowchart LR
    DLL["18 eigene PE64-DLLs (clean=18/18)"] --> T1["Track A: Pure-Python-Stdlib"]
    DLL --> T2["Track B: Optionale Projekt-.venv"]
    T1 --> S1["PE-Triage, Integrity, .pdata, Atlas, YARA, Scorer"]
    T1 --> S2["mini_x64_emu, Loop-Reroll, SiMBA, Magic-Div, SMT2"]
    T2 --> B1["Unicorn 2.1.4: JIT, Fuzzer, Taint, Sandbox, Lifecycle"]
    T2 --> B2["Capstone 5.0.9: In-Process-CFG & WL-BinDiff"]
    T2 --> B3["Z3 5.5.0: QF_BV, Opaque, CEGIS, PermPoly, Hash-Inv"]
    T2 --> B4["pefile & LIEF 1.0.0: Crosscheck & PE.Builder-Lab"]
    B1 --> Z3L["Track C: Zero-Source Semantics-Lift (69 -> 78 -> 81/84)"]
    B2 --> Z3L
    B3 --> Z3L
    B1 --> REC["Recovery: Multistage (79), Strings (82), VTable (85)"]
    S1 --> TRI["One-Shot-Analysten-Dossier (pe_one_shot_triage.py, 86)"]
    B1 --> TRI
    S2 --> OUT["Verifizierte Artefakte: SSA-LLVM-IR, C11, Z3 unsat"]
    Z3L --> OUT
    REC --> OUT
```

### Quickstart (3 Befehle)

```bash
# 1) Optionales Track-B-Environment (kein sudo, kein systemweites pip)
python3 -m venv .venv && .venv/bin/pip install -r re_lab/requirements-re.txt

# 2) Gesamte Testsuite (zuletzt verifiziert W29: 82/82 Suiten, 299/299 Tests OK)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root

# 3) Ein-Befehl-Triage-Dossier (4 repräsentative Archetypen inkl. Unicorn-2-VM-Probe)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_one_shot_triage.py --dynamic --markdown
```

---

## 2. Vollständiger thematischer Index (`01`–`86`, `0` fehlend, `0` Duplikate)

### A. Grundlagen, Architektur & Ziel-Szenarien (`11` Berichte)
- [01_hackyboiz_and_re_architecture.md](01_hackyboiz_and_re_architecture.md) · [02_custom_stack_vm_and_mba.md](02_custom_stack_vm_and_mba.md) · [07_opaque_predicates_and_cff_bench.md](07_opaque_predicates_and_cff_bench.md) · [29_complete_re_lab_master_report.md](29_complete_re_lab_master_report.md)
- [31_register_vm_vs_stack_vm.md](31_register_vm_vs_stack_vm.md) · [37_hybrid_vm_and_api_tracing.md](37_hybrid_vm_and_api_tracing.md) · [40_nested_two_layer_vm_emulation.md](40_nested_two_layer_vm_emulation.md) · [43_dynamic_api_resolution_emulation.md](43_dynamic_api_resolution_emulation.md)
- [46_pe_tls_callbacks_and_dllmain_order.md](46_pe_tls_callbacks_and_dllmain_order.md) · [49_pe_export_forwarding_and_delay_load.md](49_pe_export_forwarding_and_delay_load.md) · [59_documentation_guide_and_glossary.md](59_documentation_guide_and_glossary.md)

### B. Statische PE64-Struktur, CFG, ABI, Atlas & Triage (`21` Berichte)
- [04_windows_dll_cfg_and_deobf.md](04_windows_dll_cfg_and_deobf.md) · [11_cff_unflattening_and_opaque_detection.md](11_cff_unflattening_and_opaque_detection.md) · [20_binary_diff_and_similarity.md](20_binary_diff_and_similarity.md) · [26_api_hashing_and_stack_strings.md](26_api_hashing_and_stack_strings.md)
- [32_dominators_ssa_frontiers_and_loops.md](32_dominators_ssa_frontiers_and_loops.md) · [35_winpe_callgraph_and_data_xrefs.md](35_winpe_callgraph_and_data_xrefs.md) · [38_pe_struct_layout_and_abi_recovery.md](38_pe_struct_layout_and_abi_recovery.md) · [41_static_sig_and_pattern_matching.md](41_static_sig_and_pattern_matching.md)
- [44_control_dependence_graph_and_static_slice.md](44_control_dependence_graph_and_static_slice.md) · [47_x64_unwind_info_and_stack_frames.md](47_x64_unwind_info_and_stack_frames.md) · [50_pe_reloc_export_integrity_and_clones.md](50_pe_reloc_export_integrity_and_clones.md) · [53_pe_coff_metadata_rsrc_and_exports_db.md](53_pe_coff_metadata_rsrc_and_exports_db.md)
- [56_multi_feature_obf_and_vm_scorer.md](56_multi_feature_obf_and_vm_scorer.md) · [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md) · [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md) · [71_capstone_bindiff_and_master_index.md](71_capstone_bindiff_and_master_index.md)
- [74_milestone_w25_master_handbook.md](74_milestone_w25_master_handbook.md) · [77_pe_import_graph_and_api_surface.md](77_pe_import_graph_and_api_surface.md) · [80_pe_cross_dll_entropy_and_sections_atlas.md](80_pe_cross_dll_entropy_and_sections_atlas.md) · [83_pe_all16_dll_master_matrix_and_sync.md](83_pe_all16_dll_master_matrix_and_sync.md) · [86_unified_pe_triage_cli_and_w29_sync.md](86_unified_pe_triage_cli_and_w29_sync.md)

### C. Emulation, Sandbox, Lifecycle, Taint, Multistage & Recovery (`21` Berichte)
- [05_windows_pe_emulation_blueprint.md](05_windows_pe_emulation_blueprint.md) · [08_x64_winpe_emulation_trace.md](08_x64_winpe_emulation_trace.md) · [10_emulating_obf_bench_and_t_ratio.md](10_emulating_obf_bench_and_t_ratio.md) · [13_emulating_impure_win32_apis.md](13_emulating_impure_win32_apis.md)
- [14_backward_taint_slicing.md](14_backward_taint_slicing.md) · [16_full_10_function_winpe_emulation.md](16_full_10_function_winpe_emulation.md) · [18_emulating_toy_vm_x64_dll.md](18_emulating_toy_vm_x64_dll.md) · [23_vm_interpreter_profiling_and_slice.md](23_vm_interpreter_profiling_and_slice.md)
- [28_dynamic_memory_forensics_and_iat_scan.md](28_dynamic_memory_forensics_and_iat_scan.md) · [33_emulating_toy_reg_vm_x64_dll.md](33_emulating_toy_reg_vm_x64_dll.md) · [52_pe_seh_and_unwind_handler_emu.md](52_pe_seh_and_unwind_handler_emu.md) · [55_pe_rsrc_tree_parsing_and_api_emu.md](55_pe_rsrc_tree_parsing_and_api_emu.md)
- [60_unicorn_capstone_vs_stdlib_bench.md](60_unicorn_capstone_vs_stdlib_bench.md) · [63_unicorn_coverage_diff_and_oracle.md](63_unicorn_coverage_diff_and_oracle.md) · [66_unicorn_taint_and_mem_rw_trace.md](66_unicorn_taint_and_mem_rw_trace.md) · [69_auto_vm_bytecode_extraction.md](69_auto_vm_bytecode_extraction.md)
- [70_unicorn_pe_mini_sandbox_all10.md](70_unicorn_pe_mini_sandbox_all10.md) · [76_unicorn_pe_loader_tls_eh_rsrc_fwd.md](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) · [79_unicorn_smc_and_multistage_decrypt.md](79_unicorn_smc_and_multistage_decrypt.md) · [82_pe_rolling_string_decrypt_auto_recovery.md](82_pe_rolling_string_decrypt_auto_recovery.md) · [85_unicorn_indirect_call_and_vtable_recovery.md](85_unicorn_indirect_call_and_vtable_recovery.md)

### D. Packer, Unpack-Pipeline, PE-Patching & Rebuilding (`6` Berichte)
- [22_custom_winpe_packer_and_oep_dump.md](22_custom_winpe_packer_and_oep_dump.md) · [25_pe_memory_dump_to_rebuilt_dll.md](25_pe_memory_dump_to_rebuilt_dll.md) · [58_pe_code_cave_detour_and_patch_verify.md](58_pe_code_cave_detour_and_patch_verify.md)
- [64_lief_vs_stdlib_pe_rebuild_and_diff.md](64_lief_vs_stdlib_pe_rebuild_and_diff.md) · [72_unicorn_oep_unpack_and_rebuild_pipeline.md](72_unicorn_oep_unpack_and_rebuild_pipeline.md) · [73_capstone_unicorn_cff_unflatten_verify.md](73_capstone_unicorn_cff_unflatten_verify.md)

### E. Lifting, Devirtualisierung, Deobfuskation & Loop-Rerolling (`21` Berichte)
- [03_symbolic_mba_and_llvm_lifter.md](03_symbolic_mba_and_llvm_lifter.md) · [06_native_x64_to_llvm_ir.md](06_native_x64_to_llvm_ir.md) · [09_trace_driven_x64_lifting.md](09_trace_driven_x64_lifting.md) · [12_deobf_mba_cff_traces_to_ir.md](12_deobf_mba_cff_traces_to_ir.md)
- [15_multi_trace_cfg_and_llvm_merge.md](15_multi_trace_cfg_and_llvm_merge.md) · [17_end_to_end_pipeline_and_bench.md](17_end_to_end_pipeline_and_bench.md) · [19_llvm_ir_to_c_decompiler.md](19_llvm_ir_to_c_decompiler.md) · [21_blackbox_x64_vm_devirtualization.md](21_blackbox_x64_vm_devirtualization.md)
- [27_llvm_style_ssa_passes_and_opt.md](27_llvm_style_ssa_passes_and_opt.md) · [30_symbolic_path_exploration_mini_angr.md](30_symbolic_path_exploration_mini_angr.md) · [34_symexec_auto_cfg_to_llvm_ir.md](34_symexec_auto_cfg_to_llvm_ir.md) · [36_blackbox_reg_vm_devirtualization.md](36_blackbox_reg_vm_devirtualization.md)
- [39_linear_mba_simba_synthesis.md](39_linear_mba_simba_synthesis.md) · [42_nested_and_affine_mba_deobf.md](42_nested_and_affine_mba_deobf.md) · [45_magic_multiplier_and_const_recovery.md](45_magic_multiplier_and_const_recovery.md) · [48_nested_two_layer_vm_devirtualization.md](48_nested_two_layer_vm_devirtualization.md)
- [51_unified_devirt_cli_and_bench.md](51_unified_devirt_cli_and_bench.md) · [54_trace_loop_rerolling_and_phi_recovery.md](54_trace_loop_rerolling_and_phi_recovery.md) · [75_unicorn_auto_dumped_vm_to_ir.md](75_unicorn_auto_dumped_vm_to_ir.md) · [81_learned_vm_disasm_to_llvm_ir.md](81_learned_vm_disasm_to_llvm_ir.md) · [84_nested_vm_handler_semantics_to_ir.md](84_nested_vm_handler_semantics_to_ir.md)

### F. Formale Beweise, Z3-SymExec, CEGIS & Handler-Semantik (`6` Berichte)
- [24_formal_equivalence_and_smt2.md](24_formal_equivalence_and_smt2.md) · [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md) · [62_z3_symexec_and_opaque_proofs.md](62_z3_symexec_and_opaque_proofs.md)
- [65_z3_cegis_mba_synthesis_and_index.md](65_z3_cegis_mba_synthesis_and_index.md) · [68_z3_affine_and_modular_inv_proofs.md](68_z3_affine_and_modular_inv_proofs.md) · [78_z3_auto_vm_handler_semantics.md](78_z3_auto_vm_handler_semantics.md)

---

## 3. Inventar aller `18` eigenen Windows-PE64-DLLs (`18/18 clean=True`)

Explizite feste Liste (read-only geprüft via `pe_integrity_and_clone_cluster.audit_dll`, `0 glob()`):

| # | DLL | Größe (B) | `CheckSum` | `Exp/Fwd` | `DIR64` | Hauptfeature / Zweck | Referenzbericht |
|---:|---|---:|---|---:|---:|---|---|
| 1 | `vmp_c_demo.dll` | `135741` | `0x23306` | `10/0` | `24` | 10-Export-Referenz-DLL ohne SDK-Marker | [05_](05_windows_pe_emulation_blueprint.md) |
| 2 | `vmp_c_demo_sdk.dll` | `137291` | `0x23d9f` | `10/0` | `24` | 10-Export-DLL inkl. `VMProtectBeginVirtualization` (`fn07`) | [16_](16_full_10_function_winpe_emulation.md), [70_](70_unicorn_pe_mini_sandbox_all10.md) |
| 3 | [`toy_stack_vm.dll`](toy_stack_vm.dll) | `118502` | `0x2a8de` | `8/0` | `24` | 1-Byte-Opcode Stack-VM (`pure_mix`, `bitwise`) | [02_](02_custom_stack_vm_and_mba.md), [21_](21_blackbox_x64_vm_devirtualization.md) |
| 4 | [`toy_reg_vm.dll`](toy_reg_vm.dll) | `105705` | `0x1dba1` | `6/0` | `24` | 4-Byte-Wort 8-Register-3-Operanden-VM | [31_](31_register_vm_vs_stack_vm.md), [36_](36_blackbox_reg_vm_devirtualization.md) |
| 5 | [`obf_bench.dll`](obf_bench.dll) | `108680` | `0x1c173` | `6/0` | `24` | Clean vs. MBA vs. CFF + Opaque Predicates | [07_](07_opaque_predicates_and_cff_bench.md), [73_](73_capstone_unicorn_cff_unflatten_verify.md) |
| 6 | [`api_hash_demo.dll`](api_hash_demo.dll) | `103492` | `0x23e60` | `5/0` | `24` | Harmlose Stack-Strings & API-Hashing (`FNV-1a`/`ROR13`/`DJB2`) | [26_](26_api_hashing_and_stack_strings.md) |
| 7 | [`toy_packed_demo.dll`](toy_packed_demo.dll) | `104016` | `0x28ae3` | `4/0` | `24` | `.payld`-Sektion für Packer-/OEP-Dump-/Rebuild-Labs | [22_](22_custom_winpe_packer_and_oep_dump.md), [72_](72_unicorn_oep_unpack_and_rebuild_pipeline.md) |
| 8 | [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll) | `105616` | `0x25ab5` | `3/0` | `24` | Hybride Custom-VM mit `OP_CALL_API` & Win32-API-Tracing | [37_](37_hybrid_vm_and_api_tracing.md) |
| 9 | [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | `105242` | `0x22e79` | `2/0` | `28` | 2-Layer Nested VM (`Outer Reg -> Inner Stack`) | [40_](40_nested_two_layer_vm_emulation.md), [48_](48_nested_two_layer_vm_devirtualization.md), [84_](84_nested_vm_handler_semantics_to_ir.md) |
| 10 | [`toy_dynload_demo.dll`](toy_dynload_demo.dll) | `103883` | `0x23b7f` | `2/0` | `24` | Dynamisches `LoadLibraryA` + `GetProcAddress` | [43_](43_dynamic_api_resolution_emulation.md) |
| 11 | [`toy_tls_demo.dll`](toy_tls_demo.dll) | `103791` | `0x29499` | `2/0` | `26` | `4` TLS-Callbacks vor `DllMain` (`"12M"`) | [46_](46_pe_tls_callbacks_and_dllmain_order.md), [76_](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) |
| 12 | [`toy_fwd_provider.dll`](toy_fwd_provider.dll) | `103313` | `0x24e1f` | `2/0` | `24` | Export-Ziel für Forwarder/Delay + `368 B` `.text`-Cave | [49_](49_pe_export_forwarding_and_delay_load.md), [58_](58_pe_code_cave_detour_and_patch_verify.md) |
| 13 | [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) | `126862` | `0x284c8` | `3/2` | `27` | `2` Export-Forwarder + `Entry 13` Delay-Import | [49_](49_pe_export_forwarding_and_delay_load.md), [77_](77_pe_import_graph_and_api_surface.md) |
| 14 | [`toy_eh_demo.dll`](toy_eh_demo.dll) | `103431` | `0x1ae4f` | `4/0` | `24` | PE64 SEH (`UNW_FLAG_EHANDLER`, `RtlVirtualUnwind`) | [52_](52_pe_seh_and_unwind_handler_emu.md), [76_](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) |
| 15 | [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) | `106185` | `0x1c1d0` | `2/0` | `24` | `.rsrc`-Baum (`4` Blätter: Version/Manifest/RCData) | [55_](55_pe_rsrc_tree_parsing_and_api_emu.md), [76_](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) |
| 16 | [`toy_multistage_demo.dll`](toy_multistage_demo.dll) | `106527` | `0x292d9` | `2/0` | `24` | 2-Stage Rolling-Key + `0x00`-Wipe von Stage 1 | [79_](79_unicorn_smc_and_multistage_decrypt.md), [83_](83_pe_all16_dll_master_matrix_and_sync.md) |
| 17 | [`toy_str_enc_demo.dll`](toy_str_enc_demo.dll) | `106637` | `0x22495` | `4/0` | `26` | 4-Idiom String-Obfuskation (`0/5` Klartext auf Disk) | [82_](82_pe_rolling_string_decrypt_auto_recovery.md) |
| 18 | [`toy_vtable_demo.dll`](toy_vtable_demo.dll) | `106798` | `0x28ba5` | `3/0` | `35` | `2 × 3` `.rdata`-VTables + String-Array-Negativprobe | [85_](85_unicorn_indirect_call_and_vtable_recovery.md) |

---

## 4. Entscheidungsmatrix (geprüfte W25–W29-Kommandos)

Präfix jeweils `PYTHONDONTWRITEBYTECODE=1 python3 -B` (Track-A/Basis-Tools siehe auch [74_](74_milestone_w25_master_handbook.md)):

| Anwendungsfall | Geprüftes Kommando |
|---|---|
| Komplettes Analysten-Dossier für eigene DLL(s) | `re_lab/pe_one_shot_triage.py --dynamic --markdown` |
| 16-DLL Gesundheits- & Imphash-Regressions-Matrix | `re_lab/pe_all16_regression_matrix.py --summary` |
| 15-DLL Sliding-Window-Entropie, Chi² & Caves | `re_lab/pe_section_entropy_atlas.py --summary --caves` |
| Cross-DLL Import-/Delay-/Forwarder-Graph & Mocks | `re_lab/pe_api_surface_graph.py --summary --mocks --mermaid` |
| End-to-End Unpack → Rebuild → CFG → Dual-Re-Emu | `re_lab/unicorn_unpack_pipeline.py --compare-stdlib` |
| Tote CFF-Blöcke mit `0xCC` trappen & `20.000×` testen | `re_lab/pe_cff_dead_branch_patcher.py --runs 5000` |
| Unicorn-2 VM-Trace → Devirt → C11 → Z3 `unsat` | `re_lab/unicorn_vm_devirt_bridge.py --target all` |
| PE64-Lifecycle (`tls`, `fwd-delay`, `seh`, `rsrc`) | `re_lab/unicorn_pe_lifecycle_lab.py --scenario all --compare-stdlib` |
| Black-Box VM-Handler-Semantik (`50/50`, `32× unsat`) | `re_lab/auto_vm_handler_semantics.py --target all` |
| 1-Layer Zero-Source Disasm → SiMBA → IR → Z3 | `re_lab/learned_vm_ir_lifter.py --target all` |
| 2-Layer Zero-Source Nested-VM → IR → Z3 | `re_lab/nested_vm_sem_lifter.py --target all` |
| Ephemere 2-Stage-Klartexte per Epoch-Dump retten | `re_lab/unicorn_multistage_tracer.py` |
| Obfuskierte Strings blind via `UC_HOOK_MEM_WRITE` ernten | `re_lab/auto_string_decryptor_emu.py` |
| `.rdata`-VTables & Indirect-Calls statisch/dynamisch schließen | `re_lab/pe_vtable_and_icall_tracer.py` |

---

## 5. Docstring-Scorecard-Entwicklung (`Welle 20 → Welle 25 → Welle 29/30`)

Per Read-Only-`ast.get_docstring()`-Audit über `re_lab/*.py` (W29/W30-Stand ohne die 4 parallelen W30-Peer-Dateien):

| Kennzahl | Welle 20 (W19) | Welle 25 (W24) | Welle 29/30 (W29) |
|---|---:|---:|---:|
| Module gesamt (`prod + test`) | `104` (`52+52`) | `132` (`66+66`) | **`160` (`80+80`)** |
| Fehlende Modul-Docstrings | **`0 / 104`** | **`0 / 132`** | **`0 / 160`** |
| Ausführliche Modul-Docstrings (`>= 90` Zeichen) | `74` | `91` | **`110`** |
| Knappe einzeilige Modul-Docstrings (`< 90` Zeichen) | `30` | `41` | `50` |
| Prod-Module mit ≥1 undokumentierter öffentl. Top-Level-Funktion (exkl. `main()`) | `47 / 52` (`90,4 %`) | `49 / 66` (`74,2 %`) | **`49 / 80` (`61,3 %`)** |
| **Neue Prod-/Test-Module seit W25 mit 0 fehlenden Funktions-/Klassen-Docstrings** | — | *(W21–W24: 0 fehlende Klassen)* | **`14/14` prod + `14/14` test (`100 %` sauber!)** |

---

## 6. Grenzen, technische Erkenntnisse & Leitplanken

- **Setup- vs. Trace-Kosten in Unicorn 2:** Bei kurzen Einzelfunktionen (`tls`/`seh`/`rsrc`, `~50 ms`) und beim Voll-Tracing (`UC_HOOK_CODE` + Capstone, `3,6×` langsamer als Pure-Python) dominiert FFI-/Setup-Overhead; unhooked JIT-Emulation ist dagegen um **`144,3×` (`60_`) bis `586×` (`72_`)** schneller.
- **`LIEF 1.0.0` & `Z3`-Grenzen:** Siehe [64_](64_lief_vs_stdlib_pe_rebuild_and_diff.md) (`CheckSum`/COFF/`IMPORT_UNALIGNED_THUNK`) sowie [57_](57_z3_formal_equivalence_and_mba_synth.md) und [68_](68_z3_affine_and_modular_inv_proofs.md) (`QF_LIA` bzw. Z3-Hensel-Induktion gegen Bit-Blasting-Timeouts).
- **Sicherheits- & Projekt-Leitplanken:** Ausschließlich eigene, harmlose Demo-Artefakte (`0` VMProtect-Disassembly, `0` Anti-Debug-/Evasion-/AV-Bypass-Techniken, `0` systemweite `pip`-Installationen, `0` `__pycache__`/`*.pyc` außerhalb `.venv/`).
