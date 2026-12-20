# 102 — Definitives Abschluss-Gesamthandbuch (`vmp_c_demo` & `re_lab/`, Wellen 1–34)

Dieses Abschluss-Gesamthandbuch dokumentiert den **vollständig abgeschlossenen und unabhängig verifizierten Endstand** des gesamten Projekts nach **RE-Lab Welle 34**:

- **`96 / 96` Testsuiten, `342 / 342` Unittests OK (`0` Fehler)** via `re_lab/run_all_re_tests.py --include-root` (`94` Suiten in `re_lab/` + `2` Suiten im Projekt-Root: [test_analyze.py](../test_analyze.py), [test_protect.py](../test_protect.py)).
- **`123` abgeschlossene Fachberichte (`0` offene Platzhalter):**
  - **`21` rein statische Berichte** (`01`–`20` sowie `23`) in [analysis/00_index.md](../analysis/00_index.md) (PE32+ vs. ELF64, Optionen, Marker-Stile, XML/Lua-Verhalten).
  - **`102` RE-Lab-Berichte** (`01`–`102`) in [README.md](README.md) — davon alle `101` Vorberichte `01`–`101` lückenlos in Abschnitt 2 dieses Handbuchs verlinkt.
- **`29` Windows-PE-DLLs (`29/29 CheckSum` gültig)** + **`4` Linux-ELF64-`.so`-Bibliotheken**:
  - **`21` eigene ungeschützte `PE32+` (`x86-64`) DLLs** (`3` im Root + `18` in `re_lab/`),
  - **`6` eigene ungeschützte `PE32` (`x86-32` / `i386`) DLLs** (`re_lab/*_x86.dll`, Wellen 33–34),
  - **`2` geschützte `PE32+`-Referenz-DLLs** in `dist_win/` (ausschließlich rein statisch durch [analyze_artifact.py](../analyze_artifact.py) untersucht — niemals disassembliert oder emuliert).
- **`188` Python-Module in `re_lab/`** (`93` Produktions-Module + `94` Testsuiten + `1` Testrunner [run_all_re_tests.py](run_all_re_tests.py); **`0 / 188` fehlende Modul-Docstrings**).

---

## 1. Executive Summary & Gesamtarchitektur

Das Projekt vereint drei streng getrennte, sich ergänzende Säulen auf ausschließlich eigenen, harmlosen C11-Bibliotheken ([sys_ops.c](../sys_ops.c) und `re_lab/toy_*.c` / `obf_bench.c` / `api_hash_demo.c`):

1. **Rein statische Schutz- & Artefakt-Analyse (`analysis/` + `analyze_artifact.py`):** Vermisst Header, Sections/`PT_LOAD`, DataDirectories/`.dynamic`, Entropie, Kompressibilität, `OPT_*`-Optionen und XML-/Lua-Steuerung ohne jede Ausführung oder Disassemblierung geschützter Binaries.
2. **64-Bit Windows `PE32+` (`x86-64`) RE-, Emulations-, Lifting- & Verifikations-Labor (Wellen 1–32):** Deckt Triage, `.pdata`-Unwinding, CFG/Dominatoren/CDG, Pure-Python- & Unicorn-2-Emulation, Win32-API-Sandboxing (`fn01..fn10`), Custom-VMs (Stack-, Register-, Hybrid-, 2-Layer-Nested- und Encrypted-Bytecode-VM), SiMBA/CEGIS/KnownBits-Deobfuskation, SSA-LLVM-IR → C11-Decompilierung und formale Z3-`QF_BV`/`QF_LIA`-Äquivalenzbeweise ab.
3. **32-Bit Windows `PE32` (`x86-32` / `i386`) Erweiterung (Wellen 33–34):** Überträgt Mapping (`HIGHLOW`), Calling-Conventions (`cdecl`/`stdcall`/`fastcall`/`thiscall`/`EDX:EAX`/x87 `ST(0)`), `CS_MODE_32`-CFG mit absoluten Jump-Tables, Black-Box-VM-Devirtualisierung (`gcc -m32` + Cross-Arch-Z3-Beweis `x86-32 == x86-64`), GDT-basierte `FS:[0x00]`-SEH-Ketten & `call $+5; pop`-PIC sowie die volle `30/30` Win32-API-Sandbox auf 32-Bit x86.

```mermaid
flowchart LR
    SRC["Eigene C11-Quellen (sys_ops.c, toy_*.c, obf_bench.c)"] --> STAT["Statische Analyse (analyze_artifact.py, analysis/ 21 Berichte)"]
    SRC --> PE64["21 ungeschuetzte PE32+ DLLs (x86-64, 0x020B / 0x8664)"]
    SRC --> PE32["6 ungeschuetzte PE32 DLLs (x86-32, 0x010B / 0x014C)"]
    PE64 --> TA["Stdlib-Track (Triage, .pdata, COFF, Atlas, YARA, mini_x64_emu, SiMBA)"]
    PE32 --> TA
    PE64 --> TB["Optionaler .venv-Track (Unicorn 2.1.4, Capstone 5.0.9, Z3 5.5.0, pefile, LIEF 1.0)"]
    PE32 --> TB
    TA --> LIFT["Devirt & Deobf (Zero-Source VM-Lift, Loop-Reroll, CEGIS, KnownBits/SCCP)"]
    TB --> LIFT
    TB --> EMU32["x86-32 Spezifika (stdcall/cdecl/ST0, GDT FS:0 SEH, call $+5 PIC, abs-VA JTs)"]
    LIFT --> OUT["Verifizierte Ausgaben (SSA-LLVM-IR, C11 x64 & -m32, Z3 QF_BV unsat)"]
    EMU32 --> OUT
```

---

## 2. Vollständiger thematischer Index aller `101` RE-Lab-Vorberichte (`01`–`101`)

> **Statische Vorserie (`21` Berichte):** Alle rein statischen Analysen (`01`–`20` und `23`) zu PE32+ vs. Linux-ELF64, `OPT_*`-Bitmasken, Marker-Stilen und `protect.sh` sind vollständig in [analysis/00_index.md](../analysis/00_index.md) katalogisiert.
>
> **RE-Lab-Serie (`101 / 101` Vorberichte `01`–`101`, `0` fehlend, `0` Duplikate):**

### A. Grundlagen, Architektur, Meilensteine & Ziel-Szenarien (`12` Berichte)
- [01_hackyboiz_and_re_architecture.md](01_hackyboiz_and_re_architecture.md) · [02_custom_stack_vm_and_mba.md](02_custom_stack_vm_and_mba.md) · [07_opaque_predicates_and_cff_bench.md](07_opaque_predicates_and_cff_bench.md) · [29_complete_re_lab_master_report.md](29_complete_re_lab_master_report.md)
- [31_register_vm_vs_stack_vm.md](31_register_vm_vs_stack_vm.md) · [37_hybrid_vm_and_api_tracing.md](37_hybrid_vm_and_api_tracing.md) · [40_nested_two_layer_vm_emulation.md](40_nested_two_layer_vm_emulation.md) · [43_dynamic_api_resolution_emulation.md](43_dynamic_api_resolution_emulation.md)
- [46_pe_tls_callbacks_and_dllmain_order.md](46_pe_tls_callbacks_and_dllmain_order.md) · [49_pe_export_forwarding_and_delay_load.md](49_pe_export_forwarding_and_delay_load.md) · [59_documentation_guide_and_glossary.md](59_documentation_guide_and_glossary.md) · [89_milestone_w30_complete_guide.md](89_milestone_w30_complete_guide.md)

### B. Statische PE64-Struktur, CFG, ABI, Atlas, Tabellen & Triage (`25` Berichte)
- [04_windows_dll_cfg_and_deobf.md](04_windows_dll_cfg_and_deobf.md) · [11_cff_unflattening_and_opaque_detection.md](11_cff_unflattening_and_opaque_detection.md) · [20_binary_diff_and_similarity.md](20_binary_diff_and_similarity.md) · [26_api_hashing_and_stack_strings.md](26_api_hashing_and_stack_strings.md)
- [32_dominators_ssa_frontiers_and_loops.md](32_dominators_ssa_frontiers_and_loops.md) · [35_winpe_callgraph_and_data_xrefs.md](35_winpe_callgraph_and_data_xrefs.md) · [38_pe_struct_layout_and_abi_recovery.md](38_pe_struct_layout_and_abi_recovery.md) · [41_static_sig_and_pattern_matching.md](41_static_sig_and_pattern_matching.md)
- [44_control_dependence_graph_and_static_slice.md](44_control_dependence_graph_and_static_slice.md) · [47_x64_unwind_info_and_stack_frames.md](47_x64_unwind_info_and_stack_frames.md) · [50_pe_reloc_export_integrity_and_clones.md](50_pe_reloc_export_integrity_and_clones.md) · [53_pe_coff_metadata_rsrc_and_exports_db.md](53_pe_coff_metadata_rsrc_and_exports_db.md)
- [56_multi_feature_obf_and_vm_scorer.md](56_multi_feature_obf_and_vm_scorer.md) · [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md) · [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md) · [71_capstone_bindiff_and_master_index.md](71_capstone_bindiff_and_master_index.md)
- [74_milestone_w25_master_handbook.md](74_milestone_w25_master_handbook.md) · [77_pe_import_graph_and_api_surface.md](77_pe_import_graph_and_api_surface.md) · [80_pe_cross_dll_entropy_and_sections_atlas.md](80_pe_cross_dll_entropy_and_sections_atlas.md) · [83_pe_all16_dll_master_matrix_and_sync.md](83_pe_all16_dll_master_matrix_and_sync.md)
- [86_unified_pe_triage_cli_and_w29_sync.md](86_unified_pe_triage_cli_and_w29_sync.md) · [91_pe_coff_symbols_and_dwarf_crosscheck.md](91_pe_coff_symbols_and_dwarf_crosscheck.md) · [92_pe_func_boundary_consensus.md](92_pe_func_boundary_consensus.md) · [94_pe_crc32_and_lookup_table_recovery.md](94_pe_crc32_and_lookup_table_recovery.md) · [95_pe_all19_health_and_doc_sync.md](95_pe_all19_health_and_doc_sync.md)

### C. Emulation, Sandbox, Lifecycle, Taint, Multistage & Recovery (`22` Berichte)
- [05_windows_pe_emulation_blueprint.md](05_windows_pe_emulation_blueprint.md) · [08_x64_winpe_emulation_trace.md](08_x64_winpe_emulation_trace.md) · [10_emulating_obf_bench_and_t_ratio.md](10_emulating_obf_bench_and_t_ratio.md) · [13_emulating_impure_win32_apis.md](13_emulating_impure_win32_apis.md)
- [14_backward_taint_slicing.md](14_backward_taint_slicing.md) · [16_full_10_function_winpe_emulation.md](16_full_10_function_winpe_emulation.md) · [18_emulating_toy_vm_x64_dll.md](18_emulating_toy_vm_x64_dll.md) · [23_vm_interpreter_profiling_and_slice.md](23_vm_interpreter_profiling_and_slice.md)
- [28_dynamic_memory_forensics_and_iat_scan.md](28_dynamic_memory_forensics_and_iat_scan.md) · [33_emulating_toy_reg_vm_x64_dll.md](33_emulating_toy_reg_vm_x64_dll.md) · [52_pe_seh_and_unwind_handler_emu.md](52_pe_seh_and_unwind_handler_emu.md) · [55_pe_rsrc_tree_parsing_and_api_emu.md](55_pe_rsrc_tree_parsing_and_api_emu.md)
- [60_unicorn_capstone_vs_stdlib_bench.md](60_unicorn_capstone_vs_stdlib_bench.md) · [63_unicorn_coverage_diff_and_oracle.md](63_unicorn_coverage_diff_and_oracle.md) · [66_unicorn_taint_and_mem_rw_trace.md](66_unicorn_taint_and_mem_rw_trace.md) · [69_auto_vm_bytecode_extraction.md](69_auto_vm_bytecode_extraction.md)
- [70_unicorn_pe_mini_sandbox_all10.md](70_unicorn_pe_mini_sandbox_all10.md) · [76_unicorn_pe_loader_tls_eh_rsrc_fwd.md](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md) · [79_unicorn_smc_and_multistage_decrypt.md](79_unicorn_smc_and_multistage_decrypt.md) · [82_pe_rolling_string_decrypt_auto_recovery.md](82_pe_rolling_string_decrypt_auto_recovery.md)
- [85_unicorn_indirect_call_and_vtable_recovery.md](85_unicorn_indirect_call_and_vtable_recovery.md) · [88_encrypted_bytecode_vm_devirt.md](88_encrypted_bytecode_vm_devirt.md)

### D. Packer, Unpack-Pipeline, PE-Patching & Rebuilding (`6` Berichte)
- [22_custom_winpe_packer_and_oep_dump.md](22_custom_winpe_packer_and_oep_dump.md) · [25_pe_memory_dump_to_rebuilt_dll.md](25_pe_memory_dump_to_rebuilt_dll.md) · [58_pe_code_cave_detour_and_patch_verify.md](58_pe_code_cave_detour_and_patch_verify.md)
- [64_lief_vs_stdlib_pe_rebuild_and_diff.md](64_lief_vs_stdlib_pe_rebuild_and_diff.md) · [72_unicorn_oep_unpack_and_rebuild_pipeline.md](72_unicorn_oep_unpack_and_rebuild_pipeline.md) · [73_capstone_unicorn_cff_unflatten_verify.md](73_capstone_unicorn_cff_unflatten_verify.md)

### E. Lifting, Devirtualisierung, Deobfuskation & Loop-Rerolling (`23` Berichte)
- [03_symbolic_mba_and_llvm_lifter.md](03_symbolic_mba_and_llvm_lifter.md) · [06_native_x64_to_llvm_ir.md](06_native_x64_to_llvm_ir.md) · [09_trace_driven_x64_lifting.md](09_trace_driven_x64_lifting.md) · [12_deobf_mba_cff_traces_to_ir.md](12_deobf_mba_cff_traces_to_ir.md)
- [15_multi_trace_cfg_and_llvm_merge.md](15_multi_trace_cfg_and_llvm_merge.md) · [17_end_to_end_pipeline_and_bench.md](17_end_to_end_pipeline_and_bench.md) · [19_llvm_ir_to_c_decompiler.md](19_llvm_ir_to_c_decompiler.md) · [21_blackbox_x64_vm_devirtualization.md](21_blackbox_x64_vm_devirtualization.md)
- [27_llvm_style_ssa_passes_and_opt.md](27_llvm_style_ssa_passes_and_opt.md) · [30_symbolic_path_exploration_mini_angr.md](30_symbolic_path_exploration_mini_angr.md) · [34_symexec_auto_cfg_to_llvm_ir.md](34_symexec_auto_cfg_to_llvm_ir.md) · [36_blackbox_reg_vm_devirtualization.md](36_blackbox_reg_vm_devirtualization.md)
- [39_linear_mba_simba_synthesis.md](39_linear_mba_simba_synthesis.md) · [42_nested_and_affine_mba_deobf.md](42_nested_and_affine_mba_deobf.md) · [45_magic_multiplier_and_const_recovery.md](45_magic_multiplier_and_const_recovery.md) · [48_nested_two_layer_vm_devirtualization.md](48_nested_two_layer_vm_devirtualization.md)
- [51_unified_devirt_cli_and_bench.md](51_unified_devirt_cli_and_bench.md) · [54_trace_loop_rerolling_and_phi_recovery.md](54_trace_loop_rerolling_and_phi_recovery.md) · [75_unicorn_auto_dumped_vm_to_ir.md](75_unicorn_auto_dumped_vm_to_ir.md) · [81_learned_vm_disasm_to_llvm_ir.md](81_learned_vm_disasm_to_llvm_ir.md)
- [84_nested_vm_handler_semantics_to_ir.md](84_nested_vm_handler_semantics_to_ir.md) · [87_three_paradigm_devirt_comparison.md](87_three_paradigm_devirt_comparison.md) · [90_encrypted_vm_to_ir_and_z3.md](90_encrypted_vm_to_ir_and_z3.md)

### F. Formale Beweise, Z3-SymExec, CEGIS, KnownBits & Handler-Semantik (`7` Berichte)
- [24_formal_equivalence_and_smt2.md](24_formal_equivalence_and_smt2.md) · [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md) · [62_z3_symexec_and_opaque_proofs.md](62_z3_symexec_and_opaque_proofs.md) · [65_z3_cegis_mba_synthesis_and_index.md](65_z3_cegis_mba_synthesis_and_index.md)
- [68_z3_affine_and_modular_inv_proofs.md](68_z3_affine_and_modular_inv_proofs.md) · [78_z3_auto_vm_handler_semantics.md](78_z3_auto_vm_handler_semantics.md) · [93_z3_enc_vm_algebraic_simplifier.md](93_z3_enc_vm_algebraic_simplifier.md)

### G. 32-Bit Windows x86 (`PE32` / `i386`) — Anatomie, CFG, Devirt, `FS:[0]`-SEH & Sandbox (`6` Berichte, Wellen 33–34)
- [96_pe32_x86_mapper_and_calling_conventions.md](96_pe32_x86_mapper_and_calling_conventions.md) · [97_x86_32_obf_bench_and_capstone_cfg.md](97_x86_32_obf_bench_and_capstone_cfg.md) · [98_x86_32_pe32_anatomy_and_readme.md](98_x86_32_pe32_anatomy_and_readme.md)
- [99_x86_32_blackbox_vm_devirtualization.md](99_x86_32_blackbox_vm_devirtualization.md) · [100_x86_32_fs0_seh_chain_and_pic_emu.md](100_x86_32_fs0_seh_chain_and_pic_emu.md) · [101_x86_32_win32_all10_and_century_guide.md](101_x86_32_win32_all10_and_century_guide.md)

---

## 3. Vollständiges DLL-Inventar (`29` Windows-PE-DLLs, `29/29 CheckSum` gültig)

### 3.1 Eigene ungeschützte 64-Bit `PE32+` (`x86-64`, `0x020B` / `0x8664`) DLLs (`21` Artefakte)

| # | DLL | Größe (B) | `CheckSum` | `Exp` | `DIR64` | Rolle / Schwerpunkt |
|---:|---|---:|---|---:|---:|---|
| 1 | [../vmp_c_demo.dll](../vmp_c_demo.dll) | `135.741` | `0x00023306` | `10` | `24` | 10-Export-Referenz-DLL ohne SDK-Marker (`fn01..fn10`) |
| 2 | [../vmp_c_demo_sdk.dll](../vmp_c_demo_sdk.dll) | `137.291` | `0x00023d9f` | `10` | `24` | 10-Export-DLL inkl. `VMProtectBeginVirtualization` (`fn07`) |
| 3 | [../vmp_c_demo_sdk_all.dll](../vmp_c_demo_sdk_all.dll) | `141.297` | `0x0002cd8f` | `10` | `24` | 10-Export-DLL mit expliziten SDK-Markern (`M`/`V`/`U`) auf allen 10 Funktionen |
| 4 | [toy_stack_vm.dll](toy_stack_vm.dll) | `118.502` | `0x0002a8de` | `8` | `24` | 1-Byte-Opcode Stack-VM (`vm_pure_mix`, `vm_bitwise_func`) |
| 5 | [toy_reg_vm.dll](toy_reg_vm.dll) | `105.705` | `0x0001dba1` | `6` | `24` | 4-Byte-Wort 8-Register-3-Operanden-VM |
| 6 | [obf_bench.dll](obf_bench.dll) | `108.680` | `0x0001c173` | `6` | `24` | Clean vs. MBA vs. CFF + Opaque Predicates |
| 7 | [api_hash_demo.dll](api_hash_demo.dll) | `103.492` | `0x00023e60` | `5` | `24` | Harmlose Stack-Strings & API-Hashing (`FNV-1a`/`ROR13`/`DJB2`) |
| 8 | [toy_packed_demo.dll](toy_packed_demo.dll) | `104.016` | `0x00028ae3` | `4` | `24` | `.payld`-Sektion für Packer-, OEP-Dump- & Rebuild-Pipeline |
| 9 | [toy_vm_with_api_demo.dll](toy_vm_with_api_demo.dll) | `105.616` | `0x00025ab5` | `3` | `24` | Hybride Custom-VM mit `OP_CALL_API` & Win32-API-Tracing |
| 10 | [toy_nested_vm_demo.dll](toy_nested_vm_demo.dll) | `105.242` | `0x00022e79` | `2` | `28` | 2-Layer Nested VM (`Outer RegVM -> Inner StackVM`) |
| 11 | [toy_dynload_demo.dll](toy_dynload_demo.dll) | `103.883` | `0x00023b7f` | `2` | `24` | Dynamische API-Auflösung (`LoadLibraryA` + `GetProcAddress`) |
| 12 | [toy_tls_demo.dll](toy_tls_demo.dll) | `103.791` | `0x00029499` | `2` | `26` | PE64-TLS-Callbacks vor `DllMain` (`"12M"`) |
| 13 | [toy_fwd_provider.dll](toy_fwd_provider.dll) | `103.313` | `0x00024e1f` | `2` | `24` | Export-Provider + `368 B` `.text`-Code-Cave |
| 14 | [toy_fwd_proxy.dll](toy_fwd_proxy.dll) | `126.862` | `0x000284c8` | `3` | `27` | `2` Export-Forwarder + `Entry 13` Delay-Import |
| 15 | [toy_eh_demo.dll](toy_eh_demo.dll) | `103.431` | `0x0001ae4f` | `4` | `24` | Table-based SEH (`UNW_FLAG_EHANDLER`, `RtlVirtualUnwind`) |
| 16 | [toy_rsrc_demo.dll](toy_rsrc_demo.dll) | `106.185` | `0x0001c1d0` | `2` | `24` | `.rsrc`-Baum (`RT_VERSION`, `RT_MANIFEST`, `RT_RCDATA`) |
| 17 | [toy_multistage_demo.dll](toy_multistage_demo.dll) | `106.527` | `0x000292d9` | `2` | `24` | 2-Stage Rolling-Key + `0x00`-Wipe-Epochen |
| 18 | [toy_str_enc_demo.dll](toy_str_enc_demo.dll) | `106.637` | `0x00022495` | `4` | `26` | 4-Idiom String-Obfuskation (`0/5` Disk-Leaks) |
| 19 | [toy_vtable_demo.dll](toy_vtable_demo.dll) | `106.798` | `0x00028ba5` | `3` | `35` | `.rdata`-VTables (`2 × 3`) & Indirect-Call-Recovery |
| 20 | [toy_enc_vm_demo.dll](toy_enc_vm_demo.dll) | `106.440` | `0x00021bb6` | `2` | `24` | Encrypted-Bytecode-VM (`stride=4 B`, `HALT_WIPE`) |
| 21 | [toy_tables_demo.dll](toy_tables_demo.dll) | `110.788` | `0x0001b352` | `5` | `24` | `.rdata`-Tabellen (`CRC32`, `CRC32C`, 1-Bit-Diff `[206]^=1`, `Base64`, `1 KB` Decoy) |

### 3.2 Eigene ungeschützte 32-Bit `PE32` (`x86-32` / `i386`, `0x010B` / `0x014C`) DLLs (`6` Artefakte, Wellen 33–34)

| # | DLL | Größe (B) | `CheckSum` | `Exp` | `HIGHLOW` | Rolle / Schwerpunkt |
|---:|---|---:|---|---:|---:|---|
| 22 | [toy_cconv_x86.dll](toy_cconv_x86.dll) | `95.960` | `0x00024336` | `5` | `224` | `cdecl`, `stdcall` (`ret 8`), `fastcall` (`ret 4`), `thiscall` (`ret 4`), `EDX:EAX` (`ret64`) |
| 23 | [obf_bench_x86.dll](obf_bench_x86.dll) | `101.109` | `0x000211e6` | `6` | `239` (`+1` Pad) | 32-Bit Clean/MBA/CFF, abs-VA-Jump-Tables (`0x10005044`/`0x10005060`), `+__umoddi3` |
| 24 | [toy_stack_vm_x86.dll](toy_stack_vm_x86.dll) | `99.505` | `0x00019d13` | `8` | `314` | 32-Bit Stack-VM (`STACK_VM_1B`, identischer `Imphash` zu PE64, `COFF _-Prefix 57/57`) |
| 25 | [vmp_c_demo_x86.dll](vmp_c_demo_x86.dll) | `109.637` | `0x00022b49` | `10` | `275` (`+1` Pad) | 32-Bit 10-Export-Win32-DLL (`stdcall`/`cdecl`/`__udivdi3`/`__umoddi3`/x87 `ST(0)`) |
| 26 | [toy_reg_vm_x86.dll](toy_reg_vm_x86.dll) | `98.309` | `0x00023207` | `6` | `298` (`+2` Pad) | 32-Bit Register-VM (`REG_VM_4B`, Black-Box-Devirt `x86-32 == x86-64` Z3 `unsat`) |
| 27 | [toy_seh_pic_x86.dll](toy_seh_pic_x86.dll) | `95.933` | `0x0002061a` | `3` | `220` (`+2` Pad) | `FS:[0x00]`-SEH-Chain (`AV`/`Div0`/Unhandled) & `call $+5; pop`-PIC (`0 HIGHLOW` im Block) |

### 3.3 Geschützte Referenz-Artefakte *(ausschließlich rein statisch in `analysis/` inspiziert)*

- **Windows `PE32+` (`dist_win/`):** [../dist_win/vmp_c_demo_sdk_protected.dll](../dist_win/vmp_c_demo_sdk_protected.dll) (`1.108.992 B`, `CS=0x0011ad11`, `8 DIR64`), [../dist_win/vmp_c_demo_sdk_all_protected.dll](../dist_win/vmp_c_demo_sdk_all_protected.dll) (`1.164.800 B`, `CS=0x00129f12`, `8 DIR64`).
- **Linux `ELF64` (Root & `dist/`):** [../libvmp_c_demo.so](../libvmp_c_demo.so) (`47.448 B`), [../libvmp_c_demo_sdk.so](../libvmp_c_demo_sdk.so) (`48.112 B`), [../libvmp_c_demo_sdk_all.so](../libvmp_c_demo_sdk_all.so) (`50.120 B`) sowie [../dist/libvmp_c_demo_sdk_protected.so](../dist/libvmp_c_demo_sdk_protected.so) (`938.352 B`).

---

## 4. Direkter Architekturvergleich: `x86-32 (PE32)` vs. `x86-64 (PE32+)`

Die Wellen 33–34 (`96_`–`101_`) liefern auf identischen C-Quellen den direkten empirischen Vergleich beider Windows-Architekturen:

| Dimension | 32-Bit Windows x86 (`PE32` / `i386`) | 64-Bit Windows x64 (`PE32+` / `AMD64`) | Beleg / Bericht |
|---|---|---|---|
| **Header & `OptionalHeader`** | `Magic=0x010B`, `Machine=0x014C`, **`96 B` fix / `224 B` total**, **`BaseOfData`** vorhanden, `4 B` `ImageBase` (`0x10000000`), `DllChars=0x0140` | `Magic=0x020B`, `Machine=0x8664`, **`112 B` fix / `240 B` total**, kein `BaseOfData`, `8 B` `ImageBase` (`0x180000000`), `DllChars=0x0160` (`+HIGH_ENTROPY_VA`) | [98_](98_x86_32_pe32_anatomy_and_readme.md) |
| **IAT / TLS / Sections** | **`4 B`-Thunks** (Ordinal-Bit `0x80000000`), `TLS = 24 B`, `18` Sections (kein `.pdata`/`.xdata`) | **`8 B`-Thunks** (`0x8000000000000000`), `TLS = 40 B`, `20` Sections (inkl. `.pdata`/`.xdata`) | [96_](96_pe32_x86_mapper_and_calling_conventions.md), [98_](98_x86_32_pe32_anatomy_and_readme.md) |
| **Basisrelokationen & PIC** | **`220..314 × HIGHLOW (3)`** (`9–13×` mehr mangels RIP-rel!); PIC erfordert **`call $+5; pop reg`** (`e8 00 00 00 00`) | **`24..35 × DIR64 (10)`** (fast nur `.rdata`/`.tls`-Tabellen; Code nutzt `[rip + disp32]`) | [97_](97_x86_32_obf_bench_and_capstone_cfg.md), [98_](98_x86_32_pe32_anatomy_and_readme.md), [100_](100_x86_32_fs0_seh_chain_and_pic_emu.md) |
| **CFF- & Switch-Jump-Tables** | Absolute 32-Bit-VA-Tabellen (`jmp [reg*4 + 0x10005044]`) mit je einem `HIGHLOW`-Eintrag pro Case (`7/7` + `9/9`) | RIP-relative Offset-/RVA-Tabellen + `lea rdx, [rip+...]` ohne Code-Relocs | [67_](67_capstone_cfg_and_xref_crosscheck.md), [97_](97_x86_32_obf_bench_and_capstone_cfg.md) |
| **Structured Exception Handling** | **Dynamische Stack-Kette über `FS:[0x00]`** (`{Next, Handler}`, erfordert in `UC_MODE_32` echte **GDT + `FS=0x18` → TEB32**) | **Statische Tabellendaten** in `.pdata`/`.xdata` (`RUNTIME_FUNCTION` + `UNWIND_INFO`, `RtlVirtualUnwind`) | [47_](47_x64_unwind_info_and_stack_frames.md), [52_](52_pe_seh_and_unwind_handler_emu.md), [100_](100_x86_32_fs0_seh_chain_and_pic_emu.md) |
| **Calling Conventions & Structs** | Koexistenz aus **`cdecl`**, **`stdcall` (`ret 4*N`)**, **`fastcall` (`ECX/EDX`)**, **`thiscall` (`ECX`)**; `SYSTEM_INFO = 36 B` (`cpus @ +20`); COFF-Symbole `100 %` `_`-präfigiert | Einheitliches MS-x64-ABI (`RCX, RDX, R8, R9` + `32 B` Shadow-Space); `SYSTEM_INFO = 48 B` (`cpus @ +32`); Exporte ohne `_` | [96_](96_pe32_x86_mapper_and_calling_conventions.md), [98_](98_x86_32_pe32_anatomy_and_readme.md), [101_](101_x86_32_win32_all10_and_century_guide.md) |
| **64-Bit-Arithmetik & FPU** | `uint64_t` als 2 Stack-Dwords, Rückgabe **`EDX:EAX`**, Division über **`libgcc_s_dw2-1.dll!__udivdi3`/`__umoddi3`**; `double` in **x87 `ST(0)` (`80-Bit` → `1 ULP` bei $\sqrt{128}$)** | Native `64-Bit`-Register & `div r64`; `double` in **SSE2 `XMM0` (`64-Bit` IEEE-754)** | [97_](97_x86_32_obf_bench_and_capstone_cfg.md), [101_](101_x86_32_win32_all10_and_century_guide.md) |
| **VM-Traces & Formale Äquivalenz** | Stack-VM `0,75×` kürzeres `T'` (`2566 vs 3436`), aber **`1,30–3,00×` mehr Stack-R/W**; **Z3 `QF_BV` `unsat` beweist `4/4` `IR_x86 == IR_x64`** | Mehr GP-Register (`R8..R15`) halbieren bis dritteln den Stack-Traffic in der Register-VM (`81 vs 243`) | [66_](66_unicorn_taint_and_mem_rw_trace.md), [99_](99_x86_32_blackbox_vm_devirtualization.md) |

---

## 5. Praxis-Quickstart & Entscheidungsmatrix

### 5.1 Setup & Volltestlauf

```bash
# Optionales .venv fuer Unicorn 2.1.4, Capstone 5.0.9, Z3 5.5.0, pefile & LIEF 1.0 (kein sudo)
python3 -m venv .venv && .venv/bin/pip install -r re_lab/requirements-re.txt

# Gesamte Testsuite ausfuehren (verifiziert: 96/96 Suiten, 342/342 Tests OK)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root
```

### 5.2 Welches Werkzeug für welche Aufgabe? (PE64 & PE32)

Präfix jeweils `PYTHONDONTWRITEBYTECODE=1 python3 -B`:

| Fragestellung / Ziel | Empfohlenes Werkzeug & Kommando |
|---|---|
| **Geschützte/ungeschützte PE32+/ELF64 rein statisch vergleichen** | `./analyze_artifact.py --compare vmp_c_demo_sdk.dll dist_win/vmp_c_demo_sdk_protected.dll` |
| **Ein-Befehl-Triage-Dossier für eine PE64-DLL** | `re_lab/pe_one_shot_triage.py --dynamic --markdown` |
| **19-DLL Gesundheits-, `pefile`-Imphash- & COFF-`nm`-Matrix** | `re_lab/pe_all19_health_check.py --summary` |
| **PE32 (`x86-32`) vs. PE32+ (`x64`) Anatomie + `pefile`/`LIEF`-Check** | `re_lab/pe32_static_analyzer.py --summary` |
| **4-Signal-Funktionsgrenzen-Konsens (`strip --strip-all` `Δ=0`)** | `re_lab/pe_func_boundary_consensus.py --summary --strip-check` |
| **`.rdata`-Lookup-Tabellen (`CRC32`/`CRC32C`/`Base64` + 1-Bit-Diff)** | `re_lab/pe_rdata_table_scanner.py --summary` |
| **64-Bit Win32-API-Sandbox (`fn01..fn10` × 3 Profile, Unicorn 2)** | `re_lab/unicorn_win32_sandbox.py --profile all --compare-stdlib` |
| **32-Bit Win32-API-Sandbox (`fn01..fn10` × 3 Profile vs. x64)** | `re_lab/pe32_win32_sandbox_all10.py --profile all --compare-x64` |
| **32-Bit Calling-Conventions (`cdecl`/`stdcall`/`fastcall`/`thiscall`/`ret64`)** | `re_lab/pe32_emu_harness.py --json` |
| **32-Bit `FS:[0]`-SEH-Chain (GDT) & `call $+5; pop`-PIC emulieren** | `re_lab/pe32_seh_pic_emulator.py --json` |
| **32-Bit `CS_MODE_32`-CFG & abs-VA-Jump-Tables vs. x64** | `re_lab/pe32_cfg_and_arch_diff.py --summary` |
| **64-Bit 3-Paradigmen-Devirtualisierung (`18/18` Z3-`unsat`)** | `re_lab/devirt_paradigm_bench.py --json` |
| **Encrypted-Bytecode-VM (`HALT_WIPE`) → SSA-IR → C11 → Z3** | `re_lab/enc_vm_devirt_lifter.py --json` |
| **32-Bit Black-Box-VM-Devirt (`gcc -m32` + Z3 `x86-32 == x86-64`)** | `re_lab/pe32_vm_blackbox_devirt.py --target all --json` |
| **Z3-CEGIS-MBA-Synthese / `KnownBits`+`Interval`+`SCCP`-Optimizer** | `re_lab/z3_cegis_deobf.py --bench` · `re_lab/llvm_knownbits_optimizer.py --bench` |

---

## 6. Wichtigste technische Befunde, Stolpersteine & Leitplanken

1. **Unicorn `UC_MODE_32` Segmentierung (`FS:[0]`-SEH) & x87-`ST(0)`:** In 32-Bit Protected Mode ist `UC_X86_REG_FS_BASE` wirkungslos (`UC_ERR_ARG`); erst eine echte **32-Bit-GDT (`GDTR`, `CPL=0`-Selektoren `DS=ES=SS=0x10`, `FS=0x18 → TEB32`)** aktiviert `%fs:0x0` ([100_](100_x86_32_fs0_seh_chain_and_pic_emu.md)). Ebenso darf x87-`ST(0)` nicht blind über `UC_X86_REG_FP0` geschrieben werden (`TOP`-Dekrement im `FPSW = 0x3800`), sondern über echte `fldl`/`fstpl`-Trampoline; bei irrationalen Zwischenwerten ($\sqrt{128}$) erzeugt 80-Bit-x87 gegenüber 64-Bit-SSE2 eine exakt erklärbare `1-ULP`-Abweichung ([101_](101_x86_32_win32_all10_and_century_guide.md)).
2. **Unicorn JIT-Speedup vs. Python-Hook-Overhead:** Unhooked Unicorn-JIT beschleunigt reine Ausführung um **`144×` (`60_`) bis `586×` (`72_`)** gegenüber Pure-Python; dichtes Per-Instruction-Tracing über `UC_HOOK_CODE` kehrt den Vorteil durch ctypes-Callback-Overhead jedoch um (`~3,6×` langsamer) — Hooks deshalb gezielt auf `IAT_TRAP`-Seiten, Dispatcher-Hubs oder `MEM_WRITE`-Fenster begrenzen.
3. **`LIEF 1.0.0` `PE.Builder`-Eigenheiten:** `PE.Builder` lässt `OptionalHeader.CheckSum = 0`, verwirft COFF-Symboltabellen-Pointer ohne Strip-Update und benötigt bei synthetischem Import-Rebuilding sorgfältige Thunk-Ausrichtung; unsere Stdlib-Rebuilder korrigieren Reverse-Relocs und `CheckSum` deterministisch nach ([64_](64_lief_vs_stdlib_pe_rebuild_and_diff.md), [72_](72_unicorn_oep_unpack_and_rebuild_pipeline.md)).
4. **Z3-Skalierung (`QF_BV` vs. `QF_LIA` & Hensel-Induktion):** Bit-Blasting großer 32/64-Bit-Polynome oder Divisionen kann in direktem `QF_BV` timeouten; für Granlund-Montgomery-Division löst `QF_LIA` ([57_](57_z3_formal_equivalence_and_mba_synth.md)) und für Permutationspolynome über $\mathbb{Z}/2^{32,64}\mathbb{Z}$ **Z3-Hensel-Induktion** (`BV2`-Bijektivität + ungerade Ableitung in `5–7 ms`, [68_](68_z3_affine_and_modular_inv_proofs.md)) das Problem exakt.
5. **VMProtect 3.12.0 CLI-/Lua-Stolpersteine (statische Serie):** Explizite SDK-Marker sperren `COMPILATION_MODE`; `fn:setCompilationType()` und `core:setVMSectionName()` sind stille Lua-No-Ops (erst XML-`<Procedures>` bzw. `VMCodeSectionName` wirken); `<DLLBox>` verlangt `Options="1"` statt `Action="1"`; `OPT_IMPORT_PROTECTION` wirkt auf PE, nicht auf Linux-ELF ([analysis/00_index.md](../analysis/00_index.md)).
6. **Ethische & technische Leitplanken:** Das gesamte Projekt arbeitet ausschließlich auf eigenen, harmlosen C-Demo-Artefakten — **0** Disassemblierung oder Emulation von VMProtect-eigenen Binaries/VM-Runtimes, **0** Anti-Debug-/AV-Evasion-/Lizenz-Bypasses, **0** systemweite Paketinstallationen und **0** Python-Bytecode-Rückstände außerhalb `.venv/`.
