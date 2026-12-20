# 74 – Meilenstein-Master-Handbuch (RE-Lab Welle 25, Berichte `01`–`71`)

Dieses Handbuch konsolidiert den kompletten Stand des **`re_lab/`-Reverse-Engineering-Labors bis einschließlich Welle 24** (`68/68` Testsuiten, `259/259` Tests OK, **alle 71 Berichte `01`–`71`**) sowie die Architektur der optionalen `.venv/`-Beschleuniger. Es dient als primärer Einstieg neben [`re_lab/README.md`](README.md) und dem älteren Glossar-Handbuch [59_documentation_guide_and_glossary.md](59_documentation_guide_and_glossary.md).

> [!NOTE]
> **Parallele Welle-25-Arbeiten (hier noch ohne Direktlinks):**
> - `72_unicorn_oep_unpack_and_rebuild_pipeline.md` — End-to-End Unicorn-2 Unpack-, OEP-Dump-, Rebuild- & Re-Emulations-Pipeline (in Arbeit, W25).
> - `73_capstone_unicorn_cff_unflatten_verify.md` — Binärebene-CFF-Dead-Branch-Trap-Patcher (`0xCC`) & Unicorn-2-Verifikation (in Arbeit, W25).

---

## 1. Zweigleisige Architektur (Stdlib-Kern vs. optionales `.venv/`)

Alle **Kernwerkzeuge (Track A)** laufen vollständig ohne Drittpakete mit Standard-`python3` und System-Binutils. Die ab Welle 20 eingeführte, streng isolierte Projekt-`.venv/` (**Track B**, Pins in [`requirements-re.txt`](requirements-re.txt), *kein* `sudo`/systemweites `pip`) ergänzt formale Beweise, JIT-Emulation, In-Process-Disassembly und unabhängige PE-Parser-Kreuzvalidierung; die Track-B-Skripte delegieren unter System-`python3` automatisch an `.venv/bin/python -B` (`--no-venv` deaktiviert dies).

```mermaid
flowchart LR
    DLL["Eigene PE64-DLLs (15 W19-DLLs)"] --> A1["Track A: Pure-Python-Stdlib"]
    DLL --> B1["Track B: Optionale Projekt-.venv"]
    A1 --> A2["PE-Triage, Integrity, .pdata, YARA, Scorer"]
    A1 --> A3["objdump-CFG, Dom, CDG, CallGraph, ABI"]
    A1 --> A4["mini_x64_emu (IAT, TLS, SEH, .rsrc, Reroll)"]
    A1 --> A5["Devirt, SiMBA, Magic-Div, IR -> C11 / SMT2"]
    B1 --> B2["Z3 5.5.0: QF_BV, Opaque, CEGIS, PermPoly"]
    B1 --> B3["Unicorn 2.1.4: JIT, Fuzzer, Taint, Sandbox, Auto-VM"]
    B1 --> B4["Capstone 5.0.9: In-Process-CFG & WL-BinDiff"]
    B1 --> B5["pefile & LIEF 1.0.0: Crosscheck & PE.Builder-Lab"]
    A5 --> OUT["Reproduzierbare Artefakte & 68+ Testsuiten"]
    B2 --> OUT
    B3 --> OUT
    B4 --> OUT
    B5 --> OUT
```

### Schnelles `.venv`-Setup (optional, nur für Track B)

```bash
python3 -m venv .venv
.venv/bin/pip install -r re_lab/requirements-re.txt   # capstone==5.0.9, lief==1.0.0, pefile==2024.8.26, unicorn==2.1.4, z3-solver==5.5.0.0
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root
```

---

## 2. Vollständiger thematischer Index (`01`–`71`, `0` fehlend)

### A. Grundlagen, Architektur & Ziel-VMs (`11` Berichte)
- [01_hackyboiz_and_re_architecture.md](01_hackyboiz_and_re_architecture.md) · [02_custom_stack_vm_and_mba.md](02_custom_stack_vm_and_mba.md) · [07_opaque_predicates_and_cff_bench.md](07_opaque_predicates_and_cff_bench.md) · [29_complete_re_lab_master_report.md](29_complete_re_lab_master_report.md)
- [31_register_vm_vs_stack_vm.md](31_register_vm_vs_stack_vm.md) · [37_hybrid_vm_and_api_tracing.md](37_hybrid_vm_and_api_tracing.md) · [40_nested_two_layer_vm_emulation.md](40_nested_two_layer_vm_emulation.md)
- [43_dynamic_api_resolution_emulation.md](43_dynamic_api_resolution_emulation.md) · [46_pe_tls_callbacks_and_dllmain_order.md](46_pe_tls_callbacks_and_dllmain_order.md) · [49_pe_export_forwarding_and_delay_load.md](49_pe_export_forwarding_and_delay_load.md) · [59_documentation_guide_and_glossary.md](59_documentation_guide_and_glossary.md)

### B. Statische PE64-Struktur, CFG, ABI & Forensik (`15` Berichte)
- [04_windows_dll_cfg_and_deobf.md](04_windows_dll_cfg_and_deobf.md) · [11_cff_unflattening_and_opaque_detection.md](11_cff_unflattening_and_opaque_detection.md) · [20_binary_diff_and_similarity.md](20_binary_diff_and_similarity.md) · [26_api_hashing_and_stack_strings.md](26_api_hashing_and_stack_strings.md)
- [32_dominators_ssa_frontiers_and_loops.md](32_dominators_ssa_frontiers_and_loops.md) · [35_winpe_callgraph_and_data_xrefs.md](35_winpe_callgraph_and_data_xrefs.md) · [38_pe_struct_layout_and_abi_recovery.md](38_pe_struct_layout_and_abi_recovery.md) · [41_static_sig_and_pattern_matching.md](41_static_sig_and_pattern_matching.md)
- [44_control_dependence_graph_and_static_slice.md](44_control_dependence_graph_and_static_slice.md) · [47_x64_unwind_info_and_stack_frames.md](47_x64_unwind_info_and_stack_frames.md) · [50_pe_reloc_export_integrity_and_clones.md](50_pe_reloc_export_integrity_and_clones.md) · [53_pe_coff_metadata_rsrc_and_exports_db.md](53_pe_coff_metadata_rsrc_and_exports_db.md)
- [56_multi_feature_obf_and_vm_scorer.md](56_multi_feature_obf_and_vm_scorer.md) · [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md) · [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md)

### C. Emulation, Sandbox, Coverage, Taint & Memory-Forensik (`17` Berichte)
- [05_windows_pe_emulation_blueprint.md](05_windows_pe_emulation_blueprint.md) · [08_x64_winpe_emulation_trace.md](08_x64_winpe_emulation_trace.md) · [10_emulating_obf_bench_and_t_ratio.md](10_emulating_obf_bench_and_t_ratio.md) · [13_emulating_impure_win32_apis.md](13_emulating_impure_win32_apis.md)
- [14_backward_taint_slicing.md](14_backward_taint_slicing.md) · [16_full_10_function_winpe_emulation.md](16_full_10_function_winpe_emulation.md) · [18_emulating_toy_vm_x64_dll.md](18_emulating_toy_vm_x64_dll.md) · [23_vm_interpreter_profiling_and_slice.md](23_vm_interpreter_profiling_and_slice.md)
- [28_dynamic_memory_forensics_and_iat_scan.md](28_dynamic_memory_forensics_and_iat_scan.md) · [33_emulating_toy_reg_vm_x64_dll.md](33_emulating_toy_reg_vm_x64_dll.md) · [52_pe_seh_and_unwind_handler_emu.md](52_pe_seh_and_unwind_handler_emu.md) · [55_pe_rsrc_tree_parsing_and_api_emu.md](55_pe_rsrc_tree_parsing_and_api_emu.md)
- [60_unicorn_capstone_vs_stdlib_bench.md](60_unicorn_capstone_vs_stdlib_bench.md) · [63_unicorn_coverage_diff_and_oracle.md](63_unicorn_coverage_diff_and_oracle.md) · [66_unicorn_taint_and_mem_rw_trace.md](66_unicorn_taint_and_mem_rw_trace.md) · [69_auto_vm_bytecode_extraction.md](69_auto_vm_bytecode_extraction.md) · [70_unicorn_pe_mini_sandbox_all10.md](70_unicorn_pe_mini_sandbox_all10.md)

### D. Packer, PE-Patching, Rebuilding & BinDiff (`5` Berichte)
- [22_custom_winpe_packer_and_oep_dump.md](22_custom_winpe_packer_and_oep_dump.md) · [25_pe_memory_dump_to_rebuilt_dll.md](25_pe_memory_dump_to_rebuilt_dll.md) · [58_pe_code_cave_detour_and_patch_verify.md](58_pe_code_cave_detour_and_patch_verify.md) · [64_lief_vs_stdlib_pe_rebuild_and_diff.md](64_lief_vs_stdlib_pe_rebuild_and_diff.md) · [71_capstone_bindiff_and_master_index.md](71_capstone_bindiff_and_master_index.md)

### E. Lifting, Devirtualisierung, Deobfuskation & Loop-Rerolling (`18` Berichte)
- [03_symbolic_mba_and_llvm_lifter.md](03_symbolic_mba_and_llvm_lifter.md) · [06_native_x64_to_llvm_ir.md](06_native_x64_to_llvm_ir.md) · [09_trace_driven_x64_lifting.md](09_trace_driven_x64_lifting.md) · [12_deobf_mba_cff_traces_to_ir.md](12_deobf_mba_cff_traces_to_ir.md)
- [15_multi_trace_cfg_and_llvm_merge.md](15_multi_trace_cfg_and_llvm_merge.md) · [17_end_to_end_pipeline_and_bench.md](17_end_to_end_pipeline_and_bench.md) · [19_llvm_ir_to_c_decompiler.md](19_llvm_ir_to_c_decompiler.md) · [21_blackbox_x64_vm_devirtualization.md](21_blackbox_x64_vm_devirtualization.md)
- [27_llvm_style_ssa_passes_and_opt.md](27_llvm_style_ssa_passes_and_opt.md) · [30_symbolic_path_exploration_mini_angr.md](30_symbolic_path_exploration_mini_angr.md) · [34_symexec_auto_cfg_to_llvm_ir.md](34_symexec_auto_cfg_to_llvm_ir.md) · [36_blackbox_reg_vm_devirtualization.md](36_blackbox_reg_vm_devirtualization.md)
- [39_linear_mba_simba_synthesis.md](39_linear_mba_simba_synthesis.md) · [42_nested_and_affine_mba_deobf.md](42_nested_and_affine_mba_deobf.md) · [45_magic_multiplier_and_const_recovery.md](45_magic_multiplier_and_const_recovery.md) · [48_nested_two_layer_vm_devirtualization.md](48_nested_two_layer_vm_devirtualization.md) · [51_unified_devirt_cli_and_bench.md](51_unified_devirt_cli_and_bench.md) · [54_trace_loop_rerolling_and_phi_recovery.md](54_trace_loop_rerolling_and_phi_recovery.md)

### F. Formale Beweise, Z3-SymExec & CEGIS-Synthese (`5` Berichte)
- [24_formal_equivalence_and_smt2.md](24_formal_equivalence_and_smt2.md) · [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md) · [62_z3_symexec_and_opaque_proofs.md](62_z3_symexec_and_opaque_proofs.md) · [65_z3_cegis_mba_synthesis_and_index.md](65_z3_cegis_mba_synthesis_and_index.md) · [68_z3_affine_and_modular_inv_proofs.md](68_z3_affine_and_modular_inv_proofs.md)

*(Summenkontrolle: `11 + 15 + 17 + 5 + 18 + 5 = 71` Berichte; jeder Dateiname `01`–`71` ist genau einmal verlinkt.)*

---

## 3. Entscheidungsmatrix: Welches Werkzeug für welches RE-Problem?

Alle CLI-Flags wurden gegen `--help` geprüft (Präfix jeweils `PYTHONDONTWRITEBYTECODE=1 python3 -B`):

| RE-Problem / Fragestellung | Werkzeug & geprüfter Aufruf | Track |
|---|---|---|
| Schnelle PE-Triage (Header, DataDirs, Overlay, Imphash) | `re_lab/pe_metadata_triage.py --summary --imphash` | A |
| Integrität, `CheckSum`, Anomalien & Cross-DLL-Clones | `re_lab/pe_integrity_and_clone_cluster.py --audit --clusters` | A |
| Obfuskations-/VM-Scoring (`0`–`100`, erklärbar) | `re_lab/pe_obf_heuristic_scorer.py --summary` | A |
| Defensive Wildcard-/Entropie-Signaturen (`0 FP`) | `re_lab/pe_yara_style_rules.py --scan-repo` | A |
| PE64-Parser gegen `pefile` & `LIEF` kreuzprüfen | `re_lab/pe_parsers_crosscheck.py --summary` | B |
| `objdump`-freier CFG / Loops / JTs (auch stripped) | `re_lab/capstone_cfg_builder.py --bench` | B |
| Register-/Adress-invarianter CFG-BinDiff (WL vs. N-Gram) | `re_lab/capstone_wl_cfg_diff.py --bench` | B |
| End-to-End-Devirtualisierung (`8` Funktionen → IR → C11) | `re_lab/devirt_pipeline.py --target all --json` | A |
| Flache Schleifen-Traces zurückrollen (`phi`, IVs) | `re_lab/trace_loop_reroller.py --target all --json` | A |
| Unicorn-2-JIT-Speedup & Capstone-5-Trace-Parität | `re_lab/unicorn_capstone_backend.py --target all --compare-stdlib` | B |
| Differential-Fuzzing (`65.000` Execs) & `UC_HOOK_BLOCK`-Cov. | `re_lab/unicorn_diff_fuzzer.py --runs 5000 --target all` | B |
| Dynamisches Memory-Profiling & Byte-Level-Taint | `re_lab/unicorn_mem_taint_tracker.py --target all` | B |
| Strikt black-box VM-Erkennung & Bytecode-Dumping | `re_lab/auto_vm_dumper_and_disasm.py --target all` | B |
| `fn01..fn10` × 3 Hardware-Profile in Unicorn-2-Sandbox | `re_lab/unicorn_win32_sandbox.py --profile all --compare-stdlib` | B |
| PE64-Detour-Patching (`cave` / `.patch`) & Live-Verify | `re_lab/pe_detour_and_patcher.py --mode section` | A |
| `LIEF` `PE.Builder`-Tücken vs. Stdlib-Patcher testen | `re_lab/lief_pe_manipulator_lab.py --json` | B |
| `.smt2`-, 42-MBA- & Magic-Div-Äquivalenz (`unsat`) | `re_lab/z3_formal_verifier.py --proofs --mba --magic-div` | B |
| Opaque Predicates (`BV32`/`BV64`) & Branch-Witnesses | `re_lab/z3_opaque_and_symexec.py --opaque --witnesses --verify-live` | B |
| Regel-/Lookup-freie CEGIS-Synthese minimaler MBAs | `re_lab/z3_cegis_deobf.py --bench` | B |
| Affine Maps, Permutationspolynome & Hash-Inversion | `re_lab/z3_perm_poly_and_affine_prover.py --bench --invert-hash` | B |

---

## 4. Master-Benchmark-Übersicht (verifizierte Kennzahlen)

| Meilenstein / Messung | Quelle | Belegter Messwert |
|---|---|---|
| End-to-End Devirtualisierung (`8` Funktionen) | [51_](51_unified_devirt_cli_and_bench.md) | **`21.550` x64-Schritte → `112 → 111` IR-Insts → `40` C11-Zeilen** (`-99,48 %`, `8/8` AST/SMT/GCC/Parität OK) |
| Loop-Rerolling (`fn02` / `demo_hash_fnv1a`) | [54_](54_trace_loop_rerolling_and_phi_recovery.md) | **`-92,86 %`** (`196 → 14` Body) bzw. **`-92,31 %`** (`91 → 7` Body); `fn04` korrekt `no_loop` |
| Unicorn-2-JIT vs. Pure-Python (`18/18` Fälle) | [60_](60_unicorn_capstone_vs_stdlib_bench.md) | **`144,3×` Speedup** (`1,49 ms` vs. `214,93 ms`, `21.821` Schritte, `0` Divergenz) |
| Unicorn-2 Diff-Fuzzer & `UC_HOOK_BLOCK` | [63_](63_unicorn_coverage_diff_and_oracle.md) | **`65.000` Execs, `12.111 execs/s`**, `0` Mismatches; Köder `B24..B28` / `B28..B32` = `0` Hits; 1-Byte-RAM-Mutation `48/50` gefangen |
| Unicorn-2 Win32-Sandbox (`fn01..fn10` × 3) | [70_](70_unicorn_pe_mini_sandbox_all10.md) | **`30/30` bit-exakt** (`108` API-Calls), **`3,8×` Speedup** (`46,27 ms` vs. `174,50 ms`) |
| Capstone-5 In-Process-CFG vs. `objdump` | [67_](67_capstone_cfg_and_xref_crosscheck.md) | **`10/10 EXACT`**, **`4,9×` Speedup** (`63,59 ms` vs. `309,64 ms`), `5/5` gehoistete JTs, stripped identisch |
| Capstone-5 WL-CFG-BinDiff (`k=3`) | [71_](71_capstone_bindiff_and_master_index.md) | `clean_mix vs. fn04` = **`1,0000`**, Permutation = **`1,0000`**, Branch-Mutation = `0,4108/0,3271`; `cff_mix` `0,0000` (vs. N-Gram `0,4015`) |
| Auto-VM-Dumper (strikt black-box, `8` Exporte) | [69_](69_auto_vm_bytecode_extraction.md) | `STACK_VM_1B` (`677`/`535` Stack R/W), `REG_VM_4B` (`81`/`55`), `NESTED_2L_REG_STACK` (`123`, `depths=[1,2]`), `3/3 NOT_A_VM` |
| `pefile` / `LIEF` vs. 4 Stdlib-PE64-Parser | [61_](61_pefile_lief_vs_stdlib_crosscheck.md) | **`15/15` DLLs & `15/15` Imphash-MD5 identisch**, `0` Mismatches |
| `LIEF` `PE.Builder` vs. Stdlib-Patcher | [64_](64_lief_vs_stdlib_pe_rebuild_and_diff.md) | `stdlib_patch`: `clean=True`; `lief_default`: stale `CheckSum` + `PtrToSymTab`; `lief_full_rebuild`: `6× IMPORT_UNALIGNED_THUNK` |
| Z3 `QF_BV`/`QF_LIA` Äquivalenzbeweise | [57_](57_z3_formal_equivalence_and_mba_synth.md) | **`7/7` `.smt2`**, **`42/42` MBAs**, **`12/13` Magic-Div** (`BV64 QF_LIA = 0,74 ms unsat`), `4/4` Mutationen `sat` |
| Z3 Opaque Predicates & Live-Witnesses | [62_](62_z3_symexec_and_opaque_proofs.md) | **`12/12` Klassen `unsat`**, **`19/19` `obf_bench`-Stellen**, `3/3` Negativsonden `sat`, `6/6` Witnesses live OK |
| Z3 CEGIS-MBA-Synthese (ohne Lookup-Regeln) | [65_](65_z3_cegis_mba_synthesis_and_index.md) | **`12/12 proven_unsat`** (**`obf_mba_xor32`: `233 → 3` Knoten, `-98,7 %`, `1` CE**), `2/2 out_of_grammar` |
| Z3 Affine / PermPoly / Hash-Finalizer | [68_](68_z3_affine_and_modular_inv_proofs.md) | **`5/5` affine**, **`10/10` Polynome** (Hensel-Induktion `5–7 ms`), **`3/3` Finalizer End-to-End** (`splitmix64` `74,5 ms` + `uniq=unsat`) |

---

## 5. Read-Only Docstring-Scorecard (`Welle 20` vs. `Welle 24/25`)

Per `ast.get_docstring()` ohne Änderung fremder `.py`-Dateien (W25-Vergleich ohne die 4 parallelen W25-Peer-Dateien):

| Kennzahl | Stand Welle 20 (W19-Bestand) | Stand Welle 25 (W24-Bestand) | Delta |
|---|---:|---:|---|
| Analysierte Python-Module (`prod` + `test`) | `104` (`52 + 52`) | **`132` (`66 + 66`)** | `+28` (`+14` prod, `+14` test) |
| Fehlende Modul-Docstrings | **`0 / 104`** | **`0 / 132`** | stabil `0` |
| Ausführliche Modul-Docstrings (`>= 90` Zeichen) | `74` | **`91`** | `+17` |
| Knappe einzeilige Modul-Docstrings (`< 90` Zeichen) | `30` (nur `test_*.py`) | `41` | `+11` |
| Produktivmodule mit ≥1 undokumentierter öffentl. Top-Level-Funktion (exkl. `main()`) | `47 / 52` | `49 / 66` (`74,2 %`) | **`12 / 14` neuen W20–W24-Modulen 100 % sauber!** |
| Fehlende Klassen-Docstrings in neuen W20–W24-Dateien | — | `2` (`test_pe_detour.py`, `test_z3_formal.py`) | W21–W24: **`0`** |

---

## 6. Ehrliche Grenzen, technische Stolpersteine & Leitplanken

- **`LIEF 1.0.0` `PE.Builder`-Tücken:** Der Default-Rebuild lässt `CheckSum` und `PointerToSymbolTable` veraltet; `imports=True, exports=True` erzeugt `6× IMPORT_UNALIGNED_THUNK`; `parse_exceptions` ist per Default `False` und `LIEF` besitzt keinen nativen Imphash ([61_](61_pefile_lief_vs_stdlib_crosscheck.md), [64_](64_lief_vs_stdlib_pe_rebuild_and_diff.md)).
- **`Z3` Bit-Blasting-Grenzen:** Direktes `QF_BV` läuft auf `BV64`-`URem` (`0xFFFFFFFB`), zufälligen 11-Term-`BV32`-MBAs und kubischen `BV32`-Permutationspolynomen (`∃x≠y`) in Timeouts — sauber gelöst bzw. ehrlich ausgewiesen durch `QF_LIA` (`0,74 ms`) bzw. Z3-Hensel-Induktion (`5–7 ms`) ([57_](57_z3_formal_equivalence_and_mba_synth.md), [68_](68_z3_affine_and_modular_inv_proofs.md)).
- **`Capstone 5` vs. `objdump`:** `31/658` (`4,71 %`) Mnemonic-Differenzen auf `obf_bench.dll` sind reine AT&T-vs-Intel-Syntax-Suffixe (`movl`/`cmpl`/`movzbl` vs. `mov`/`cmp`/`movzx`), `0` Decode-Fehler ([60_](60_unicorn_capstone_vs_stdlib_bench.md)).
- **WL-CFG-Granularität:** Exakte Block-Histogramme trennen CFF scharf (`0,0000`–`0,0377`), reagieren aber auch auf reines MBA-Rewriting innerhalb unveränderter Topologie (`0,0000`, `Struct = 0,6565`) ([71_](71_capstone_bindiff_and_master_index.md)).
- **Harte Projekt-Leitplanken:** **Keine** Disassemblierung/Emulation VMProtect-eigener Binaries, **keine** Anti-Debug-/Anti-VM-/AV-Evasion-Techniken, **keine** systemweiten `pip`-Installationen, **keine** `__pycache__`/`*.pyc` außerhalb `.venv/`.
