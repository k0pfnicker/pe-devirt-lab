# Testübersicht & Verifikationsergebnisse

Alle automatisierten Unit-Tests des Projekts sind **grün** (verifizierter Endstand Welle 34, vor dem Umzug nach `/home/sule/Projekte/pe-devirt-lab` zuletzt vollständig ausgeführt):

| Kennzahl | Ergebnis |
|---|---|
| **Testsuiten gesamt** | **`96 / 96` OK** (`2` Root + `94` `re_lab/`) |
| **Einzeltests gesamt** | **`342 / 342` OK** (`20` Root + `322` `re_lab/`) |
| **Fehler / Skips** | `0` Fehler, `0` fehlgeschlagene Assertions |
| **Laufzeit (Referenzlauf)** | `213,4 s` Unit / `221,7 s` Wall (`Exit 0`) |
| **Zentraler Runner** | [re_lab/run_all_re_tests.py](re_lab/run_all_re_tests.py) (`--include-root`) |
| **Separater Smoke-Test** | [test_so.py](test_so.py) *(nicht im Runner; nur `make test` für Linux-`.so`)* |

## Tests ausführen

```bash
# Alle 96 Suiten (342 Tests, inkl. Root test_analyze.py & test_protect.py)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root

# Nur Root-Tests
python3 test_analyze.py
python3 test_protect.py

# Einzelne Suite (Beispiel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_vm_devirt.py -v
```

> Hinweis: Tests, die optionale Pakete (`z3-solver`, `unicorn`, `capstone`, `pefile`, `lief`) nutzen, delegieren automatisch an `.venv/bin/python -B`, sofern `.venv/` vorhanden ist, und melden mit `--no-venv` sauber `unavailable`/`skipped`.

---

## 1. Root-Tests (`./`)

| Datei | Tests | Bereich / geprüftes Ergebnis |
|---|---:|---|
| [test_analyze.py](test_analyze.py) | `13` | Statischer PE32+/ELF64-Inspektor (`analyze_artifact.py`): Header, Flags, Sections, `NONAME`-Exporte, Truncation-Guards |
| [test_protect.py](test_protect.py) | `7` | `protect.sh`-Wrapper (Fake-`vmprotect_con`-Stub): `COMPILATION_MODE`, XML-Escaping, `VMP_PROCEDURES_SEP`, Discovery-Pass |
| [test_so.py](test_so.py) | `—` | Separater `ctypes`-Laufzeit-Paritätstest für Linux-`.so` (`make test`, bewusst nicht im RE-Runner) |

---

## 2. RE-Lab-Tests (`re_lab/`, `94` Suiten / `322` Tests)

### A. PE32+ (x86-64) Infrastruktur, Loader & Emulation

| Datei | Schwerpunkt | Zentrale Verifikation |
|---|---|---|
| [re_lab/test_pe_harness.py](re_lab/test_pe_harness.py) | Stdlib PE32+ Mapper | `DIR64`-Relocs, Null-Page unmapped, `IAT_TRAP`, `R/W/X` |
| [re_lab/test_x64_emu.py](re_lab/test_x64_emu.py) | Pure-Python x64-Emulator | `fn04`/`fn02`/`fn07` Traces & Parität |
| [re_lab/test_emu_win32.py](re_lab/test_emu_win32.py) | Win32 API-Mocks | `fn01→fn03→fn08→fn10` `.bss`-Sharing & Registry-Fallback |
| [re_lab/test_emu_all_10.py](re_lab/test_emu_all_10.py) | 10/10 SDK-Exporte | `fn01..fn10` × 3 Hardware-Profile (`SSE2`/UCRT) |
| [re_lab/test_unicorn_capstone.py](re_lab/test_unicorn_capstone.py) | Unicorn 2 + Capstone 5 | `18/18` Fälle, `0` Divergenz, `144,3×` JIT-Speedup |
| [re_lab/test_unicorn_win32_sandbox.py](re_lab/test_unicorn_win32_sandbox.py) | Unicorn Win32-Sandbox | `30/30` (`10 fn × 3 Profile`) bit-exakt, `3,8×` Speedup |
| [re_lab/test_unicorn_pe_lifecycle.py](re_lab/test_unicorn_pe_lifecycle.py) | Einheitlicher PE64-Loader | TLS, Forwarder/Delay, SEH & `.rsrc` (`4/4` Parität) |
| [re_lab/test_tls_loader.py](re_lab/test_tls_loader.py) | TLS-Callbacks → `DllMain` | Reihenfolge `1 → 2 → DllMain` (`log='12M'`), `gs:[0x58]` |
| [re_lab/test_multi_dll_loader.py](re_lab/test_multi_dll_loader.py) | Export-Forwarding & Delay-Import | `Entry 13` Cold (`143`) vs. Warm (`18`), Zyklus-Guard |
| [re_lab/test_unwind_walker.py](re_lab/test_unwind_walker.py) | x64 SEH / `RtlVirtualUnwind` | `UNW_FLAG_EHANDLER`, AV (`0xC0000005`), Div0 (`0xC0000094`) |
| [re_lab/test_rsrc_parser_emu.py](re_lab/test_rsrc_parser_emu.py) | `.rsrc`-Baum & APIs | `RT_VERSION`/`RT_MANIFEST`/`RT_RCDATA`, `res_id=999→0` |
| [re_lab/test_dynload_demo.py](re_lab/test_dynload_demo.py) | Dynamische API-Auflösung | `LoadLibraryA`/`GetProcAddress` → `DYN_TRAP` |
| [re_lab/test_api_hash_lab.py](re_lab/test_api_hash_lab.py) | API-Hashing & Stack-Strings | FNV-1a/ROR13-Auflösung, `0` Klartext auf Disk |
| [re_lab/test_auto_string_decryptor.py](re_lab/test_auto_string_decryptor.py) | Blinder String-Harvester | `0/5` auf Disk, `5/5` per `UC_HOOK_MEM_WRITE` geerntet |
| [re_lab/test_multistage_tracer.py](re_lab/test_multistage_tracer.py) | 2-Stage Rolling-Key & Wipe | Stage 1 im Peak-Epoch geborgen, am Exit gewipet |
| [re_lab/test_vtable_icall.py](re_lab/test_vtable_icall.py) | VTables & Indirect Calls | `2×3` `DIR64`-VTables, `6/6` Closure, String-Array verworfen |
| [re_lab/test_toy_packer.py](re_lab/test_toy_packer.py) | Custom-Packer & OEP-Dump | Entropie `3,16 → 7,26 → 3,16`, FNV-1a `0xbe4bcb10` |
| [re_lab/test_pe_rebuilder.py](re_lab/test_pe_rebuilder.py) | PE64-Dump → DLL-Rebuild | `14.848 B`, `27` IAT-Slots, `24` `DIR64`, Dual-Base OK |
| [re_lab/test_unicorn_unpack_pipeline.py](re_lab/test_unicorn_unpack_pipeline.py) | End-to-End Unpack-Pipeline | `76×` hooked / `586×` warm, `pefile` + `Capstone` OK |
| [re_lab/test_pe_detour.py](re_lab/test_pe_detour.py) | Code-Cave & `.patch`-Detour | `5 B` `jmp rel32`, Counter `[0..4]`, Dual-Base OK |
| [re_lab/test_lief_pe_lab.py](re_lab/test_lief_pe_lab.py) | LIEF vs. Stdlib Rebuild | Deckt stale `PtrToSymTab`/`CheckSum`/Unaligned-Thunks auf |
| [re_lab/test_mem_forensics.py](re_lab/test_mem_forensics.py) | RAM-Forensik & IAT-Scan | Disk-vs-RAM-Diff, String-Carving, Hook-Erkennung |

### B. Statische PE64-Analyse, CFG, BinDiff & Triage

| Datei | Schwerpunkt | Zentrale Verifikation |
|---|---|---|
| [re_lab/test_obf_bench.py](re_lab/test_obf_bench.py) | Obfuskations-Benchmark-DLL | Clean vs. MBA vs. CFF+Opaque-Predicates |
| [re_lab/test_deobf_cfg.py](re_lab/test_deobf_cfg.py) | CFF-Unflattening | Dispatcher-Erkennung (`31→8` bzw. `35→10` Blöcke) |
| [re_lab/test_cfg_loops.py](re_lab/test_cfg_loops.py) | Dominatoren & Loops | CHK-Dom-Tree, Cytron-DF, natürliche Schleifen |
| [re_lab/test_cdg_slice.py](re_lab/test_cdg_slice.py) | Control Dependence Graph | FOW-1987-CDG (`0` Mismatches) & Static Slice |
| [re_lab/test_callgraph.py](re_lab/test_callgraph.py) | Call-Graph & Data-XRefs | RIP-rel. `.rdata`/`.bss`/JT-XRefs |
| [re_lab/test_struct_recovery.py](re_lab/test_struct_recovery.py) | ABI- & Struct-Recovery | `DiskMetrics 40 B`, `SessionState 88 B` ohne Header |
| [re_lab/test_capstone_cfg.py](re_lab/test_capstone_cfg.py) | `objdump`-freier CFG-Builder | `10/10 EXACT`, `4,9×` Speedup, `5/5` hoisted JTs |
| [re_lab/test_pe_diff.py](re_lab/test_pe_diff.py) | N-Gram BinDiff | `clean_mix vs fn04 = 1,000`, `fn07 = 0,856` |
| [re_lab/test_capstone_wl_diff.py](re_lab/test_capstone_wl_diff.py) | Weisfeiler-Lehman CFG-Diff | `1,0000` Invarianz bei Permutation/Renaming |
| [re_lab/test_pdata_unwind.py](re_lab/test_pdata_unwind.py) | `.pdata`/`UNWIND_INFO` | `8/8` DLLs `100%` Export-Recovery (auch gestrippt) |
| [re_lab/test_pe_coff_symtab.py](re_lab/test_pe_coff_symtab.py) | Stdlib COFF-Symtab & `strip` | `7/7` DLLs `100%` `nm`-Parität, `strip`-Matrix |
| [re_lab/test_pe_func_boundary_consensus.py](re_lab/test_pe_func_boundary_consensus.py) | 4-Signal Funktionsgrenzen | `UNION F1=0,8641`, `GE2 P=1,0000`, `strip Δ=0` |
| [re_lab/test_pe_crosscheck.py](re_lab/test_pe_crosscheck.py) | `pefile` & `LIEF` Abgleich | `15/15` DLLs `0` Mismatches, `15/15` `Imphash` |
| [re_lab/test_pe_integrity.py](re_lab/test_pe_integrity.py) | Integrität & Clone-Cluster | `11/11` clean, Mutationen erkannt, `16` Cluster |
| [re_lab/test_pe_triage.py](re_lab/test_pe_triage.py) | Metadaten & `Imphash` | `13/13` clean, `Entry 13`, Overlay/`W+X`-Negativtests |
| [re_lab/test_pe_entropy_atlas.py](re_lab/test_pe_entropy_atlas.py) | Entropie/Chi²/Code-Caves | `15` DLLs, `18` Caves (`3.942 B`), `toy_fwd_provider 368 B` |
| [re_lab/test_pe_api_surface.py](re_lab/test_pe_api_surface.py) | API-Surface & Mock-Graph | `48` APIs (`26/48` gemockt), `pefile == stdlib` |
| [re_lab/test_rdata_tables.py](re_lab/test_rdata_tables.py) | `.rdata` Tabellen-Scanner | `CRC32`, `CRC32C`, 1-Bit-Mod, `Base64`, `0` Köder-FP |
| [re_lab/test_sig_scanner.py](re_lab/test_sig_scanner.py) | YARA-Style Signatur-Scan | `PE32` & `PE32+`, `0` FP/FN (`*_x86*`-kompatibel) |
| [re_lab/test_obf_scorer.py](re_lab/test_obf_scorer.py) | Obfuskations-/VM-Scorer | `14` DLLs, `0` CFF/VM-Fehlalarme auf Clean-Exporten |
| [re_lab/test_pe_one_shot_triage.py](re_lab/test_pe_one_shot_triage.py) | Ein-Befehl-Triage-CLI | `4` Archetyp-DLLs (`--no-venv` & `--dynamic`) |
| [re_lab/test_pe_all16_matrix.py](re_lab/test_pe_all16_matrix.py) | 16-DLL Regressionsmatrix | `16/16` clean, `16/16` `Imphash`-Parität |
| [re_lab/test_pe_all19_health.py](re_lab/test_pe_all19_health.py) | 19-DLL Health-Check | `19/19` clean, `COFF`/`pefile`/`CheckSum` OK |
| [re_lab/test_re_dashboard.py](re_lab/test_re_dashboard.py) | JSON/Markdown-Dashboard | `10/10` Live-Kollektoren |

### C. VMs, Tracing, Devirtualisierung & Lifting (x64)

| Datei | Schwerpunkt | Zentrale Verifikation |
|---|---|---|
| [re_lab/test_lifter.py](re_lab/test_lifter.py) | Mini-Stack-VM-Lifter | `pure_mix` AST `75→7`, 3-Branch-Merge |
| [re_lab/test_x64_lifter.py](re_lab/test_x64_lifter.py) | Natives x64 → LLVM IR | `fn04`/`fn02` SSA-IR inkl. Loop & `phi` |
| [re_lab/test_x64_trace_lifter.py](re_lab/test_x64_trace_lifter.py) | Trace-Driven x64 Lifting | `r:`/`i:`-Trace → IR ohne DLL/`objdump` |
| [re_lab/test_emu_obf.py](re_lab/test_emu_obf.py) | Obf-Bench Emulation | `T'/T` Ratios (`cff_bitwise 142,6×`, `cff_mix 59,2×`) |
| [re_lab/test_mba_trace_deobf.py](re_lab/test_mba_trace_deobf.py) | CFF+MBA-Trace-Deobf | `713→4` IR (`-99,4%`), `2.486→37` IR (`-98,5%`) |
| [re_lab/test_cff_merge.py](re_lab/test_cff_merge.py) | Multi-Trace-CFG-Merge | `3` CFF-Traces → `15` IR + C11 (`-Wpedantic`) |
| [re_lab/test_taint_slicer.py](re_lab/test_taint_slicer.py) | Backward Taint-Slicing | `cff_bitwise` `713→36` (`-94,95%`) |
| [re_lab/test_unicorn_mem_taint.py](re_lab/test_unicorn_mem_taint.py) | Unicorn Mem-/Byte-Taint | `stack-vm 677` vs. `reg-vm 81` Stack-R/W (`8,36×`) |
| [re_lab/test_unicorn_diff_fuzzer.py](re_lab/test_unicorn_diff_fuzzer.py) | Differential-Fuzzer | `65.000` Execs (`12.111/s`), `0` Mismatches, Köder `0` Hits |
| [re_lab/test_cff_dead_patcher.py](re_lab/test_cff_dead_patcher.py) | Dead-Branch `0xCC`-Patcher | `10` tote Blöcke (`336 B`), `20.000` Läufe `0` Traps |
| [re_lab/test_loop_reroller.py](re_lab/test_loop_reroller.py) | Trace-Loop-Rerolling | `fn02` `-92,9%`, `fnv1a` `-92,3%`, generalisiert `N=0..64` |
| [re_lab/test_ir_to_c.py](re_lab/test_ir_to_c.py) | LLVM IR → C11 Decompiler | `-Wpedantic`, `12.086` Laufzeit-Checks |
| [re_lab/test_emu_toy_vm_x64.py](re_lab/test_emu_toy_vm_x64.py) | x64 Stack-VM Emulation | `3.436` Schritte (`1.145×` `T'/T`) |
| [re_lab/test_vm_profiler.py](re_lab/test_vm_profiler.py) | VM-Handler-Profiler | `74–76%` Fetch/Dispatch vs. `4–6%` ALU |
| [re_lab/test_toy_vm_x64_devirt.py](re_lab/test_toy_vm_x64_devirt.py) | Black-Box Stack-VM-Devirt | `11.780` x64 → `20` IR → `9` C-Zeilen |
| [re_lab/test_reg_vm.py](re_lab/test_reg_vm.py) | 8-Reg-VM vs. Stack-VM | Bytecode `-23,8%`/`-54,3%`, `T'` `2,8–5,7×` kleiner |
| [re_lab/test_emu_reg_vm_x64.py](re_lab/test_emu_reg_vm_x64.py) | x64 Reg-VM Emulation | `758 vs. 3.436` (`4,53×` kürzer) |
| [re_lab/test_reg_vm_x64_devirt.py](re_lab/test_reg_vm_x64_devirt.py) | Black-Box Reg-VM-Devirt | AST-identisch zu Stack-VM-Devirt |
| [re_lab/test_hybrid_vm_api.py](re_lab/test_hybrid_vm_api.py) | Hybrid VM + Win32-APIs | Verzahnte `OP_CALL_API`-Timeline |
| [re_lab/test_nested_vm.py](re_lab/test_nested_vm.py) | 2-Layer Nested-VM Emu | `Outer Reg → Inner Stack`, `2.662` x64-Schritte |
| [re_lab/test_nested_vm_devirt.py](re_lab/test_nested_vm_devirt.py) | 2-Layer Trace-Devirt | `2.662 → 20 IR → 9 C` (`-99,25%`), AST-identisch |
| [re_lab/test_devirt_pipeline.py](re_lab/test_devirt_pipeline.py) | Einheitliche Devirt-CLI | `21.550 → 111 IR → 40 C`, `7/7` Cross-VM-AST |
| [re_lab/test_auto_vm_dumper.py](re_lab/test_auto_vm_dumper.py) | Black-Box VM-Dumper | `STACK_VM_1B`, `REG_VM_4B`, `NESTED_2L`, `NOT_A_VM` |
| [re_lab/test_auto_vm_handler_semantics.py](re_lab/test_auto_vm_handler_semantics.py) | Handler-Semantik-Synthese | `50/50` klassifiziert, `32× Z3 unsat`, `0` unk |
| [re_lab/test_unicorn_vm_devirt_bridge.py](re_lab/test_unicorn_vm_devirt_bridge.py) | Unicorn → Devirt → Z3 | `16.394` Schritte `0` Divergenz, `6/6 Z3 unsat` |
| [re_lab/test_learned_vm_ir_lifter.py](re_lab/test_learned_vm_ir_lifter.py) | Semantics → LLVM IR | `4/4 Z3 unsat`, `0` Trace-Lifter-Importe |
| [re_lab/test_nested_vm_sem_lifter.py](re_lab/test_nested_vm_sem_lifter.py) | 2-Layer Semantics → IR | `27× Z3 unsat` Handler, `48/48` Live-Parität |
| [re_lab/test_devirt_paradigm_bench.py](re_lab/test_devirt_paradigm_bench.py) | 3-Paradigmen-Benchmark | `18/18` Paar-Beweise `Z3 unsat` (`A==B==C`) |
| [re_lab/test_enc_vm_extractor.py](re_lab/test_enc_vm_extractor.py) | Encrypted-Bytecode-VM | Peak-Epoch geborgen, `wiped_at_exit=True` |
| [re_lab/test_enc_vm_devirt_lifter.py](re_lab/test_enc_vm_devirt_lifter.py) | Encrypted-VM → IR/Z3 | `9/9` Handler (`HALT_WIPE`), `32/32` Parität |

### D. MBA-Deobfuskation, SSA-Optimierung, SymExec & Z3

| Datei | Schwerpunkt | Zentrale Verifikation |
|---|---|---|
| [re_lab/test_equiv_checker.py](re_lab/test_equiv_checker.py) | Äquivalenz & SMT-LIB2 | `983.645` Vektoren + valide `QF_BV` `.smt2` |
| [re_lab/test_ssa_mba_opt.py](re_lab/test_ssa_mba_opt.py) | Mini `llvm-opt` Passes | Demo `67→14` (`-79,1%`), reale IRs `344→340` |
| [re_lab/test_magic_div.py](re_lab/test_magic_div.py) | Magic-Multiplier-Recovery | `10/10 BV32` + `% 0xFFFFFFFB` in `3/3` realen IRs |
| [re_lab/test_mba_linear_solver.py](re_lab/test_mba_linear_solver.py) | SiMBA Lineare MBAs | `14/14` klassisch + `20/20` random (`-75,8%`) |
| [re_lab/test_poly_mba.py](re_lab/test_poly_mba.py) | Nested- & Affine-MBAs | `mba_xor32` `233→3`, `egcd` & Hensel |
| [re_lab/test_mini_symexec.py](re_lab/test_mini_symexec.py) | Mini-SymExec (`angr`-Stil) | Witnesses + `3× UNSAT` Opaque-Pruning |
| [re_lab/test_symexec_to_ir.py](re_lab/test_symexec_to_ir.py) | SymExec → SSA-LLVM-IR | Auto-CFG ohne tote Opaque-Branches |
| [re_lab/test_z3_formal.py](re_lab/test_z3_formal.py) | Z3-Beweise (`.smt2`/MBA) | `7/7` `.smt2`, `42/42` MBAs, `12/13` Magic-Div `unsat` |
| [re_lab/test_z3_symexec.py](re_lab/test_z3_symexec.py) | Z3 Opaque & Witnesses | `12/12 unsat`, `19/19` Live-Stellen, `6/6` Witnesses |
| [re_lab/test_z3_cegis.py](re_lab/test_z3_cegis.py) | Z3-CEGIS-Synthese | `12/12 proven_unsat` (`233→3` in `2` Iterationen) |
| [re_lab/test_z3_perm_poly.py](re_lab/test_z3_perm_poly.py) | Bijektivität & Inversion | Hensel `unsat`, `murmur3`/`prov_hash`/`splitmix64` |
| [re_lab/test_llvm_knownbits_opt.py](re_lab/test_llvm_knownbits_opt.py) | `KnownBits` + `Interval` + `SCCP` | `11/11` `eq=unsat` & `abs=unsat`, `2` Negativtests `sat` |

### E. 32-Bit Windows x86 (`PE32` / `i386`, Wellen 33–34)

| Datei | Schwerpunkt | Zentrale Verifikation |
|---|---|---|
| [re_lab/test_pe32_harness.py](re_lab/test_pe32_harness.py) | PE32-Mapper & CConvs | `224 HIGHLOW`, `cdecl`/`stdcall`/`fastcall`/`thiscall`/`EDX:EAX` |
| [re_lab/test_pe32_cfg_diff.py](re_lab/test_pe32_cfg_diff.py) | `CS_MODE_32` CFG & Diff | abs-VA-Jump-Tables, `33/33` `x86==x64` |
| [re_lab/test_pe32_static_analyzer.py](re_lab/test_pe32_static_analyzer.py) | PE32 vs. PE32+ Anatomie | `pefile 16/16`, `LIEF 13/13`, `BaseOfData`, `4B`-IAT |
| [re_lab/test_pe32_vm_devirt.py](re_lab/test_pe32_vm_devirt.py) | x86-32 VM-Devirt | `4/4` Cross-Arch Z3 `unsat` (`x86-32 == x86-64`) |
| [re_lab/test_pe32_seh_pic.py](re_lab/test_pe32_seh_pic.py) | `FS:[0]`-SEH & PIC (`#100`) | GDT-`FS=0x18`, `AV`/`Div0`, `fs:[0]` restauriert |
| [re_lab/test_pe32_win32_sandbox.py](re_lab/test_pe32_win32_sandbox.py) | 10/10 x86-Win32-Sandbox | `30/30` Calls (`29/30` bit-exakt + `1 ULP` x87/SSE2) |

---

Weitere Details zu jedem einzelnen Experiment stehen in [re_lab/README.md](re_lab/README.md) und im Gesamthandbuch [re_lab/102_final_complete_project_handbook.md](re_lab/102_final_complete_project_handbook.md).
