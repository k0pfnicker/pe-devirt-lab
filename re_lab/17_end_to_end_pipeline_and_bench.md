# End-to-End-Pipeline, Vergleichsmatrix & Test-Benchmark (`re_lab`)

Dieses Abschlussdokument fasst die gesamte in `re_lab/` aufgebaute, `pip`-freie Windows-PE64-Reverse-Engineering-, Emulations-, Tracing-, Slicing-, Deobfuskations- und LLVM-IR-Lifting-Toolchain zusammen. Grundlage sind ausschließlich **eigene, ungeschützte Targets** (`toy_stack_vm.dll`, `obf_bench.dll`, `vmp_c_demo_sdk.dll`, `vmp_c_demo.dll`) — ohne VMProtect-Disassembly und ohne Anti-Debug-Bypasses.

## 1. Architektur der entstandenen Windows-PE-RE-Toolchain

```mermaid
flowchart LR
    PE["Eigene PE64-DLLs (toy_stack_vm, obf_bench, vmp_c_demo_sdk)"]
    LOAD["PE32+-Loader (win_pe_emu_harness.py: R/W/X, DIR64, IAT_TRAP, Mocks)"]
    EMU["x64-Emulator & API-Tracer (mini_x64_emu, emu_obf_trace, emu_win32_impure)"]
    TR["r:/i:-Traces (VM-Traces + relozierte 0x20000xxxx x64-Traces)"]
    DIS["Disasm & CFG (pe_disasm_cfg.py: Blocks, CC, Loops, Jump-Tables)"]
    UNF["Unflattener (deobf_cfg_analyzer.py: Hoisted JT, OPQ_*, Decoy-Pruning)"]
    SLICE["Backward-Taint-Slicer (win_pe_taint_slicer.py: Byte-Mem + EFLAGS)"]
    LIFT["Symbolische AST- & MBA-Lifter (mini_lifter, x64_ir_lifter, x64_trace_to_ir, mba_trace_deobf)"]
    IR["Minimales SSA LLVM IR (out/*.ll)"]
    TEST["Einheitlicher Runner (run_all_re_tests.py)"]

    PE --> LOAD --> EMU --> TR
    PE --> DIS --> UNF
    PE --> LIFT
    TR --> SLICE --> LIFT
    TR --> LIFT --> IR
    UNF --> TEST
    IR --> TEST
```

## 2. End-to-End-Vergleichsmatrix über alle Ziel-Funktionen

Alle Zahlen wurden frisch gegen die bestehenden Werkzeuge gemessen (`objdump -d`-Bytegrößen, `pe_disasm_cfg.py --json`, `deobf_cfg_analyzer.py --json`, `win_pe_taint_slicer.py --json`, `mini_lifter.py --json`, `x64_ir_lifter.py --json`, `x64_trace_to_ir.py --json`, `mba_trace_deobf.py --json`, `re_lab/traces/*.trace` und `re_lab/out/*.ll`):

| Target / DLL | Funktion (Pfad) | Statisch B / `Insn` / `CC` | Dynamisch `T'` | Backward-Slice (`win_pe_taint_slicer`) | AST-Knoten (`Tree`: vor → nach / `DAG`) | Finale LLVM-IR-Insn (`out/*.ll`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `toy_stack_vm.dll` | `vm_pure_mix` (`0x12345678`) | `95 B` / `22` / `1` *(Wrapper)*; BC `126 B` | `53` VM-Ops | — *(VM-Bytecode)* | `75 → 7` (`DAG 19 → 7`) | **4** (`pure_mix.ll`, `418 B`) |
| `toy_stack_vm.dll` | `vm_bitwise_func` (`f=0`) | `102 B` / `24` / `1` *(Wrapper)*; BC `175 B` | `40` VM-Ops | — *(VM-Bytecode)* | `7 → 3` (`DAG 5 → 3`) | **12** zus. (`bitwise_func.ll`, `998 B`, 3-Wege-`phi`) |
| `toy_stack_vm.dll` | `vm_bitwise_func` (`f=1`) | *(s. o., gem. Wrapper)* | `45` VM-Ops | — *(VM-Bytecode)* | `11 → 3` (`DAG 8 → 3`) | *(in `bitwise_func.ll` gemerged)* |
| `toy_stack_vm.dll` | `vm_bitwise_func` (`f=2`) | *(s. o., gem. Wrapper)* | `46` VM-Ops | — *(VM-Bytecode)* | `10 → 3` (`DAG 8 → 3`) | *(in `bitwise_func.ll` gemerged)* |
| `toy_stack_vm.dll` | `vm_exec` *(Interpreter)* | `2.109 B` / `521` / **`79`** *(UF: `17 B / CC 27`)* | — | — | — | — *(Dispatcher)* |
| `obf_bench.dll` | `clean_bitwise` (`f=0`) | `23 B` / `10` / `2` | `5` x64 | **`2`** (`−60,00 %`) | — | — *(Referenz)* |
| `obf_bench.dll` | `clean_bitwise` (`f=1`) | `23 B` / `10` / `2` | `10` x64 | **`2`** (`−80,00 %`) | — | — *(Referenz)* |
| `obf_bench.dll` | `clean_bitwise` (`f=2`) | `23 B` / `10` / `2` | `10` x64 | **`3`** (`−70,00 %`) | — | — *(Referenz)* |
| `obf_bench.dll` | `mba_bitwise` (`f=0`) | `277 B` / `75` / `3` | `34` x64 | **`28`** (`−17,65 %`) | `159 → 5` (`DAG 43 → 5`) | **4** (`obf_mba_bitwise_f0.ll`, `415 B`, `and i32`) |
| `obf_bench.dll` | `cff_bitwise` (`f=0`) | `1.197 B` / `245` / **`12`** *(UF: `8 B / CC 3`)* | **`713`** x64 | **`36`** (`−94,95 %`) | `221 → 5` (`DAG 53 → 5`) | **4** (`obf_cff_bitwise_f0.ll`, `495 B`, `and i32`, **−99,44 %**) |
| `obf_bench.dll` | `clean_mix` | `151 B` / `42` / `1` | `42` x64 | **`38`** (`−9,52 %`) | — | — *(identisch zu `fn04`)* |
| `obf_bench.dll` | `mba_mix` | `868 B` / `181` / `2` | `676` x64 | **`643`** (`−4,88 %`) | `1,86×10¹⁴ → 359` (`DAG 877 → 52`) | **39** *(Statistik `mba_trace_deobf.py`)* |
| `obf_bench.dll` | `cff_mix` | `1.982 B` / `361` / **`13`** *(UF: `10 B / CC 1`)* | **`2.486`** x64* | — *(kompakter Trace > 500 KB)* | `1,78×10¹⁴ → 351` (`DAG 858 → 50`) | **37** (`obf_cff_mix.ll`, `1.449 B`, **−98,51 %**) |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` *(static)* | `151 B` / `42` / `1` | — | — | — | **39** (`fn04_mix_disk_params.ll`, `1.888 B`, `0` phi) |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` *(trace)* | `151 B` / `42` / `1` | `42` x64 | **`38`** (`−9,52 %`) | `511 → 351` (`DAG 84 → 50`) | **37** (`win_fn04_from_trace.ll`, `1.473 B`) |
| `vmp_c_demo_sdk.dll` | `fn02_hash_hwid_param` *(static)* | `198 B` / `49` / `4` *(1 Loop)* | — | — | — | **39** (`fn02_hash_hwid_param.ll`, `2.556 B`, `3` phi) |
| `vmp_c_demo_sdk.dll` | `fn02_hash_hwid_param` *(trace)* | `198 B` / `49` / `4` | `229` x64 | **`186`** (`−18,78 %`, `14 B` Mem) | `8.345 → 2.025` (`DAG 304 → 146`) | **133** (`win_fn02_from_trace.ll`, `5.523 B`, entrollt) |
| `vmp_c_demo_sdk.dll` | `fn07_fold_hwid_and_disk` | `310 B` / `87` / `8` *(4 Loops, 2 VMP-IAT)* | — | — | — | — *(CFG/Emulations-Ziel)* |

*\*`cff_mix`: `obf_cff_mix.trace` ist kompakt gespeichert (`steps=2486`, `cff_dispatcher_iters=8`, `indirect_jmps=7`, `unique_addrs=433`, `RAX=0xb45b88f5`); `mba_trace_deobf.py` zieht den vollen Trace live aus `emu_obf_trace.py`.*

**Zentrale Beobachtungen aus der Matrix:**
- **Schichtentrennung wirkt am stärksten kombiniert:** Reines Backward-Taint-Slicing (`win_pe_taint_slicer.py`) eliminiert CFF-/Dispatcher-Müll nahezu vollständig (`cff_bitwise_f0`: `713 → 36`, **−94,95 %**), reduziert reines MBA im Datenpfad aber kaum (`mba_mix`: `676 → 643`, **−4,88 %**). Erst der nachgelagerte symbolische MBA-Fixpunkt-Simplifier (`mba_trace_deobf.py`) kollabiert auch die riesigen Baum-ASTs (`1,78×10¹⁴` bzw. `1,86×10¹⁴` Knoten!) wieder exakt auf `clean_bitwise` (`4` IR-Insn, `and i32`) bzw. `clean_mix` (`37` IR-Insn).
- **Statisches CFG-IR vs. Dynamic-Trace-IR:** Für schleifenfreie Funktionen ist der dynamische Pfad oft kürzer (`fn04`: `37` vs. `39` IR-Insn), für Schleifen ist das statische CFG-IR deutlich kompakter und allgemeiner (`fn02`: `39` IR-Insn mit `3 phi` vs. `133` entrollte IR-Insn mit `14` `load i8` bei `len == 14`).
- **Obfuskations-Signatur bleibt trennscharf:** Normale Business-Logik liegt bei `CC = 1..9` und `0` indirekten Sprüngen; CFF und VM-Interpreter zeigen sofort Dispatcher-Schleifen + Jump-Tables (`cff_bitwise`: `CC = 12 → 3`, `cff_mix`: `CC = 13 → 1`, `vm_exec`: `CC = 79 → 27`).

## 3. Einheitlicher Test-Runner (`re_lab/run_all_re_tests.py`)

Der Runner entdeckt dynamisch alle `re_lab/test_*.py` (nimmt künftige Welle-6-Suites wie `test_cff_merge.py` und `test_emu_all_10.py` automatisch auf), führt jede Suite isoliert mit `PYTHONDONTWRITEBYTECODE=1 python3 -B` aus und misst Testanzahl, `unittest`-Zeit und Wall-Clock-Zeit (`--json`, `--include-root`, `--verbose`; `test_so.py` wird bewusst nie gestartet).

**Aktueller Lauf (`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root`, Exit `0`):**

| Suite | Tests | `Unit(s)` | `Wall(s)` | Status |
| :--- | :---: | :---: | :---: | :---: |
| [test_deobf_cfg.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_deobf_cfg.py) | 5 | 1.955 | 2.141 | **OK** |
| [test_emu_obf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_emu_obf.py) | 6 | 7.611 | 7.816 | **OK** |
| [test_emu_win32.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_emu_win32.py) | 6 | 0.123 | 0.213 | **OK** |
| [test_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_lifter.py) | 5 | 0.201 | 0.282 | **OK** |
| [test_mba_trace_deobf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_mba_trace_deobf.py) | 3 | 0.159 | 0.285 | **OK** |
| [test_obf_bench.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_obf_bench.py) | 4 | 0.647 | 0.709 | **OK** |
| [test_pe_harness.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_pe_harness.py) | 6 | 0.183 | 0.256 | **OK** |
| [test_taint_slicer.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_taint_slicer.py) | 3 | 0.186 | 0.250 | **OK** |
| [test_x64_emu.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_emu.py) | 6 | 1.520 | 1.604 | **OK** |
| [test_x64_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_lifter.py) | 4 | 0.820 | 0.904 | **OK** |
| [test_x64_trace_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_x64_trace_lifter.py) | 3 | 0.325 | 0.420 | **OK** |
| [test_analyze.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/test_analyze.py) *(Root)* | 13 | 2.423 | 2.484 | **OK** |
| [test_protect.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/test_protect.py) *(Root)* | 7 | 1.325 | 1.385 | **OK** |
| **GESAMT (13 Suites)** | **71** | **17.478** | **18.752** | **OK** |

*(Hinweis: Zum Messzeitpunkt waren `test_cff_merge.py` und `test_emu_all_10.py` aus den parallelen Welle-6-Aufgaben noch nicht geschrieben; durch die dynamische Discovery führt `re_lab/run_all_re_tests.py --include-root` sie ab Fertigstellung automatisch mit aus.)*
