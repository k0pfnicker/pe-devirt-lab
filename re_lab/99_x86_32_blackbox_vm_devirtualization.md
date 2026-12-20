# Strikte Black-Box-Devirtualisierung auf 32-Bit PE32 (`UC_MODE_32` -> SSA-LLVM-IR -> C11 -> Z3, Welle 34)

Dieses Lab baut [toy_reg_vm_x86.dll](toy_reg_vm_x86.dll) (`-Werror`, `PE32`, `0x010b`/`0x014c`) und hebt beide 32-Bit-VM-DLLs — [toy_stack_vm_x86.dll](toy_stack_vm_x86.dll) (aus Welle 33, [98_x86_32_pe32_anatomy_and_readme.md](98_x86_32_pe32_anatomy_and_readme.md)) sowie [toy_reg_vm_x86.dll](toy_reg_vm_x86.dll) — **strikt black-box** mit [pe32_vm_blackbox_devirt.py](pe32_vm_blackbox_devirt.py) in 32-Bit-SSA-LLVM-IR und kompilierbares C11 (`gcc -m32 -Wpedantic`).

Es erfolgen **null Zugriffe** auf `toy_*.{c,h}`, **null Aufrufe** von Debug-/Bytecode-Helper-Exporten (`vm_get_*`, `reg_vm_get_*`, `*opcode*`) und **null hartkodierte Opcodes oder RVAs**. Alle temporären Build-Artefakte liegen im `TemporaryDirectory`; `re_lab/out/` bleibt strikt read-only.

## 1. End-to-End-Pipeline (`flowchart LR`)

```mermaid
flowchart LR
    DLL["PE32 VM-DLLs (toy_stack_vm_x86 / toy_reg_vm_x86)"] --> UC["Unicorn UC_MODE_32 + Capstone CS_MODE_32"]
    UC --> AUTO["Auto-Hub & .rdata-Stride (STACK_VM_1B vs REG_VM_4B)"]
    UC --> SYM["32-Bit ByteSymMem + Stack-Args (esp0+4+4*i) + SymCond"]
    SYM --> MBA["MBA-Fixpunkt + SiMBA + ssa_mba_optimizer"]
    MBA --> IR["32-Bit SSA-LLVM-IR (i32 %arg0..)"]
    IR --> C11["C11 (gcc -m32 -Wpedantic + i686-mingw32)"]
    IR --> Z3["Cross-Arch Z3 QF_BV unsat (x86-32 == x86-64)"]
    C11 --> LIVE["24/24 Live-Paritaet in UC_MODE_32"]
```

Wiederverwendete Module (alle read-only): [pe32_emu_harness.py](pe32_emu_harness.py) ([96_pe32_x86_mapper_and_calling_conventions.md](96_pe32_x86_mapper_and_calling_conventions.md)), [mba_linear_solver.py](mba_linear_solver.py), [ssa_mba_optimizer.py](ssa_mba_optimizer.py) und [ir_to_c_decompiler.py](ir_to_c_decompiler.py).

## 2. Build & Black-Box-Architekturerkennung (`UC_MODE_32` + `CS_MODE_32`)

```bash
i686-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror \
  -Wl,--image-base,0x10000000 -o re_lab/toy_reg_vm_x86.dll re_lab/toy_reg_vm.c
```

Aus den aufgezeichneten Speicher- und Sprung-Hooks klassifiziert [pe32_vm_blackbox_devirt.py](pe32_vm_blackbox_devirt.py) beide VMs automatisch (4-Byte-Jump-Table-Slots werden vor der Bytecode-Fensterbestimmung herausgefiltert):

| Ziel | PE32-DLL (`Bytes`, `CheckSum`) | `HIGHLOW` vs. x64 `DIR64` | Erkannte Architektur (`Stride`) | Dispatcher-Hubs (`op_str`, Hits, Handler) | `.rdata`-Bytecode-Fenster (Uniq Reads) |
| :--- | :--- | ---: | :--- | :--- | :--- |
| `stack-vm` | `toy_stack_vm_x86.dll` (`99505 B`, `0x19d13`, `ok=True`) | **`314` vs. `24`** | **`STACK_VM_1B` (`1 B`)** | `0x1773` (`[ecx*4+0x2000406c]`, `184` Hits, `13` Handler) + `0x17e0` (`[edx*4+0x200040fc]`, `25` Hits, `6` Handler) | `0x4120..0x43bd` (`212` `1 B`-Reads) |
| `reg-vm` | `toy_reg_vm_x86.dll` (`98309 B`, `0x23207`, `ok=True`) | **`298` vs. `24`** | **`REG_VM_4B` (`4 B`)** | `0x15a8` (`[esi*4+0x20004060]`, `46` Hits, `12` Handler) | `0x4260..0x431c` (`44` `4 B`-Reads) |

## 3. Quantitativer Vergleich: `T'_x86` vs. `T'_x64` und Stack-Traffic

Lauf mit `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all --json` (`Z3 5.5.0`, **`1006.2 ms`**, `all_ok=True`):

| Export -> Geliftete PE32-IR | `T'_x86` (PE32) | `T'_x64` (PE32+) | `T'_x86 / T'_x64` | Stack-R/W `x86` (`R / W`) | Stack-R/W `x64` | Geliftet (`IR` / `C11`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `vm_pure_mix` -> `pe32_stack_vm_pure_mix` | **`2566`** | `3436` | **`0.747x` (`-25.3%`)** | `883` (`590 / 293`) | `677` | `4` Insts / `2` Zeilen |
| `vm_bitwise_func` -> `pe32_stack_vm_bitwise_merged` | **`6391`** (`1974+2191+2226`) | `8344` | **`0.766x` (`-23.4%`)** | `2240` (`1477 / 763`) | `1735` | `12` Insts / `7` Zeilen |
| `reg_vm_pure_mix` -> `pe32_reg_vm_pure_mix` | **`814`** | `758` | **`1.074x` (`+7.4%`)** | **`243`** (`159 / 84`) | **`81`** | `4` Insts / `2` Zeilen |
| `reg_vm_bitwise_func` -> `pe32_reg_vm_bitwise_merged` | **`1245`** (`343+449+453`) | `1194` | **`1.043x` (`+4.3%`)** | **`403`** (`234 / 169`) | **`172`** | `12` Insts / `7` Zeilen |

### Architektonische Erklaerung des gegenlaeufigen Effekts

1. **Warum ist die Stack-VM auf x86-32 um ~25 % kuerzer (`2566` vs. `3436`)?** Auf 32-Bit x86 erledigt `i686-gcc` sowohl den Haupt-Opcode-Dispatch (`0x1773`) als auch den ALU-Sub-Dispatch (`0x17e0`) mit **je einer einzigen Instruktion** (`jmp dword ptr [reg*4 + abs_table_va]`, vgl. [97_x86_32_obf_bench_and_capstone_cfg.md](97_x86_32_obf_bench_and_capstone_cfg.md)) statt der mehrstufigen `RIP`-relativen Sequenz (`lea` + `movslq` + `add` + `jmp`) auf x64; zudem entfaellt das XMM-Prolog-Zeroing.
2. **Warum ist die Register-VM auf x86-32 um 4–7 % laenger (`814` vs. `758`) und verursacht `3.00x` mehr Stack-Traffic (`243` vs. `81`)?** Dem 32-Bit-i386-Ziel stehen nur **8 statt 16 GPRs** zur Verfuegung. Waehrend x64 die Interpreter-Schleifenvariablen in `r8..r15` haelt, muss `i686-gcc` Interpreter-Zustand und `__cdecl`-Argumente laufend ueber `[esp+...]` nachladen/spillen (`883 / 243 = 3.63x` Stack-VM/Reg-VM-Verhaeltnis auf x86-32 gegenueber `677 / 81 = 8.36x` auf x64).
3. **32-Bit-IR ohne `trunc`-Ballast:** Da die `__cdecl`-Stack-Parameter (`[esp0 + 4 + 4*i]`) nativ `i32` sind, kommt `pe32_*_bitwise_merged` mit **`12` statt `15` LLVM-IR-Instruktionen** aus (die drei `trunc i64 %argN to i32` aus x64 entfallen).

## 4. Formale Cross-Architektur-Z3-Beweise (`x86-32 == x86-64`) & C11-Verifikation

Jeder Beweis laeuft in einem **frischen `z3.Context()`** (`SolverFor("QF_BV")`) ueber freie 64-Bit-Bitvektoren `A0..A2`, wobei die x64-Referenz-IR (`i64 %argN`) `A_i` und die geliftete PE32-IR (`i32 %argN`) `Extract(31, 0, A_i)` erhaelt:

| Beweispaar (PE32 geliftet vs. PE32+ Referenz read-only) | Referenzdatei | Z3 `QF_BV` | Z3-Zeit | `gcc -m32 -Wpedantic` | Live `UC_MODE_32` (`esp_ok` / `cs_ok`) |
| :--- | :--- | :--- | ---: | :--- | :--- |
| `pe32_stack_vm_pure_mix` == `toy_vm_x64_pure_mix` | [toy_vm_x64_pure_mix.ll](out/toy_vm_x64_pure_mix.ll) ([21_](21_blackbox_x64_vm_devirtualization.md)) | **`unsat`** | `8.73 ms` | `True` | `6/6` (`True` / `True`) |
| `pe32_stack_vm_bitwise_merged` == `toy_vm_x64_bitwise_merged` | [toy_vm_x64_bitwise_merged.ll](out/toy_vm_x64_bitwise_merged.ll) | **`unsat`** | `4.855 ms` | `True` | `6/6` (`True` / `True`) |
| `pe32_reg_vm_pure_mix` == `toy_reg_vm_x64_pure_mix` | [toy_reg_vm_x64_pure_mix.ll](out/toy_reg_vm_x64_pure_mix.ll) ([36_](36_blackbox_reg_vm_devirtualization.md)) | **`unsat`** | `3.983 ms` | `True` | `6/6` (`True` / `True`) |
| `pe32_reg_vm_bitwise_merged` == `toy_reg_vm_x64_bitwise_merged` | [toy_reg_vm_x64_bitwise_merged.ll](out/toy_reg_vm_x64_bitwise_merged.ll) | **`unsat`** | `4.878 ms` | `True` | `6/6` (`True` / `True`) |
| **Cross-VM PE32:** `pe32_stack_vm_pure_mix == pe32_reg_vm_pure_mix` | in-memory PE32-IR | **`unsat`** | `3.635 ms` | — | — |
| **Cross-VM PE32:** `pe32_stack_vm_bitwise_merged == pe32_reg_vm_bitwise_merged` | in-memory PE32-IR | **`unsat`** | `4.443 ms` | — | — |

Hinweis zu `gcc -m32`: Da auf dem 64-Bit-Host keine 32-Bit-glibc-Header (`gnu/stubs-32.h`) installiert sind, kompiliert der Verifier jedes erzeugte C11-Modul zweifach ohne Warnungen:
1. `gcc -m32 -ffreestanding -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -c` (nutzt GCCs eigenes Freestanding-`<stdint.h>`),
2. `i686-w64-mingw32-gcc -shared -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic` -> laedt die rekompilierte PE32-DLL @ `0x28000000` live in `UnicornPe32Runner` und prueft **`24/24` Vektoren** Kopf-an-Kopf gegen die Original-VM-DLLs (`parity_ok=True`, `esp_ok=True`, `callee_saved_ok=True`).

## 5. Tests und CLI-Beispiele

Die Testsuite [test_pe32_vm_devirt.py](test_pe32_vm_devirt.py) prueft (`4/4` OK in `2.083 s`): `--no-venv`-Fallback, strikte Black-Box-Quellcodefreiheit (`0` `toy_*.{c,h}`- oder `vm_get_*`-Referenzen, Read-Only-Schutz auf `re_lab/out/`), alle `4/4` Cross-Architektur- und `2/2` Cross-VM-Z3-Beweise samt `24/24` Live-`UC_MODE_32`-Checks sowie `--out-dir` in einem temporären Verzeichnis.

```bash
# Beide 32-Bit-VMs black-box devirtualisieren & gegen x64 beweisen
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all --json

# Einzelziel + Fallback ohne .venv
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_vm_blackbox_devirt.py --target reg-vm --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all --json --no-venv

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest re_lab/test_pe32_vm_devirt.py -v
```
