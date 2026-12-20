# RE-Architektur, `hackyboiz`-Abgleich und Windows-PE-Emulationskonzept (`re_lab`)

> [!IMPORTANT]
> **Umfang & Grenze:** Alle nachfolgenden Disassembly-, Emulations-, Tracing- und LLVM-IR-Lifting-Verfahren gelten ausschließlich für **unsere eigenen** Artefakte (ungeschützte `vmp_c_demo_sdk.dll` sowie die eigene Lehr-Stack-VM unter `re_lab/`). Es erfolgt **kein** Disassembly oder Reverse Engineering von VMProtect selbst (`vmprotect_con`, `vmprotect_gui` oder dessen kommerzieller Runtime) und **keine** Erstellung von Anti-Debug-Bypass-Skripten für fremde Binaries.

---

## 1. Technischer Abgleich: `hackyboiz` — LLVM-based Devirtualization (Part 1)

Quelle: [hackyboiz — *LLVM based VMProtect Devirtualization: Part 1* (*banda*, 2025-09-11)](https://hackyboiz.github.io/2025/09/11/banda/LLVM_based_VMP/en/).

### 1.1 Zwei Grundansätze

| Kriterium | Static Lifting (**White-Box**) | Dynamic Tracing (**Black-Box**) |
|---|---|---|
| Blickwinkel auf die VM | Interne VM-Architektur wird vollständig verstanden und nachgebildet | VM gilt als Black-Box; Fokus liegt auf Eingabe-/Ausgabe-Semantik |
| Kernmechanismus | Einzelne `VmHandler` werden als C++-Hilfsfunktionen reimplementiert; VM-Bytecode wird statisch in Aufrufe dieser Helfer nach LLVM IR übersetzt | Konkrete Ausführung wird aufgezeichnet (`T' = T + VM(T)`), der VM-Overhead wird per symbolischer Ausführung und Simplifikation entfernt, um reines `T` zu rekonstruieren |
| Stärken | Deckt potenziell alle Pfade statisch ab (inkl. toter/seltener Zweige) | Unabhängig von Handler-Varianz, verschlüsseltem Bytecode oder Dispatcher-Details |
| Schwächen | Hoher Reversing-Aufwand pro VM-Variante/Build (Handler-Randomisierung!) | Pfadabhängig (nur ausgeführte Zweige im Trace); Multi-Branch-CFG erfordert explizite Trace-Zusammenführung (`vbraddr`) |
| Rolle im eigenen `re_lab` | Referenziert durch unsere eigene, offene `toy_stack_vm.c` | **Primäres Übungsmodell** für den Trace-basierten Lifter (eigene Traces aus `re_lab/traces/*.trace`) |

### 1.2 Pipeline des Dynamic-Tracing-Ansatzes (`T' = T + VM(T)`)

```mermaid
flowchart LR
    A["Ziel-Binary (PE x64)"] --> B["DBI / Emulator (z. B. Intel Pin / Unicorn / Qiling)"]
    B --> C["Trace T' = T + VM(T) (r:-Register, i:-Instruktionen)"]
    C --> D["Symbolische Ausfuehrung (AST-Tracking, z. B. Triton / Python-AST)"]
    D --> E["Noise Removal & MBA-Simplifikation (z. B. Z3 / Rewrite-Regeln)"]
    E --> F["Multi-Branch CFG-Merge (vbraddr / --vbrflag)"]
    F --> G["SSA LLVM IR (.ll)"]
    G --> H["LLVM opt-Passes (InstCombine, DCE, Mem2Reg)"]
```

- **Intel Pin (DBI) und `r:`/`i:`-Trace-Format:** Pin instrumentiert ausführbaren Code dynamisch auf JIT-Ebene ohne das Binary zu patchen. Im Ziel-Adressbereich werden pro Schritt Registerzustände (`r:`) und ausgeführte Instruktionen (`i:`) protokolliert, um das Rauschen der VM-Interpretation (`VM(T)`) von der eigentlichen Ziel-Logik (`T`) zu trennen.
- **Triton-Symbolik (`attack_vmp.py`):** Der aufgezeichnete Trace wird sequenziell mit symbolischen Registern und Speicherzellen als **AST** (Abstract Syntax Tree) ausgewertet. VM-Zustandsupdates, Stack-Shuffling, Dead Stores und Junk-Instruktionen verschwinden automatisch, sobald nur der symbolische Ausdruck der Ausgaberegister bzw. Rückgabewerte extrahiert wird.
- **`vbraddr` (Virtual Branch Address) & `--vbrflag`:** Da eine VM native Sprünge (`jz`, `jnz`, `jmp`) in eigene Handler-/Bytecode-Dispatch-Logik verpackt, sieht ein einzelner linearer Trace nur *einen* konkreten Pfad. Für Funktionen mit Verzweigungen (z. B. `if (flag == 0) ... else if (flag == 1) ... else ...`) werden mehrere Traces an einer manuell bestimmten Entscheidungsstelle (**`vbraddr`** + zugehöriges Bedingungs-Flag `--vbrflag`) zusammengeführt, um eine echte Multi-Branch-CFG mit Basic Blocks und `br i1`-Terminatoren zu bilden.
- **MBA-Simplifikation (Mixed Boolean-Arithmetic):** Verschleierte Ausdrücke kombinieren boolesche und arithmetische Operatoren (z. B. `(x | y) - (x & y) ≡ x ^ y` oder `(x ^ y) + 2*(x & y) ≡ x + y`). Regelbasierte Rewrite-Passes oder SMT-gestützte Äquivalenzprüfungen (Z3) reduzieren diese wieder auf kanonische Operationen.
- **Lifting nach SSA LLVM IR:** Durch *Static Single Assignment* wird jede virtuelle Variable genau einmal zugewiesen. Überschriebene Register und temporäre Stack-Slots lösen sich auf; Standard-LLVM-Optimierungen (`mem2reg`, `instcombine`, `dce`) erzeugen kompakten, maschinenunabhängigen IR-Code.

### 1.3 Technische Grenzen des Ansatzes

1. **Memory Aliasing:** Bei dynamisch berechneten Zeigern (`[base + idx]`) ist ohne genaue Alias-Analyse schwer entscheidbar, ob ein Load ein früheres Store sieht (relevant z. B. bei `fn05` In-Place-Buffer oder `fn02`/`fn07` String-Loops).
2. **Schleifen:** Ein linearer Trace rollt jede Schleife für *eine* konkrete Eingabelänge aus (`T` wird zu einem geraden Unroll-Block). Echte Schleifen-Rekonstruktion erfordert Induktionsvariablen- und Back-Edge-Erkennung.
3. **Indirekte Calls & Dispatcher:** Dynamische Sprungziele (`call rax`, `jmp [table + reg*8]`) führen zu pfadabhängigen Traces und erschweren die statische CFG-Vervollständigung.
4. **API-Side-Effects:** Aufrufe ins Betriebssystem (Registry, Dateisystem, Systemzeit) brechen die reine symbolische Äquivalenz — sie müssen in der Emulation explizit als deterministische Stubs/Mocks modelliert oder an Call-Grenzen abgetrennt werden.
5. **VM-Multiplexing:** Wechseln mehrere virtuelle Code-Regionen oder verschachtelte Handler innerhalb eines Traces, mischen sich VIP-Räume und Stack-Frames, sodass `vbraddr`-Trenner nicht mehr trivial eindeutig sind.

---

## 2. Klassifikation unserer eigenen Windows-DLL-Funktionen (`vmp_c_demo_sdk.dll`)

Grundlage: [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) (Stand nach Welle 7) und die **ungeschützte** `vmp_c_demo_sdk.dll` (`ImageBase = 0x180000000`, Microsoft-x64-ABI: Argumente in `rcx`, `rdx`, `r8`, `r9`; Rückgabe in `rax`/`eax` bzw. `xmm0`).

### 2.1 Reinheits- & Abhängigkeitsmatrix (`fn01`–`fn10`)

| Funktion | Kategorie | Win32- / CRT-APIs (Windows-Pfad) | Globale Zustände / Seiteneffekte | Eignung als Devirtualisierungs-/Lifting-Ziel |
|---|---|---|---|---|
| `fn01_fetch_and_store_hwid` | **impure** | `RegOpenKeyExA`, `RegQueryValueExA`, `RegCloseKey`, `GetComputerNameA`, `snprintf`, `strlen` | schreibt `g_cached_hwid_raw`, `g_cached_hwid_hash` | Nur mit Registry-/ComputerName-Mock + Cache-State |
| **`fn02_hash_hwid_param`** | **pure** | *(keine Fach-APIs)* | liest Eingabe-Buffer `(hwid, len)`, gibt `uint64_t` zurück | **Sehr gut** (1 Byte-Loop + Avalanche, Memory-Read auf Input) |
| `fn03_fetch_disk_into_struct` | **impure** | `GetDiskFreeSpaceExA`, `GetVolumeInformationA` | schreibt `DiskMetrics *out` | Nur mit Disk-/Volume-API-Mock |
| **`fn04_mix_disk_params`** | **pure** | *(keine)* | nur Register-Parameter → `uint32_t` | **Ideal als erstes Ziel** (komplett branchless, 0 Calls, 0 Memory!) |
| **`fn05_derive_hwid_key_inplace`** | **pure** *(In-Place)* | *(keine)* | modifiziert `buf[0..len-1]` in-place | **Gut** (prüft Memory-Aliasing & Read-after-Write in Schleife) |
| `fn06_fetch_system_score` | **impure** *(+FP)* | `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExA`, `RegOpenKeyExA`/`RegQueryValueExA`/`RegCloseKey` (2×), `log2`, `sqrt` | gibt `double` (`xmm0`) zurück | Schwer (OS-Mocks + Gleitkomma-CRT `log2`/`sqrt`) |
| **`fn07_fold_hwid_and_disk`** | **pure** *(+2 Out-Ptr)* | *(keine Fach-APIs; ungeschützt nur SDK-Marker-Calls)* | schreibt `*out_crc`, `*out_folded`; Rückgabe `0`/`-1` | **Sehr gut** (CRC32-Doppelloop + MBA-Faltterm in Z. 542) |
| `fn08_fetch_and_scramble_hostinfo` | **impure** | `GetComputerNameA`, `GetNativeSystemInfo`, `snprintf`, `strlen` | schreibt Hex-String in `out_buf` | Nur mit Host-/SysInfo-/CRT-Mocks |
| `fn09_fetch_cpu_ram_fingerprint` | **impure** | `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceExA`, `Reg*` (2×) | gibt `uint64_t` nach 4 Feistel-Runden zurück | Mittel (Kern nach API-Lesen rein integer; mit Mocks gut) |
| **`fn10_update_session_state`** | **semi-pure** | *(keine Win32-APIs)* | liest `g_cached_hwid_hash`, schreibt `SessionState *state` | **Gut** (Xorshift64\* + LCG + Bit-Reversal; Cache mockbar) |

### 2.2 Erforderliche Win32-API-Mocks für einen PE-Emulator (`Qiling` / `Unicorn` / `Speakeasy`)

Aus `x86_64-w64-mingw32-objdump -p vmp_c_demo_sdk.dll` (**9 DLLs / 41 Importe**):

| Import-DLL | Fachlich relevante APIs | Empfohlene Mock-Strategie im Emulator |
|---|---|---|
| `ADVAPI32.dll` (3) | `RegOpenKeyExA`, `RegQueryValueExA`, `RegCloseKey` | In-Memory-Key-Value-Store für `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, `...\CurrentVersion\CurrentBuild`, `...\CentralProcessor\0\ProcessorNameString` (gibt `ERROR_SUCCESS` + `REG_SZ` + `size` inkl. Nullterminator zurück) |
| `KERNEL32.dll` (20) | `GetComputerNameA`, `GetDiskFreeSpaceExA`, `GetVolumeInformationA`, `GetSystemInfo`, `GetNativeSystemInfo`, `GlobalMemoryStatusEx` | Deterministische Dummy-Structs (`dwNumberOfProcessors`, `dwPageSize=4096`, `ullTotalPhys`, `C:\` Bytes & Volume-Serial, `PROCESSOR_ARCHITECTURE_AMD64`) |
| `KERNEL32.dll` *(CRT/Loader)* | `DeleteCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`, `InitializeCriticalSection`, `DisableThreadLibraryCalls`, `TlsGetValue`, `GetLastError`, `GetModuleHandleA`, `GetProcAddress`, `LoadLibraryA`, `FreeLibrary`, `VirtualProtect`, `VirtualQuery`, `Sleep` | Minimale No-Op-/TLS-/LastError-Stubs für `DllMain` & MinGW-Runtime (für reine Aufrufe von `fn02`/`fn04`/`fn05`/`fn07` optional, falls DLL-Init übersprungen wird) |
| `api-ms-win-crt-*` (16) | `calloc`, `free`, `log2`, `memcpy`, `strlen`, `strncmp`, `__stdio_common_vsprintf`, `__stdio_common_vfprintf`, `__acrt_iob_func`, `_initterm*`, `*_onexit_*`, `_exit`, `abort` | Entweder echtes CRT-Stub-Mapping (Unicorn-Hook) oder Qiling/Speakeasy-System-DLLs (`ucrtbase.dll`); `log2` wird nur von `fn06` benötigt |
| `VMProtectSDK64.dll` (2) | `VMProtectBeginVirtualization`, `VMProtectEnd` | Nur in der ungeschützten `vmp_c_demo_sdk.dll` vorhanden: als reine No-Op-`ret`-Stubs mockbar |

### 2.3 Disassembly-Analyse der ungeschützten Ziel-Kandidaten (`fn02`, `fn04`, `fn07`)

Gemessen mit `x86_64-w64-mingw32-objdump -d -M intel vmp_c_demo_sdk.dll`:

| Funktion | Adresse | Instruktionen (gesamt / non-NOP / NOP) | `j*` / `ret` | `call` | Besonderheiten im Register- & Kontrollfluss |
|---|---|---:|---:|---:|---|
| **`fn02_hash_hwid_param`** | `0x180001972` | `49` / `48` / `1` | `5` | `0` | 2 Null-/Length-Guards (`je 180001a2c` → `0xdead0000beef`), 1 Byte-Schleife (`jb 1800019c0`), 64-Bit-SplitMix-Avalanche mit `movabs`-Konstanten (`0x9e3779b97f4a7c15`, `0x2545f4914f6cdd1d`, `0x94d049bb133111eb`, `0xff51afd7ed558ccd`, `0xc4ceb9fe1a85ec53`). Argumente: `rcx=hwid`, `rdx=len` → `rax`. |
| **`fn04_mix_disk_params`** | `0x180001b4c` | `42` / `42` / `0` | **`1`** *(nur `ret`)* | `0` | **Branchless Straight-Line-Code!** `sub` + `cmp` + `cmovb` für `used`, Magic-Multiplier `0x800000028000000d` + `mul rdx` + `shr rdx, 0x1f` statt `div` für `% 0xFFFFFFFB`, Byte-Swap (`0xff00ff00`/`0xff00ff`) + Final-Mix (`0x45d9f3b`). Argumente: `rcx`, `rdx`, `r8` → `eax`. |
| **`fn07_fold_hwid_and_disk`** | `0x180001e01` | `87` / `83` / `4` | `10` | `2` | 3 Pointer-Guards (`je`/`jne 180001f30` → `-1`), 2 SDK-Stub-Calls (`180001e40`, `180001f10`), 2 CRC32-Schleifen (`hwid` nullterminiert + 8 Bytes `total_bytes`, branchless Maske `neg eax; and eax, 0xedb88320`), abschließender Faltterm als **`xor rax, rdx; and rdx, rbx; lea rax, [rax+rdx*2]`** (direkt aus C-Code Z. 542). Argumente: `rcx`, `rdx`, `r8`, `r9` → `[rdi]`, `[rsi]`, `eax`. |

---

## 3. Arch-Linux-Toolchain-Übersicht (Ist-Zustand — nichts installiert!)

### 3.1 Verfügbarkeits-Check (lokal geprüft, rein lesend)

| Kategorie | Werkzeug / Modul | Status heute | Rolle in der RE-/Devirtualisierungs-Pipeline |
|---|---|---|---|
| **Bereits vorhanden** | `gcc`, `g++`, `x86_64-w64-mingw32-gcc` | **OK** | Eigene Linux-/Windows-PE-Targets (`re_lab/toy_stack_vm.dll`, `toy_vm_trace`) bauen |
| **Bereits vorhanden** | `x86_64-w64-mingw32-objdump`, `objdump`, `readelf`, `nm` | **OK** | Statische Header-/Symbol-/Disassembly-Analyse eigener Binaries |
| **Bereits vorhanden** | `gdb`, `python3` (Stdlib) | **OK** | Debugging eigener Linux-Binaries, PE/ELF-Parser, eigener Trace-/AST-/MBA-/LLVM-IR-Lifter |
| Systempakete *(optional)* | `llvm`, `clang` (`opt`, `llc`, `llvm-as`, `lli`) | fehlt | Validierung (`opt -verify`), Optimierung (`instcombine`, `dce`) und Kompilierung/JIT erzeugter `.ll`-Dateien |
| Systempakete *(optional)* | `wine` / `wine64` | fehlt | Ausführung **eigener** Windows-PE-Test-DLLs (nur nach Freigabe für eigene Targets) |
| Systempakete *(optional)* | `radare2` (Cutter), `lldb` | fehlt | Interaktive CFG-Visualisierung und Skript-Analyse eigener Binaries |
| Python-Venv *(optional)* | `unicorn`, `capstone`, `pefile` | fehlt | CPU-Emulation (`x86-64`) ohne OS + Disassembly + PE-Loader in Python |
| Python-Venv *(optional)* | `qiling` *(bzw. Speakeasy)* | fehlt | Vollständige Windows-PE-Emulation inkl. Win32-API-Hooks (`ADVAPI32`, `KERNEL32`) |
| Python-Venv *(optional)* | `z3-solver` | fehlt | Formale Äquivalenzprüfung und SMT-gestützte MBA-Simplifikation |
| Python-Venv *(optional)* | `triton-library` | fehlt | Symbolische Ausführung & Tainting (auf Arch i. d. R. per CMake-Build statt fertigem Wheel) |
| Python-Venv *(optional)* | `llvmlite`, `lief`, `angr`, `keystone`, `r2pipe` | fehlt | Programmatischer LLVM-IR-Builder (`llvmlite`), Binary-Rewriting (`lief`), alternative SymExec (`angr`) |

### 3.2 Beispiel-Installationsbefehle (nur Dokumentation, NICHT ausgeführt)

```bash
# Arch-Linux-Systempakete (optional fuer LLVM-Validierung, Wine, radare2)
sudo pacman -S llvm clang wine radare2

# Isolierte Python-Umgebung (ohne System-Python zu verschmutzen)
python3 -m venv ~/venv-relab
source ~/venv-relab/bin/activate
pip install unicorn capstone pefile z3-solver qiling llvmlite
```

### 3.3 Was sich **heute schon ohne jede Installation** bauen lässt

1. **Eigenes PE-Stack-VM- & MBA-Forschungstarget** (`re_lab/toy_stack_vm.dll` + `toy_vm_trace` + `traces/*.trace` über `x86_64-w64-mingw32-gcc` und `gcc`).
2. **Reiner Python-Stdlib-Trace-Lifter** für `re_lab/traces/*.trace`: Trace-Parser → symbolischer AST → regelbasierter MBA-Simplifier (Boolesche/Arithmetische Identitäten + Constant Folding + Dead-Code-Elimination) → Multi-Branch-CFG-Merge über `vbraddr` → gültige Text-SSA-LLVM-IR (`.ll`).
3. **Statischer Python-Verifier:** Prüft die gelifteten Ausdrücke und simulierten CFG-Pfade bit-exakt (32/64-Bit-Wraparound) gegen die Original-Ausgaben der eigenen C-VM (`vm_pure_mix`, `vm_bitwise_func`).
4. **PE32+-Inspektion & Disassembly-Skripte** auf unseren ungeschützten eigenen DLLs mittels `analyze_artifact.py` und `x86_64-w64-mingw32-objdump`.
