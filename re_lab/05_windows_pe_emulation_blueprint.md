# Windows-PE64-Emulations-Blueprint (`win_pe_emu_harness.py`)

> [!IMPORTANT]
> **Umfang & Sicherheitsgrenze:** Dieser Harness ([win_pe_emu_harness.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/win_pe_emu_harness.py)) dient ausschließlich dem Laden, Relozieren und (optional über Unicorn) Emulieren **unserer eigenen ungeschützten Windows-PE32+-DLLs** (`vmp_c_demo_sdk.dll`, `re_lab/toy_stack_vm.dll`). Er enthält bewusst **keine** Anti-Debug-/Anti-VM-/TitanHide-/VMProtect-Bypass-Hacks und **kein** VMProtect-Disassembly.

---

## 1. Architekturübersicht

```mermaid
flowchart LR
    A["PE32+-DLL (eigene .dll)"] --> B["PE32+-Parser (struct, Stdlib)"]
    B --> C["VirtualMemoryMap (seitengenau, R/W/X, kein 0x0)"]
    C --> D["DIR64-Relocation-Engine (target_base - ImageBase)"]
    D --> E["IAT-Patcher -> X-Trap-Region (0x7FFF00000000+)"]
    E --> F["TLS- & Export-Aufloesung"]
    F --> G["--dry-run / --json (Stdlib heute)"]
    F --> H["--run (optional Unicorn + Win32MockEnv)"]
```

Dateien:
- [win_pe_emu_harness.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/win_pe_emu_harness.py) — PE32+-Loader, strikte `VirtualMemoryMap`, `DIR64`-Rebasing, `IAT_TRAP`-Thunks, `Win32MockEnv` (MS-x64-ABI) und optionales Unicorn-Backend.
- [test_pe_harness.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_pe_harness.py) — 6 statische `unittest`-Tests (rein Stdlib, **kein** `unicorn` nötig).

---

## 2. Virtuelles Speicher-Layout (`--base 0x200000000`)

Alle Regionen sind auf `4.096 B` ausgerichtet und streng nicht-überlappend. Adressen `< 0x10000` (inkl. Null-Page `0x0`) werden durch `VirtualMemoryMap.map_region()` grundsätzlich abgewiesen. Alle `.debug_*`-Sections werden als Nicht-Laufzeitdaten übersprungen.

| Region | Rechte | `vmp_c_demo_sdk.dll` (`VA` / Größe) | `re_lab/toy_stack_vm.dll` (`VA` / Größe) | Aufgabe |
|---|---|---|---|---|
| `PE_HEADERS` | `R--` | `0x200000000..0x200001000` (`4.096 B`) | `0x200000000..0x200001000` (`4.096 B`) | MZ/COFF/OptionalHeader/Section-Table |
| `.text` | `R-X` | `0x200001000..0x200004000` (`12.288 B`) | `0x200001000..0x200003000` (`8.192 B`) | Ausführbarer Code |
| `.data` / `.eh_frame` / `.bss` / `.tls` | `RW-` | je `4.096 B` (`0x200004000`, `0x…6000`, `0x…9000`, `0x…c000`) | je `4.096 B` (`0x200003000`, `0x…5000`, `0x…8000`, `0x…b000`) | Initialisierte/nullgefüllte Daten & TLS |
| `.rdata` / `.pdata` / `.xdata` / `.edata` / `.idata` / `.reloc` | `R--` | je `4.096 B` (`0x…5000`, `7000`, `8000`, `a000`, `b000`, `d000`) | je `4.096 B` (`0x…4000`, `6000`, `7000`, `9000`, `a000`, `c000`) | Konstanten, Tabellen, Exports, Imports, Fixups |
| `STACK` | `RW-` | `0x7000000000..0x7000100000` (`1 MiB`) | identisch | Call-Stack (`RSP = 0x70000fffd8`) |
| `HEAP` | `RW-` | `0x8000000000..0x8000100000` (`1 MiB`) | identisch | Deterministischer Bump-Allocator für `calloc` |
| `IAT_TRAP` | `--X` | `0x7fff00000000..0x7fff00001000` (`4.096 B`) | identisch | `0xCC`-Fallen (Stride `16 B`) für alle IAT-Slots |
| `RET_SENTINEL` | `--X` | `0x7fff00010000..0x7fff00011000` (`4.096 B`) | identisch | Stopp-Rücksprungziel (liegt bei `[RSP]`) |

*(Hinweis: `EntryPoint` liegt bei beiden DLLs auf RVA `0x11f0` → VA `0x2000011f0`; `fn07_fold_hwid_and_disk` → `0x200001e01`; `vm_exec` → `0x2000015ca`.)*

---

## 3. `DIR64`-Relocation- und TLS-Test (`0x180000000 → 0x200000000`)

Bei `target_base = 0x200000000` beträgt das Relocation-Delta **`+0x80000000`**:

| DLL | `DIR64` angewandt | `ABSOLUTE` übersprungen | Exports (benannt / gesamt) | TLS (RVA / Raw / Callbacks) | Null-Page |
|---|---:|---:|---:|---|---|
| `vmp_c_demo_sdk.dll` | **24** | 0 | `10 / 10` (`fn01`–`fn10` alle `+0x80000000`) | `0x51c0` / `8 B` / **2** (reloziert in `.text`) | `unmapped (OK)` |
| `re_lab/toy_stack_vm.dll` | **24** | 0 | `8 / 8` (`vm_*` alle `+0x80000000`) | `0x43c0` / `8 B` / **2** (reloziert in `.text`) | `unmapped (OK)` |

Der Loader patcht ausschließlich über `write_raw()` (OS-Loader-Privileg) vor Start der Emulation; zur Laufzeit werfen Schreibzugriffe auf `R--`/`R-X` sowie Ausführungen aus `RW-` oder ungemappte Zugriffe sofort `MemoryAccessViolation`.

---

## 4. Microsoft-x64-ABI & Win32-API-Mocks

- **Calling Convention:** Argumente `0..3` aus `RCX`, `RDX`, `R8`, `R9`; Argumente `≥ 4` ab `[RSP + 0x28 + (i - 4) * 8]` (32-Byte-Shadow-Space berücksichtigt); Rückgabewert in `RAX`.
- **Stack-Alignment:** `initial_rsp = 0x70000fffd8` (`(RSP + 8) % 16 == 0`, entspricht der Zustandskonvention unmittelbar nach `call`, da `RET_SENTINEL` an `[RSP]` liegt).
- **IAT-Abdeckung:**
  - `vmp_c_demo_sdk.dll`: **41 Thunks** (`23` gemockt, `18` bewusst ungemockt → werfen laut `UnimplementedApiError` statt still `0` zurückzugeben!).
  - `re_lab/toy_stack_vm.dll`: **27 Thunks** (`11` gemockt, `16` bewusst ungemockt — für reine Aufrufe von `vm_pure_mix`/`vm_bitwise_func`/`vm_exec` außerhalb von `DllMain` nicht benötigt).

| DLL | Implementierte Mocks (`Win32MockEnv`) | Besonderheiten / Fehlerbehandlung |
|---|---|---|
| `ADVAPI32.dll` | `RegOpenKeyExA`, `RegQueryValueExA`, `RegCloseKey` | In-Memory-Key-Store (`MachineGuid`, `CurrentBuild`, `ProcessorNameString`); `ERROR_MORE_DATA` bei zu kleinem Puffer; garantierte Null-Terminierung & `*lpcbData`-Update |
| `KERNEL32.dll` | `GetComputerNameA`, `GetDiskFreeSpaceExA`, `GetVolumeInformationA`, `GetSystemInfo`, `GetNativeSystemInfo`, `GlobalMemoryStatusEx`, `DisableThreadLibraryCalls`, `GetLastError`, `*CriticalSection` (4×), `TlsGetValue`, `Sleep` | Prüft `dwLength >= 64` bei `GlobalMemoryStatusEx`; `ERROR_INSUFFICIENT_BUFFER` + `SetLastError` bei `GetComputerNameA`; `SYSTEM_INFO` = 48 B (`AMD64`, 8 Kerne, Page 4096) |
| `api-ms-win-crt-*` | `calloc`, `free`, `strlen`, `memcpy` | `calloc` aus `HEAP`-Region (16-B-Alignment, Null-gefüllt) |
| `VMProtectSDK64.dll` *(ungeschützt)* | `VMProtectBegin*` (4×), `VMProtectEnd` | Protokolliert Marker-Grenzen (`BEGIN:<name>` / `END`) in `marker_events` |
| **Unbekannte APIs** | *(alle übrigen, z. B. `log2`, `LoadLibraryA`, `VirtualProtect`, CRT-Init)* | **`raise UnimplementedApiError(...)`** — kein stilles `return 0` / `STATUS_SUCCESS`! |

*(Das optionale `--run`-Backend prüft sauber auf `unicorn`; fehlt es, bricht der Harness mit Exit-Code `2` und konkreter `venv`-Installationsanleitung auf `stderr` ab.)*

---

## 5. Vergleich: Typische Emulator-Fallstricke vs. dieser Harness

| Fallstrick (z. B. in Ad-hoc-Skripten / fremden PoCs) | Problem | Lösung in `win_pe_emu_harness.py` |
|---|---|---|
| RWX-`on_unmapped`-Hook (oft ab `0x0`) | Verdeckt Null-Pointer-Bugs, Stack-/Heap-Fehler und fehlerhafte Relocations | Strikte `VirtualMemoryMap` mit exakten `R/W/X`-Flags; `< 0x10000` grundsätzlich verboten; Fehler werfen `MemoryAccessViolation` |
| Stilles `STATUS_SUCCESS` / `return 0` für unbekannte APIs | Führt zu schwer auffindbaren Folgefehlern (uninitialisierte Structs/Handles) | Explizite `MOCK_HANDLERS`-Registry; unbekannte APIs werfen laut `UnimplementedApiError` |
| Pauschales `STATUS_OBJECT_NAME_NOT_FOUND` | Bricht Registry-/System-Abfragen still auf Fallback-Pfade ab | Deterministischer In-Memory-Registry-Store mit echten `ERROR_SUCCESS`/`ERROR_MORE_DATA`-Verträgen |
| Unvollständige x64-ABI (fehlender Shadow-Space / falsches Alignment / Stack-Args `≥ 5`) | Zerstört `RegQueryValueExA` (6 Parameter!) oder `movaps` | 32-B-Shadow-Space, `(RSP + 8) % 16 == 0`, Stack-Arg-Zugriff `[RSP + 0x28 + (i-4)*8]` |
| Fehlerhafte/hardcodierte `CPUID`- & Anti-Debug-Bypass-Hooks | Verfälschen Ziel-Semantik und sind für eigene Targets unnötig | Bewusst **nicht** implementiert; Fokus auf saubere OS-API-Verträge für eigene DLLs |

---

## 6. Statische Verifikation

Ausgeführt (rein Stdlib, ohne `unicorn`, ohne `__pycache__`):
- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile re_lab/win_pe_emu_harness.py re_lab/test_pe_harness.py` → **OK**
- `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_harness.py -v` → **`6/6 OK` (`0.438s`)**:
  - `test_refuses_null_and_low_pages`, `test_enforces_rwx_and_overlap`
  - `test_sdk_dll_rebase_relocs_exports_iat_tls` (`24 DIR64`, `10` Exports, `41` unique IAT-Traps, `TLS` reloziert, `RSP+8 % 16 == 0`)
  - `test_toy_stack_vm_dll_rebase_and_exports` (`24 DIR64`, `8` Exports, `27` unique IAT-Traps)
  - `test_registry_and_win32_mocks_and_unimplemented_error`
  - `test_dry_run_json_and_error_cases` (`--dry-run --json`, Nicht-PE → `rc=1`, `--run` ohne `unicorn` → `rc=2`)
- CLI-Dry-Runs: `re_lab/win_pe_emu_harness.py --dll vmp_c_demo_sdk.dll --dry-run --base 0x200000000 --func fn07_fold_hwid_and_disk` und analog für `re_lab/toy_stack_vm.dll --func vm_exec` → beide **`rc=0`**, `Null-Page: unmapped (OK)`.
