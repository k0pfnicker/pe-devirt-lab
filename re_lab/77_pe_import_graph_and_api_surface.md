# 77 – Cross-DLL Import-/Delay-/Forwarder-Graph & Win32-API-/Mock-Coverage (`15` DLLs)

Dieses Dokument beschreibt **RE-Lab Welle 26 (`re-pe-import-graph-and-api-surface`)**: [`pe_api_surface_graph.py`](pe_api_surface_graph.py) analysiert die **feste Liste der 15 eigenen W19-DLLs** (kein `glob()`/`rglob()`, alle DLLs & Altmodule read-only), erfasst **alle 3 Kantenarten** (statische Importe, `Entry 13` Delay-Importe, Export-Forwarder) und misst per **Read-Only-AST-Scan** die tatsächliche Mock-Coverage der 6 zentralen Emulationsmodule.

> [!NOTE]
> Der Stdlib-Fallback (`--no-venv`) und `pefile 2024.8.26` (`.venv/`, read-only) stimmen über sämtliche Felder (`dll_count`, `edges`, `categories`, `mock_coverage`, `imphash_clusters`, `mermaid`) bit-identisch überein.

## 1. CLI-Verwendung

```bash
# Zusammenfassung, Mock-Aufschlüsselung & Mermaid-Diagramm
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_api_surface_graph.py --summary --mocks --mermaid

# Maschinenlesbares JSON (mit pefile oder reinem Stdlib-Fallback)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_api_surface_graph.py --json --mermaid
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_api_surface_graph.py --no-venv --json

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_api_surface.py -v
```

## 2. Realer DLL-Abhängigkeitsgraph (3 Kantenarten)

- **Kennzahlen:** `15` eigene DLLs → **`9` importierte DLLs**, **`48` eindeutige APIs**, **`95` statische Kanten**, **`1` `Entry 13` Delay-Import-Kante**, **`1` Export-Forwarder-Kante (`2` Symbole)**, **`6` Imphash-Cluster** (`10×` `50978d96003b39f1fc0cbea5dacee1f1` + `5` Unikate: `vmp_c_demo.dll`, `vmp_c_demo_sdk.dll`, `toy_vm_with_api_demo.dll`, `toy_fwd_proxy.dll`, `toy_rsrc_demo.dll`).
- **Durchgezogen (`-->`):** Statische IAT-Importe.
- **Gestrichelt (`-.->`):** `Entry 13` Delay-Import (`toy_fwd_proxy.dll -> toy_fwd_provider.dll`: `prov_hash_u32`).
- **Fett (`==>`):** Export-Forwarder (`toy_fwd_proxy.dll -> toy_fwd_provider.dll`: `fwd_hash_u32 -> toy_fwd_provider.prov_hash_u32`, `fwd_mix_u64 -> toy_fwd_provider.prov_mix_u64`).

```mermaid
flowchart LR
    K32["kernel32.dll (15/15 DLLs)"]
    UCRT["UCRT api-ms-win-crt-* (5 DLLs)"]
    ADV["advapi32.dll"]
    MATH["api-ms-win-crt-math-l1-1-0.dll"]
    SDK["VMProtectSDK64.dll"]
    ALL15["11 weitere eigene DLLs"]
    DEMO["vmp_c_demo.dll"]
    DEMOSDK["vmp_c_demo_sdk.dll"]
    PRX["toy_fwd_proxy.dll"]
    PRV["toy_fwd_provider.dll"]
    ALL15 --> K32
    ALL15 --> UCRT
    DEMO --> K32
    DEMO --> UCRT
    DEMO --> ADV
    DEMO --> MATH
    DEMOSDK --> K32
    DEMOSDK --> UCRT
    DEMOSDK --> ADV
    DEMOSDK --> MATH
    DEMOSDK --> SDK
    PRX --> K32
    PRX --> UCRT
    PRV --> K32
    PRV --> UCRT
    PRX -.->|"delay Entry 13: prov_hash_u32"| PRV
    PRX ==>|"forwarder (2 Syms)"| PRV
```

## 3. API-Kategorietabelle (`48` eindeutige APIs, `26/48` = `54.2 %` direkt gemockt)

| Kategorie | Gemockt / Gesamt | Eindeutige APIs (Fett = in Mock-Scan gefunden) |
|---|---:|---|
| `Registry` | **`3 / 3`** | **`RegCloseKey`**, **`RegOpenKeyExA`**, **`RegQueryValueExA`** |
| `SystemInfo/HWID` | **`4 / 4`** | **`GetComputerNameA`**, **`GetNativeSystemInfo`**, **`GetSystemInfo`**, **`GlobalMemoryStatusEx`** |
| `Volume/File` | **`2 / 2`** | **`GetDiskFreeSpaceExA`**, **`GetVolumeInformationA`** |
| `Resource` | **`4 / 4`** | **`FindResourceA`**, **`LoadResource`**, **`LockResource`**, **`SizeofResource`** |
| `SDKMarker` | **`2 / 2`** | **`VMProtectBeginVirtualization`**, **`VMProtectEnd`** |
| `DynamicLoader` | `3 / 4` | **`GetModuleHandleA`**, **`GetProcAddress`**, **`LoadLibraryA`**, `FreeLibrary` |
| `Sync/TLS/SEH` | `5 / 8` | **`DeleteCriticalSection`**, **`EnterCriticalSection`**, **`GetLastError`**, **`InitializeCriticalSection`**, **`LeaveCriticalSection`**, `DisableThreadLibraryCalls`, `RaiseException`, `TlsGetValue` |
| `CRT/Math/Stdio` | `3 / 16` | **`__stdio_common_vsprintf`**, **`log2`**, **`strlen`**, `__acrt_iob_func`, `__stdio_common_vfprintf`, `_execute_onexit_table`, `_exit`, `_initialize_onexit_table`, `_initterm`, `_initterm_e`, `_register_onexit_function`, `abort`, `calloc`, `free`, `memcpy`, `strncmp` |
| `Memory` | `0 / 4` | `LocalAlloc`, `LocalFree`, `VirtualProtect`, `VirtualQuery` |
| `Timing` | `0 / 1` | `Sleep` |

## 4. Ehrliche Mock-Coverage-Matrix (6 gescannte Dateien)

| Emulator-/Mock-Modul | Direkt erkannte APIs | Hinweise |
|---|---:|---|
| [`emu_win32_impure.py`](emu_win32_impure.py) | `11` | `GetComputerNameA`, `GetDiskFreeSpaceExA`, `GetNativeSystemInfo`, `GetVolumeInformationA`, `RegCloseKey`, `RegOpenKeyExA`, `RegQueryValueExA`, `VMProtectBeginVirtualization` *(via `startswith("VMProtectBegin")`)*, `VMProtectEnd`, `__stdio_common_vsprintf`, `strlen` |
| [`emu_dynload_demo.py`](emu_dynload_demo.py) | `6` | `GetComputerNameA`, `GetModuleHandleA`, `GetProcAddress`, `GetSystemInfo`, `GetVolumeInformationA`, `LoadLibraryA` |
| [`emu_tls_loader.py`](emu_tls_loader.py) | `5` | `DeleteCriticalSection`, `EnterCriticalSection`, `GetLastError`, `InitializeCriticalSection`, `LeaveCriticalSection` |
| [`pe_rsrc_parser_and_emu.py`](pe_rsrc_parser_and_emu.py) | `4` | `FindResourceA`, `LoadResource`, `LockResource`, `SizeofResource` |
| [`emu_all_10_win32.py`](emu_all_10_win32.py) | `3` | `GetSystemInfo`, `GlobalMemoryStatusEx`, `log2` *(erbt zusätzlich aus `emu_win32_impure.py`)* |
| [`unicorn_win32_sandbox.py`](unicorn_win32_sandbox.py) | `0` direkt | Delegiert Win32-/UCRT-Mocks an `emu_all_10_win32.py` & `emu_win32_impure.py` und ergänzt `sqrt` *(nicht via IAT importiert)* |

> **Einordnung der `22` ungemockten APIs:** Alle `22` Einträge betreffen MinGW-w64-CRT-Startup/Teardown (`_initterm*`, `*_onexit_*`, `_exit`, `abort`, `calloc`, `free`, `memcpy`, `strncmp`, `__acrt_iob_func`, `__stdio_common_vfprintf`), ungenutzte `DllMain`/Loader-Helper (`DisableThreadLibraryCalls`, `FreeLibrary`, `LocalAlloc`, `LocalFree`, `Sleep`, `VirtualProtect`, `VirtualQuery`, `TlsGetValue`) oder `RaiseException` (separat behandelt in [`emu_unwind_walker.py`](emu_unwind_walker.py)). **100 % aller von `fn01..fn10`, `dynload`, `tls` und `.rsrc` tatsächlich aufgerufenen Fach-APIs sind gemockt.**

## 5. Welle-25-Querverweise

- Welle-25-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [72_unicorn_oep_unpack_and_rebuild_pipeline.md](72_unicorn_oep_unpack_and_rebuild_pipeline.md) (Unicorn-2 Unpack-, OEP-Dump- & Rebuild-Pipeline) und [73_capstone_unicorn_cff_unflatten_verify.md](73_capstone_unicorn_cff_unflatten_verify.md) (CFF-Dead-Branch-`0xCC`-Trap-Patcher & Unicorn-2-Verifikation).
- Vorgänger-Cross-Checks: [53_pe_coff_metadata_rsrc_and_exports_db.md](53_pe_coff_metadata_rsrc_and_exports_db.md) (`pe_metadata_triage.py`), [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md) (`pe_parsers_crosscheck.py`).
