# Vollständige 10/10-Windows-DLL-Emulation (`fn01..fn10`) (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert die vollständige sequenzielle x86-64-Emulation **aller 10 exportierten Funktionen** (`fn01..fn10`) unserer eigenen, ungeschützten `vmp_c_demo_sdk.dll` in **einem einzigen relozierten PE64-Speicherraum** (`--base 0x200000000`, `24 DIR64`-Relocations, Null-Page unmapped) über 3 deterministische Hardware-Profile (`default`, `minimal-vm`, `high-spec`). Keine Änderungen an bestehenden Dateien, kein VMProtect-Disassembly, keine Anti-Debug-Bypasses, kein `pip`-Install.

---

## 1. Erweiterungs-Architektur (`emu_all_10_win32.py`)

`re_lab/emu_all_10_win32.py` baut per **Vererbung** auf allen drei Vorgängerschichten auf (`win_pe_emu_harness.py` → `mini_x64_emu.py` → `emu_win32_impure.py` → `emu_all_10_win32.py`), ohne eine einzige Altdatei zu verändern:

```mermaid
flowchart LR
    H["win_pe_emu_harness.py (PE64-Loader, R/W/X, DIR64, IAT_TRAP)"] --> M["mini_x64_emu.py (Kern-x64, fn02/fn04/fn07)"]
    M --> I["emu_win32_impure.py (fn01/03/08/10, HKLM-Fix, vsprintf)"]
    I --> A["emu_all_10_win32.py (SSE2, log2, rol cl, div r64, 3 Profile)"]
    A --> J["traces/win_all10_api.json (54.452 B, 3 Profile x 10/10 Exports)"]
```

### Ergänzte Opcodes & Gleitkomma-ABI (`All10Win32Emulator`)
| Kategorie | Opcode / API | Verwendung |
|---|---|---|
| Integer | `0xD2 /0` (`rol r/m8, cl`), `0xF7 /6` (unsigned `div r/m64`) | `rotl8` in `fn05`, `ram_bytes / page_size` in `fn09` |
| SSE2 Move/Zero | `0F 11` (`movups`), `0F 28` (`movaps`), `66 0F 28` (`movapd`), `F2 0F 10/11` (`movsd`) | `MEMORYSTATUSEX`-Zeroing, `xmm6`/`xmm7` Callee-Saved-Frame in `fn06`, `double`-Konstanten aus `.rdata` |
| SSE2 Konversion & Arithmetik | `F2 0F 2A` (`cvtsi2sd`), `F2 0F 51` (`sqrtsd`), `F2 0F 58/59/5E` (`addsd`, `mulsd`, `divsd`) | `disk_ratio`, `ram_gb`, `sqrt(ram_gb)`, Scoring-Formel in `fn06` (IEEE-754) |
| UCRT-Math-ABI | `api-ms-win-crt-math-l1-1-0.dll!log2` (`XMM0 → XMM0`) | Tail-Call-Stub über `IAT_TRAP`; `math.log2(x)` im MS-x64-FP-ABI |
| Zusätzliche API-Logs | `KERNEL32.dll!GetSystemInfo`, `KERNEL32.dll!GlobalMemoryStatusEx` | Klartext-Protokollierung von `dwNumberOfProcessors`, `dwPageSize`, `dwLength`, `ullTotalPhys` |

*(Hinweis: `fn06` nutzt für `sqrt(ram_gb)` unter GCC `-O1` direkt die Hardware-Instruktion `sqrtsd`; nur `log2` wird über die IAT aufgerufen. Unbekannte APIs werfen weiterhin laut `UnimplementedApiError`.)*

---

## 2. Datenfluss & API-Call-Abdeckung pro Profil (`36` Calls, `14` eindeutige APIs)

Alle 10 Funktionen laufen **nacheinander im selben virtuellen Speicher** — Ergebnisse früherer Aufrufe fließen real in spätere ein (`.bss`-Cache `fn01 → fn10`, `DiskMetrics` `fn03 → fn04/fn05/fn10`, `fn02/fn04/fn07/fn09 → fn10`, Marker-`IAT_TRAP` in `fn07`).

| Aufrufe | DLL & API | Aufrufer |
|---:|---|---|
| `5×` | `ADVAPI32.dll!RegOpenKeyExA`, `RegQueryValueExA`, `RegCloseKey` *(je `5×`)* | `fn01` (`MachineGuid`), `fn06` & `fn09` (`CurrentBuild`, `ProcessorNameString`) |
| `3×` | `KERNEL32.dll!GetDiskFreeSpaceExA` | `fn03`, `fn06`, `fn09` |
| `2×` | `KERNEL32.dll!GetSystemInfo`, `GlobalMemoryStatusEx` *(je `2×`)* | `fn06`, `fn09` |
| `1×` | `KERNEL32.dll!GetVolumeInformationA`, `GetComputerNameA`, `GetNativeSystemInfo` | `fn03`, `fn08`, `fn08` |
| `7×` | `api-ms-win-crt-string-l1-1-0.dll!strlen` | `fn01` (`2×`), `fn06` (`2×`), `fn08` (`1×`), `fn09` (`2×`) |
| `1×` | `api-ms-win-crt-math-l1-1-0.dll!log2` | `fn06` (`XMM0 → XMM0`) |
| `1×` | `api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vsprintf` | `fn08` (`%s\|%s\|%s`) |
| `1×` | `VMProtectSDK64.dll!VMProtectBeginVirtualization`, `VMProtectEnd` *(je `1×`)* | `fn07` (`BEGIN:fn07_fold_hwid_and_disk`, `END`) |

---

## 3. Drei-Profil-Vergleich (`default` vs. `minimal-vm` vs. `high-spec`)

| Merkmal / Profil | `default` | `minimal-vm` | `high-spec` |
|---|---|---|---|
| `ComputerName` | `DEMO-WIN64` | `MIN-VM-01` | `HI-WS-64` |
| `MachineGuid` | `00112233-4455-6677-8899-aabbccddeeff` | `aaaaaaaa-bbbb-cccc-dddd-000000000001` | `99999999-8888-7777-6666-555555555555` |
| `CurrentBuild` / CPU-String | `26100` / `Virtual x86_64 Lab CPU` | `19045` / `TinyVM 2-Core vCPU` | `26200` / `Workstation 32-Core Xeon Lab` |
| Kerne / RAM / Disk (Total/Free) | `8` / `16 GiB` / `512 / 256 GiB` | `2` / `4 GiB` / `64 / 8 GiB` | `32` / `128 GiB` / `4 / 3 TiB` |
| `VolumeSerial` (`fs_id`) | `0xaabbccdd` | `0x11223344` | `0xfeedface` |
| **Gesamtschritte (`fn01..fn10`)** | **`6.710`** | **`6.653`** | **`6.794`** |
| API-Calls / `callee_saved_ok` | `36` / OK (`10/10`) | `36` / OK (`10/10`) | `36` / OK (`10/10`) |
| `fn01` `cached_hwid_hash` | `0x0c83ca885557f750` | `0xa4d0391d306a3bc7` | `0x41318f40273cb7c2` |
| `fn02` `hash` | `0x8a306d8d98220b83` | `0x601d11529457269b` | `0x1a2cb8e9d874c409` |
| `fn03` `derived_tag` | `0x53240825d1efe78d` | `0x6a648aee2ac5e874` | `0x992b07496d8001ac` |
| `fn04` `mix` | `0x08b9caf5` | `0x8d837c47` | `0x1eb6b7b6` |
| `fn05` `derived_hex` (`RELAB-DEMO-KEY16`) | `41af9e579bd6e098e537d309a37014e8` | `2d97710f7895436935efad50a83ade46` | `a6b74f3d7e6ce36e97160045c29a8443` |
| `fn06` **`score` (`double`, `< 1e-12`)** | **`95.26391252091352`** | **`44.50695626045676`** | **`195.97983292135734`** |
| `fn07` `out_crc` / `out_folded` | `0x13b47200` / `0xc4a8debeee8a954a` | `0x5ff27ef4` / `0xb734c220b5bed54e` | `0xae76acc6` / `0x714a8fe0d97f5f78` |
| `fn08` `scrambled_host` | `1E1DA897C470BC3BA1B223FE284B16B1` | `8EDD98B173D1FADCD136911D58EBA630` | `DEDDAE1623D74B9C0584726DF85B2770` |
| `fn09` `fingerprint` (`salt=0x13579bdf`) | `0x13e21285874603ed` | `0x073a93f82c007063` | `0x85ced88b6cb87218` |
| `fn10` `session_token` / `checksum` / `flags` | `0x5f24ef1a3b190a0b` / `0x0c4ccde8` / `0x07` | `0x06d0c44e3ba4bbba` / `0x55722063` / `0x03` | `0xacba5989065d870f` / `0xa29d3322` / `0x07` |

### Schrittzahlen pro Funktion (`default` / `minimal-vm` / `high-spec`)
| Funktion | Schritte | Bemerkung |
|---|---:|---|
| `fn01_fetch_and_store_hwid` | `462` / `462` / `462` | Alle 3 `MachineGuid`-Strings sind `36` Zeichen lang |
| `fn02_hash_hwid_param` | `537` / `537` / `537` | `len=36` |
| `fn03_fetch_disk_into_struct` | `58` / `58` / `58` | Geradeaus-Ausführung + 2 Disk-APIs |
| `fn04_mix_disk_params` | `42` / `42` / `42` | Branchless `cmovb` + Magic-Multiplier |
| `fn05_derive_hwid_key_inplace` | `489` / `489` / `489` | `16` Bytes In-Place (`rol r/m8, cl`) |
| `fn06_fetch_system_score` | `560` / `532` / `602` | **`+7` Schritte pro Zeichen** in `ProcessorNameString` (18 / 22 / 28 Zeichen!) |
| `fn07_fold_hwid_and_disk` | `3.282` / `3.282` / `3.282` | Bitweise CRC32 (`36 + 8` Bytes) + `VMProtectBeginVirtualization`/`End` |
| `fn08_fetch_and_scramble_hostinfo` | `380` / `380` / `380` | `GetComputerNameA` + `GetNativeSystemInfo` + `snprintf` |
| `fn09_fetch_cpu_ram_fingerprint` | `529` / `501` / `571` | Gleicher `ProcessorNameString`-FNV-Effekt (`+7` Schritte/Zeichen) + 4 Feistel-Runden |
| `fn10_update_session_state` | `371` / `370` / `371` | `extra_rounds=4`, liest `.bss` von `fn01`; `-1` Schritt in `minimal-vm`, da ungerade Checksum `flags \|= 0x04` überspringt |

*(Alle 3 Profile erzeugen exakt unterschiedliche Tokens, Fingerprints und Scores `44,51 < 95,26 < 195,98`; `minimal-vm` hat ungerade Checksum `0x55722063` → `flags=0x03`, während `default`/`high-spec` gerade Checksums → `flags=0x07` liefern.)*

---

## 4. Gespeicherte Artefakte & Verifikation

- **Vollständiges JSON-Log:** [traces/win_all10_api.json](traces/win_all10_api.json) (`54.452 B`, alle 3 Profile × 10 Funktionen + alle `3 × 36 = 108` protokollierten API-Calls).
- **Testsuite:** `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_all_10.py -v` → **`Ran 3 tests in 0.763s — OK`**:
  1. `test_all_three_hardware_profiles_exact`: Alle `30` Ausführungen (`fn01..fn10` × 3 Profile) bit-exakt gegen `sys_ops.c` (`fn06` auf `1e-12`), alle `14` erwarteten API-Symbole & `fn07`-Marker geprüft, strikte Ordnung `minimal-vm < default < high-spec`.
  2. `test_saved_win_all10_api_json`: Re-validiert die persistierte Datei `win_all10_api.json` komplett.
  3. `test_cli_single_profile_json`: CLI `--profile high-spec --json` End-to-End.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_all_10_win32.py \
  --all-profiles --write-json re_lab/traces/win_all10_api.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_all_10.py -v
```
