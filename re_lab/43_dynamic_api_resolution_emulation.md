# 43 – Dynamische API-Auflösung (`LoadLibraryA` + `GetProcAddress`) in der x86-64-Emulation

Dieser Bericht dokumentiert **Wave 15 (`re-dynload`)** des RE-Labors: eine vollständig eigene, harmlose Windows-PE32+-DLL ([`toy_dynload_demo.c`](toy_dynload_demo.c) / [`toy_dynload_demo.dll`](toy_dynload_demo.dll)), deren Export `dyn_collect_host_digest()` **null statische `.idata`-Einträge** für `GetComputerNameA`, `GetSystemInfo` und `GetVolumeInformationA` besitzt. Alle drei lesenden System-Info-APIs werden erst zur Laufzeit über `LoadLibraryA("KERNEL32.dll")` + `GetProcAddress(...)` aufgelöst und indirekt über Funktionszeiger (`call rbp` / `call rsi` / `call rdi`) aufgerufen. Der Emulator [`emu_dynload_demo.py`](emu_dynload_demo.py) trennt **statische `IAT_TRAP`-Adressen (`0x7fff00000000`)** strikt von einer **dynamischen `DYN_TRAP`-Region (`0x7fff00100000`)** und zeichnet sowohl Auflösung als auch indirekte Aufrufe in [`traces/dynload_api.json`](traces/dynload_api.json) (`8679` Bytes) auf.

> **Abgrenzung:** 100 % eigene harmlose Demo-DLL (nur `GetComputerNameA`, `GetSystemInfo`, `GetVolumeInformationA`). Keine offensiven APIs, keine Anti-Debug-/AV-Evasion-Tricks, kein VMProtect-Disassembly, keine Drittpakete (`pip`/`pacman`).

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | Wert |
|---|---|
| Quellcode | [`toy_dynload_demo.c`](toy_dynload_demo.c) |
| Binary | [`toy_dynload_demo.dll`](toy_dynload_demo.dll) (`103883` Bytes) |
| Format / Architektur | `PE32+` / `x86_64` |
| `ImageBase` / `SizeOfImage` | `0x180000000` / `0x22000` |
| Emulierte Basis | `0x200000000` (`relocs_applied = 24`, `null_page_mapped = false`) |
| PE-`CheckSum` | `0x23b7f` (`checksum_valid = true`) |
| `SHA-256` | `de96dd963df2f1413bb40185e6fd4abb89e146c56a8c8b08df5d2764341357cf` |
| EntryPoint-RVA | `0x11f0` |
| Exporte (2/2 benannt) | `dyn_collect_host_digest` (`0x1460`), `dyn_probe_missing_export` (`0x161c`) |
| Importe gesamt | 6 DLLs, 27 Funktionen (davon 13 aus `KERNEL32.dll`) |
| Statische Ziel-APIs in `.idata` | **`0`** (`GetComputerNameA`, `GetSystemInfo`, `GetVolumeInformationA` fehlen komplett) |
| Statische Loader-APIs in `.idata` | `GetModuleHandleA`, `GetProcAddress`, `LoadLibraryA` |

> **Statische Prüfung (`x86_64-w64-mingw32-objdump -p`):** Neben den 10 üblichen MinGW-CRT-Imports (`DeleteCriticalSection`, `EnterCriticalSection`, `FreeLibrary`, `GetLastError`, `InitializeCriticalSection`, `LeaveCriticalSection`, `Sleep`, `TlsGetValue`, `VirtualProtect`, `VirtualQuery`) stehen in `KERNEL32.dll` ausschließlich `GetModuleHandleA`, `GetProcAddress` und `LoadLibraryA`.

---

## 2. Virtuelle Trap-Trennung (`IAT_TRAP` vs. `DYN_TRAP`)

```mermaid
flowchart LR
    Code["dyn_collect_host_digest @ 0x200001460"] -->|"call [__imp_LoadLibraryA]"| IAT["Statische IAT_TRAP<br/>0x7fff00000000..0x7fff00001000 (PROT_X)"]
    IAT -->|"Handle 0x7fff00200000"| Code
    Code -->|"3x GetProcAddress"| IAT
    IAT -->|"0x7fff00100000 / 10 / 20"| Code
    Code -->|"call rbp / call rsi / call rdi"| DYN["Dynamische DYN_TRAP<br/>0x7fff00100000..0x7fff00101000 (PROT_X)"]
    DYN -->|"FullLoggingWin32MockEnv"| Log["traces/dynload_api.json"]
```

[`emu_dynload_demo.py`](emu_dynload_demo.py) baut read-only auf [`win_pe_emu_harness.py`](win_pe_emu_harness.py) und [`emu_all_10_win32.py`](emu_all_10_win32.py) auf:

1. **Synthetische Loader-Mocks** (`DynLoadMockEnv`):
   - `LoadLibraryA("KERNEL32.dll")` / `GetModuleHandleA("KERNEL32.dll")` liefern das synthetische Modul-Handle `0x7fff00200000` (unbekannte DLL-Namen → `0`).
   - `GetProcAddress(hmod, name)` prüft gegen die harmlose Allowlist `{GetComputerNameA, GetSystemInfo, GetVolumeInformationA}` und vergibt frische 16-Byte-Slote ab `DYN_TRAP_BASE = 0x7fff00100000` (`PROT_X`, gefüllt mit `0xCC`). Unbekannte Exportnamen (oder Ordinale) liefern `0x0` (`NULL`) mit `status="not_found"`.
2. **Regionen-Hook statt Register-Annahme:** Da GCC `-O1` die drei aufgelösten Funktionszeiger in `rbp` (`0x20000153a`), `rsi` (`0x20000158c`) und `rdi` (`0x2000015db`) ablegt, fängt `DynLoadX64Emulator` jeden Sprung in `dyn_thunk_map` direkt über `self.rip` ab – unabhängig davon, ob der Compiler `call rax`, `call rbp`, `call rsi`, `call rdi` oder einen Tail-Call wählt.
3. **Einziger ergänzter x86-64-Opcode:** `0x2D` (`sub eax, imm32`), da GCC `-O1` `+ 0x9E3779B9` zu `2d 47 86 c8 61` (`sub eax, 0x61c88647`) faltet.

---

## 3. Verifizierte Timelines (`default`, `alt-host`, Fehlerpfad)

Direkt aus `emu_dynload_demo.py --all-profiles` ([`traces/dynload_api.json`](traces/dynload_api.json)):

```text
=== DynLoad [default] digest=0x40565c04 steps=151 resolves=3 dyn_calls=3 callee=OK ===
  [01] step=  6 STATIC_IAT  0x200001472 -> KERNEL32.dll!LoadLibraryA(lpLibFileName='KERNEL32.dll') => 0x7fff00200000
  [02] step= 14 DYN_RESOLVE 0x20000149a -> GetProcAddress(KERNEL32.dll, 'GetComputerNameA') => 0x7fff00100000 [resolved]
  [03] step= 18 DYN_RESOLVE 0x2000014a9 -> GetProcAddress(KERNEL32.dll, 'GetSystemInfo') => 0x7fff00100010 [resolved]
  [04] step= 22 DYN_RESOLVE 0x2000014b8 -> GetProcAddress(KERNEL32.dll, 'GetVolumeInformationA') => 0x7fff00100020 [resolved]
  [05] step= 44 DYN_API     0x20000153a -> 0x7fff00100000 (KERNEL32.dll!GetComputerNameA) => 0x1 | name='DEMO-WIN64', len=10
  [06] step=120 DYN_API     0x20000158c -> 0x7fff00100010 (KERNEL32.dll!GetSystemInfo) => 0x0 | dwNumberOfProcessors=8, dwPageSize=4096
  [07] step=135 DYN_API     0x2000015db -> 0x7fff00100020 (KERNEL32.dll!GetVolumeInformationA) => 0x1 | serial=0xaabbccdd

=== DynLoad [alt-host] digest=0x0022100a steps=157 resolves=3 dyn_calls=3 callee=OK ===
  [05] step= 44 DYN_API     0x20000153a -> 0x7fff00100000 (KERNEL32.dll!GetComputerNameA) => 0x1 | name='LAB-NODE-99', len=11
  [06] step=126 DYN_API     0x20000158c -> 0x7fff00100010 (KERNEL32.dll!GetSystemInfo) => 0x0 | dwNumberOfProcessors=16, dwPageSize=4096
  [07] step=141 DYN_API     0x2000015db -> 0x7fff00100020 (KERNEL32.dll!GetVolumeInformationA) => 0x1 | serial=0x1234ef56

=== Missing Export Probe [DoesNotExistAPI] -> 0x0 (callee=OK) ===
  [01] step=  6 STATIC_IAT  0x200001630 -> KERNEL32.dll!GetModuleHandleA(lpModuleName='KERNEL32.dll') => 0x7fff00200000
  [02] step= 11 DYN_RESOLVE 0x200001641 -> GetProcAddress(KERNEL32.dll, 'DoesNotExistAPI') => 0x0 [not_found]
```

**Vergleich zur hybriden VM aus Wave 13 ([`37_hybrid_vm_and_api_tracing.md`](37_hybrid_vm_and_api_tracing.md)):** Beide DLLs liefern bit-exakt dieselben Digests (`0x40565c04` / `0x0022100a`) und dieselbe `+6`-Schritte-Differenz durch eine zusätzliche FNV-1a-Schleifeniteration (`11` vs. `10` Zeichen). Ohne VM-Dispatcher benötigt der native Lauf `151` bzw. `157` x86-64-Schritte statt `516` bzw. `522` (`3.42x` bzw. `3.32x` kompakter).

---

## 4. Vergleich: Statische IAT vs. Dynamisches `GetProcAddress`-Tracing

| Aspekt | Statische IAT (z. B. [`16_full_10_function_winpe_emulation.md`](16_full_10_function_winpe_emulation.md)) | Dynamische Auflösung (`LoadLibraryA` + `GetProcAddress`) |
|---|---|---|
| Sichtbarkeit in `.idata` / `objdump -p` | Alle Ziel-APIs sofort statisch lesbar | **Versteckt** (`0` Einträge für Ziel-APIs; nur Loader-Stubs) |
| Aufrufinstruktion in `.text` | Direktes `call [rip+disp]` auf `__imp_*` | Indirektes `call rbp` / `rsi` / `rdi` auf Runtime-Zeiger |
| Trap-Bereich im Emulator | Vorab belegte `IAT_TRAP` (`0x7fff00000000`) | Dynamisch allozierte `DYN_TRAP` (`0x7fff00100000`) |
| Zeitliche Trennung | Kein Resolve-Event nötig | Zwei Phasen: `dyn_resolve` (Binding) → `dyn_api_call` (Nutzung) |
| Fehlerpfad-Verhalten | Loader bricht bei fehlendem Export beim Start ab | `GetProcAddress` liefert `NULL`; Code verzweigt selbst (`0xdead0001` / `0x0`) |
| Aussagekraft bei API-Hashing | N/A | Direkt kombinierbar mit Hash-Auflösung (vgl. `api_hash_demo.dll`) |

**Praktische Konsequenz:** Statische Import-Scanner (und reine IAT-Signaturen) sehen bei `toy_dynload_demo.dll` lediglich `LoadLibraryA`, `GetModuleHandleA` und `GetProcAddress`. Erst durch ein separates `DYN_TRAP`-Thunk-Tracking in der Emulation wird die tatsächliche API-Aktivität inklusive Klartext-Argumenten, Ausgabepuffern und exakten `call_site_va`-Aufrufstellen lückenlos rekonstruierbar.

---

## 5. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_dynload_demo.py`](test_dynload_demo.py) prüft **4/4 Tests (`0.505s`)**:

- `test_zero_static_imports_of_target_apis`: Verifiziert sowohl über `pe.thunk_map` als auch direkt über `x86_64-w64-mingw32-objdump -p`, dass keine der 3 Ziel-APIs in `.idata` steht; prüft `PE32+`, `CheckSum` (`0x23b7f`) und 2/2 Exporte.
- `test_profiles_dynamic_resolution_and_parity`: Bit-exakte Digests für `default` (`0x40565c04`) und `alt-host` (`0x0022100a`), `relocs_applied == 24`, `null_page_mapped == False`, `callee_saved_ok == True`, disjunkte `IAT_TRAP`- vs. `DYN_TRAP`-Adressräume, eindeutige Trap-Slots `0x7fff00100000/10/20` und übereinstimmende Klartext-Outputs.
- `test_missing_export_returns_null`: Echter Lauf über `dyn_probe_missing_export("DoesNotExistAPI")` liefert `0x0 [not_found]`, während `"GetSystemInfo"` einen gültigen `DYN_TRAP`-Slot zurückgibt.
- `test_saved_json_and_cli`: Gleichheit von [`traces/dynload_api.json`](traces/dynload_api.json) mit den Live-Läufen plus Subprozess-CLI-Tests (`--profile alt-host --json` und `--probe DoesNotExistAPI --json`).

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
  -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  re_lab/toy_dynload_demo.c -o re_lab/toy_dynload_demo.dll
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_dynload_demo.py \
  --all-profiles --write-json re_lab/traces/dynload_api.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_dynload_demo.py -v
```
