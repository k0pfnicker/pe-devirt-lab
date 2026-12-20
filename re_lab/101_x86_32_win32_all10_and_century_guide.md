# 101 — 32-Bit Windows x86 (`PE32`) Win32-API-Sandbox (`10/10` Exporte × `3` Profile) & Century-Wegweiser (Welle 34)

Mit Bericht **#101** erreicht das RE-Lab nach dem Hunderter-Meilenstein die vollständige **32-Bit-Win32-API-Systememulation** unserer in Welle 33 gebauten [vmp_c_demo_x86.dll](vmp_c_demo_x86.dll) (`PE32`, `Magic=0x010B`, `Machine=0x014C`, `275 × HIGHLOW`, siehe [98_x86_32_pe32_anatomy_and_readme.md](98_x86_32_pe32_anatomy_and_readme.md)). Das Werkzeug [pe32_win32_sandbox_all10.py](pe32_win32_sandbox_all10.py) führt alle **10 Exporte (`fn01..fn10`) sequenziell über alle 3 Hardware-Profile (`default`, `minimal-vm`, `high-spec` = `30/30` Calls)** in **Unicorn `UC_MODE_32`** mit persistentem `.bss`-Cache (`fn01 → fn10`) aus und kreuzvalidiert jeden Rückgabewert gegen die 64-Bit-Referenz-Sandbox [unicorn_win32_sandbox.py](unicorn_win32_sandbox.py) ([70_unicorn_pe_mini_sandbox_all10.md](70_unicorn_pe_mini_sandbox_all10.md)).

> **Abgrenzung:** Rein eigene harmlose Demo-DLLs (`pe32_emu_harness.py`, `emu_all_10_win32.py`, `unicorn_win32_sandbox.py` unverändert read-only). Kein VMProtect-Disassembly, keine Anti-Debug-/Evasion-Techniken, keine `pip`-Installationen.

## 1. 32-Bit-i386-ABI-Besonderheiten gegenüber x64 (`PE32+`)

Während Microsoft x64 eine einzige einheitliche Calling-Convention (`RCX, RDX, R8, R9` + `32 B` Shadow-Space, `XMM0` für `double`, `64-Bit`-Pointer) nutzt, treffen in `vmp_c_demo_x86.dll` **vier verschiedene 32-Bit-ABI-Mechanismen** unmittelbar aufeinander:

| Merkmal | 32-Bit Windows x86 (`PE32` / `i386`) | 64-Bit Windows x64 (`PE32+` / `AMD64`) | Auswirkung in `pe32_win32_sandbox_all10.py` |
|---|---|---|---|
| **Win32-System-APIs** (`KERNEL32`, `ADVAPI32`) | **`__stdcall`**: Callee räumt **`4 × N` Byte** beim `ret` ab (`RegQueryValueExA`: `ret 24`, `GetVolumeInformationA`: `ret 32`) | Einheitliches x64-ABI (Caller räumt ab) | `ESP_new = ESP + 4 + pop_bytes`; GCC emittiert danach `sub $(4*N), %esp` |
| **UCRT & Exporte (`fn01..fn10`)** | **`__cdecl`**: Caller räumt ab (`pop_bytes = 0`), `ESP_after == ESP_call + 4` | Einheitliches x64-ABI | Strikter `ESP`-Delta- & Callee-Saved-Check (`EBX, ESI, EDI, EBP`) |
| **64-Bit-Integer (`uint64_t`)** | **2 Stack-Dwords `(lo32, hi32)`** (`fn04`: `6` Dwords = `24 B`), Rückgabe in **`EDX:EAX`** (`fn02`, `fn09`), Division via **`libgcc_s_dw2-1.dll!__umoddi3`/`__udivdi3`** | 1 Register (`RCX`/`RAX`), natives `div r64` | `split_u64_dwords()` + `cdecl`-Mocks für `__umoddi3` (`fn04`) & `__udivdi3` (`fn09`) |
| **Gleitkomma (`double`, `fn06` & `log2`)** | **x87-FPU-Stack `ST(0)`** (`80-Bit` intern!), `log2`-Arg als `8 B` `[ESP+4]`, `fsqrt` inline (`d9 fa`) | **SSE2 `XMM0`** (`64-Bit` IEEE-754) | Eigene Helper-Page `0x7D000000`: `fldl [scratch]; ret` (`log2`) & `fstpl [scratch]` (`fn06`) |
| **Struct- & Handle-Breiten** | `sizeof(SYSTEM_INFO) = 36 B` (`dwNumberOfProcessors` @ **`+20`**!), `HKEY = 4 B`, `va_list`-Slot = `4 B`, `__stdio_common_vsprintf`: `uint64_t _Options` belegt Slots `[0..1]` | `sizeof(SYSTEM_INFO) = 48 B` (`@ +32`), `HKEY = 8 B`, `va_list`-Slot = `8 B` | Verhindert 12-Byte-Stack-Smashing auf `SYSTEM_INFO si;` in `fn06`/`fn08`/`fn09` |
| **`.bss`-Cache-Symbole** | `_g_cached_hwid_raw @ 0x7040`, `_g_cached_hwid_hash @ 0x70c0` | `0x9080` / `0x9100` (`vmp_c_demo_sdk.dll`) | Dynamisch aus COFF-Symboltabelle aufgelöst (`resolve_bss_cache_rvas`) |

### Warum x87-Trampoline statt `reg_write(UC_X86_REG_FP0)`?

Ein direkter Register-Write auf `UC_X86_REG_FP0` ignoriert in Unicorn 2 das `TOP`-Feld des x87-Statusworts (`FPSW`, nach `fldl` dekrementiert `TOP: 0 → 7`, `FPSW = 0x3800`) sowie das `FPTAG`-Wort. Durch ein 7-Byte-Trampolin `fldl [0x7D000100]; ret` (`DD 05 00 01 00 7D C3`) für `log2` und `fstpl [0x7D000100]; nop` (`DD 1D 00 01 00 7D 90`) als Rücksprungziel für `fn06_fetch_system_score` aktualisiert Unicorns echte QEMU-x87-FPU `TOP`, `FPSW`, `FPTAG` und das 80-Bit-Mantissenregister hardwaregetreu.

## 2. `30/30` Kreuzvalidierung: PE32 (`x86-32`) vs. PE32+ (`x64`)

Über alle 3 Profile (`default`, `minimal-vm`, `high-spec`) erreichen **alle `30/30` Funktionsaufrufe** volle Parität (`all_parity_ok=True`, `all_callee_saved_ok=True`, Dual-Base `@ 0x20000000 == @ 0x30000000`):

- **`29/30` Aufrufe sind Bit-für-Bit (`0 ULP` / `0` Byte Differenz) identisch** — darunter sämtliche **27 Festbreiten-/String-/Struct-/Session-Aufrufe** (`fn01..fn05`, `fn07..fn10` × 3 Profile) sowie `fn06` auf `default` und `minimal-vm`!
- **Erklärte `1-ULP`-Architekturdifferenz bei `fn06` (`high-spec`):**
  - Auf `default` (`ram_gb = 16.0`, $\sqrt{16} = 4{,}0$ exakt) und `minimal-vm` (`ram_gb = 4.0`, $\sqrt{4} = 2{,}0$ exakt) liefern x87 (`80-Bit`) und SSE2 (`64-Bit`) exakt dasselbe IEEE-754-Bitmuster (`0x4057d0e3f1579506` bzw. `0x404640e3f1579506`, **`0 ULP`**).
  - Auf `high-spec` (`ram_gb = 128.0`, $\sqrt{128} = 8\sqrt{2}$ irrational) hält i386 Zwischenwerte in der Kette `fsqrt → fmull → faddp → faddp → fmull` in **80-Bit Extended Precision** ohne 53-Bit-Zwischenrundung (`0x40687f5aca9218c5`), während x64-SSE2 nach jedem Skalarbefehl auf 53-Bit-`double` rundet (`0x40687f5aca9218c4` — Differenz **`1 ULP`** $\approx 2{,}84 \times 10^{-14}$, `195.97983292135737`).
- **Hinweis zu `fn08` (`GetNativeSystemInfo`):** Unter WOW64 meldet `GetNativeSystemInfo` `PROCESSOR_ARCHITECTURE_AMD64 (9)`. Zudem kappt `fn08` den kombinierten String `"%s|Windows|%s"` auf `16` Zeichen (`"DEMO-WIN64|Windo"`, `"MIN-VM-01|Window"`, `"HI-WS-64|Windows"`), sodass `fn08` auf beiden Architekturen bit-exakt dieselben Hex-Tokens erzeugt.

| Funktion | `default` (`x86 == x64`) | `minimal-vm` (`x86 == x64`) | `high-spec` (`x86` vs. `x64`) | Bit-Exakt |
|---|---|---|---|---|
| `fn01` (`.bss` Hash) | `0x0c83ca885557f750` | `0xa4d0391d306a3bc7` | `0x41318f40273cb7c2` | `3/3` |
| `fn02` (`EDX:EAX`) | `0x8a306d8d98220b83` | `0x601d11529457269b` | `0x1a2cb8e9d874c409` | `3/3` |
| `fn03` (`derived_tag`) | `0x53240825d1efe78d` | `0x6a648aee2ac5e874` | `0x992b07496d8001ac` | `3/3` |
| `fn04` (`+ __umoddi3`) | `0x08b9caf5` | `0x8d837c47` | `0x1eb6b7b6` | `3/3` |
| `fn05` (`derived_hex[:16]`) | `41af9e579bd6e098…` | `2d97710f78954369…` | `a6b74f3d7e6ce36e…` | `3/3` |
| `fn06` (`ST(0)` vs. `XMM0`) | `0x4057d0e3f1579506` (`0 ULP`) | `0x404640e3f1579506` (`0 ULP`) | `0x40687f5aca9218c5` vs. `…c4` (**`1 ULP`**) | `2/3` (`1 ULP`) |
| `fn07` (`crc` / `folded`) | `0x13b47200` / `0xc4a8debeee8a954a` | `0x5ff27ef4` / `0xb734c220b5bed54e` | `0xae76acc6` / `0x714a8fe0d97f5f78` | `3/3` |
| `fn08` (`scrambled_host[:16]`) | `1E1DA897C470BC3B…` | `8EDD98B173D1FADC…` | `DEDDAE1623D74B9C…` | `3/3` |
| `fn09` (`+ __udivdi3`, `EDX:EAX`) | `0x13e21285874603ed` | `0x073a93f82c007063` | `0x85ced88b6cb87218` | `3/3` |
| `fn10` (`token` / `cs` / `pop`) | `0x5f24ef1a3b190a0b` / `0x0c4ccde8` / `31` | `0x06d0c44e3ba4bbba` / `0x55722063` / `31` | `0xacba5989065d870f` / `0xa29d3322` / `31` | `3/3` |

### API-Aufruf-Bilanz je Profil (`36` IAT-Traps)

- **PE32 (`vmp_c_demo_x86.dll`):** **`36` IAT-Calls** = **`25` Win32-`stdcall`** + **`11` `cdecl`** (`9` UCRT + **`2` `libgcc_s_dw2-1.dll`**: `__umoddi3` in `fn04`, `__udivdi3` in `fn09`).
- **PE32+ (`vmp_c_demo_sdk.dll`):** **`36` IAT-Calls** = **`34` Win32+UCRT** + **`2` `VMProtectSDK64.dll`** (`fn07`).
- Bereinigt um die beiden architektur-/buildspezifischen Helfer (`libgcc` vs. `VMProtectSDK64`) stimmen alle **`34/34` Win32- und UCRT-Aufrufe pro Profil (`102/102` gesamt)** in Anzahl und Reihenfolge **1:1** überein (`win32_ucrt_core_api_seq_match=True`).

### Negativproben

1. **Unbekannter `IAT_TRAP` (`0x7E000F00`):** wirft deterministisch `UnimplementedApiError` (`unknown_trap_raised=True`, kein stilles `STATUS_SUCCESS`).
2. **Leere Registry (`--no-registry` auf `fn01`):** `RegOpenKeyExA` liefert `ERROR_FILE_NOT_FOUND (2)` → sauberer Fallback auf `GetComputerNameA` → `.bss`-Cache enthält `'DEMO-WIN64'` (`0x9eedc046367775d9`, `callee_saved_ok=True`).

## 3. CLI-Beispiele & Tests

```bash
# Alle 3 Profile + 30/30-Kreuzvalidierung gegen x64-Unicorn-Sandbox
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_win32_sandbox_all10.py --profile all --compare-x64

# Leerer Registry-Fallback auf fn01 -> 'DEMO-WIN64'
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_win32_sandbox_all10.py --profile default --no-registry --json

# Reiner Stdlib-Check ohne .venv (statischer PE32-Load, 275 HIGHLOW, Exit 0)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_win32_sandbox_all10.py --no-venv

# Unittest-Suite
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_win32_sandbox.py -v
```

## 4. Century-Wegweiser: Der 32-Bit-x86-Track (`96_`–`101_`)

- **PE64-Gesamthandbuch (`01`–`86`):** [89_milestone_w30_complete_guide.md](89_milestone_w30_complete_guide.md) + 19-DLL-Health-Check [95_pe_all19_health_and_doc_sync.md](95_pe_all19_health_and_doc_sync.md).
- **Welle 33 — Einstieg in 32-Bit Windows x86 (`PE32`):**
  - [96_pe32_x86_mapper_and_calling_conventions.md](96_pe32_x86_mapper_and_calling_conventions.md) — `LoadedPE32`-Mapper & `UC_MODE_32`-Harness ([pe32_emu_harness.py](pe32_emu_harness.py), `cdecl`/`stdcall`/`fastcall`/`thiscall`/`EDX:EAX` auf [toy_cconv_x86.dll](toy_cconv_x86.dll)).
  - [97_x86_32_obf_bench_and_capstone_cfg.md](97_x86_32_obf_bench_and_capstone_cfg.md) — `CS_MODE_32`-CFG, absolute `HIGHLOW`-Jump-Tables & x86-vs-x64-Benchmark ([pe32_cfg_and_arch_diff.py](pe32_cfg_and_arch_diff.py), [obf_bench_x86.dll](obf_bench_x86.dll)).
  - [98_x86_32_pe32_anatomy_and_readme.md](98_x86_32_pe32_anatomy_and_readme.md) — Dual-Format `PE32`-vs-`PE32+`-Anatomie & `pefile`/`LIEF`-Abgleich ([pe32_static_analyzer.py](pe32_static_analyzer.py), [toy_stack_vm_x86.dll](toy_stack_vm_x86.dll), [vmp_c_demo_x86.dll](vmp_c_demo_x86.dll)).
- **Welle 34 — Vollständige 32-Bit-Win32-Systememulation:** dieses Dokument (`101_`), [pe32_win32_sandbox_all10.py](pe32_win32_sandbox_all10.py), [test_pe32_win32_sandbox.py](test_pe32_win32_sandbox.py) und aktualisierter Hauptindex [README.md](README.md).
