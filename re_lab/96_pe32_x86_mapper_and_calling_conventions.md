# 96 — PE32 (x86-32 / i386) Mapper & Unicorn `UC_MODE_32` Calling-Convention-Harness

Ab **Welle 33** erweitert das RE-Lab seinen Schwerpunkt auf **32-Bit Windows x86 (`PE32`, `Magic=0x010B`, `Machine=0x014C`)**. Diese Einheit stellt die wiederverwendbare Basis-Infrastruktur ([pe32_emu_harness.py](pe32_emu_harness.py)) sowie eine eigene Calling-Convention-Test-DLL ([toy_cconv_x86.c](toy_cconv_x86.c) / [toy_cconv_x86.dll](toy_cconv_x86.dll)) bereit.

> **Abgrenzung:** Rein eigene harmlose Demo-DLL, kein VMProtect-Disassembly, keine offensiven APIs und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_cconv_x86.c](toy_cconv_x86.c) | C-Quelle für 5 x86-32-Calling-Conventions (`__cdecl`, `__stdcall`, `__fastcall`, `__thiscall`, `uint64_t` via `EDX:EAX`) inkl. `volatile`-`.data`-Zeiger für echte `HIGHLOW`-Relokationen |
| [toy_cconv_x86.dll](toy_cconv_x86.dll) | Mit `i686-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x10000000 -Wl,--kill-at` gebaute PE32-DLL (`95.960 B`, `Magic=0x010b`, `Machine=0x014c`, `BaseOfData=0x3000`, `CheckSum=0x00024336`, `224` `HIGHLOW`-Relocs) |
| [pe32_emu_harness.py](pe32_emu_harness.py) | Wiederverwendbarer Stdlib-PE32-Mapper (`load_pe32_image`, `parse_and_load_pe32_bytes`) + `UnicornPe32Runner` (`UC_MODE_32`, `call_x86`), automatische `.venv/bin/python -B`-Delegation |
| [test_pe32_harness.py](test_pe32_harness.py) | Stdlib-`unittest`-Suite (`2` Tests: `5 × 2` Dual-Base-Parität + `ESP`/`EDX:EAX` + Negativproben, PE32+-Ablehnung + `--no-venv`) |
| `96_pe32_x86_mapper_and_calling_conventions.md` | Dieser Bericht |

*(Hinweis zur Dekoration: Durch `-Wl,--kill-at` sind die Exportnamen sauber undekoriert — `cc_stdcall_mix` statt `_cc_stdcall_mix@8` — während die COFF-Symbole `_cc_stdcall_mix@8`, `@cc_fastcall_mix@12`, `_cc_thiscall_mix` und die Maschinencode-Epiloge `ret $0x8` / `ret $0x4` exakt erhalten bleiben.)*

```bash
# Kompaktbericht (delegiert automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_emu_harness.py --dll re_lab/toy_cconv_x86.dll

# JSON-Bericht inkl. beider Ladeadressen und Negativproben
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_emu_harness.py --dll re_lab/toy_cconv_x86.dll --json

# Direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/pe32_emu_harness.py --dll re_lab/toy_cconv_x86.dll --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_harness.py -v
```

## 2. PE32 (x86-32) vs. PE32+ (x86-64) — Zentrale ABI-/Formatunterschiede

| Eigenschaft | PE32 (`x86-32` / i386) | PE32+ (`x86-64`) |
|---|---|---|
| `Machine` / `Magic` | `0x014C` / `0x010B` | `0x8664` / `0x020B` |
| `OptionalHeader` vor `DataDirectory` | `96 B` (enthält `BaseOfData`) | `112 B` (kein `BaseOfData`) |
| `ILT`/`IAT`-Einträge / Ordinal-Bit | `4 B` / `0x80000000` | `8 B` / `0x8000000000000000` |
| Basis-Relokationen | `IMAGE_REL_BASED_HIGHLOW` (`type=3`, `4 B`) | `IMAGE_REL_BASED_DIR64` (`type=10`, `8 B`) |
| Reloc-Dichte (`toy_cconv_x86.dll` vs. x64-Demos) | **`224`** *(keine RIP-rel. Adressierung)* | typ. `24–35` |
| Aufrufkonventionen | `__cdecl`, `__stdcall`, `__fastcall`, `__thiscall` | eine einheitliche MS-x64-ABI (`RCX/RDX/R8/R9`) |
| `uint64_t`-Rückgabe | **`EDX:EAX`** | `RAX` |
| Callee-Saved-Register | `EBX`, `ESI`, `EDI`, `EBP`, `ESP` | `RBX`, `RBP`, `RDI`, `RSI`, `R12..R15`, `RSP` |

## 3. Live-Ergebnisse (`@ 0x20000000` und relokiert `@ 0x30000000`)

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_emu_harness.py --dll re_lab/toy_cconv_x86.dll --json` (`all_checks_ok=True`, `wall_ms=91.22 ms`, `relocs_applied=224`, `checksum_ok=True`, `null_page_mapped=False` auf **beiden** Ladeadressen):

| Export | Konvention | Argument-Übergabe | `esp_delta` (ist / soll) | Rückgabewert (`0x20000000 == 0x30000000 == Ref`) | Callee-Saved |
|---|---|---|---:|---|---|
| `cc_cdecl_mix` | `cdecl` | Stack (`8 B`, Caller räumt ab) | `4 / 4` (`ret`) | `0xf64f94e1` *(liest `HIGHLOW` `*G_SALT_PTR`)* | `True` |
| `cc_stdcall_mix` | `stdcall` | Stack (`8 B`, Callee räumt ab) | `12 / 12` (`ret 8`) | `0x75952c8c` | `True` |
| `cc_fastcall_mix` | `fastcall` | `ECX`, `EDX` + Stack (`4 B`) | `8 / 8` (`ret 4`) | `0x9d68f1d9` | `True` |
| `cc_thiscall_mix` | `thiscall` | `ECX=&CtxBox` + Stack (`4 B`) | `8 / 8` (`ret 4`) | `0xbd317a78` *(liest `HIGHLOW` `*G_SALT_PTR`)* | `True` |
| `cc_ret64_pair` | `cdecl` (`ret64`) | Stack (`8 B`, `EDX:EAX`) | `4 / 4` (`ret`) | `0x1da47ca3855524a8` (`EDX=0x1da47ca3`, `EAX=0x855524a8`) | `True` |

## 4. Negativtests

| Probe | Ergebnis | Detail |
|---|---|---|
| PE32+-DLL ([obf_bench.dll](obf_bench.dll)) an `load_pe32_image()` | `pe32plus_rejected=True` | Wirft sauber `ValueError` (`0x020b` / `0x8664`) |
| Beschädigter `.reloc`-Block (`blk_sz = 3`) | `corrupt_reloc_rejected=True` | Wirft sauber `ValueError` |
| Fehlender Export (`"nonexistent_x86_export"`) | `missing_export_detected=True` | Sauber erkannt |

## 5. Verifikation

- [test_pe32_harness.py](test_pe32_harness.py) prüft beide Ladeadressen (`0x20000000`, `0x30000000`), alle 5 Calling-Conventions inkl. `esp_delta`, `EDX:EAX`, `224` `HIGHLOW`-Relocs, alle 3 Negativproben sowie `--no-venv --json`.
- Übersicht: [README.md](README.md).
