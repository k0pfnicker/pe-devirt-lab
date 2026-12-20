# 91 — Reiner Stdlib PE/COFF-Symboltabellen-Parser & `strip`-Überlebensanalyse

Diese Einheit implementiert einen reinen **Python-3-Stdlib** (`struct`) Parser für PE32+-COFF-Symbol- und Stringtabellen ([pe_coff_symtab_analyzer.py](pe_coff_symtab_analyzer.py)) **ohne** `.venv/`, **ohne** `glob()`/`rglob()` und **ohne** `subprocess`/`nm`/`objdump` im Parser selbst. Die anschließende Kreuzprüfung gegen `x86_64-w64-mingw32-nm` und die `strip`-Überlebensmatrix (in `TemporaryDirectory`, Quelldateien unverändert) beweisen sowohl `100 %` Symbol-Parität als auch `100 %` Überleben der Export-Funktionsgrenzen in `.pdata` nach `strip --strip-all`.

> **Abgrenzung:** Rein eigene PE64-DLLs (feste 7-DLL-Liste), kein VMProtect-Disassembly, keine offensiven APIs und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [pe_coff_symtab_analyzer.py](pe_coff_symtab_analyzer.py) | Reiner `struct`-COFF-Parser (`parse_coff_symbols`), getrennte Verifikationshelfer (`crosscheck_with_nm`, `run_strip_diff`) |
| [test_pe_coff_symtab.py](test_pe_coff_symtab.py) | Stdlib-`unittest`-Suite (`3` Tests: `7/7` `nm`-Parität + `strip`-Matrix, lange Namen wie `fn04_mix_disk_params`, AST-Reinheitsaudit des Parsers) |
| `91_pe_coff_symbols_and_dwarf_crosscheck.md` | Dieser Bericht |

```bash
# Alle 7 festen DLLs inkl. nm-Kreuzprüfung und strip-Matrix
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_coff_symtab_analyzer.py --summary --strip-diff

# Einzelne DLL als JSON inkl. strip-Varianten
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_coff_symtab_analyzer.py --dll vmp_c_demo_sdk.dll --strip-diff --json

# Unittests (benötigt kein .venv)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_coff_symtab.py -v
```

## 2. Binäres PE/COFF-Record-Layout (`parse_coff_symbols`)

- **COFF File Header:** `NumberOfSections` (`e_lfanew + 6`), `PointerToSymbolTable` (`e_lfanew + 12`), `NumberOfSymbols` (`e_lfanew + 16`), `SizeOfOptionalHeader` (`e_lfanew + 20`).
- **COFF String Table:** liegt unmittelbar bei `str_off = PointerToSymbolTable + NumberOfSymbols * 18` mit führender 4-Byte-Längenangabe (`str_size`). Lange Sektionsnamen (`/N`) werden direkt daraus aufgelöst.
- **`IMAGE_SYMBOL` (`18 B`, `<8sIhHBB`):**
  - `Name[8]`: wenn `Name[:4] == 0x00000000`, verweist `uint32(Name[4:8])` in die String-Tabelle (**LongName**, `> 8` Zeichen, z. B. `fn04_mix_disk_params`, `DllMainCRTStartup`); sonst direkt 8-Byte-ASCII (**ShortName**).
  - `Value` (`uint32`) + `SectionNumber` (`int16`): für `1 <= SectionNumber <= NumberOfSections` gilt `RVA = sections[SectionNumber - 1].VirtualAddress + Value`.
  - `Type` (`uint16`): `(Type & 0x00F0) == 0x0020` kennzeichnet Funktionen (`IMAGE_SYM_DTYPE_FUNCTION`).
  - `StorageClass` (`uint8`): u. a. `2=EXTERNAL`, `3=STATIC`, `103=FILE`.
  - `NumberOfAuxSymbols` (`uint8`): überspringt exakt `idx += 1 + NumberOfAuxSymbols` Hilfseinträge (`aux_symbols_skipped`).

## 3. Ergebnisse über 7 feste PE64-DLLs & `nm`-Kreuzprüfung

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_coff_symtab_analyzer.py --summary --strip-diff` (`nm_parity_all=True`, `strip_survival_all=True`):

| DLL | Größe | `PointerToSymTab` | Symbole (`aux` übr.) | StringTab | `LongName` | `.text`-Fns | `nm`-Parität |
|---|---:|---|---:|---:|---:|---:|---|
| [vmp_c_demo_sdk.dll](../vmp_c_demo_sdk.dll) | `137.291 B` | `0x19a00` | `1.470` (`468`) | `5.871 B` | `402` | `64` | **`64/64` (`100 %`, `True`)** |
| [obf_bench.dll](obf_bench.dll) | `108.680 B` | `0x14200` | `1.193` (`403`) | `4.774 B` | `343` | `56` | **`56/56` (`100 %`, `True`)** |
| [toy_enc_vm_demo.dll](toy_enc_vm_demo.dll) | `106.440 B` | `0x13800` | `1.211` (`411`) | `4.770 B` | `349` | `51` | **`51/51` (`100 %`, `True`)** |
| [toy_fwd_proxy.dll](toy_fwd_proxy.dll) | `126.862 B` | `0x17c00` | `1.344` (`453`) | `5.390 B` | `389` | `54` | **`54/54` (`100 %`, `True`)** |
| [toy_tls_demo.dll](toy_tls_demo.dll) | `103.791 B` | `0x12e00` | `1.200` (`403`) | `4.879 B` | `350` | `54` | **`54/54` (`100 %`, `True`)** |
| [toy_rsrc_demo.dll](toy_rsrc_demo.dll) | `106.185 B` | `0x13600` | `1.219` (`397`) | `4.883 B` | `348` | `51` | **`51/51` (`100 %`, `True`)** |
| [toy_eh_demo.dll](toy_eh_demo.dll) | `103.431 B` | `0x12e00` | `1.187` (`400`) | `4.753 B` | `340` | `54` | **`54/54` (`100 %`, `True`)** |

Detailstichprobe [vmp_c_demo_sdk.dll](../vmp_c_demo_sdk.dll): `primary_symbol_count=1002`, `short_name_count=600`, `long_name_count=402`, `coff_all_text_sym_count=93 == nm_text_sym_count=93`, `missing_in_nm=[]`, `extra_in_nm_vs_coff_text=[]`, `48` lange Funktionsnamen (`> 8` Zeichen), `9` DWARF-Sektionen (`.debug_aranges`, `.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_frame`, `.debug_str`, `.debug_line_str`, `.debug_loclists`, `.debug_rnglists`).

## 4. `strip`-Überlebensmatrix (`TemporaryDirectory`, Originale unverändert)

Detailverlauf für [vmp_c_demo_sdk.dll](../vmp_c_demo_sdk.dll) (`source_unchanged=True`, `.pdata`-Check via [pe_exception_pdata_analyzer.py](pe_exception_pdata_analyzer.py)):

| Variante | Größe | `PtrToSymTab` | `NumSyms` | `StringTab` | `.debug_*` | `.rdata`/`.pdata`/`.reloc` | `CheckSum` (`ok`) | Exports in `.pdata` |
|---|---:|---|---:|---:|---:|---|---|---:|
| `unstripped` | `137.291 B` | `0x19a00` | `1.470` | `5.871 B` | `9` | `True/True/True` | `0x00023d9f` (`True`) | `10/10` (`100.0 %`) |
| `--strip-debug` | `45.109 B` | `0x4c00` | `1.116` | `5.565 B` | `0` | `True/True/True` | `0x0000b6b0` (`True`) | `10/10` (`100.0 %`) |
| `--strip-unneeded` | `22.225 B` | `0x4c00` | `61` | `1.671 B` | `0` | `True/True/True` | `0x0000ef21` (`True`) | `10/10` (`100.0 %`) |
| `--strip-all` | `19.470 B` | `0x4c00` | `0` | `0 B` | `0` | `True/True/True` | `0x0000a192` (`True`) | `10/10` (`100.0 %`) |

**Zwei wichtige Erkenntnisse:**

1. **`x86_64-w64-mingw32-strip` aktualisiert die PE32+-`CheckSum` automatisch** (`upd_cs=True` auf allen `7/7` DLLs — `checksum_ok=True` in jeder Strip-Stufe!).
2. **`100.0 %` der Export-Funktionsgrenzen überleben `strip --strip-all`** über alle `7/7` DLLs (`137 KB -> 19 KB` bei `vmp_c_demo_sdk.dll`, `-85,8 %`), weil `.pdata` (`49` Einträge), Export Directory und `.reloc` für den Windows-Loader/Unwinder unverzichtbar sind:
   - `obf_bench.dll`: `108.680 B -> 18.958 B` (`syms=0`, `dbg=0`, `exp_surv=100.0 %`)
   - `toy_enc_vm_demo.dll`: `106.440 B -> 14.350 B` (`syms=0`, `dbg=0`, `exp_surv=100.0 %`)
   - `toy_fwd_proxy.dll`: `126.862 B -> 15.886 B` (`syms=0`, `dbg=0`, `exp_surv=100.0 %`)
   - `toy_tls_demo.dll`: `103.791 B -> 13.838 B` (`syms=0`, `dbg=0`, `exp_surv=100.0 %`)
   - `toy_rsrc_demo.dll`: `106.185 B -> 15.886 B` (`syms=0`, `dbg=0`, `exp_surv=100.0 %`)
   - `toy_eh_demo.dll`: `103.431 B -> 13.838 B` (`syms=0`, `dbg=0`, `exp_surv=100.0 %`)

## 5. Verifikation

- [test_pe_coff_symtab.py](test_pe_coff_symtab.py) prüft alle `7/7` DLLs auf `100 %` `nm`-Parität und `100 %` `strip --strip-all`-Überleben, lange Symbolnamen (`fn04_mix_disk_params`, `fn01_fetch_and_store_hwid`) sowie per `ast`, dass `parse_coff_symbols` frei von `subprocess`/`nm`/`objdump`/`strip` und die gesamte Datei frei von `glob`/`rglob` ist.
- Übersicht: [README.md](README.md).
