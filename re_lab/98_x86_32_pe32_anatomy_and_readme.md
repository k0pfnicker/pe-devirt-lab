# 98 — 32-Bit x86 (PE32) vs. PE32+ Anatomie, Dual-Format-Analyzer & README-Sync (Welle 33)

Ab Welle 33 erweitert das RE-Lab seinen Fokus um **32-Bit Windows x86 (PE32 / `i386`)**. Dieses Dokument vergleicht zwei eigene, unverändert mit `i686-w64-mingw32-gcc` (GCC 16.2.0) gebaute PE32-DLLs ([toy_stack_vm_x86.dll](toy_stack_vm_x86.dll) und [vmp_c_demo_x86.dll](vmp_c_demo_x86.dll)) paarweise gegen ihre bestehenden 64-Bit-PE32+-Gegenstücke ([toy_stack_vm.dll](toy_stack_vm.dll) und [vmp_c_demo.dll](../vmp_c_demo.dll)). Das zugehörige Analyse-Werkzeug [pe32_static_analyzer.py](pe32_static_analyzer.py) parst beide Formate rein mit Python-3-Stdlib und kreuzvalidiert optional gegen `pefile 2024.8.26` und `LIEF 1.0.0-d05b3499b` aus `.venv/`.

> **Abgrenzung:** Rein eigene, harmlose Demo-DLLs (`toy_stack_vm.c`, `sys_ops.c` blieben unverändert read-only). Kein VMProtect-Disassembly, keine `glob()`/`rglob()`-Aufrufe, keine `pip`-Installationen.

## 1. Gebaute PE32-Artefakte

Beide 32-Bit-DLLs kompilierten warnungs- und fehlerfrei (`Exit 0`):

```bash
i686-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Wl,--image-base,0x10000000 \
  -o re_lab/toy_stack_vm_x86.dll re_lab/toy_stack_vm.c

i686-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Wl,--image-base,0x10000000 \
  -o re_lab/vmp_c_demo_x86.dll sys_ops.c -ladvapi32
```

| Artefakt | Quelle (read-only) | Größe | `SHA256[:12]` | `CheckSum` | Exports |
|---|---|---:|---|---|---:|
| [toy_stack_vm_x86.dll](toy_stack_vm_x86.dll) | [toy_stack_vm.c](toy_stack_vm.c) | `99.505 B` | `c3571934e21c` | `0x00019d13` (`ok=True`) | `8` |
| [vmp_c_demo_x86.dll](vmp_c_demo_x86.dll) | [sys_ops.c](../sys_ops.c) | `109.637 B` | `ea399079733e` | `0x00022b49` (`ok=True`) | `10` |

## 2. PE32 vs. PE32+ Anatomie-Vergleich

### 2.1 Paar 1: `toy_stack_vm_x86.dll` vs. `toy_stack_vm.dll`

| Feld / Merkmal | PE32 (`toy_stack_vm_x86.dll`) | PE32+ (`toy_stack_vm.dll`) | Bedeutung |
|---|---|---|---|
| `OptionalHeader.Magic` | `0x010b` (`PE32`) | `0x020b` (`PE32+`) | Formatkennung |
| `COFF.Machine` | `0x014c` (`I386`) | `0x8664` (`AMD64`) | Zielarchitektur |
| `OptionalHeader` (fix / gesamt) | `96 B` / `224 B` | `112 B` / `240 B` | `+16 B` wegen 64-Bit-Feldern |
| `BaseOfData` | `0x3000` | *entfällt (`None`)* | Nur im PE32-Header vorhanden |
| `ImageBase` (Feldbreite) | `0x10000000` (`4 B`) | `0x180000000` (`8 B`) | Standard-Ladeadresse |
| `AddressOfEntryPoint` | `0x11f0` | `0x11f0` | Identische EP-RVA |
| `SizeOfImage` / `SizeOfHeaders` | `0x1f000` / `0x600` | `0x24000` / `0x600` | Virtuelle Bildgröße |
| `DllCharacteristics` | `0x0140` (`DYNAMIC_BASE\|NX_COMPAT`) | `0x0160` (`+ HIGH_ENTROPY_VA`) | 64-Bit-High-Entropy-ASLR |
| `StackReserve` / `HeapReserve` | `0x200000` / `0x100000` (`4 B`) | `0x200000` / `0x100000` (`8 B`) | Je `4 B` vs. `8 B` pro Feld |
| Sections | `18` | `20` | Differenz: `.pdata` + `.xdata` |
| Entry 3 (`EXCEPTION`/`.pdata`) | *fehlt (`False`)* | `0x6000` / `540 B` (`True`) | Kein table-based SEH auf x86-32 |
| Entry 5 (`BASERELOC`) | `314 × HIGHLOW (3)` (`4` Blöcke, `660 B`) | `24 × DIR64 (10)` (`2` Blöcke, `64 B`) | **`13,1×` mehr Relocs** ohne RIP-rel |
| Entry 9 (`TLS`) | `0x43c4` / `24 B` | `0x43c0` / `40 B` | `4×` Pointer-Breite (`4 B` vs. `8 B`) |
| Entry 12 (`IAT`) / Thunk-Breite | `132 B` / **`4 B`** (`0x80000000`) | `264 B` / **`8 B`** (`0x8000000000000000`) | Ordinal-Bit auf MSB |
| `Imports` (DLLs / Symbole) | `6` / `27` | `6` / `27` | `only_pe32=[]`, `only_pe64=[]` |
| `Imphash` (MD5) | `50978d96003b39f1fc0cbea5dacee1f1` | `50978d96003b39f1fc0cbea5dacee1f1` | **Identisch** |
| `Exports` | `8` | `8` | `exports_identical=True` |
| `COFF` `.text`-`_`-Prefix | `57/57` (`100,0%`, z. B. `_vm_exec`) | `35/58` (`60,34%`, `vm_exec` ohne `_`) | x86-32-`cdecl`-Dekoration |
| `.text` `VirtualSize` / Entropie | `7.808 B` / `H=5.6725` | `7.824 B` / `H=6.0194` | Geringere Entropie auf i386 |
| `CheckSum` (stored / calc) | `0x00019d13` (`ok=True`) | `0x0002a8de` (`ok=True`) | Gültig |

### 2.2 Paar 2: `vmp_c_demo_x86.dll` vs. `vmp_c_demo.dll`

| Feld / Merkmal | PE32 (`vmp_c_demo_x86.dll`) | PE32+ (`vmp_c_demo.dll`) | Bedeutung |
|---|---|---|---|
| `OptionalHeader` (fix / gesamt) | `96 B` / `224 B` | `112 B` / `240 B` | Standard-PE-Layout |
| `BaseOfData` / `ImageBase` | `0x4000` / `0x10000000` (`4 B`) | *entfällt* / `0x180000000` (`8 B`) | 32-Bit- vs. 64-Bit-Adressraum |
| `SizeOfImage` / `DllCharacteristics` | `0x20000` / `0x0140` | `0x28000` / `0x0160` | Ohne/mit `HIGH_ENTROPY_VA` |
| Sections / `.pdata` (Entry 3) | `18` / `False` | `20` / `0x7000`, `588 B` (`True`) | `.pdata`+`.xdata` nur auf x64 |
| Entry 5 (`BASERELOC`) | `275 × HIGHLOW (3)` + `1 × ABSOLUTE (0)` (`5` Blöcke, `592 B`) | `24 × DIR64 (10)` (`2` Blöcke, `64 B`) | **`11,5×` mehr aktive Relocs** (`+1` Padding) |
| Entry 9 (`TLS`) / Entry 12 (`IAT`) | `24 B` / `200 B` (`4 B`-Thunk) | `40 B` / `376 B` (`8 B`-Thunk) | `50 × 4 B` vs. `47 × 8 B` |
| `Imports` (DLLs / Symbole) | `9` / `41` (`+ libgcc_s_dw2-1.dll`) | `8` / `39` | **`__udivdi3`, `__umoddi3`** |
| `Imphash` (MD5) | `56c6001e969e1b7a703337e47be4acbe` | `3291a8e71332678895960885d17cc110` | **Verschieden** wg. `libgcc_s_dw2-1.dll` |
| `Exports` | `10` (`fn01..fn10`) | `10` (`fn01..fn10`) | `exports_identical=True` |
| `COFF` `.text`-`_`-Prefix | `66/66` (`100,0%`, z. B. `_fn04_mix_disk_params`) | `36/64` (`56,25%`, `fn04_mix_disk_params` ohne `_`) | x86-32-`cdecl`-Dekoration |
| `.text` `VirtualSize` / Entropie | `10.256 B` / `H=6.0437` | `9.280 B` / `H=6.0183` | `+976 B` u. a. durch 64-Bit-Arithmetik |
| `CheckSum` (stored / calc) | `0x00022b49` (`ok=True`) | `0x00023306` (`ok=True`) | Gültig |

> **Befund `libgcc_s_dw2-1.dll`:** Da `vmp_c_demo_x86.dll` gemäß Welle-33-Baukommando ohne `-static-libgcc` gebaut wurde und i386 keine native 64-Bit-Divisionsinstruktion besitzt, importiert sie `__udivdi3` und `__umoddi3` aus `libgcc_s_dw2-1.dll` (DWARF2-MinGW-Runtime). Auf x86-64 übernimmt `div r64` diese Operationen direkt in Hardware — selbst ohne `-static-libgcc`.

## 3. Kreuzvalidierung gegen `pefile` & `LIEF` (`.venv/`)

Alle 4 DLLs wurden durch [pe32_static_analyzer.py](pe32_static_analyzer.py) sowohl gegen `pefile 2024.8.26` (`16` Prüfpunkte inkl. `BaseOfData`, `CheckSum`, `Imphash`, `Relocs`) als auch gegen `LIEF 1.0.0-d05b3499b` (`13` Prüfpunkte) kreuzvalidiert:

| DLL | Format | Stdlib vs. `pefile` | Stdlib vs. `LIEF` |
|---|---|---|---|
| `toy_stack_vm_x86.dll` | `PE32` | `ok (match=True, 16/16)` | `ok (match=True, 13/13)` |
| `toy_stack_vm.dll` | `PE32+` | `ok (match=True, 16/16)` | `ok (match=True, 13/13)` |
| `vmp_c_demo_x86.dll` | `PE32` | `ok (match=True, 16/16)` | `ok (match=True, 13/13)` |
| `vmp_c_demo.dll` | `PE32+` | `ok (match=True, 16/16)` | `ok (match=True, 13/13)` |

Die 35 bzw. 36 `_`-präfigierten `.text`-Symbole auf x86-64 betreffen ausschließlich interne CRT-/MinGW-Hilfsfunktionen (`_CRT_INIT`, `_FindPESection`, ...); alle eigenen Exporte (`vm_exec`, `fn04_mix_disk_params`, ...) tragen auf PE32+ **keinen** führenden Unterstrich, auf PE32 jedoch durchgängig (`100,0%`, durch `i686-w64-mingw32-nm` bestätigt).

## 4. CLI-Beispiele & Tests

```bash
# Vollstaendiger Dual-Format-Vergleich mit optionaler .venv-Kreuzvalidierung
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_static_analyzer.py --summary

# Reiner Stdlib-Lauf ohne .venv (pefile/LIEF sauber als skipped(--no-venv))
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_static_analyzer.py --no-venv --summary

# Einzelnes Paar als JSON
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_static_analyzer.py \
  --pair re_lab/toy_stack_vm_x86.dll:re_lab/toy_stack_vm.dll --json

# Unittest-Suite
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_static_analyzer.py -v
```

## 5. README-Sync & verwandte Module

- In [README.md](README.md) wurden in Welle 33 die abgeschlossenen Welle-32-Berichte [93_z3_enc_vm_algebraic_simplifier.md](93_z3_enc_vm_algebraic_simplifier.md) und [94_pe_crc32_and_lookup_table_recovery.md](94_pe_crc32_and_lookup_table_recovery.md) samt Werkzeugen ([llvm_knownbits_optimizer.py](llvm_knownbits_optimizer.py), [test_llvm_knownbits_opt.py](test_llvm_knownbits_opt.py), [toy_tables_demo.c](toy_tables_demo.c), [toy_tables_demo.dll](toy_tables_demo.dll), [pe_rdata_table_scanner.py](pe_rdata_table_scanner.py), [test_rdata_tables.py](test_rdata_tables.py)) sowie dieses Dokument (`98_`) und die neue Sektion **„32-Bit x86 (PE32) ab Welle 33“** verlinkt.
- Referenz zu früheren Parser-/Health-Analysen: [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md), [91_pe_coff_symbols_and_dwarf_crosscheck.md](91_pe_coff_symbols_and_dwarf_crosscheck.md), [95_pe_all19_health_and_doc_sync.md](95_pe_all19_health_and_doc_sync.md).
- Testsuite: [test_pe32_static_analyzer.py](test_pe32_static_analyzer.py).
