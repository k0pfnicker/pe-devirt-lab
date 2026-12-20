# 32-Bit x86 (`PE32`) `obf_bench_x86.dll`, Capstone-5-CFG & x86-32-vs-x64-Vergleich (Welle 33)

Ab Welle 33 liegt der Fokus auf **32-Bit Windows x86 (`PE32`, `Magic=0x010B`, `Machine=0x014C`)**. Dieses Lab kompiliert unsere bestehende Benchmark-Quelle [obf_bench.c](obf_bench.c) unveraendert (read-only) nach [obf_bench_x86.dll](obf_bench_x86.dll) und analysiert alle 6 Exporte (`clean_bitwise`, `mba_bitwise`, `cff_bitwise`, `clean_mix`, `mba_mix`, `cff_mix`) mit dem selbstaendigen, **`objdump`-freien** Analyzer [pe32_cfg_and_arch_diff.py](pe32_cfg_and_arch_diff.py) — komplett unabhaengig von `pe32_emu_harness.py`.

Als x64-Referenz dienen [obf_bench.dll](obf_bench.dll), [capstone_cfg_builder.py](capstone_cfg_builder.py) (`--hoisted`, siehe [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md)) und [win_pe_emu_harness.py](win_pe_emu_harness.py) (alle read-only).

## 1. Build und PE32- vs. PE32+-Eckdaten

```bash
i686-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror \
  -Wl,--image-base,0x10000000 -o re_lab/obf_bench_x86.dll re_lab/obf_bench.c
```

Der Build lief **mit `-Werror` ohne eine einzige Warnung oder Aenderung an `obf_bench.c`** durch.

| Eigenschaft | `obf_bench_x86.dll` (PE32) | `obf_bench.dll` (PE32+) |
| :--- | ---: | ---: |
| Dateigroesse | `101109 B` | `108680 B` |
| `Magic` / `Machine` | `0x10b` / `0x14c` (`i386`) | `0x20b` / `0x8664` (`AMD64`) |
| `ImageBase` | `0x10000000` | `0x180000000` |
| `CheckSum` (Header == berechnet) | `0x211e6` (`checksum_ok=True`) | — |
| `.pdata` (`RUNTIME_FUNCTION`) | **`False`** (Bounds aus Exports + COFF-Symtab) | **`True`** (exakte `.pdata`-Spannen) |
| Basis-Relokationen | **`239` `HIGHLOW` (`type=3`)**, `1` Padding, `5` Bloecke | **`24` `DIR64` (`type=10`)** |
| Zusaetzliche Import-DLL | **`libgcc_s_dw2-1.dll`** (`__umoddi3` @ `0x912c`) | keine (inline 128-Bit-`mul`) |

Auffaellig sind zwei Architektur-Unterschiede:
1. **10x mehr Basis-Relokationen (`239 HIGHLOW` vs. `24 DIR64`):** x86-32 kennt keine `RIP`-relative Adressierung, sodass sowohl Code-`disp32`-Operanden als auch alle Jump-Table-Eintraege in `.rdata` absolute 32-Bit-VAs mit `HIGHLOW`-Fixups tragen.
2. **64-Bit-Modulo `poly % 0xFFFFFFFBULL`:** x64 expandiert die Division durch eine Konstante inline zu einer 128-Bit-Multiplikation (`mul %rdx`), waehrend `i686-w64-mingw32-gcc` eine `__cdecl`-Helper-Funktion **`libgcc_s_dw2-1.dll!__umoddi3`** ueber den IAT-Slot `0x912c` aufruft.

## 2. x86-32- vs. x64-CFG-Vergleich (alle 6 Exporte)

Lauf mit `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_cfg_and_arch_diff.py --json` (`all_ok=True`, `objdump_used=False`, **`162.1 ms`** inkl. Live-Unicorn-Paritaet):

| Funktion | x86-32 RVA (Span) | x86-32 `ins/blk/edg/cc/lp/jt` | x86-32 Code / Relocs | x64 `ins/blk/edg/cc/lp/jt` | x64 Code | Calls x86/x64 |
| :--- | :--- | :--- | ---: | :--- | ---: | ---: |
| `clean_bitwise` | `0x1610` (`48 B`) | `12 / 3 / 2 / 1 / 0 / 0` | `34 B` / `0` | `10 / 3 / 3 / 2 / 0 / 0` | `23 B` | `0 / 0` |
| `mba_bitwise` | `0x16f0` (`304 B`) | `80 / 5 / 4 / 1 / 0 / 0` | `281 B` / `0` | `75 / 6 / 7 / 3 / 0 / 0` | `277 B` | `0 / 1` |
| `cff_bitwise` | `0x1c60` (`1088 B`) | `236 / 18 / 28 / 12 / 2 / 1` | `1028 B` / **`8`** | `245 / 31 / 41 / 12 / 1 / 1` | `1197 B` | `12 / 13` |
| `clean_mix` | `0x1640` (`176 B`) | `57 / 4 / 4 / 2 / 0 / 0` | `159 B` / `0` | `42 / 1 / 0 / 1 / 0 / 0` | `151 B` | **`1`** / `0` |
| `mba_mix` | `0x1820` (`1088 B`) | `230 / 4 / 4 / 2 / 0 / 0` | `1086 B` / `0` | `181 / 8 / 8 / 2 / 0 / 0` | `868 B` | **`5`** / `5` |
| `cff_mix` | `0x20a0` (`2320 B`) | `428 / 17 / 28 / 13 / 2 / 1` | `2250 B` / **`10`** | `361 / 35 / 46 / 13 / 1 / 1` | `1982 B` | **`18`** / `17` |

### Zentrale Codegen-Beobachtungen

- **Exakte zyklomatische Komplexitaet bei beiden CFF-Funktionen:** `cff_bitwise` ergibt auf beiden Architekturen **`cc=12`**, `cff_mix` jeweils **`cc=13`**.
- **Warum `loops=2` (x86-32) vs. `loops=1` (x64)?** `i686-gcc` faedelt die Koeder-Bloecke `ST_BOGUS_A` (`0x10001ce0`) bzw. `ST_BOGUS_1` direkt auf den `mba_xor32`-Dispatcher (`0x10001cbc` bzw. `0x1000218c`) zurueck und umgeht dabei `test running, running` (`0x10001cb0` bzw. `0x10002180`). Dadurch entstehen **2 verschiedene Loop-Header** (`back_edges_count=9` bzw. `10`).
- **Warum `clean_bitwise` `cc=1` auf x86-32?** `i686-gcc` nutzt `cmove %ecx, %eax` statt eines dritten Zweiges und zwei getrennte `ret`-Ausgaenge (`3` Bloecke, `2` Kanten -> `E - N + 2 = 2 - 3 + 2 = 1`).
- **64-Bit-Arithmetik auf 32-Bit-CPU:** `clean_mix` waechst von `42` auf `57` Instruktionen (`+15`, `1` -> `4` Bloecke durch `jb` + `__umoddi3`-Aufruf; Byte-Swap wird als `bswap %ebx; rol $0x10, %ebx` emittiert). `mba_mix` waechst von `181` auf `230` Instruktionen (`+27.1%`) und `cff_mix` von `361` auf `428` (`+18.6%`).

## 3. 32-Bit Absolute-VA-Jump-Tables vs. x64 RIP-relativ

Im Gegensatz zu x64 (`lea table(%rip), %reg; movslq (%reg,%idx,4), %rax; add; jmp *%rax`, ohne Relokationen auf Tabelleneintraegen, siehe [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md)) erzeugt `i686-gcc` direkte Tabellen-Spruenge mit absoluter 32-Bit-VA:

```asm
cmp  $0x6, %eax
ja   10002009
jmp  *0x10005044(,%eax,4)   ; disp32 @ RVA 0x1cd5 traegt HIGHLOW-Reloc!
```

| Funktion | `jmp`-VA | Guard-VA | Index-Reg | Tabelle (Section) | Eintraege (uniq) | `disp32`-Reloc | Tabelleneintrags-Relocs |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- | ---: |
| `cff_bitwise` | `0x10001cd2` | `0x10001cc9` | `eax` | `0x10005044` (`.rdata`, `0x5044`) | `7` (`7`) | `True` (`0x1cd5`) | **`7/7` `HIGHLOW`** |
| `cff_mix` | `0x100021a3` | `0x1000219a` | `eax` | `0x10005060` (`.rdata`, `0x5060`) | `9` (`9`) | `True` (`0x21a6`) | **`9/9` `HIGHLOW`** |

Beide Tabellen werden rein generisch ueber `Capstone 5 (CS_MODE_32, detail=True)` (`mem.base == 0`, `mem.scale == 4`, rueckwaerts gesuchtes `cmp; ja`-Paar) sowie gegen `.reloc` (`IMAGE_REL_BASED_HIGHLOW`) dekodiert.

## 4. Live-Unicorn-`UC_MODE_32`-Verifikation & x64-Paritaet

Der Emulator mappt `obf_bench_x86.dll` an **`0x20000000`** und zur echten Relokationspruefung zusaetzlich an **`0x30000000`** (Null-Page unmapped, **`239` `HIGHLOW`-Relocs** angewandt, IAT-Slot `0x912c` dynamisch auf einen `__cdecl`-Stub fuer `libgcc_s_dw2-1.dll!__umoddi3` umgebogen):

- **Testvektoren:** `6` fuer `*_bitwise` (`flag in {0, 1, 9}`) und `5` fuer `*_mix` (`total >= free_b`, `total < free_b`, `0`, `0xFFFFFFFFFFFFFFFF`) -> **`33` Aufrufe pro Basis (`66` gesamt)**.
- **Ergebnis:** **`x86_eq_x64_eq_ref=True`** (`clean == mba == cff` auf x86-32 **und** bit-exakt identisch zu x64 `obf_bench.dll` sowie zur Python-Referenz, `mismatches=[]`).
- **ABI-Checks:** `esp_cleanup_ok=True` (`__cdecl`, `ESP_after == ESP_before + 4`), `callee_saved_ok=True` (`EBX`, `ESI`, `EDI`, `EBP`), `alt_base_parity_ok=True`.

## 5. Tests, `objdump`-Kreuzcheck und CLI-Beispiele

Die Testsuite [test_pe32_cfg_diff.py](test_pe32_cfg_diff.py) prueft (`4/4` OK in `0.863 s`): `--no-venv`-Fallback, Verzicht auf `subprocess`/`objdump`/`pickle`/`.glob()` im Analyzer, alle PE32-CFG-/Jump-Table-/Unicorn-Assertions sowie einen externen **`i686-w64-mingw32-objdump -d`-Kreuzcheck** (`clean_bitwise` `12`, `clean_mix` `57` echte Instruktionen ohne Alignment-Padding; exakte Regex-Matches auf beide `jmp *0x1000xxxx(,%eax,4)`-Zeilen).

```bash
# Kompakte x86-32-vs-x64-Uebersicht + Live-Unicorn-Paritaet
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_cfg_and_arch_diff.py --summary
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_cfg_and_arch_diff.py --json

# Fallback ohne .venv-Delegation
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_cfg_and_arch_diff.py --json --no-venv

# Unit-Tests inkl. externem i686-objdump-Kreuzcheck
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest re_lab/test_pe32_cfg_diff.py -v
```
