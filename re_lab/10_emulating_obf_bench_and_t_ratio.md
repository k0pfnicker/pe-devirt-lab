# Windows-x64-Emulation & `T'/T`-Expansionsmessung von `obf_bench.dll` (`re_lab`)

> [!IMPORTANT]
> Alle Messungen wurden ausschließlich auf unserer **eigenen, ungeschützten `re_lab/obf_bench.dll`** (Basis `0x180000000`, reloziert auf **`0x200000000`**, `24 DIR64`-Relocations, Null-Page unmapped) mit Python-3-Stdlib durchgeführt. Kein VMProtect-Code, kein `pip`-Install, keine Anti-Debug-Bypasses.

---

## 1. Erweiterung auf Basis von `mini_x64_emu.py`

`re_lab/emu_obf_trace.py` importiert `win_pe_emu_harness.py` und erweitert `MiniX64Emulator` **per Vererbung (`ObfBenchEmulator`)**, ohne eine der bestehenden Welle-2-/Welle-3-Dateien zu verändern.

### Ergänzte GCC-`-O1`-Opcodes (9 Encodings)
| Opcode | Mnemonic | Verwendung in `obf_bench.dll` |
|---|---|---|
| `0x03`, `0x0B`, `0x23`, `0x2B` | `add`, `or`, `and`, `sub reg, r/m` | `volatile`-Stack-Operands in MBA-Formeln |
| `0x19` | `sbb r/m, reg` | Exakte Carry/Borrow-Erzeugung (`CF`-Wrap geprüft) |
| `0x63` | `movsxd reg64, r/m32` | Vorzeichenbehaftetes Laden relativer `.rdata`-Jump-Table-Einträge |
| `0xC7 /0` | `mov r/m, imm32` | Initialisierung `volatile`-Variablen / CFF-Zustand auf dem Stack |
| `0xE8 rel32` | `call rel32` | Aufrufe in den ausgelagerten Helfer `mba_xor32` (`0x200001450`) |
| `0xFF /4` | `jmp r/m64` | Indirekter Switch-Dispatch `jmp rax` über `.rdata`-Tabellen |

Zusätzlich umschließt ein schlanker `CountingMemoryProxy` die `VirtualMemoryMap`, um **jeden einzelnen Daten-Read/-Write** (exkl. Setup des `RET_SENTINEL`-Frames) sowie Zugriffe auf die relozierten Jump-Tables `0x200005050` (`cff_bitwise`, 7 Einträge) und `0x20000506c` (`cff_mix`, 9 Einträge) exakt zu zählen.

---

## 2. Dynamische Ausführungs-Expansion `T' / T` (`--base 0x200000000`)

Alle `bitwise`-Läufe nutzen `(0xF0F0AA55, 0x0FF055AA, flag)`; alle `mix`-Läufe nutzen `(511033999360, 497145589760, 0x12345678)` (gleiche Eingabe wie `fn04_mix_disk_params` in `08_x64_winpe_emulation_trace.md`).

| Funktion | Modus | `RAX` | `T'` (Schritte) | `T'/T` | Eindeutige VAs | Data R/W Ops | Data R/W Bytes | Stack-Tiefe | `mba_xor32`-Calls | CFF-Iters | `mov`-Anteil |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `clean_bitwise` | `flag=0` | `0xf00000` | `5` | `1,00x` | `5` | `1/0`* | — | `0 B` | `0` | `0` | — |
| `mba_bitwise` | `flag=0` | `0xf00000` | `34` | **`6,80x`** | `34` | `14/8` | `60 / 32 B` | `136 B` | `0` | `0` | `50,0 %` (`17`) |
| `cff_bitwise` | `flag=0` | `0xf00000` | `713` | **`142,60x`** | `200` | `337/228` | `1.388 / 948 B` | `392 B` | `6` | `3` | `61,4 %` (`438`) |
| `clean_bitwise` | `flag=1` | `0xfff0ffff` | `10` | `1,00x` | `10` | `1/0`* | — | `0 B` | `0` | `0` | — |
| `mba_bitwise` | `flag=1` | `0xfff0ffff` | `45` | **`4,50x`** | `45` | `21/13` | `88 / 52 B` | `136 B` | `0` | `0` | `55,6 %` (`25`) |
| `cff_bitwise` | `flag=1` | `0xfff0ffff` | `948` | **`94,80x`** | `226` | `453/304` | `1.860 / 1.260 B` | `392 B` | `8` | `4` | `61,7 %` (`585`) |
| `clean_bitwise` | `flag=2` | `0xff00ffff` | `10` | `1,00x` | `10` | `1/0`* | — | `0 B` | `0` | `0` | — |
| `mba_bitwise` | `flag=2` | `0xff00ffff` | `107` | **`10,70x`** | `107` | `51/34` | `212 / 140 B` | `296 B` | `1` | `0` | `59,8 %` (`64`) |
| `cff_bitwise` | `flag=2` | `0xff00ffff` | `1.009` | **`100,90x`** | `188` | `482/325` | `1.980 / 1.348 B` | `392 B` | `9` | `4` | `61,7 %` (`623`) |
| `clean_mix` | `mix` | `0xb45b88f5` | `42` | `1,00x` | `42` | `1/0`* | — | `0 B` | `0` | `0` | — |
| `mba_mix` | `mix` | `0xb45b88f5` | `676` | **`16,10x`** | `280` | `320/216` | `1.396 / 952 B` | `456 B` | `5` | `0` | `62,3 %` (`421`) |
| `cff_mix` | `mix` | `0xb45b88f5` | `2.486` | **`59,19x`** | `433` | `1.190/799` | `4.984 / 3.376 B` | `584 B` | `21` | `8` | `62,2 %` (`1.547`) |

*\*Der einzelne Read (`1/0`) bei `clean_*` ist ausschließlich das `ret`-Pop des `RET_SENTINEL` (`0x7fff00010000`) vom Stack; ansonsten arbeiten alle `clean_*`-Funktionen rein in Registern.*

### Beobachtungen
- **Warum `cff_bitwise` (`flag=0`) mit `142,60x` am stärksten explodiert:** Die Ausgangslogik kostet nur `5` Instruktionen, der Dispatcher + `mba_xor32`-State-Decoding + opake Prädikate kosten jedoch pro Zustand ~`200–250` Instruktionen.
- **Warum `unique_addrs` viel kleiner als `steps` ist:** Bei `cff_mix` (`2.486` Schritte, aber nur `433` eindeutige VAs) wird insbesondere `mba_xor32` `21`-mal durchlaufen (je einmal für Zustands-Encoding + Zustands-Decoding + `mix`-Berechnungen).
- **Stack-Traffic-Dominanz:** In allen `mba_*`- und `cff_*`-Läufen bestehen **`50–62 %`** aller ausgeführten Instruktionen aus `mov`-Befehlen gegen lokale `volatile`-Slots (beim echten VMProtect entspricht ein großer Teil dieses `T'/T`-Rauschens den VIP-/Stack-Handler-Transfers!).

---

## 3. CFF-Zustandssequenzen & relozierte Jump-Table-Ziele

Die Dekodierung der Zustands-ID wird direkt am Rücksprungpunkt von `mba_xor32` vor `cmp eax, imm8` (`83 f8 ..`) aufgezeichnet; die Tabellenziele stammen aus realen `.rdata`-Lesezugriffen vor `jmp rax`:

```mermaid
flowchart LR
    subgraph BW["cff_bitwise (JT 0x200005050, jmp 0x200001d6b)"]
        B0["flag=0: 0 ST_ENTRY -> 2 ST_AND -> 7 ST_EXIT"]
        B1["flag=1: 0 ST_ENTRY -> 1 ST_CHK_F1 -> 3 ST_OR -> 7 ST_EXIT"]
        B2["flag=2: 0 ST_ENTRY -> 1 ST_CHK_F1 -> 4 ST_XOR -> 7 ST_EXIT"]
    end
    subgraph MX["cff_mix (JT 0x20000506c, jmp 0x2000020ee)"]
        M0["0 ST_USED -> 1 ST_SPLIT -> 2 ST_POLY -> 3 ST_MOD -> 4 ST_MIX -> 5 ST_BSWAP -> 6 ST_FINAL -> 9 ST_DONE"]
    end
```

### Relozierte Jump-Table-Dispatches (alle `target_matches_disp == True`)
- **`cff_bitwise` (`0x200005050`, `jmp 0x200001d6b`):**
  - `idx=0` (`ST_ENTRY`): `disp=-13524` → `0x200001b7c`
  - `idx=1` (`ST_CHK_F1`): `disp=-13391` → `0x200001c01`
  - `idx=2` (`ST_AND`): `disp=-13249` → `0x200001c8f`
  - `idx=3` (`ST_OR`): `disp=-13027` → `0x200001d6d`
  - `idx=4` (`ST_XOR`): `disp=-12734` → `0x200001e92`
  - `ST_EXIT` (`7`): wird per Bounds-Check `cmp eax, 6; ja 0x200001f96` *vor* der Tabelle abgefangen (`3` Dispatcher-Iterationen bei `2` JT-Dispatches für `flag=0`).
- **`cff_mix` (`0x20000506c`, `jmp 0x2000020ee`):**
  - `idx=0` (`ST_USED`): `disp=-12301` → `0x20000205f`
  - `idx=1` (`ST_SPLIT`): `disp=-11930` → `0x2000021d2`
  - `idx=2` (`ST_POLY`): `disp=-11796` → `0x200002258`
  - `idx=3` (`ST_MOD`): `disp=-11603` → `0x200002319`
  - `idx=4` (`ST_MIX`): `disp=-11489` → `0x20000238b`
  - `idx=5` (`ST_BSWAP`): `disp=-11385` → `0x2000023f3`
  - `idx=6` (`ST_FINAL`): `disp=-10788` → `0x200002648`
  - `ST_DONE` (`9`): via `cmp eax, 8; ja 0x200002754` (`8` Iterationen bei `7` JT-Dispatches).
- Die Köder-Zustände `ST_BOGUS_A/B` (`5`/`6`) und `ST_BOGUS_1/2` (`7`/`8`) werden in **keinem** dynamischen Lauf erreicht (bestätigt die Immer-Wahr-Eigenschaft der opaken Prädikate).

---

## 4. Generierte `r:`/`i:`-Traces (`re_lab/traces/obf_*.trace`)

| Datei | Größe | Modus | Schritte im Trace |
|---|---:|---|---:|
| [obf_clean_bitwise_f0.trace](traces/obf_clean_bitwise_f0.trace) | `2.817 B` | voll | `5` |
| [obf_clean_bitwise_f1.trace](traces/obf_clean_bitwise_f1.trace) | `4.601 B` | voll | `10` |
| [obf_clean_bitwise_f2.trace](traces/obf_clean_bitwise_f2.trace) | `4.601 B` | voll | `10` |
| [obf_mba_bitwise_f0.trace](traces/obf_mba_bitwise_f0.trace) | `13.145 B` | voll | `34` |
| [obf_cff_bitwise_f0.trace](traces/obf_cff_bitwise_f0.trace) | `228.153 B` | voll | `713` |
| [obf_clean_mix.trace](traces/obf_clean_mix.trace) | `16.470 B` | voll | `42` |
| [obf_mba_mix.trace](traces/obf_mba_mix.trace) | `225.996 B` | voll | `676` |
| [obf_cff_mix.trace](traces/obf_cff_mix.trace) | `34.911 B` | **kompakt** (Volltrace wäre `823.318 B` > `500 KB`) | Head(30) + Tail(30) + alle `21` `call`- & `7` JT-Events |

---

## 5. Verifikation (`test_emu_obf.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_obf.py -v` → **`Ran 6 tests in 8.877s — OK`**:

| Test | Umfang | Ergebnis |
|---|---|---|
| `test_bitwise_all_variants_100_random_plus_flags` | `107` Fälle (`flag ∈ {0,1,2,3,42,99}` + Randwerte) × 3 Varianten (`321` Emulationen) + CFF-State-Sequenzen & `.rdata`-JT-Prüfung | OK |
| `test_mix_all_variants_100_random_plus_edges` | `106` Fälle (`total < free`, `0`, `U64_MASK`, Preset + `100` Zufallstupel) × 3 Varianten (`318` Emulationen) | OK |
| `test_t_expansion_ordering` | Strikte Ordnung `clean < mba < cff` für `bitwise` und `mix` | OK |
| `test_sbb_corner_case_borrow_wrap` | `sbb` mit `CF=1`, `rhs=0xFFFFFFFF` (`CF` bleibt `1`) und `CF=0` | OK |
| `test_generated_obf_traces_are_valid` | Prüft alle `8` `obf_*.trace` (`<= 500 KB`, `# META_JSON`, relozierte `0x20000xxxx`-VAs, Hex-Längen, `RET_SENTINEL`, `RAX`) | OK |
| `test_cli_single_func_json` | Einzelaufruf `cff_bitwise(..., 1) --json` (`0xfff0ffff`, `[0,1,3,7]`, `948` Schritte) | OK |

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_obf_trace.py --suite
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_emu_obf.py -v
```
