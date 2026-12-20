# Obfuskations-Benchmark: Clean vs. MBA vs. CFF & Opaque Predicates (`re_lab`)

Dieses Dokument vergleicht drei semantisch bit-exakt äquivalente Implementierungsstufen derselben beiden Zielfunktionen (`bitwise` aus `hackyboiz` sowie `mix` nach `fn04_mix_disk_params` aus `sys_ops.c`) in unserer eigenen Windows-x64-DLL [obf_bench.dll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/obf_bench.dll).

> **Abgrenzung:** 100 % eigener C11-Quellcode (`obf_bench.h`/`.c`). Kein VMProtect-Code, kein VMProtect-Disassembly, keine Anti-Debug-Bypasses.

## 1. Artefakte & Build-Kommando

| Datei | Zweck |
| :--- | :--- |
| [obf_bench.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/obf_bench.h) | Deklaration der 6 exportierten `BENCH_NOINLINE`-Funktionen |
| [obf_bench.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/obf_bench.c) | Implementierung von `clean_*`, `mba_*`, `cff_*` inkl. `volatile`-Barrieren und `DllMain` |
| [obf_bench.dll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/obf_bench.dll) | Windows-x64-PE-DLL (`108.680` B, `ImageBase = 0x180000000`, `.text = 10.032` B, 6/6 benannte Exports) |
| [test_obf_bench.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_obf_bench.py) | `unittest`-Suite: Semantik-Test (Host-Compile in Temp-Verzeichnis), PE-Header/Exports, CFG-Wachstum & `.rdata`-Jump-Tables |

Exaktes Build-Kommando (`0` Warnungen, `re_lab/Makefile` blieb unangetastet):

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 \
  -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  -o re_lab/obf_bench.dll re_lab/obf_bench.c
```

## 2. Eingesetzte Obfuskations-Techniken (alle `-O1`-fest)

Lokale `volatile`-Zwischenvariablen verhindern, dass GCC unter `-O1` die Ausdrücke algebraisch kollabiert; alle 6 Funktionen bleiben dennoch vollständig reentrant ohne veränderlichen Globalzustand.

| Ebene | Baustein | Mathematische Identität (mod $2^{32}$ / $2^{64}$) | Überleben unter `-O1` |
| :--- | :--- | :--- | :--- |
| **MBA** | `mba_zero32(x)` | $(x + \sim x) + 1 \equiv 0$ | ja (stack-gespillte `not`/`add`) |
| **MBA** | `mba_add32(x, y)` | $2 \cdot (x \lor y) - (x \oplus y) \equiv x + y$ | ja |
| **MBA** | `mba_sub32(x, y)` | $\mathrm{mba\_add32}(x, \mathrm{mba\_add32}(\sim y, 1)) \equiv x - y$ | ja |
| **MBA** | `mba_and32(x, y)` | $c = (\sim x \lor y) - \sim x;\; z = \mathrm{mba\_zero32}(x);\; (c + z) - 2(c \land z) \equiv x \land y$ | ja (kein direktes `x & y` im Kern) |
| **MBA** | `mba_or32(x, y)` | $t = x \land \sim y;\; z = x \land \sim x;\; \mathrm{mba\_add32}(\mathrm{mba\_add32}(t, y), z) \equiv x \lor y$ | ja |
| **MBA** | `mba_xor32(x, y)` | $\mathrm{mba\_sub32}(\mathrm{mba\_or32}(x, y), \mathrm{mba\_and32}(x, y)) \equiv x \oplus y$ | ja — **eigene Hilfsfunktion** (`404` B, `99` Insn) |
| **MBA (64-Bit)** | `mba_add64` / `mba_sub64` | $(x \oplus y) + 2(x \land y) \equiv x + y$ bzw. Komplement-Addition | ja |
| **Opaque Pred.** | `opq_even_prod(x)` | $((x \cdot (x + 1)) \land 1) == 0$ (immer wahr) | ja (echte `je`/`jne`-Äste zu Köder-Zuständen) |
| **Opaque Pred.** | `opq_taut_or_not(y)` | $(y \lor \sim y) == \sim 0$ (immer wahr) | ja |
| **Opaque Pred.** | `opq_sq_mod4_ne2(x)` | $((x \cdot x) \land 3) \neq 2$ (immer wahr) | ja |
| **CFF** | `cff_bitwise` / `cff_mix` | `while (running) { switch (mba_xor32(state_enc, key)) { ... } }` inkl. `ST_BOGUS_*` | ja (`key = 0x5A` bzw. `0x3C`, je 1 `.rdata`-Jump-Table) |

## 3. Semantische Verifikation

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_obf_bench.py -v` → **`Ran 4 tests in 1.446s — OK`**:

- **5.245 `bitwise`-Prüffälle** (`7 × 7 × 5 = 245` Eckwerte inkl. `0`, `1`, `0x7FFFFFFF`, `0x80000000`, `0xAAAAAAAA`, `0x55555555`, `0xFFFFFFFF`, `flag ∈ {0,1,2,3,0xFFFFFFFF}` + `5.000` Xorshift64-Zufallstupel): `clean_bitwise == mba_bitwise == cff_bitwise == ref_bitwise`.
- **5.006 `mix`-Prüffälle** (`6` Randfälle inkl. `total < free`, `total == free`, `0xFFFFFFFFFFFFFFFF` + `5.000` Xorshift64-Zufallstupel): `clean_mix == mba_mix == cff_mix == ref_mix`.
- **PE32+-Check:** `ImageBase = 0x180000000`, exakt 6/6 benannte Exports (`clean_bitwise`, `clean_mix`, `mba_bitwise`, `mba_mix`, `cff_bitwise`, `cff_mix`).
- **Hoisted `.rdata`-Jump-Tables:** `0x180005050` (`7` gültige Ziele in `cff_bitwise`) und `0x18000506c` (`9` gültige Ziele in `cff_mix`) direkt im PE-Abbild verifiziert.

## 4. CFG- & Größenvergleich (`re_lab/pe_disasm_cfg.py`)

Alle Instruktions-/CFG-Metriken stammen direkt aus `re_lab/pe_disasm_cfg.py --dll re_lab/obf_bench.dll --func <fn> --json`, die exakten Byte-Größen aus `x86_64-w64-mingw32-objdump -d` (Differenz der Funktionsgrenzen in `.text`, `0` NOP-Padding in allen 6 Funktionen):

| Funktion | `.text` (B) | Faktor vs. Clean | `Insn` | Faktor vs. Clean | `Blocks` | `Edges` | `CC` | `Loops` (Body) | `Calls` (`mba_xor32`) | `Indirect` | `JumpTables` (Tool / real*) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `clean_bitwise` | 23 | 1,00× | 10 | 1,00× | 3 | 3 | 2 | 0 | 0 | 0 | 0 / 0 |
| `mba_bitwise` | 277 | **12,04×** | 75 | **7,50×** | 6 | 7 | 3 | 0 | 1 | 0 | 0 / 0 |
| `cff_bitwise` | 1.197 | **52,04×** | 245 | **24,50×** | 31 | 34 | 5 | 1 (`26` Blöcke) | 13 | 1 | 0 / **1 (`7` Ziele)** |
| `clean_mix` | 151 | 1,00× | 42 | 1,00× | 1 | 0 | 1 | 0 | 0 | 0 | 0 / 0 |
| `mba_mix` | 868 | **5,75×** | 181 | **4,31×** | 8 | 8 | 2 | 0 | 5 | 0 | 0 / 0 |
| `cff_mix` | 1.982 | **13,13×** | 361 | **8,60×** | 35 | 37 | 4 | 1 (`30` Blöcke) | 17 | 1 | 0 / **1 (`9` Ziele)** |
| *Helfer `mba_xor32`* | *404* | — | *99* | — | — | — | — | — | *0* | — | — |

*\*Wichtiger statischer CFG-Befund (`JumpTables: 0 / real 1`):*
In beiden CFF-Funktionen zieht GCC `-O1` die Tabellen-Basisadresse **vor die Dispatcher-Schleife** heraus (*loop-invariant code motion*):
- `cff_bitwise`: `0x180001b6b: lea 0x34de(%rip), %rbx  # 0x180005050` → im Loop (`B18`, `0x180001d62`): `movslq (%rbx,%rax,4), %rax; add %rbx, %rax; jmp *%rax` (`7` Ziele: Zustände `0..6`).
- `cff_mix`: `0x180002056: lea 0x300f(%rip), %rbx  # 0x18000506c` → im Loop (`0x1800020e7..0x1800020ee`): identisches Muster (`9` Ziele: Zustände `0..8`).

Unser lokales Fenster-Pattern in `pe_disasm_cfg.py` (8 Instruktionen rückwärts bis `lea (%rip)`) erkennt deshalb den indirekten Sprung (`indirect_jmps = 1`), aber nicht die aus dem Loop gehoistete Basisadresse (`jump_tables = 0`). Dadurch wird auch die gemessene `CC` (`5` bzw. `4`) künstlich niedrig — löst man die `7` bzw. `9` fehlenden `indirect_jmp`-Kanten aus `.rdata` auf, springt die echte `CC` von `cff_bitwise` von `5` auf **`12`** (`+7` Dispatch-Kanten) und die von `cff_mix` von `4` auf **`13`** (`+9` Dispatch-Kanten)! Das demonstriert unmittelbar, warum reale RE-Frameworks Dataflow-/Constant-Propagation über Loop-Header hinaus für Jump-Table-Recovery benötigen.

## 5. Mermaid-CFGs: `clean_bitwise` vs. `cff_bitwise` (Dispatcher-Stern)

### 5.1 `clean_bitwise` (`10` Insn, `3` Blöcke, `CC = 2`)

```mermaid
flowchart TD
    B0["B0 0x1800015e4 [ENTRY] (4i) je 1800015fa"]
    B1["B1 0x1800015ed (5i) cmovne %ecx,%eax"]
    B2["B2 0x1800015fa [RET] (1i) ret"]
    B0 -->|jcc| B2
    B0 --> B1
    B1 --> B2
```

### 5.2 `cff_bitwise` (`245` Insn, `31` Blöcke, `1` Dispatcher-Loop, `7`-Wege-Jump-Table `0x180005050`)

Die Darstellung zeigt den realen Dispatcher-Stern mit den **aus `.rdata` (`0x180005050`) aufgelösten** indirekten Kanten (gestrichelt) und den beiden unerreichbaren Köder-Zuständen `ST_BOGUS_A`/`ST_BOGUS_B` hinter negierten opaken Prädikaten:

```mermaid
flowchart TD
    B0["B0..B2 0x180001b0b [ENTRY] state_enc + lea tbl(%rip),%rbx"]
    B16["B16 0x180001d48 [LOOP] call mba_xor32(state_enc, 0x5A)"]
    B17["B17 0x180001d59 cmp $6,%eax; ja B29"]
    B18["B18 0x180001d62 jmp *%rax (tbl 0x180005050: 7 Ziele)"]
    S0["st=0 B3..B7 ST_ENTRY (flag==0 + OPQ_EVEN/TAUT)"]
    S1["st=1 B8..B12 ST_CHK_F1 (flag==1 + OPQ_SQ4/EVEN)"]
    S2["st=2 B13..B14 ST_AND (mba_and32 + OPQ_TAUT)"]
    S3["st=3 B19..B20 ST_OR (mba_or32 + OPQ_EVEN)"]
    S4["st=4 B21..B23 ST_XOR (mba_xor32 + OPQ_SQ4)"]
    S5["st=5 B24..B25 ST_BOGUS_A (unreachable decoy)"]
    S6["st=6 B26..B28 ST_BOGUS_B (unreachable decoy)"]
    S7["st=7 B29 0x180001f96 ST_EXIT (running = 0)"]
    B15["B15 0x180001d3a test running; je B30"]
    B30["B30 0x180001fa6 [RET] ret"]

    B0 --> B16
    B16 --> B17
    B17 -->|ja| S7
    B17 --> B18
    B18 -.->|tbl 0| S0
    B18 -.->|tbl 1| S1
    B18 -.->|tbl 2| S2
    B18 -.->|tbl 3| S3
    B18 -.->|tbl 4| S4
    B18 -.->|tbl 5| S5
    B18 -.->|tbl 6| S6
    S0 --> B15
    S1 --> B15
    S2 --> B15
    S3 --> B15
    S4 --> B15
    S5 --> B15
    S6 --> B15
    S7 --> B15
    B15 ==>|back| B16
    B15 -->|je| B30
```

## 6. Erkenntnisse für Deobfuskation

1. **MBA allein** vergrößert Code (`5,75×`–`12,04×` Bytes, zzgl. `404` B `mba_xor32`), verändert die CFG-Topologie aber kaum (`CC`: `2→3` bzw. `1→2`, `0` Loops). Ein algebraischer Simplifier (wie `mini_lifter.py`) bzw. Z3 reduziert solche Blöcke wieder auf einen Knoten.
2. **CFF + Opaque Predicates + MBA-Zustandsrechnung** vervielfachen Codegröße (`13,13×`–`52,04×` Bytes), Basic Blocks (`3→31` bzw. `1→35`) und brechen naive Muster-Jump-Table-Recovery durch gehoistete Basisregister (`%rbx`), erzeugen aber ein unverkennbares **Stern-Muster mit Back-Edge zum Dispatcher (`B15 ==> B16`)**.
3. **Dynamische Kosten (`mba_xor32`):** Da GCC `mba_xor32` (`99` Instruktionen) nicht inline-expandiert, durchläuft ein einzelner Aufruf von `cff_bitwise` den Dispatcher 4-mal (`ENTRY → CHK_F1 → XOR → EXIT` bei `flag=2`) — inklusive `state_enc`-Init, Dekodierung, `mba_xor32`-Nutzlast und Re-Encoding bedeutet das rund **8–9 `mba_xor32`-Aufrufe (~800–900 zusätzliche Instruktionen)** gegenüber `10` nativen Instruktionen in `clean_bitwise`.
