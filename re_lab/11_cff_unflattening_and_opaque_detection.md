# Automatisierte CFF-Dispatcher-, Opaque-Predicate-Erkennung & Unflattening (`re_lab`)

Dieses Dokument beschreibt den strukturellen Deobfuskations-Analyzer [deobf_cfg_analyzer.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/deobf_cfg_analyzer.py) und die zugehörige Testsuite [test_deobf_cfg.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_deobf_cfg.py). Er baut lesend auf [pe_disasm_cfg.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/pe_disasm_cfg.py) auf und untersucht ausschließlich **eigene ungeschützte Windows-x64-DLLs** (`obf_bench.dll`, `vmp_c_demo_sdk.dll`, `toy_stack_vm.dll`).

> **Abgrenzung:** Rein statische Analyse eigener ungeschützter DLLs (Python-3-Stdlib + `x86_64-w64-mingw32-objdump`/`-nm`). Kein VMProtect-Disassembly, keine Anti-Debug-Bypasses, keine `pip`-Installationen.

## 1. Analyse-Pipeline (`re_lab/deobf_cfg_analyzer.py`)

```bash
./re_lab/deobf_cfg_analyzer.py --dll re_lab/obf_bench.dll --func cff_bitwise [--json] [--mermaid]
```

1. **Hoisted-Jump-Table-Recovery:** Erweitert `pe_disasm_cfg.py` (ohne es zu verändern) um funktionsweite Verfolgung loop-invariant herausgezogener Tabellen-Basisregister (`lea tbl(%rip), %rbx` im Prolog, nicht überschrieben bis `movslq (%rbx,%rax,4), %rax; add %rbx, %rax; jmp *%rax`), ergänzt fehlende `indirect_jmp`-Kanten und berechnet Dominatoren, natürliche Schleifen und die reale McCabe-Komplexität `CC = E - N + 2` neu.
2. **Rein strukturelle Dispatcher-Erkennung (keine hartkodierten Block-IDs):** Prüft jede natürliche Schleife auf indirekte Sprünge mit `≥ 3` eindeutigen Zielen und konvergierendem Hub/Latch (`in_degree ≥ 2`), unterscheidet `cff_dispatcher` vs. `vm_interpreter_dispatcher` und klassifiziert jeden Block in `prologue`, `dispatcher`, `opaque_check`, `case_block`, `epilogue` oder `ret`.
3. **Peephole-Erkennung opaker Prädikate & Null-Identitäten:** Erkennt auf den x64-Sequenzen ohne harte VAs:
   - Branch-/Zustands-Prädikate: `OPQ_EVEN_PROD` (`((x * (x + 1)) & 1) == 0`), `OPQ_TAUT_OR_NOT` (`(y | ~y) == 0xffffffff`), `OPQ_SQ_MOD4_NE2` (`((x * x) & 3) != 2`).
   - Opake Nullen in MBA-Ausdrücken (separat gezählt): `OPQ_ZERO_AND_NOT` (`x & ~x == 0`), `OPQ_ZERO_ADD_NOT` (`(x + ~x) + 1 == 0`).
4. **Unflattened-CFG-Projektion:**
   - **`opaque_resolved` (für `cff_dispatcher` mit erkannten `OPQ_*`):** Sammelt invariante Callee-Saved-Konstanten aus dem Prolog (z. B. gehoistetes `mov $7, %esi`), wertet den kurzen branchless Selektor (`sbb`/`sete`/`setne`/`cmove`/`lea`/`and`/`add`/`sub`) nach jedem opaken Prädikat abstrakt in `%ecx` aus, verfolgt die erreichbaren echten Zustände ab `PROLOGUE` und prunt unerreichbare Köder-Zustände (`ST_BOGUS_*`).
   - **`structural_only` (für dynamische Interpreter wie `vm_exec`):** Kollabiert Dispatcher-Infrastruktur konservativ auf ein `DISPATCH`-Hub-Knotenmodell ohne dynamische VM-Handler fälschlich zu entfernen.

## 2. Gesamtergebnisse über 9 Funktionen (3 eigene DLLs)

| DLL | Funktion | Basis `B / E / CC` | Recovered `B / E / CC` | `JT` (Basis → Rec.) | Dispatcher | `OPQ_*` / Nullen | Unflattened `B / E / CC` (`Modus`) | Geprunte Köder |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `obf_bench.dll` | `clean_bitwise` | `3 / 3 / 2` | `3 / 3 / 2` | `0 → 0` | `False` | `0 / 0` | — | — |
| `obf_bench.dll` | `mba_bitwise` | `6 / 7 / 3` | `6 / 7 / 3` | `0 → 0` | `False` | `0 / 2` | — | — |
| `obf_bench.dll` | `cff_bitwise` | `31 / 34 / 5` | `31 / 41 / 12` | `0 → 1` (hoisted, 7 Z.) | **`True` (`cff`)** | **`7 / 2`** | **`8 / 9 / 3`** (`opaque_resolved`) | `S5`, `S6` |
| `obf_bench.dll` | `clean_mix` | `1 / 0 / 1` | `1 / 0 / 1` | `0 → 0` | `False` | `0 / 0` | — | — |
| `obf_bench.dll` | `mba_mix` | `8 / 8 / 2` | `8 / 8 / 2` | `0 → 0` | `False` | `0 / 3` | — | — |
| `obf_bench.dll` | `cff_mix` | `35 / 37 / 4` | `35 / 46 / 13` | `0 → 1` (hoisted, 9 Z.) | **`True` (`cff`)** | **`7 / 3`** | **`10 / 9 / 1`** (`opaque_resolved`) | `S7`, `S8` |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` | `1 / 0 / 1` | `1 / 0 / 1` | `0 → 0` | `False` | `0 / 0` | — | — |
| `vmp_c_demo_sdk.dll` | `fn07_fold_hwid_and_disk` | `17 / 23 / 8` | `17 / 23 / 8` | `0 → 0` | `False` | `0 / 0` | — | — |
| `toy_stack_vm.dll` | `vm_exec` | `123 / 200 / 79` | `123 / 200 / 79` | `2 → 2` (nicht hoisted) | **`True` (`vm`)** | `0 / 0` | **`17 / 42 / 27`** (`structural_only`) | keine (`[]`) |

**Reduktionsraten im Unflattening:**
- `cff_bitwise`: Blöcke `31 → 8` (**−74,2 %**), Kanten `41 → 9` (**−78,0 %**), `CC` `12 → 3` (**−75,0 %**).
- `cff_mix`: Blöcke `35 → 10` (**−71,4 %**), Kanten `46 → 9` (**−80,4 %**), `CC` `13 → 1` (**−92,3 %** — reine sequenzielle Pipeline wiederhergestellt).
- `vm_exec`: Blöcke `123 → 17` (**−86,2 %**), Kanten `200 → 42` (**−79,0 %**), `CC` `79 → 27`.

## 3. Exakte Fundstellen der opaken Prädikate (`obf_bench.dll`)

### 3.1 `cff_bitwise` (Dispatcher `B16`/`0x180001d48`, Latch `B15`, Switch `B18`, Tabelle `0x180005050` 7→7)

| Block | VA-Bereich | Muster | Identität |
| :---: | :---: | :--- | :--- |
| `B4` | `0x180001b91..0x180001ba5` | `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` |
| `B6` | `0x180001bd4..0x180001bde` | `OPQ_TAUT_OR_NOT` | `(y \| ~y) == 0xffffffff` |
| `B9` | `0x180001c16..0x180001c2a` | `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` |
| `B11` | `0x180001c58..0x180001c6c` | `OPQ_SQ_MOD4_NE2` | `((x * x) & 3) != 2` |
| `B13` | `0x180001d12..0x180001d1c` | `OPQ_TAUT_OR_NOT` | `(y \| ~y) == 0xffffffff` |
| `B19` | `0x180001e61..0x180001e75` | `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` |
| `B22` | `0x180001eb7..0x180001ecb` | `OPQ_SQ_MOD4_NE2` | `((x * x) & 3) != 2` |

### 3.2 `cff_mix` (Dispatcher `B7`/`0x1800020cb`, Latch `B6`, Switch `B9`, Tabelle `0x18000506c` 9→9)

| Block | VA-Bereich | Muster | Identität |
| :---: | :---: | :--- | :--- |
| `B4` | `0x18000208a..0x18000209e` | `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` |
| `B13` | `0x180002228..0x180002232` | `OPQ_TAUT_OR_NOT` | `(y \| ~y) == 0xffffffff` |
| `B15` | `0x1800022df..0x1800022f3` | `OPQ_SQ_MOD4_NE2` | `((x * x) & 3) != 2` |
| `B17` | `0x180002353..0x180002367` | `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` |
| `B21` | `0x1800023c6..0x1800023d0` | `OPQ_TAUT_OR_NOT` | `(y \| ~y) == 0xffffffff` |
| `B23` | `0x180002611..0x180002625` | `OPQ_SQ_MOD4_NE2` | `((x * x) & 3) != 2` |
| `B26` | `0x180002674..0x180002688` | `OPQ_EVEN_PROD` | `((x * (x + 1)) & 1) == 0` |

## 4. Entflachte Mermaid-CFGs (direkte Tool-Ausgabe)

### 4.1 `cff_bitwise` (`31 → 8` Blöcke, `CC 12 → 3`, Köder `S5`/`S6` entfernt)

```mermaid
flowchart TD
    PROLOGUE["PROLOGUE [ENTRY] (3 Bloecke)"]
    S0["S0 (0x180001b7c, 5 Bloecke, OPQ)"]
    S1["S1 (0x180001c01, 5 Bloecke, OPQ)"]
    S2["S2 (0x180001c8f, 2 Bloecke, OPQ)"]
    S3["S3 (0x180001d6d, 2 Bloecke, OPQ)"]
    S4["S4 (0x180001e92, 3 Bloecke, OPQ)"]
    S_EXIT["S_EXIT [EXIT-STATE] (0x180001f96, running=0)"]
    EPILOGUE["EPILOGUE [RET] (1 Bloecke)"]
    PROLOGUE --> S0
    S0 -->|branch| S2
    S0 -->|branch| S1
    S1 -->|branch| S4
    S1 -->|branch| S3
    S2 --> S_EXIT
    S3 --> S_EXIT
    S4 --> S_EXIT
    S_EXIT --> EPILOGUE
```

Die zurückgewonnene Struktur entspricht exakt dem ursprünglichen 3-Wege-Diamond aus `clean_bitwise` (`flag == 0 → S2 (AND)`, `flag == 1 → S3 (OR)`, `else → S4 (XOR)`).

### 4.2 `cff_mix` (`35 → 10` Blöcke, `CC 13 → 1`, Köder `S7`/`S8` entfernt)

```mermaid
flowchart TD
    PROLOGUE["PROLOGUE [ENTRY] (3 Bloecke)"]
    S0["S0 (0x18000205f, 4 Bloecke, OPQ)"]
    S1["S1 (0x1800021d2, 4 Bloecke, OPQ)"]
    S2["S2 (0x180002258, 2 Bloecke, OPQ)"]
    S3["S3 (0x180002319, 2 Bloecke, OPQ)"]
    S4["S4 (0x18000238b, 4 Bloecke, OPQ)"]
    S5["S5 (0x1800023f3, 2 Bloecke, OPQ)"]
    S6["S6 (0x180002648, 3 Bloecke, OPQ)"]
    S_EXIT["S_EXIT [EXIT-STATE] (0x180002754, running=0)"]
    EPILOGUE["EPILOGUE [RET] (1 Bloecke)"]
    PROLOGUE --> S0
    S0 --> S1
    S1 --> S2
    S2 --> S3
    S3 --> S4
    S4 --> S5
    S5 --> S6
    S6 --> S_EXIT
    S_EXIT --> EPILOGUE
```

## 5. Verifikation & Grenzen

- **Testsuite:** `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_deobf_cfg.py -v` → **`Ran 5 tests in 1.955s — OK`** (Positiv-/Negativ-Dispatcher-Checks, `OPQ_*`- & `OPQ_ZERO_*`-Abgrenzung, exakte Unflattening-Reduktion inkl. Köder-Pruning und CLI `--json`/`--mermaid`).
- **Grenzen des Heuristik-Ansatzes:**
  1. **Gekoppelte/mehrstufige Prädikate:** Unbekannte oder über mehrere Register/Speicherzellen verteilte opake Prädikate (oder verschachtelte CFF-Dispatcher) benötigen einen SMT-Solver (z. B. Z3) bzw. symbolische Ausführung statt Peephole-Matching.
  2. **Dynamische Dispatch-Variablen:** Wenn der Zustand nicht als konstanter Selektor in `%ecx` vorliegt (z. B. `vm_exec` mit Bytecode-`vip` oder gehashten Callbacks), bleibt nur `structural_only`.
  3. **GCC-Loop-Peeling:** In `cff_mix` wurde der logische Zustand `ST_USED` in den `PROLOGUE` vorgezogen — deshalb tragen die 7 verbleibenden Pipeline-Knoten die Switch-Slot-IDs `S0..S6` statt `S1..S7`.
