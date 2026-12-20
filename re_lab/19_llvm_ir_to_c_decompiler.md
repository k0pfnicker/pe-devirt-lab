# 19 – Allgemeiner SSA-LLVM-IR-zu-C11-Decompiler (`re_lab/out/*.ll` → `*.c`)

Dieser Bericht dokumentiert den Abschluss des **RE-Lab-Welle-7**-Bausteins [`ir_to_c_decompiler.py`](ir_to_c_decompiler.py):
Ein rein auf der Python-3-Standardbibliothek basierender, generischer Decompiler, der **alle 10** bestehenden SSA-LLVM-IR-Artefakte in `re_lab/out/` in sauberes, lesbares und typisiertes **C11** rückübersetzt — ohne Funktionsnamen-Hardcoding, ohne `pip`-Pakete und ohne VMProtect-Disassembly.

> **Nachweis:** Alle 10 generierten Dateien in `re_lab/out/*.c` (sowie ihre nicht-geinlineten Pendants im `TemporaryDirectory`) kompilieren warnungs- und fehlerfrei mit `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -c` und bestehen **12.086 bit-exakte Laufzeitvergleiche** (`10.043` inline + `2.043` non-inline) gegen die Original-Referenzformeln.

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`ir_to_c_decompiler.py`](ir_to_c_decompiler.py) | 53.095 B | 1.346 | SSA-LLVM-IR-Parser, Dominator-/Loop-Analyse, Strukturierung (`if/else if/else`, Early-Returns, echte `while`-Schleifen), `--inline`-CSE-Inliner, C11-Emitter (`--in`, `--out`, `--all`, `--out-dir`, `--inline`, `--json`) |
| [`test_ir_to_c.py`](test_ir_to_c.py) | 16.033 B | 402 | `unittest`-Suite: strikter `gcc -Wpedantic`-Compile-Check (alle 10 inline + non-inline), C11-Idiom-Prüfung, temporärer Host-Test-Harness (12.086 Paritätsvektoren), CLI-Tests |
| `re_lab/out/*.c` (10 Dateien) | 7.965 B gesamt | 169 gesamt | Kompilierbare C11-Rekonstruktionen aller 10 `.ll`-Dateien (erzeugt mit `--all --inline`) |
| [`19_llvm_ir_to_c_decompiler.md`](19_llvm_ir_to_c_decompiler.md) | — | — | Dieser Bericht |

---

## 2. Architektur und Strukturierungsregeln

1. **Parser (`parse_llvm_ir`):** Liest `i1`/`i8`/`i32`/`i64`/`i128`/`ptr`, `phi`, `add`/`sub`/`mul`/`xor`/`and`/`or`/`shl`/`lshr`, `trunc`/`zext`, `select`, `icmp eq/ne/ult/ule/ugt/uge`, `getelementptr i8`, `load i8`, `@llvm.fshl.i32/i64` sowie `br` und `ret`.
2. **CFG- und Dominator-Analyse (`compute_cfg`, `find_natural_loops`):** Iterative Dominatoren identifizieren Back-Edges (`tgt ∈ dom[lbl]`) und natürliche Schleifenkörper inkl. Preheader und Latch.
3. **Kontrollfluss-Strukturierung (`IrToCDecompiler._emit_region`):**
   - **Early-Return-Guards:** Führt eine Kante einer Verzweigung direkt (oder über einen leeren Trampolin-Block) in einen `ret`/`phi+ret`-Zielblock, wird `if (cond) { return val; }` emittiert und linear auf dem anderen Zweig fortgesetzt (`fn02_hash_hwid_param.c`).
   - **Echte `while`-Schleifen:** Für Back-Edge-Loop-Header wird konservativ geprüft, ob die Schleifenbedingung beim Eintritt bewiesen wahr ist (z. B. `phi14 = 0 < arg1` wegen dominierendem `arg1 != 0`-Guard). Falls ja, entsteht eine direkte kopfgesteuerte `while (phi14 < arg1)`-Schleife mit parallelen `phi`-Updates am Körperende; sonst eine semantisch exakte `bool loop_go = true; while (loop_go)`-Schleife.
   - **`if / else if / else`-Ketten & `phi`-Merges:** Reine `phi+ret`-Join-Blöcke werden zu direkten `return`-Anweisungen in den Zweigen aufgelöst (`bitwise_func.c`, `obf_cff_bitwise_merged.c`); allgemeine Joins deklarieren `phi`-Variablen vor dem `if` und weisen sie an jedem Zweigende zu.
4. **Typ-, Präzedenz- und UB-Sicherheit:**
   - Alle Integer-Typen werden vorzeichenlos (`uint8_t`, `uint32_t`, `uint64_t`, `__extension__ typedef unsigned __int128 u128_t;`) mit `u`/`ULL`-Suffixen abgebildet.
   - Dynamische Shift-Weiten werden mit `& (bits - 1)` maskiert; `rotl32`/`rotl64` (und `fshl32`/`fshl64`) fangen `r == 0` UB-frei ab und werden nur bei Bedarf emittiert.
   - `<stddef.h>` wird nur bei `NULL`, `<stdbool.h>` nur bei tatsächlich deklarierten `bool`-Variablen eingebunden.
   - Explizite Klammerung bei Bit-Operatoren kombiniert mit `+`/`-`/`==`/`!=` verhindert GCC-`-Wparentheses`-Warnungen.
5. **Option `--inline`:** Inlinet Ausdrücke mit genau einer Verwendung (`use_count == 1`), `getelementptr i8` (verschmolzen mit `load i8` zu `arg0[idx]`) sowie kostenfreie `trunc`/`zext`-Casts direkt auf Parametern. Multi-Use-CSE-Temporaries bleiben erhalten, sodass `fn04`, `obf_cff_mix` und `win_fn02` kompakt und lesbar bleiben.

---

## 3. Vollständige Übersicht aller 10 dekompilierten Dateien

| `.ll`-Quelle | Rekonstruierte C-Funktion | Blocks | Loops | Phis | IR-Insts | Body (ohne `--inline`) | Body (`--inline`) | C gesamt (`--inline`) | Bytes | Helfer / `i128` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| [`pure_mix.ll`](out/pure_mix.ll) → [`pure_mix.c`](out/pure_mix.c) | `vm_pure_mix` | 1 | 0 | 0 | 4 | 4 | **2** | 13 | 410 | `rotl32` |
| [`bitwise_func.ll`](out/bitwise_func.ll) → [`bitwise_func.c`](out/bitwise_func.c) | `vm_bitwise_func` | 6 | 0 | 1 | 12 | 10 | **7** | 13 | 386 | — |
| [`fn04_mix_disk_params.ll`](out/fn04_mix_disk_params.ll) → [`fn04_mix_disk_params.c`](out/fn04_mix_disk_params.c) | `fn04_mix_disk_params` | 1 | 0 | 0 | 39 | 39 | **6** | 14 | 814 | `i128` |
| [`fn02_hash_hwid_param.ll`](out/fn02_hash_hwid_param.ll) → [`fn02_hash_hwid_param.c`](out/fn02_hash_hwid_param.c) | `fn02_hash_hwid_param` | 7 | 1 | 3 | 39 | 38 | **19** | 31 | 1.162 | `rotl64` |
| [`win_fn04_from_trace.ll`](out/win_fn04_from_trace.ll) → [`win_fn04_from_trace.c`](out/win_fn04_from_trace.c) | `win_fn04_from_trace` | 1 | 0 | 0 | 37 | 37 | **6** | 14 | 791 | `i128` |
| [`win_fn02_from_trace.ll`](out/win_fn02_from_trace.ll) → [`win_fn02_from_trace.c`](out/win_fn02_from_trace.c) | `win_fn02_from_trace` | 1 | 0 | 0 | 133 | 119 | **32** | 43 | 2.604 | `rotl64` |
| [`obf_mba_bitwise_f0.ll`](out/obf_mba_bitwise_f0.ll) → [`obf_mba_bitwise_f0.c`](out/obf_mba_bitwise_f0.c) | `obf_mba_bitwise_f0` | 1 | 0 | 0 | 4 | 4 | **1** | 7 | 270 | — |
| [`obf_cff_bitwise_f0.ll`](out/obf_cff_bitwise_f0.ll) → [`obf_cff_bitwise_f0.c`](out/obf_cff_bitwise_f0.c) | `obf_cff_bitwise_f0` | 1 | 0 | 0 | 4 | 4 | **1** | 7 | 270 | — |
| [`obf_cff_mix.ll`](out/obf_cff_mix.ll) → [`obf_cff_mix.c`](out/obf_cff_mix.c) | `obf_cff_mix` | 1 | 0 | 0 | 37 | 37 | **6** | 14 | 775 | `i128` |
| [`obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll) → [`obf_cff_bitwise_merged.c`](out/obf_cff_bitwise_merged.c) | `obf_cff_bitwise_merged` | 6 | 0 | 1 | 15 | 13 | **7** | 13 | 483 | — |
| **Gesamt (10 Funktionen)** | — | **26** | **1** | **5** | **324** | **305** | **87 (`-73,15 %` ggü. IR / `-71,48 %` ggü. SSA-C)** | **169** | **7.965** | `rotl32`/`rotl64`/`i128` |

---

## 4. End-to-End-Beispiele (Quelle → LLVM IR → C11)

### 4.1 `obf_cff_bitwise_f0`: 713 x64-Schritte → 4 IR-Insts → 1 C11-Zeile

[`out/obf_cff_bitwise_f0.c`](out/obf_cff_bitwise_f0.c):
```c
#include <stdint.h>

uint32_t obf_cff_bitwise_f0(uint64_t arg0, uint64_t arg1) {
    return (uint32_t)arg0 & (uint32_t)arg1;
}
```

### 4.2 `obf_cff_bitwise_merged`: 2.670 x64-Schritte (3 Pfade) → 15 IR-Insts → 7 C11-Zeilen

[`out/obf_cff_bitwise_merged.c`](out/obf_cff_bitwise_merged.c):
```c
#include <stdint.h>

uint32_t obf_cff_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    if ((uint32_t)arg2 == 0u) {
        return (uint32_t)arg0 & (uint32_t)arg1;
    } else if ((uint32_t)arg2 == 1u) {
        return (uint32_t)arg0 | (uint32_t)arg1;
    } else {
        return (uint32_t)arg0 ^ (uint32_t)arg1;
    }
}
```

### 4.3 `fn02_hash_hwid_param`: 49 x64-Insn (7 Blöcke, 1 Loop, 3 Phis) → 19 Body-Zeilen C11

[`out/fn02_hash_hwid_param.c`](out/fn02_hash_hwid_param.c):
```c
#include <stdint.h>
#include <stddef.h>

static inline uint64_t rotl64(uint64_t x, unsigned int r) {
    r &= 63u;
    return r ? (uint64_t)((x << r) | (x >> (64u - r))) : x;
}

uint64_t fn02_hash_hwid_param(const uint8_t *arg0, uint64_t arg1) {
    if (arg0 == NULL) {
        return 0x0000dead0000beefULL;
    }
    if (arg1 == 0ULL) {
        return 0x0000dead0000beefULL;
    }
    uint64_t phi14 = 0ULL;
    uint64_t phi15 = 0x9e3779b97f4a7c15ULL * arg1;
    while (phi14 < arg1) {
        uint64_t v19 = (uint64_t)arg0[phi14];
        uint64_t v34 = (v19 << ((unsigned int)((uint64_t)(uint8_t)(uint64_t)(((uint32_t)phi14 & 0x7u) << 3u) & 0x3fULL) & 63u)) ^ v19 * 0x2545f4914f6cdd1dULL ^ phi15;
        uint64_t v36 = rotl64(v34, 11u) + 0x94d049bb133111ebULL;
        uint64_t v37 = phi14 + 1ULL;
        phi14 = v37;
        phi15 = v36;
    }
    uint64_t v42 = ((phi15 >> 33u) ^ phi15) * 0xff51afd7ed558ccdULL;
    uint64_t v45 = ((v42 >> 29u) ^ v42) * 0xc4ceb9fe1a85ec53ULL;
    return (v45 >> 32u) ^ v45;
}
```

### 4.4 `fn04_mix_disk_params`: 42 x64-Insn (`cmovb` + `mul i128`) → 6 Body-Zeilen C11

[`out/fn04_mix_disk_params.c`](out/fn04_mix_disk_params.c):
```c
#include <stdint.h>

__extension__ typedef unsigned __int128 u128_t;

uint32_t fn04_mix_disk_params(uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    uint32_t v9 = (uint32_t)(arg0 >> 20u) ^ (uint32_t)arg2;
    uint32_t v15 = (uint32_t)((arg0 < arg1 ? 0ULL : arg0 - arg1) >> 16u) ^ (uint32_t)(arg2 >> 32u);
    uint64_t v25 = (uint64_t)v9 * 0x9e3779b1ULL + (uint64_t)v15 * 0x85ebca77ULL;
    uint32_t v50 = (v9 << 13u) ^ (v15 >> 7u) ^ (uint32_t)(v25 - ((uint64_t)(((u128_t)v25 * (u128_t)0x800000028000000dULL) >> 64u) >> 31u) * 0xfffffffbULL);
    uint32_t v68 = ((v50 << 8u) & 0xff00ff00u) | ((v50 >> 8u) & 0x00ff00ffu);
    return v68 * 0x045d9f3bu ^ (v68 >> 16u);
}
```

### 4.5 `pure_mix`: 53 VM-Opcodes → 4 IR-Insts → 2 Body-Zeilen C11

[`out/pure_mix.c`](out/pure_mix.c):
```c
#include <stdint.h>

static inline uint32_t rotl32(uint32_t x, unsigned int r) {
    r &= 31u;
    return r ? (uint32_t)((x << r) | (x >> (32u - r))) : x;
}

uint32_t vm_pure_mix(uint32_t arg0) {
    uint32_t v0 = arg0 ^ 0xa3c59ac3u;
    return rotl32(v0, 7u) + 0x9e3779b9u;
}
```

---

## 5. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_ir_to_c.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_all_10_reproducible_and_strict_compile` | Byte-exakte Reproduzierbarkeit aller 10 `out/*.c`; `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -c` für **alle 10 inline + alle 10 non-inline**; Laufzeitparität des temporär gelinkten C11-Harnesses auf **`10.043` inline-Vektoren** (je 1.000 Zufallseingaben + Randwerte inkl. `NULL`, `len==0`, `total<free`, obere 32 Bits, `flag ∈ {0, 1, 2, 3, 42, 0xFFFFFFFF}`) + **`2.043` non-inline-Vektoren** | `ok` |
| `test_02_structured_c11_idioms` | Exaktes `return (uint32_t)arg0 & (uint32_t)arg1;`, `if / } else if / } else {`, `while (phi14 < arg1)`, `rotl32`/`rotl64`, `u128_t`, `arg0[13]..arg0[0]`, kein ungenutztes `stdbool.h` | `ok` |
| `test_03_cli_modes` | `--in ... --inline` (stdout), `--in ... --inline --json`, `--all --inline --out-dir <tmp> --json` | `ok` |

Gesamtergebnis: **`Ran 3 tests in 1.704s — OK`**. Keine temporären `.o`- oder Harness-Dateien verbleiben im Projekt.

---

## 6. Grenzen und Ausblick

- **Single-Trace-Vorbedingungen bleiben erhalten:** `win_fn04_from_trace.c` und `obf_cff_mix.c` modellieren ausschließlich `arg0 >= arg1`, `win_fn02_from_trace.c` exakt `len == 14` (kein `NULL`/Loop). Nur Multi-Pfad-IR (`fn04_mix_disk_params.ll`, `fn02_hash_hwid_param.ll`, `obf_cff_bitwise_merged.ll`) erzeugt vollständige Verzweigungen bzw. Schleifen.
- **Konstanten-/Cast-Faltung im Decompiler bewusst konservativ:** Der Ausdruck `(uint64_t)(uint8_t)(uint64_t)(((uint32_t)phi14 & 0x7u) << 3u) & 0x3fULL` in `fn02_hash_hwid_param.c` bildet die `i32`/`i8`/`i64`-Registerbreiten-Casts des `.ll` 1:1 ab. Ein optionaler Peephole-Pass für redundante Breiten-Casts und Magic-Division-Rückerkennung (`% 0xFFFFFFFB`) würde die Lesbarkeit weiter steigern.
- **Strukturierung komplexer CFGs:** Die aktuelle Loop-Erkennung zielt auf einzelne Back-Edge-Header ohne irreduzible Mehr-Einstiegs-Schleifen; für beliebige CFF- oder Goto-Graphen wäre ein Relooper-/Stackifier-Algorithmus mit strukturiertem `switch`/Fallback erforderlich.
- **`unsigned __int128`-Erweiterung:** Für `i128` nutzt der Emitter `__extension__ typedef unsigned __int128 u128_t;` (kompiliert mit GCC/Clang selbst unter `-Wpedantic`, auf strikt 64-Bit-MSVC wäre eine 64×64-Hi/Lo-Hilfsfunktion nötig).
- **Speichermodell:** Unterstützt sind Read-only-`getelementptr i8` + `load i8`. Für veränderliche Speicherstrukturen (`store`, Struct-Offsets, Pointer-Aliasing) wäre ein erweitertes Memory-Typing nötig.
