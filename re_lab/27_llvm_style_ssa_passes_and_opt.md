# 27 – Mini-LLVM-`opt`-SSA-Pass-Pipeline in Python (`re_lab/ssa_mba_optimizer.py`)

Dieser Bericht dokumentiert den Abschluss des **RE-Lab-Welle-10**-Bausteins [`ssa_mba_optimizer.py`](ssa_mba_optimizer.py):
Eine modulare, frei konfigurierbare SSA-Optimierungspipeline rein in der Python-3-Standardbibliothek nach dem Vorbild von `llvm-opt` (`mem2reg`, `instcombine`, `gvn`, `dce`, `simplifycfg`) — inklusive dominator-geprüfter MBA-Rewrite-Regeln, per-Pass-Delta-Telemetrie und strenger SSA-Validierung (`validate_opt_ssa`) **nach jedem einzelnen Pass**.

> **Zusammenfassung:** Auf drei unoptimierten/obfuskierten Demo-Fixtures kollabiert die 7-Pass-Phase-Ordering-Pipeline (`mem2reg,instcombine,gvn,dce,simplifycfg,instcombine,dce`) **67 → 14 Instruktionen (`-79,10 %`)** und **11 → 6 Basic Blocks**; auf **allen 12 realen `re_lab/out/*.ll`-Dateien** ist sie **idempotent** (`idem=True`), **regressionsfrei** (`noreg=True`) und hebt sogar **4 Mikro-Optimierungen** (`344 → 340` IR-Insts, `fn02`: `7 → 6` Blöcke).

---

## 1. Artefakte dieser Welle

| Datei | Größe | Zeilen | Zweck |
|---|---:|---:|---|
| [`ssa_mba_optimizer.py`](ssa_mba_optimizer.py) | 65.364 B | 1.621 | IR-Parser/Emitter (`alloca`/`store`/`load`, `phi`, `select`, `icmp`, `@llvm.fshl.i32/i64`), SSA-Validator, 5 modulare Pässe, CLI (`--in`, `--out`, `--passes`, `--demo`, `--all-out`, `--json`) |
| [`test_ssa_mba_opt.py`](test_ssa_mba_opt.py) | 13.603 B | 296 | `unittest`-Suite: exakte Pass-Deltas auf 5- und 7-Pass-Pipeline, **2.000 Zufallstupel** je Fixture, Idempotenz-/Äquivalenzprüfung aller 12 `re_lab/out/*.ll`, CLI-Tests |
| [`27_llvm_style_ssa_passes_and_opt.md`](27_llvm_style_ssa_passes_and_opt.md) | — | — | Dieser Bericht |

---

## 2. Die 5 modularen SSA-Pässe

| Pass | Funktionsweise (analog zu LLVM `opt`) | Besonderheiten / Sicherheitsregeln |
|---|---|---|
| **`mem2reg`** | Promotet nicht-escapende lokale `alloca <ty>`/`store`/`load`-Slots direkt in SSA-Register und fügt bei Multi-Predecessor-Joins frische `%phi_<slot>`-Knoten ein. | Escape-Check: Pointer, die über `phi`, `gep`, `ret` oder fremde Typen entkommen, bleiben unangetastet (`fn02`: externe `load i8, ptr %arg0` unverändert). |
| **`instcombine`** | Fixpunkt-Schleife für Constant Folding, Identitäten (`x+0`, `x-x`, `x&0`, `x\|~x`, `~~x`), Cast-Faltung (`trunc(zext(x))`, `zext` auf Konstanten), Shift-/Mask-Faltung (`(x&m1)&m2`) und **13 MBA-/Opaque-Rewrite-Regeln**. | Dominator-Guard bei Cross-Block-Matches; ersetzte LHS-IDs werden getrackt (`already_replaced`), damit `actions` exakt zählt und keine Endlosschleife entsteht. |
| **`gvn`** | Dominator-Baum-Preorder Global Value Numbering (CSE) mit kommutativer Normalisierung (`add`, `mul`, `and`, `or`, `xor`, `icmp_eq`, `icmp_ne`) und Auflösung trivialer `phi`s. | `alloca`/`store`/`load` werden konservativ nie ge-CSE-t. |
| **`dce`** | Iterative Worklist-Eliminierung aller nebenwirkungsfreien Instruktionen (`op != "store"`) und `phi`-Knoten mit `use_count == 0`. | Entfernt nach `instcombine`/`gvn` das gesamte tote MBA-Gerüst. |
| **`simplifycfg`** | Konstante `br i1 true/false`-Faltung, Entfernen unerreichbarer Blöcke inkl. `phi`-Bereinigung, Auflösen trivialer `phi`s, Überbrücken leerer Trampolin-Blöcke und Fallthrough-Merge (`preds[B] == {A}`). | Bewahrt Schleifen-Header (`len(preds) >= 2`); löst konfliktfreie Trampoline sauber auf (`fn02`: `bb_180001a2c`). |

### Enthaltene MBA- und Opaque-Regeln in `instcombine`

- `(x | y) - (x & y) → x ^ y`
- `(x + y) - 2*(x & y) → x ^ y` (inkl. `(x & y) << 1`)
- `(x & y) + (x | y) → x + y`
- `(x ^ y) + 2*(x & y) → x + y` (inkl. `(x & y) << 1`)
- `(x & ~y) + y → x | y`
- `x ^ (~x & y) → x | y`
- `(x | y) & ~(x & y) → x ^ y`
- `(x & ~y) | (~x & y) → x ^ y`
- `~(~x | ~y) → x & y`, `~(~x & ~y) → x | y`, `~~x → x` (De Morgan)
- `x + (~y + 1) → x - y`
- `(x * (x + 1)) & 1 → 0`, `((x * x) & 3) != 2 → true` (Opaque Predicates)

---

## 3. Pass-Deltas auf den 3 Demo-Fixtures (`--demo`)

### 3.1 Warum Phase-Ordering (`+ instcombine,dce`) zählt

Wie beim echten LLVM `opt` decken `gvn` und `simplifycfg` neue Vereinfachungsmöglichkeiten auf:
- In `fixture_mba_alloca_salat` vereinfacht `gvn` `%cse_chk = xor %dm_and, %dup_and` zu `xor %dm_and, %dm_and`; erst der zweite `instcombine,dce`-Durchlauf faltet dies auf `0` und entfernt `%cse_chk`, `%dead1` und `%out` (**7 → 4 Insts**).
- In `fixture_opaque_diamond` entsteht durch `gvn` `%z = and %mba_or, %mba_or`; der zweite `instcombine,dce`-Durchlauf reduziert dies zu `or i32 %x, %y; ret` (**3 → 2 Insts**).

| Fixture | Start (Insts / Blk) | `mem2reg` | `instcombine` (1) | `gvn` | `dce` (1) | `simplifycfg` | `instcombine` (2) | `dce` (2) | Ergebnis (7 Pässe) | Reduktion |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `fixture_mba_alloca_salat` | 29 / 3 | `29→20 (-9)` | `act=4` | `20→18 (-2)` | `18→10 (-8)` | `10→7 (-3), 3→1 B` | `act=2` | `7→4 (-3)` | **4 / 1** | **`-86,21 %`** |
| `fixture_opaque_diamond` | 19 / 4 | `19→16 (-3)` | `act=4` | `16→14 (-2)` | `14→8 (-6)` | `8→3 (-5), 4→1 B` | `act=1` | `3→2 (-1)` | **2 / 1** | **`-89,47 %`** |
| `fixture_branch_mba_cse` | 19 / 4 | `19→16 (-3)` | `act=2` | `16→15 (-1)` | `15→8 (-7)` | `8→8 (0)` | `act=0` | `8→8 (0)` | **8 / 4** | **`-57,89 %`** |
| **Gesamt** | **67 / 11** | **`-15`** | **`10` Rewrites** | **`-5`** | **`-21`** | **`-8 Insts, -5 B`** | **`3` Rewrites** | **`-4`** | **14 / 6** | **`-79,10 %`** |

### 3.2 Vorher / Nachher (ausgewähltes Beispiel: `fixture_mba_alloca_salat`)

**Nach 7 Pässen (`29 → 4` Instruktionen, `3 → 1` Block):**
```llvm
; Optimiert von re_lab/ssa_mba_optimizer.py (Passes: mem2reg,instcombine,gvn,dce,simplifycfg,instcombine,dce)
define i32 @fixture_mba_alloca_salat(i32 %a, i32 %b, i32 %c) {
entry:
  %mba_xor = xor i32 %a, %b
  %mba_add = add i32 %mba_xor, %c
  %dm_and = and i32 %a, %mba_add
  ret i32 %dm_and
}
```

**`fixture_opaque_diamond` nach 7 Pässen (`19 → 2` Instruktionen, `4 → 1` Block):**
```llvm
define i32 @fixture_opaque_diamond(i32 %x, i32 %y) {
entry:
  %mba_or = or i32 %x, %y
  ret i32 %mba_or
}
```

**`fixture_branch_mba_cse` nach 7 Pässen (`19 → 8` Instruktionen, `4 → 4` Blöcke, `phi i32` aus `mem2reg`):**
```llvm
define i32 @fixture_branch_mba_cse(i32 %a, i32 %b, i32 %flag) {
entry:
  %cond = icmp eq i32 %flag, 0
  br i1 %cond, label %then_blk, label %else_blk
then_blk:
  %x_mba = xor i32 %a, %b
  br label %join
else_blk:
  %o_mba = or i32 %a, %b
  br label %join
join:
  %phi_res_0 = phi i32 [ %o_mba, %else_blk ], [ %x_mba, %then_blk ]
  ret i32 %phi_res_0
}
```

---

## 4. Lauf über alle 12 realen `re_lab/out/*.ll` (`--all-out`)

| Datei | Vorher (Insts / Blk) | Nachher (Insts / Blk) | Delta | Idempotent | Keine Regression | Ursache des Deltas |
|---|---:|---:|---:|---|---|---|
| [`bitwise_func.ll`](out/bitwise_func.ll) | 12 / 6 | 12 / 6 | `0` | `True` | `True` | bereits minimal |
| [`fn02_hash_hwid_param.ll`](out/fn02_hash_hwid_param.ll) | 39 / 7 | **38 / 6** | **`-1 / -1 B`** | `True` | `True` | `simplifycfg` (`act=2`): leeres Trampolin `bb_180001a2c` aufgelöst |
| [`fn04_mix_disk_params.ll`](out/fn04_mix_disk_params.ll) | 39 / 1 | **38 / 1** | **`-1`** | `True` | `True` | `instcombine` (`act=1`) + `dce` (`-1`): konstantes `zext i64 → i128` gefaltet |
| [`obf_cff_bitwise_f0.ll`](out/obf_cff_bitwise_f0.ll) | 4 / 1 | 4 / 1 | `0` | `True` | `True` | bereits minimal |
| [`obf_cff_bitwise_merged.ll`](out/obf_cff_bitwise_merged.ll) | 15 / 6 | 15 / 6 | `0` | `True` | `True` | bereits minimal |
| [`obf_cff_mix.ll`](out/obf_cff_mix.ll) | 37 / 1 | **36 / 1** | **`-1`** | `True` | `True` | konstantes `zext i64 → i128` gefaltet |
| [`obf_mba_bitwise_f0.ll`](out/obf_mba_bitwise_f0.ll) | 4 / 1 | 4 / 1 | `0` | `True` | `True` | bereits minimal |
| [`pure_mix.ll`](out/pure_mix.ll) | 4 / 1 | 4 / 1 | `0` | `True` | `True` | bereits minimal |
| [`toy_vm_x64_bitwise_merged.ll`](out/toy_vm_x64_bitwise_merged.ll) | 15 / 6 | 15 / 6 | `0` | `True` | `True` | bereits minimal |
| [`toy_vm_x64_pure_mix.ll`](out/toy_vm_x64_pure_mix.ll) | 5 / 1 | 5 / 1 | `0` | `True` | `True` | bereits minimal |
| [`win_fn02_from_trace.ll`](out/win_fn02_from_trace.ll) | 133 / 1 | 133 / 1 | `0` | `True` | `True` | bereits CSE-minimal |
| [`win_fn04_from_trace.ll`](out/win_fn04_from_trace.ll) | 37 / 1 | **36 / 1** | **`-1`** | `True` | `True` | konstantes `zext i64 → i128` gefaltet |
| **Gesamt (12 Dateien)** | **344** | **340** | **`-4 / -1 B`** | **12/12 `True`** | **12/12 `True`** | — |

---

## 5. Vergleich zu echtem LLVM `opt`

| Aspekt | `ssa_mba_optimizer.py` (Python 3) | Echtes LLVM `opt` (C++) |
|---|---|---|
| Abhängigkeiten | Nur Python-3-Stdlib (`0` externe Pakete) | LLVM-Toolchain (> 100 MB) |
| Pass-Orchestrierung | Frei wählbare Liste `--passes mem2reg,instcombine,...` | New Pass Manager (`-passes=...`) |
| MBA-Spezialregeln | **13 eingebaute MBA-/Opaque-Rewrites** (u. a. `(x\|y)-(x&y)→x^y`, `(x*(x+1))&1→0`) | Standardmäßig nur allgemeine Bit-Algebra (MBA braucht oft Plugins wie `msynth`/LLVM-Plugins) |
| Dominanz/SSA-Prüfung | `validate_opt_ssa` nach **jedem einzelnen Pass** | `-verify-each` |
| Skalierung / Alias-Analyse | Ausgelegt auf kleine/mittlere RE-Funktionen, konservatives Read-only-Memory | Volle `MemorySSA`, `SCEV`, `LICM`, `InstCombine` (tausende Regeln) |

---

## 6. Verifikation

Aufruf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_ssa_mba_opt.py -v`

| Testfall | Geprüfte Invariante | Ergebnis |
|---|---|---|
| `test_01_demo_fixtures_deltas_and_2000_random_vectors` | 5- und 7-Pass-Deltas (`29→7→4`, `19→3→2`, `19→8`), `validate_opt_ssa` nach jedem Pass, bit-exakte Parität vorher/nachher/Referenz auf **3 × 2.000 = 6.000** Zufallstupeln | `ok` |
| `test_02_all_12_out_ll_idempotent_no_regression_and_equiv` | Alle 12 realen `re_lab/out/*.ll`: SSA-Validität, Idempotenz, `0` Regressionen und Laufzeit-Spotchecks nach Optimierung (inkl. `fn02` mit `NULL`/`len==0`/`TEST-HWID-1234`) | `ok` |
| `test_03_cli_json_and_temp_out` | CLI `--demo --json`, `--all-out --json`, `--in/--out/--passes/--json` | `ok` |

Gesamtergebnis: **`Ran 3 tests in 0.722s — OK`**.
