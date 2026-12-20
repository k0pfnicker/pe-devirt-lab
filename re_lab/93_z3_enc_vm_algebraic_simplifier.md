# LLVM-style `KnownBits`-, `Interval`- und `SCCP`-Optimizer mit Z3-`QF_BV`-Soundness-Beweis (Welle 32)

Dieses Lab implementiert mit [llvm_knownbits_optimizer.py](llvm_knownbits_optimizer.py) einen eigenstaendigen Abstract-Interpretation-Optimizer fuer eine saubere SSA-LLVM-IR-Untermenge (`i1`, `i8`, `i16`, `i32`, `i64`, `i128`). Er ergaenzt [ssa_mba_optimizer.py](ssa_mba_optimizer.py) gezielt um das **reduzierte Produkt aus 3-wertigen `KnownBits` und unsigned/signed `Interval`-Grenzen**, um **Sparse Conditional Constant Propagation (`SCCP`)** mit ausführbarer CFG-Kantenverfolgung sowie um **formale Z3-`QF_BV`-Soundness-Beweise** fuer jeden Rewrite und jeden abstrakten Transfer-Schritt.

Alle bestehenden Module, DLLs und Dateien unter `re_lab/out/` bleiben strikt unveraendert (rein lesend). Die Live-Encrypted-VM-IR aus Welle 31 ([90_encrypted_vm_to_ir_and_z3.md](90_encrypted_vm_to_ir_and_z3.md), [enc_vm_devirt_lifter.py](enc_vm_devirt_lifter.py)) wird ohne Dateischreibzugriffe direkt im Speicher erzeugt und analysiert.

## 1. Abstrakte Domaenen und Transfer-Regeln

### 1.1 `KnownBits(width, known_zero, known_one)`

Jedes Bit liegt in `{0, 1, ?}` unter der harten Invariante `(known_zero & known_one) == 0`. Ein konkreter Wert `v` ist konsistent genau dann, wenn `(v & known_zero) == 0` und `(v & known_one) == known_one`.

| Operation | Transfer-Regel (`kz`, `ko`) | Anmerkung |
| :--- | :--- | :--- |
| `and a, b` | `(a.kz \| b.kz, a.ko & b.ko)` | Bit sicher `0`, falls ein Operand `0` ist |
| `or a, b` | `(a.kz & b.kz, a.ko \| b.ko)` | Bit sicher `1`, falls ein Operand `1` ist |
| `xor a, b` | `((a.kz & b.kz) \| (a.ko & b.ko), (a.kz & b.ko) \| (a.ko & b.kz))` | Bitweise exakt |
| `add a, b` | Carry-Schranken aus `a_min+b_min` und `a_max+b_max`, dann `a xor b xor cin` | LLVM-konformes `computeForAddCarry` (`carry_in=0`) |
| `sub a, b` | `add(a, ~b, carry_in=1)` | Zweierkomplement-Identitaet |
| `mul a, b` | Shift-and-Add-Partialprodukte (ueber `add` akkumuliert) | Bewahrt Trailing- und Leading-Zeros |
| `shl a, s` | `s >= w -> 0`; sonst `((a.kz << s) \| ((1<<s)-1)) & m`, `(a.ko << s) & m` | Bei variablem Shift Join ueber `[u_lo, min(u_hi, w)]` |
| `lshr a, s` | `s >= w -> 0`; sonst `(a.kz >> s) \| hi_zeros`, `a.ko >> s` | `hi_zeros = m ^ (m >> s)` |
| `ashr a, s` | `eff = min(s, w-1)`, Vorzeichenbit-Fuellung in `kz`/`ko` | SMT-LIB-kompatibel (`bvashr`) |
| `zext a -> w'` | `(a.kz \| (m' ^ m), a.ko)` | Obere Bits garantiert `0` |
| `trunc a -> w'` | `(a.kz & m', a.ko & m')` | Untere `w'` Bits bleiben erhalten |
| `urem a, b` | `b=0 -> a`; `b=1 -> 0`; `b=2^k -> a & (2^k-1)`; sonst aus `Interval [0, min(a.u_hi, b.u_hi-1)]` | Konsistent mit SMT-LIB `bvurem(x, 0) = x` |
| `select c, t, f` | `c=1 -> t`, `c=0 -> f`, sonst `join(t, f)` | Nutzt `KnownBits` und `Interval` |

### 1.2 `Interval(width, u_lo, u_hi, s_lo, s_hi)` und reduziertes Produkt

Parallel zu `KnownBits` verwaltet `AbsVal` simultane unsigned- und signed-Grenzen (`0 <= u_lo <= u_hi <= 2^w - 1` und `-2^(w-1) <= s_lo <= s_hi <= 2^(w-1) - 1`). Nach jedem Transfer werden beide Komponenten bis zu 3-mal gegenseitig reduziert:

- **`KnownBits -> Interval`:** `u_lo >= ko`, `u_hi <= (~kz) & m`; signed-Grenzen werden anhand des bekannten Vorzeichenbits eingeengt.
- **`Interval -> KnownBits`:** Gemeinsame High-Bit-Praefixe aus `u_lo ^ u_hi` sowie (bei gleichem Vorzeichen) aus `s_lo ^ s_hi` werden als `known_zero` bzw. `known_one` uebernommen. So erzwingt z. B. `urem i32 %arg0, 7` sofort `[0, 6]` unsigned/signed und damit alle Bits `3..31` als `known_zero`.

### 1.3 SCCP-Fixpunkt und beweisbare Rewrites

Der SCCP-Worklist-Algorithmus startet mit unbesuchten Werten als Lattice-`TOP` (`None`) und markiert nur von `entry` aus erreichbare CFG-Kanten als ausfuehrbar. Bei `br i1 %c, label %t, label %f` wird bei bekanntem `%c` nur die aktive Kante verfolgt; `phi`-Knoten mitteln ausschliesslich ueber ausfuehrbare Vorgaengerkanten.

Aktive Rewrites (`optimize_function`, Fixpunkt bis max. 12 Runden inkl. Dead-Block-Pruning und DCE):

- `const_fold_*`: faltet jede Operation (inkl. `icmp`, `urem`, `ashr`, `zext`), sobald `KnownBits` oder `Interval` eine Konstante beweist.
- `redundant_and_mask`: streicht `and x, M` zu `x`, wenn alle geloeschten Bits `(~M & m)` bereits `known_zero` sind.
- `xor_masked_out` / `or_masked_out`: entfernt vorgeschaltete konstante `xor`/`or`-Bits, deren Maske von einem nachfolgenden `and` komplett verworfen wird.
- `redundant_or_mask` / `narrow_or_mask`: streicht `or x, M` bei bereits gesetzten `known_one`-Bits bzw. schraenkt `M` auf `M & ~kb.known_one` ein.
- `xor_zero`, `fold_nested_xor`, `nested_xor_cancel`, `self_cancel_xor`, `self_cancel_sub`, `add_zero`, `sub_zero`, `mul_one`, `shl_zero`, `lshr_zero`, `ashr_zero`, `idempotent_and`, `idempotent_or`.
- `select_true`, `select_false`, `select_same`.
- `fold_br_true`, `fold_br_false`, `prune_dead_block`, `phi_prune_dead_pred`, `phi_collapse`, `phi_const_fold`.

## 2. Benchmark-Ergebnisse (reale, Live-`enc_vm`- und synthetische IRs)

Lauf mit `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/llvm_knownbits_optimizer.py --bench --json` (`Z3 5.5.0`, Gesamtlaufzeit **`1579.3 ms`**, **`11/11` Faelle `ok=True`**, **`42` Rewrites**, **`3` tote Bloecke entfernt**, **`10` Runden-Beweise `unsat`**, `live_enc_vm_error=null`):

| Kategorie | Quelle | Insts | Bloecke | `rw` / `dce` / `dead` | `KnownBits` | `part_and` / `part_or` | Z3 `eq` (`before==after`) | Z3 `abs` (Induktion) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `real_out` | [win_fn04_from_trace.ll](out/win_fn04_from_trace.ll) | `37 -> 36` | `1 -> 1` | `1 / 1 / 0` | `503/1952 (25.8%)` | **`16` / `0`** | `unsat` (`12.174 ms`) | `unsat` (`289.78 ms`, `n=36`) |
| `real_out` | [obf_cff_mix.ll](out/obf_cff_mix.ll) | `37 -> 36` | `1 -> 1` | `1 / 1 / 0` | `519/1952 (26.6%)` | **`0` / `0`** | `unsat` (`3.294 ms`) | `unsat` (`210.533 ms`, `n=36`) |
| `real_out` | [toy_vm_x64_bitwise_merged.ll](out/toy_vm_x64_bitwise_merged.ll) | `15 -> 15` | `6 -> 6` | `0 / 0 / 0` | `0/226 (0.0%)` | `0 / 0` | `unsat` (`2.289 ms`) | `unsat` (`8.471 ms`, `n=9`) |
| `real_out` | [symexec_opaque_pruned.ll](out/symexec_opaque_pruned.ll) | `11 -> 11` | `4 -> 4` | `0 / 0 / 0` | `0/193 (0.0%)` | `0 / 0` | `unsat` (`1.964 ms`) | `unsat` (`5.405 ms`, `n=7`) |
| `real_out` | [fn04_mix_disk_params.ll](out/fn04_mix_disk_params.ll) | `39 -> 38` | `1 -> 1` | `1 / 1 / 0` | `503/2017 (24.9%)` | **`16` / `0`** | `unsat` (`3.025 ms`) | `unsat` (`204.55 ms`, `n=38`) |
| `live_enc_vm` | `live:enc_vm_run_lifted` | `25 -> 24` | `1 -> 1` | `0 / 1 / 0` | `96/768 (12.5%)` | `0 / 0` | `unsat` (`3.837 ms`) | `unsat` (`60.619 ms`, `n=24`) |
| `live_enc_vm` | `live:enc_vm_mode_run_lifted` | `55 -> 53` | `3 -> 3` | `0 / 2 / 0` | `223/1633 (13.7%)` | `0 / 0` | `unsat` (`5.246 ms`) | `unsat` (`57.388 ms`, `n=52`) |
| `synthetic` | `synth_redundant_masks` | **`21 -> 7`** | `1 -> 1` | `15 / 14 / 0` | `215/640 (33.6%)` | `96 / 2` | `unsat` (`1.776 ms`) | `unsat` (`37.663 ms`, `n=20`) |
| `synthetic` | `synth_sccp_interval_branch` | **`10 -> 5`** | `4 -> 3` | `5 / 2 / 1` | `29/161 (18.0%)` | `0 / 0` | `unsat` (`1.743 ms`) | `unsat` (`5.661 ms`, `n=4`) |
| `synthetic` | `synth_urem_and_signed_interval` | **`15 -> 5`** | `4 -> 3` | `11 / 8 / 1` | `92/197 (46.7%)` | `29 / 0` | `unsat` (`90.828 ms`) | `unsat` (`54.505 ms`, `n=10`) |
| `synthetic` | `synth_ashr_sign_and_select` | **`12 -> 4`** | `4 -> 3` | `8 / 6 / 1` | `35/194 (18.0%)` | `0 / 0` | `unsat` (`4.936 ms`) | `unsat` (`12.309 ms`, `n=7`) |

### Beobachtungen auf realem IR

- In [win_fn04_from_trace.ll](out/win_fn04_from_trace.ll), [obf_cff_mix.ll](out/obf_cff_mix.ll) und [fn04_mix_disk_params.ll](out/fn04_mix_disk_params.ll) faltet `const_fold_zext` jeweils das konstante `zext i64 9223372047592194061 to i128` direkt in `mul i128` ein (`-1` Instruktion, `eq=unsat`).
- **`partial_redundant_and_bits`:** In `win_fn04_from_trace.ll` und `fn04_mix_disk_params.ll` stehen die Byte-Swap-Masken `0xFF00FF00` / `0x00FF00FF` *nach* `shl 8` bzw. `lshr 8`, sodass insgesamt **`16` Maskenbits** bereits sicher `0` sind (die kanonischen Masken bleiben aus Lesbarkeitsgruenden erhalten). In `obf_cff_mix.ll` liegen dieselben Masken *vor* den Shifts (`part_and=0`).
- Auf der Live-IR aus [enc_vm_devirt_lifter.py](enc_vm_devirt_lifter.py) entfernt die DCE exakt dieselben toten Bytecode-Zuweisungen wie in Welle 31 (`25 -> 24` bzw. `55 -> 53`), und `KnownBits` weist `12.5%` bzw. `13.7%` sicher bekannte Bits nach.

### Beobachtungen auf synthetischen Fixtures

- **`synth_redundant_masks` (`21 -> 7`, `-66.7%`):** `redundant_and_mask=4`, `redundant_or_mask=2`, `narrow_or_mask=1` (`or %or_red, 96 -> or %or1, 64`), `xor_zero=1`, `fold_nested_xor=1`, `nested_xor_cancel=1`, `xor_masked_out=1`, `self_cancel_xor=1`, `self_cancel_sub=1`, `add_zero=2`.
- **`synth_sccp_interval_branch` (`10 -> 5`, `4 -> 3` Bloecke):** `(arg0 & 15) <u 16` wird zu `true` gefaltet (`const_fold_icmp`), `%dead` entfernt und `phi` zu `%lv` kollabiert.
- **`synth_urem_and_signed_interval` (`15 -> 5`, `4 -> 3` Bloecke):** `urem i32 %arg0, 7` erzwingt `[0, 6]` unsigned & signed; `and %r, 7` entfaellt komplett, `ult 7` / `slt 10` / `sge 0` falten zu `true`, `select` und `%trap` entfallen, `phi` kollabiert.
- **`synth_ashr_sign_and_select` (`12 -> 4`, `4 -> 3` Bloecke):** `ashr (or %arg0, 0x80000000), 31` beweist `0xFFFFFFFF` (`-1`), sodass `select`, `br i1`, `%no` und `phi` entfallen.

## 3. Formale Z3-`QF_BV`-Beweisstrategie und Negativtests

Jeder Beweis verwendet einen **frischen `z3.Context()`** und `SolverFor("QF_BV")` (`timeout=5000 ms`):

1. **Gesamt-Aequivalenz (`z3_equivalence`):** Kodiert `before`-IR und `after`-IR als azyklische `QF_BV`-DAGs (inkl. `reach_blk`/`reach_edge` fuer `br`/`phi` und `i128`) und beweist `before != after` als `unsat`.
2. **Runden-Beweise (`z3_rounds_count=10`):** Jede einzelne Optimierungsrunde wird separat gegen ihren Ausgangszustand als `unsat` bewiesen.
3. **Induktiver Transfer-Soundness-Beweis (`z3_abstract_soundness`):** Ein monolithischer Gesamt-Query ueber verkettete `mul i64 -> mul i128 -> mul i64 -> mul i32`-Ketten fuehrte im Erstlauf bei `win_fn04_from_trace.ll` zum Bit-Blasting-Timeout (`unknown`, `5016.673 ms`). Die Umstellung auf **lokale strukturelle Induktion** (pro erreichbarer Instruktion bzw. `phi`-Kante werden nur die bewiesenen `KnownBits`- und unsigned/signed-`Interval`-Invarianten der direkten Operanden angenommen) liefert denselben formalen Beweis in **`5.405–289.78 ms` (`11/11 unsat`)**.

### Negativtests (Reject bei Soundness-Verletzung)

| Negativtest | Injizierter Fehler | Z3-Status | Konkretes Gegenbeispiel | Laufzeit |
| :--- | :--- | :--- | :--- | ---: |
| `unsound_mask_drop` | `and (and %arg0, 511), 255` faelschlich zu `and %arg0, 511` gestrichen | **`sat`** (`rejected=True`) | `%arg0 = 0x100`: `before = 0x0`, `after = 0x100` | `2.156 ms` |
| `unsound_transfer_claim` | Behauptet `known_zero = 0xffffff00` auf `arg0 & 0x1ff` (Bit 8 faelschlich `0`) | **`sat`** (`rejected=True`) | `arg0 = 0x100`: `val = 0x100` verletzt Bit 8 | — |

## 4. Tests und CLI-Beispiele

Die Testsuite [test_llvm_knownbits_opt.py](test_llvm_knownbits_opt.py) prueft den `--no-venv`-Fallback (`{"status": "unavailable", "reason": "z3_not_installed"}`, Exit `0`), Domaenen-Konfliktpruefungen, erschoepfende 4-Bit-Transfer-Soundness fuer alle Binaeroperationen sowie `zext`/`trunc`, den kompletten `--bench --json`-Lauf inkl. Negativtests und den Einzeldateimodus `--ir` (`5/5` Tests in `2.987 s` OK).

```bash
# Vollstaendiger Benchmark (real + live_enc_vm + synthetisch + Negativtests)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/llvm_knownbits_optimizer.py --bench
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/llvm_knownbits_optimizer.py --bench --json

# Einzelne IR-Datei optimieren und formal beweisen
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/llvm_knownbits_optimizer.py --ir re_lab/out/win_fn04_from_trace.ll --json

# Stdlib-Fallback ohne .venv-Delegation
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/llvm_knownbits_optimizer.py --bench --json --no-venv

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest re_lab/test_llvm_knownbits_opt.py -v
```

## 5. Grenzen

- Unterstuetzt werden azyklische SSA-CFGs in der genannten `i1..i128`-Untermenge (keine `call`-/`load`-/`store`-/`alloca`-Instruktionen, keine Schleifenrueckwaertskanten im Z3-DAG-Encoder).
- Kein Reverse Engineering von VMProtect-Binaries; analysiert werden ausschliesslich eigene IR-Artefakte und synthetische Fixtures.
- `re_lab/out/`, alle Altmodule und `.venv/` bleiben strikt unveraendert.
