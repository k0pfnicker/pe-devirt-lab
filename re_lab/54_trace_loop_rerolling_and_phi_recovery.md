# 54 – Dynamisches x64-Trace-Loop-Rerolling & `phi`/Induktionsvariablen-Recovery (`trace_loop_reroller.py`)

Dieses Dokument beschreibt **RE-Lab Welle 19 (`re-loop-lifting`)**: Den generischen Loop-Reroller [`trace_loop_reroller.py`](trace_loop_reroller.py) samt Testsuite [`test_loop_reroller.py`](test_loop_reroller.py). Das Werkzeug faltet flach abgerollte native x86-64-`r:`/`i:`-Traces automatisch zurück in längenunabhängiges SSA-LLVM-IR (`entry -> guard* -> loop.prehdr -> loop.hdr [phi] -> loop.body -> loop.exit`) und warnungsfreies C11 (`do { ... } while (...);`) — **ohne** hartkodierte Hash-Konstanten, Adressen oder Funktionsnamen und standardmäßig **ohne** Schreibzugriffe auf `re_lab/out/`.

---

## 1. Verfahren (4 Stufen)

```mermaid
flowchart LR
    TR["Flacher r:/i:-Trace (N Iterationen)"] --> BE["1. Back-Edge- & Zyklus-Erkennung"]
    BE --> CL["2. Rollen: Invarianten, IVs (+step), Accumulatoren"]
    CL --> SYM["3. Symbolische Ausfuehrung: Preheader / Body / Postheader"]
    SYM --> PR["4. Liveness-Pruning + Boundary-Probe (Early-Returns)"]
    PR --> IR["SSA LLVM IR (phi i64, load i8, fshl)"]
    PR --> C11["C11 (do-while) + gcc -Wpedantic + Laengen-Generalisierung"]
```

1. **Back-Edge-Erkennung (`detect_loops`):** Identifiziert bedingte Rückwärtssprünge (`taken=1` mit `target <= addr`), inkl. abschließender `taken=0`-Iteration für den exakten Trip-Count $N$.
2. **Dynamische Rollenklassifikation über alle Iterations-Snapshots:**
   - *Invarianten*: unverändert über alle $N + 1$ Snapshots (`r9`, `r10`, `r11`, `rbx` in `fn02`).
   - *Induktionsvariablen (IVs)*: konstante, von `0` verschiedene Differenz mod $2^{64}$ (`rdx: +1` in `fn02`, `rcx: +1` in `demo_hash_fnv1a`).
   - *Loop-Carried Accumulatoren (`phi`)*: nicht-linear veränderte Register (`rsi` in `fn02`, `rax` und `rdx` in `demo_hash_fnv1a`).
3. **Generisches symbolisches Lifting:** Führt Preheader, genau **eine** Loop-Body-Iteration und den Postheader symbolisch aus (`SLoad8` für Byte-Loads, `SPhi` für schleifengetragene Register). Ein Liveness-Closure entfernt Scratch-Register wie `r8`.
4. **Dynamische Boundary-Probes (`_discover_early_returns`):** Nicht genommene Preheader-Guards (`je`) werden über [`mini_x64_emu.py`](mini_x64_emu.py) auf Grenzinputs (`NULL`, `len=0`, `""`) sondiert. Dadurch lernt der Lifter real sowohl `0xdead0000beef` (`fn02`) als auch `0x811c9dc5` (`demo_hash_fnv1a`) ohne jegliches Hardcoding.

---

## 2. Ergebnisse auf 2 realen Schleifen-Traces + Negativfall

| Ziel / Funktion | Quelle | Trace-Schritte | Schleife flach (`N × Body`) | Gerollter Body (`x64`) | IR-Insts (`Body` / `Gesamt`) | Reduktion flach→Body / Trace→IR | Erkannte `phi`-Register & IVs | Exit-Bedingung |
|---|---|---:|---:|---:|---:|---:|---|---|
| **`rerolled_fn02_hash`** | [`traces/win_fn02_x64.trace`](traces/win_fn02_x64.trace) (`vmp_c_demo_sdk.dll`) | `229` | `196` (`14 × 14`) | `14` | `30` / `62` (`75` L) | **`-92,86 %`** / `-72,93 %` | `phis=['rdx', 'rsi']`, `iv={'rdx': 1}` | `cmp jb` (`i + 1 < arg1`) |
| **`rerolled_demo_fnv1a`** | live: [`api_hash_demo.dll`](api_hash_demo.dll):`demo_hash_fnv1a("GetSystemInfo")` | `99` | `91` (`13 × 7`) | `7` | `19` / `37` (`49` L) | **`-92,31 %`** / `-62,63 %` | `phis=['rax', 'rcx', 'rdx']`, `iv={'rcx': 1}` | `test jne` (`load8(ptr + 1) != 0`) |
| **`fn04_loopless` *(Negativ)*** | [`traces/win_fn04_x64.trace`](traces/win_fn04_x64.trace) | `42` | `0` | — | — | — | `status="no_loop"`, `loops=0` | *(keine Back-Edge)* |

*(Hinweis: Das direkte LLVM-IR enthält noch un-CSE'te redundante Teilausdrücke im SplitMix64-Postheader und im doppelten `load8`, da der Emitter ohne zusätzlichen GVN-Pass arbeitet; semantisch ist es 100 % SSA-korrekt.)*

### 2.1 Erkannte Preheader-Guards (automatisch via Boundary-Probe)

| Funktion | Guard | Ermittelter `early_ret` |
|---|---|---|
| `rerolled_fn02_hash` | `arg0 == 0` | `0xdead0000beef` |
| `rerolled_fn02_hash` | `arg1 == 0` | `0xdead0000beef` |
| `rerolled_demo_fnv1a` | `arg0 == 0` | `0x0` |
| `rerolled_demo_fnv1a` | `load8(arg0) == 0` | `0x811c9dc5` |

---

## 3. Bewiesene Längen-Generalisierung (`gcc -std=c11 -Wall -Wextra -Werror -Wpedantic`)

Obwohl beide Funktionen jeweils aus **einem einzigen** konkreten Trace (`N=14` bzw. `N=13`) rekonstruiert wurden, stimmen die rekompilierten C11-Schleifen auf **allen** getesteten ungesehenen Längen und Randfällen bit-exakt mit den unabhängigen Referenzen überein:

| Funktion | Aufgenommen bei `N_trace` | Geprüfte Längen + Sonderfälle | Ergebnis |
|---|---:|---|---|
| `rerolled_fn02_hash` | `14` (`"TEST-HWID-1234"`) | `NULL` + `[0, 1, 3, 7, 13, 14, 16, 32, 64]` (`11` Fälle) | **`gcc=True`, `generalization_ok=True`** |
| `rerolled_demo_fnv1a` | `13` (`"GetSystemInfo"`) | `NULL` + `[0, 1, 3, 7, 13, 16, 32, 64]` (`9` Fälle) | **`gcc=True`, `generalization_ok=True`** |

*(Offener Hinweis zum Entstehungsweg: Der erste Lauf deckte sofort einen klassischen `do-while`-Fehler auf, bei dem `phi_rdx` vor `while (phi_rdx + 1 < arg1)` überschrieben wurde — gelöst durch `loop_cont = (...);` vor dem Update. Zudem bestätigte der Boundary-Probe `0xdead0000beef` als realen Sentinel-Rückgabewert von `fn02_hash_hwid_param`.)*

---

## 4. Grenzen & CLI

- Unterstützt derzeit **flache Einzelschleifen** mit 1 Back-Edge und `8`-Bit-Speicher-Loads (`movzx reg, byte ptr [...]`); verschachtelte Schleifen oder bedingte Verzweigungen *innerhalb* des Schleifenrumpfs würden eine erweiterte CFG-Reroll-Stufe erfordern.
- Aufruf mit Standard-`TemporaryDirectory` lässt `re_lab/out/` vollständig unverändert (per Snapshot-Test in [`test_loop_reroller.py`](test_loop_reroller.py) geprüft).

```bash
# Beide realen Schleifen + Negativtest (win_fn04_x64.trace)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/trace_loop_reroller.py --target all

# JSON + optionales Ausgabeverzeichnis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/trace_loop_reroller.py \
  --target all --out-dir /tmp/re_loops --json

# Einzelner Trace (z. B. Negativtest)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/trace_loop_reroller.py \
  --trace re_lab/traces/win_fn04_x64.trace --json

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_loop_reroller.py -v
```
