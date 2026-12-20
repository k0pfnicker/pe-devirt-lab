# SiMBA-artige Linear-MBA-Synthese über `{0, 1}^n` (`mba_linear_solver.py`)

Dieses Dokument beschreibt den rein mit der Python-3-Standardbibliothek gebauten Linear-MBA-Synthesizer [mba_linear_solver.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mba_linear_solver.py) sowie die zugehörige Testsuite [test_mba_linear_solver.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_mba_linear_solver.py). Im Gegensatz zu regelbasierten Peephole-Matchers wie `_match_mba_add()` / `_match_mba_sub()` in [mini_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mini_lifter.py#L444-L525) und [mba_trace_deobf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mba_trace_deobf.py#L459-L515) enthält der Solver **keine Regex- oder Formel-Mustertabelle** für die Zielformel, sondern zerlegt beliebige lineare *Mixed Boolean-Arithmetic*-Ausdrücke rein algebraisch über den booleschen Hyperwürfel.

---

## 1. Mathematische Grundlage: Fundamental-Theorem linearer MBAs (Zhou et al. / SiMBA)

Ein **reiner linearer MBA-Ausdruck** über $n$ Bitvektor-Variablen $v_0, \dots, v_{n-1}$ modulo $2^w$ hat die Form:

$$E(\vec{v}) \equiv c_0 + \sum_{j=1}^{m} c_j \cdot B_j(\vec{v}) \pmod{2^w}$$

wobei $c_0, c_j \in \mathbb{Z}/2^w\mathbb{Z}$ Konstanten sind und jedes $B_j$ eine rein bitweise boolesche Funktion (aus `~`, `&`, `|`, `^`) ohne Shifts, ohne arithmetische Teilausdrücke innerhalb bitweiser Operatoren und ohne nicht-uniforme Bitmasken darstellt.

> **Satz (SiMBA / Zhou et al.):** Da jede reine bitweise Operation bitpositionsunabhängig arbeitet, sind zwei lineare MBAs über $n$ Variablen genau dann für **alle** Bitbreiten $w \ge 1$ und **alle** $2^{nw}$ Eingabetupel äquivalent, wenn sie auf den **$2^n$ Ecken** des booleschen Hyperwürfels übereinstimmen (`2` Punkte für 1 Var, `4` für 2 Vars, `8` für 3 Vars, `16` für 4 Vars).

### Vorzeichenkonvention für exakte `{0, 1}`-Signaturen (`{0, -1}^n`)

Im Zweierkomplement gilt `~0 = 2^w - 1 ≡ -1 (mod 2^w)`, nicht `+1`. Deshalb wertet `evaluate_hypercube_signature()` den Ausdruck auf den uniformen Bitvektor-Ecken $\vec{v} \in \{0, 2^w - 1\}^n$ aus und negiert das Ergebnis modulo $2^w$:

$$F_E[s] = (-E(\text{corner}_s)) \bmod 2^w, \qquad s \in \{0, \dots, 2^n - 1\}$$

| Baustein | Auswertung auf `(0,0), (-1,0), (0,-1), (-1,-1)` | Signaturvektor $F[s] = (-E) \bmod 2^w$ |
| :--- | :--- | :--- |
| `x` | `[0, -1, 0, -1]` | `[0, 1, 0, 1]` |
| `y` | `[0, 0, -1, -1]` | `[0, 0, 1, 1]` |
| `x & y` | `[0, 0, 0, -1]` | `[0, 0, 0, 1]` |
| `x \| y` | `[0, -1, -1, -1]` | `[0, 1, 1, 1]` |
| `x ^ y` | `[0, -1, -1, 0]` | `[0, 1, 1, 0]` |
| `~x` | `[-1, 0, -1, 0]` | `[1, 0, 1, 0]` |
| Konstante `c` | `[c, c, c, c]` | `[-c, -c, -c, -c]` |
| `(x ^ y) + 2*(x & y)` | `[0, -1, -1, -2]` | `[0, 1, 1, 2]` (`= F_x + F_y`) |

Anschließend liefert die **Möbius-/ANF-Inversion** (`_mobius_coeffs`, Laufzeit $O(n \cdot 2^n)$) die eindeutige Darstellung in der Konjunktionsbasis $\{1, v_i, v_i \land v_j, \dots\}$.

---

## 2. Pipeline & Suche nach der sparsesten Darstellung

```mermaid
flowchart LR
    IN["MBA-String (--expr)"] --> PARSE["Recursive-Descent-Parser (AST)"]
    PARSE --> SYN["Syntaktischer Linearitaets-Check"]
    PARSE --> HC["Hyperwuerfel-Auswertung ({0, -1}^n)"]
    HC --> MOB["Moebius-/ANF-Inversion (exakte Schranke)"]
    HC --> BFS["BFS-Basis + Sparse-Suche (0/1/2/3 Terme)"]
    MOB --> BEST["Minimum nach (Termanzahl, Op-Kosten, L1-Norm)"]
    BFS --> BEST
    BEST --> VER["Automatischer Verifier (BV8/BV4 + BV32)"]
    VER -- "OK" --> OUT["linear_mba_solved + optional QF_BV .smt2"]
    VER -- "Gegenbeispiel" --> NL["non_linear_mba / fallback_needed"]
    SYN -.-> NL
```

1. **Sicheres Parsing (`parse_expr`):** Eigener Recursive-Descent-Parser (`~`, `+`, `-`, `*`, `&`, `|`, `^`, `<<`, `>>`, Dezimal-/Hex-/Binärliterale) ohne `eval()`.
2. **Dynamische Bool-Basis per BFS (`_build_boolean_basis`):** Erzeugt die kostenminimalen booleschen Basis-Ausdrücke generisch aus den Variablennamen (für $n=2$ alle `14` nicht-konstanten Funktionen, für $n=3$ kompakte Basis inkl. 3-Wege-`&`/`|`/`^` und Negationen).
3. **Sparsitäts-Auswahl (`_repr_score`):** Minimiert lexikografisch `(Termanzahl, Op-Kosten, Koeffizienten-L1-Norm, Label)`. So schlägt `~x` (1 Term) `-x - 1` (2 Terme), `x + y` (2 Terme, 0 Bit-Ops) schlägt `(x ^ y) + 2*(x & y)`, `17 * (x ^ y) + 34 * (x & y) + 9` liefert sauber `17 * x + 17 * y + 9` (statt `8 * x + 17 * y - 9 * ~x`), und bei gemeinsamem `gcd > 1` ohne Offset wird faktorisiert (`3 * (x ^ y)`).
4. **Automatische Verifikation (`verify_equivalence`):** Kompiliert Original und Kandidat in schnelle Python-Closures (`compile_expr_fn`) und prüft:
   - `1` Var: `BV8` exhaustiv (`256`) + Kantenfälle + `1.000` `BV32`-Zufallswerte.
   - `2` Vars: `BV8` exhaustiv (`65.536` Paare, Ring-Homomorphismus mod $2^8$) + Kantenfälle + `2.000` `BV32`-Zufallspaare (`67.552`+ Vektoren).
   - `3` Vars: `BV4` exhaustiv (`4.096` Tripel) + Kantenfälle + `10.000` `BV32`-Zufallstripel (`14.110`+ Vektoren).
   - `4` Vars: `16` Ecken + Kantenfälle + `10.000` `BV32`-Zufallstupel.
5. **SMT-LIB2-Export (`--smt2`):** Wiederverwendung von `sym_to_smt2_let()` und `validate_smt2()` aus [equiv_checker_smt2.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/equiv_checker_smt2.py#L364-L670) (rein lesender Import) zur Erzeugung klammerbalancierter, typgeprüfter `QF_BV`-Miter (`(set-info :status unsat)`).

---

## 3. Benchmark-Ergebnisse (`mba_linear_solver.py --bench`)

Gesamtbilanz über alle **34 linearen Testfälle** (14 klassisch + 20 deterministisch zufällig generiert, `BV32`):

- **Klassische 1-/2-/3-Var-MBAs:** **14/14** verifiziert (`13/14` textuell exakt gleich zur Referenz-Notation; bei `mixed_3var_add_xor` fand der Solver sogar eine **termärmere** 2-Term-Form statt der 3-Term-Referenz).
- **Zufällige 6–12-Term-MBAs (Nullraum-Generator):** **20/20** verifiziert, **20/20** mit `simplified_terms <= target_terms` (exakte Rücksynthese inkl. `BV32`-Äquivalenz).
- **Gesamtreduktion (Linear):** **`231 -> 56` Terme (`-75,76 %`)**, **`1.111 -> 137` AST-Knoten (`-87,67 %`)**.
- **Nicht-lineare Negativtests:** **4/4** ehrlich als `non_linear_mba` (`fallback_needed=True`) mit konkretem Gegenbeispiel abgelehnt.

### 3.1 Klassische 1-, 2- und 3-Variablen-MBAs (Auswahl = alle 14)

| ID | Eingabe | `raw_terms -> simp_terms` | `raw_nodes -> simp_nodes` | Synthese-Ergebnis | Methode |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `add_xor_2and` | `(x ^ y) + 2 * (x & y)` | `2 -> 2` | `9 -> 3` | `x + y` | `sparse_2term` |
| `add_2or_xor` | `2 * (x \| y) - (x ^ y)` | `2 -> 2` | `9 -> 3` | `x + y` | `sparse_2term` |
| `hackyboiz_xor_or_and` | `(x \| y) - (x & y)` | `2 -> 1` | `7 -> 3` | `x ^ y` | `sparse_1term` |
| `hackyboiz_xor_add_2and` | `(x + y) - 2 * (x & y)` | `3 -> 1` | `9 -> 3` | `x ^ y` | `sparse_1term` |
| `demorgan_and` | `~(~x \| ~y)` | `1 -> 1` | `6 -> 3` | `x & y` | `sparse_1term` |
| `demorgan_or` | `~(~x & ~y)` | `1 -> 1` | `6 -> 3` | `x \| y` | `sparse_1term` |
| `add_3and_2xor_or` | `3 * (x & y) + 2 * (x ^ y) - (x \| y)` | `3 -> 2` | `15 -> 3` | `x + y` | `sparse_2term` |
| `scaled_xor_3` | `3 * (x \| y) - 3 * (x & y)` | `2 -> 1` | `11 -> 5` | `3 * (x ^ y)` | `sparse_1term` |
| `sub_comp_identity` | `x + ~y + 1` | `3 -> 2` | `6 -> 3` | `x - y` | `sparse_2term` |
| `not_from_neg` | `-x - 1` | `2 -> 1` | `4 -> 2` | `~x` | `sparse_1term` |
| `xor_3var_full_adder` | `(x ^ y ^ z) + 2 * ((x & y) \| ((x ^ y) & z))` | `2 -> 3` | `17 -> 5` | `x + y + z` | `sparse_residual_3term` |
| `collapse_3var_to_z` | `(x & y) + (x \| y) + z - (x ^ y) - 2 * (x & y)` | `5 -> 1` | `19 -> 1` | `z` | `sparse_1term` |
| `cancel_3var_sub` | `((x \| z) + (x & z)) - ((y \| z) + (y & z))` | `4 -> 2` | `15 -> 3` | `x - y` | `sparse_2term` |
| `mixed_3var_add_xor` | `2 * (x \| y) - (x ^ y) + (y \| z) - (y & z)` | `4 -> 2` | `17 -> 14` | `(x ^ z) + 2 * ((y \| z) & (x \| ~z))` | `sparse_residual_2term` |

*(Anmerkung: Die beiden `hackyboiz`-`x ^ y`-Varianten stammen aus dem Abgleich in [01_hackyboiz_and_re_architecture.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/01_hackyboiz_and_re_architecture.md#L38). Bei `mixed_3var_add_xor` existiert eine semantisch bit-exakt identische 2-Term-Kombination, die der Solver aufgrund der strikten Term-Minimierung sogar kürzer als die 3-Term-Referenz `x + y + (y ^ z)` synthetisiert — ein direktes Indiz dafür, dass keine Mustertabelle greift.)*

### 3.2 Zufaellige 6–12-Term-Linear-MBAs (`Seed = 1337042`)

Der Generator `generate_random_linear_mbas()` erzeugt authentische Obfuskation nach Zhou et al., indem er zu einer Zielformel zufällig skalierte **Nullraum-Identitäten** (jede selbst gegen `{0, -1}^n == 0` per `assert` geprüft) addiert und die Terme mischt.

| Fall | Vars | `raw_terms -> simp_terms` | Reduktion | Zielformel | Synthese |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `rand_01_2v_11t` | `x,y` | `11 -> 2` | `-81,8 %` | `3 * x - 2 * y` | `3 * x - 2 * y` |
| `rand_02_2v_10t` | `x,y` | `10 -> 2` | `-80,0 %` | `x - y` | `x - y` |
| `rand_03_3v_12t` | `x,y,z` | `12 -> 1` | `-91,7 %` | `(x ^ y ^ z)` | `x ^ y ^ z` |
| `rand_04_2v_6t` | `x,y` | `6 -> 2` | `-66,7 %` | `x - y` | `x - y` |
| `rand_05_2v_12t` | `x,y` | `12 -> 2` | `-83,3 %` | `2 * (x ^ y) + 5` | `2 * (x ^ y) + 5` |
| `rand_06_3v_12t` | `x,y,z` | `12 -> 2` | `-83,3 %` | `(x & y) + z` | `z + (x & y)` |
| `rand_07_2v_6t` | `x,y` | `6 -> 2` | `-66,7 %` | `x + y` | `x + y` |
| `rand_08_2v_6t` | `x,y` | `6 -> 2` | `-66,7 %` | `3 * x - 2 * y` | `3 * x - 2 * y` |
| `rand_09_3v_10t` | `x,y,z` | `10 -> 2` | `-80,0 %` | `y - z` | `y - z` |
| `rand_10_2v_11t` | `x,y` | `11 -> 2` | `-81,8 %` | `x - y` | `x - y` |
| `rand_11_2v_9t` | `x,y` | `9 -> 1` | `-88,9 %` | `(x \| y)` | `x \| y` |
| `rand_12_3v_12t` | `x,y,z` | `12 -> 1` | `-91,7 %` | `(x ^ y ^ z)` | `x ^ y ^ z` |
| `rand_13_2v_9t` | `x,y` | `9 -> 1` | `-88,9 %` | `(x & y)` | `x & y` |
| `rand_14_2v_11t` | `x,y` | `11 -> 2` | `-81,8 %` | `x - y` | `x - y` |
| `rand_15_3v_11t` | `x,y,z` | `11 -> 3` | `-72,7 %` | `x + y + z` | `x + y + z` |
| `rand_16_2v_12t` | `x,y` | `12 -> 1` | `-91,7 %` | `(x \| y)` | `x \| y` |
| `rand_17_2v_6t` | `x,y` | `6 -> 2` | `-66,7 %` | `x + y` | `x + y` |
| `rand_18_3v_12t` | `x,y,z` | `12 -> 2` | `-83,3 %` | `2 * x + (y ^ z)` | `(y ^ z) + 2 * x` |
| `rand_19_2v_7t` | `x,y` | `7 -> 1` | `-85,7 %` | `(x ^ y)` | `x ^ y` |
| `rand_20_2v_10t` | `x,y` | `10 -> 1` | `-90,0 %` | `~x` | `~x` |

*(Sämtliche `20` Nullraum-Testfälle bestehen zudem die `validate_smt2()`-Prüfung als gültige `QF_BV`-Miter.)*

---

## 4. Grenzen: Nicht-lineare & bit-maskierte MBAs

Eine reine Hyperwürfel-Auswertung allein ist bei **nicht-linearen (polynomiellen)** oder **bit-maskierten** Ausdrücken **gefährlich trügerisch**: Auf den Ecken `{0, -1}^2` stimmt `x * y` exakt mit `-(x & y)` überein (`[0, 0, 0, 1]`). Erst die Kombination aus syntaktischer Linearitätsprüfung (`analyze_syntactic_linearity`) und automatischer Verifikation deckt solche Fallen zuverlässig auf:

| ID | Ausdruck | Naiver Eck-Kandidat | Gegenbeispiel | Status / Grund |
| :--- | :--- | :--- | :--- | :--- |
| `nl_mul_xy` | `x * y` | `-(x & y)` | `BV8: x=0x1, y=0x1` (`orig=0x1 != 0xff`) | `non_linear_mba` (`non_constant_mul`) |
| `nl_xor_mul_or` | `(x ^ y) * (x \| y)` | `-(x ^ y)` | `BV8: x=0x0, y=0x1` (`orig=0x1 != 0xff`) | `non_linear_mba` (`non_constant_mul`) |
| `nl_add_masked_z` | `(x + y) & z` | `(x & z) + (y & z)` | `BV4: x=0x1, y=0x1, z=0x1` (`orig=0x0 != 0x2`) | `non_linear_mba` (`arith_inside_bitwise`) |
| `nl_var_shift` | `x << y` | `~(x \| y) + 2147483647 * ~y` | `BV8: x=0x1, y=0x0` (`orig=0x1 != 0xff`) | `non_linear_mba` (`non_constant_shift`) |
| *(Unit-Test)* | `x & 0x0f` | *(abweichende Lanes)* | *(erkannt)* | `non_linear_mba` (`non_uniform_bitmask`) |

In allen Fällen setzt der Solver `fallback_needed = true`, unterdrückt sowohl `simplified` (`null`) als auch einen falschen `.smt2`-Miter und verweist konzeptionell auf polynomielle/SMT-basierte Verfahren (z. B. `QF_BV`-Solver wie Z3/Bitwuzla oder algebraische Polynom-Reduktion über $\mathbb{Z}/2^w\mathbb{Z}$ / *ProMBA*).

Weitere strukturelle Grenze: Der vollständige Hyperwürfel wächst exponentiell mit $2^n$. Deshalb ist `max_vars = 4` (`16` Punkte) als praxisnaher Standard gesetzt; größere Ausdrücke sollten vorher in Teilbäume über höchstens 3–4 Variablen aufgeteilt werden.

---

## 5. Einordnung in die `re_lab`-Toolchain

| Modul | Strategie | Stärke | Grenze |
| :--- | :--- | :--- | :--- |
| [mini_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mini_lifter.py#L444-L525) | Struktur-/Peephole-Matcher (`_match_mba_add`, `_match_mba_sub`) | Extrem schnell direkt während der Stack-VM-Lifting-Phase | Kennt nur explizit kodierte 2-Term-Muster |
| [mba_trace_deobf.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mba_trace_deobf.py#L459-L515) | Bitbreiten-parametrisierte Rewrite-Regeln (inkl. `i64`) | Löst bekannte `obf_bench.dll`-MBAs direkt im x64-Trace | Versagt bei unbekannten 6–12-Term-Nullraum-Kombinationen |
| [ssa_mba_optimizer.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/ssa_mba_optimizer.py#L685) | LLVM-artiger Fixpunkt-Pass (`pass_instcombine`, `gvn`, `dce`, `simplifycfg`) | Kombiniert MBA-Faltung nahtlos mit SSA-/CFG-Bereinigung | Regelbasiert; keine globale `{0, 1}^n`-Basiszerlegung |
| [equiv_checker_smt2.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/equiv_checker_smt2.py#L364-L670) | Kanonischer AST + `QF_BV`-SMT-LIB2-Exporter & Sort-Validator | Formale Miter-Validierung für alle bisherigen IR-Artefakte | Ohne externes `z3` kein allgemeiner Polynom-/SAT-Beweiser |
| **[mba_linear_solver.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mba_linear_solver.py)** | **SiMBA / Möbius-Inversion + BFS-Sparse-Suche auf `{0, -1}^n`** | **Löst beliebige 1–4-Var-Linear-MBAs ohne Mustertabelle** | Nur rein lineare, unmaskierte MBAs (`fallback_needed` sonst) |

Ein natürlicher nächster Schritt wäre die direkte Einbindung von `solve_mba()` als Fallback in `pass_instcombine` von `ssa_mba_optimizer.py`, sobald eine arithmetisch-bitweise Teilregion bis zu 4 Live-Inputs enthält und die schnellen Peephole-Regeln keinen Treffer liefern.

---

## 6. CLI-Nutzung & Teststatus

```bash
# Einzelausdruck + validiertes QF_BV-SMT-LIB2
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mba_linear_solver.py --expr "(x | y) - (x & y)" --vars x,y --bits 32 --smt2

# Einzelausdruck mit grossen Konstanten (JSON)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mba_linear_solver.py --expr "17 * (x ^ y) + 34 * (x & y) + 9" --json

# Gesamte Benchmark-Suite (14 klassisch + 20 zufaellig + 4 nicht-linear)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/mba_linear_solver.py --bench --json

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_mba_linear_solver.py -v
```

Beispiel für die `--smt2`-Ausgabe auf `(x | y) - (x & y)`:

```smt2
(set-logic QF_BV)
(set-info :source "re_lab/mba_linear_solver.py")
(set-info :status unsat)

(declare-const x (_ BitVec 32))
(declare-const y (_ BitVec 32))

(define-fun mba_orig () (_ BitVec 32)
  (bvsub (bvor x y) (bvand x y)))
(define-fun mba_simp () (_ BitVec 32)
  (bvxor x y))

(assert (not (= mba_orig mba_simp)))
(check-sat)
```
