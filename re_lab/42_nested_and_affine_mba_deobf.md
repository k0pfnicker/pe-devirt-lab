# Verschachtelte (Semi-Lineare) MBAs, Mod-$2^w$-Affine-Inversion & `obf_bench.c`-Vergleich

Dieses Dokument beschreibt [poly_mba_and_affine_solver.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/poly_mba_and_affine_solver.py) und die zugehörige Testsuite [test_poly_mba.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_poly_mba.py). Das Modul erweitert den `{0, -1}^n`-Synthesizer [mba_linear_solver.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mba_linear_solver.py) (rein lesend importiert) auf drei reale Deobfuskations-Klassen:

1. **Bottom-Up Nested-MBA-Simplifikation mit Subtree-Abstraktion** für lineare Teilbäume *innerhalb* nicht-linearer Ausdrücke.
2. **Mod-$2^w$-Affine- & Permutation-Polynomial-Inversion** (`egcd`, mehrstufige affine Ketten, Rivest/Klimov-Shamir-Bijektivitätstest, Hensel-Lifting).
3. **Echter Peephole-vs.-SiMBA-Vergleich** auf den `obf_bench.c`-Bausteinen (`mba_zero32` bis `mba_xor32` sowie `mba_add64`/`mba_sub64`).

---

## 1. Bottom-Up Nested-MBA-Simplifier mit Subtree-Abstraktion

Reine SiMBA-Zerlegung versagt, sobald ein Gesamtausdruck nicht-linear ist (z. B. `var * var` oder arithmetische Teilbäume innerhalb von `&`/`|`/`^`). `simplify_nested_mba()` umgeht diese Grenze sauber im Fixpunkt:

1. **Bottom-Up-Durchlauf:** Jeder Teilbaum wird rekursiv zuerst vereinfacht.
2. **Ring-/Konstantenfaltung (`_fold_basic_identities`):** Neutrale und absorbierende Identitäten (`x + 0 -> x`, `x & 0 -> 0`, `x ^ x -> 0`, `~~x -> x`, `x << 0 -> x`) ohne MBA-Mustertabelle.
3. **Direkter SiMBA-Aufruf:** Ist der aktuelle Teilbaum syntaktisch linear und umfasst `<= 4` Variablen, wird `mba_linear_solver.synthesize_sparse_linear()` direkt aufgerufen und automatisch gegen den Teilbaum verifiziert.
4. **Subtree-Abstraktion (`_abstract_for_simba`):** Schlägt die direkte Linearitätsprüfung fehl (etwa bei `2 * (A | B) - (A ^ B)` mit arithmetischem `B = ~(x & y) + 1`), werden maximale nicht-boolesche Operanden durch synthetische Variablen `_t0.._t3` ersetzt. `2 * (_t0 | _t1) - (_t0 ^ _t1)` kollabiert dann via SiMBA zu `_t0 + _t1` und wird zu `A + B` rücksubstituiert — der nächste Fixpunkt-Durchlauf löst `A + B` direkt über `(x, y)` auf!

### 1.1 Ergebnisse auf verschachtelten nicht-linearen MBAs (`BV32`)

| ID | Eingabe | `raw -> simp` Knoten | Reduktion | Ergebnis | Status |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `mul_of_add_and_xor` | `((x ^ y) + 2*(x & y)) * ((x \| y) - (x & y))` | `17 -> 7` | `-58,82 %` | `(x + y) * (x ^ y)` | `nested_mba_simplified` |
| `xor_of_demorgan_and_sub` | `((~(~x \| ~y)) + 16) ^ (((x \| y) - (x & y)) + 0)` | `18 -> 9` | `-50,00 %` | `((x & y) + 16) ^ x ^ y` | `nested_mba_simplified` |
| `affine_wrapped_mba_x` | `(((x + ~x) + 1) + x) * 0x45D9F3B + 0x12345678` | `12 -> 5` | `-58,33 %` | `73244475 * x + 305419896` | `linear_mba_simplified` |
| `square_of_mba_xor` | `((x + y) - 2*(x & y)) * ((x \| y) - (x & y))` | `17 -> 7` | `-58,82 %` | `(x ^ y) * (x ^ y)` | `nested_mba_simplified` |
| `nested_3var_shift_mix` | `(((x&y)+(x\|y)+z-(x^y)-2*(x&y))<<3) + (2*(x\|y)-(x^y))*z` | `33 -> 9` | `-72,73 %` | `(x + y) * z + 8 * z` | `nested_mba_simplified` |
| `masked_poly_of_mbas` | `((~(~x & ~y)) * (3*(x&y)+2*(x^y)-(x\|y))) ^ ((x & ~x) \| z)` | `29 -> 9` | `-68,97 %` | `((x \| y) * (x + y)) ^ z` | `nested_mba_simplified` |
| `pure_nonlinear_limit` | `(x ^ y) * (x ^ y)` | `7 -> 7` | `0,00 %` | `(x ^ y) * (x ^ y)` | `non_linear_residual` |

Alle `7/7` Fälle sind verifiziert (bei 2 Variablen `65.536 BV8 + 5 BV32-Kanten + 5.000 BV32-Zufallsvektoren = 70.541` Checks; gültiger `QF_BV`-SMT-LIB2-Miter via [equiv_checker_smt2.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/equiv_checker_smt2.py#L364-L670)).

---

## 2. Echter Peephole- vs. SiMBA-Vergleich auf [obf_bench.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/obf_bench.c#L13-L70)

Expandiert man die in `obf_bench.c` definierten verschachtelten MBA-Bausteine (`mba_zero32`, `mba_add32`, `mba_sub32`, `mba_and32`, `mba_or32`, `mba_xor32`, `mba_add64`, `mba_sub64`), entsteht bei `mba_xor32` ein **233 AST-Knoten** tiefer Baum mit `mba_zero32` *innerhalb* von `&` und doppelt verschachteltem `mba_add32` innerhalb von `mba_sub32`.

| Baustein | Bits | Raw-Knoten | Peephole ([mini_lifter.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/mini_lifter.py#L681-L690)) | Peephole exakt? | Nested-SiMBA | Knoten-Reduktion | Geprüfte Vektoren |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: | :---: |
| `mba_zero32` | `32` | `6` | `0x00000000` (`1n`) | ja | `0` (`1n`) | `-83,33 %` | `5.261` |
| `mba_add32` | `32` | `9` | `(arg0 + arg1)` (`3n`) | ja | `x + y` (`3n`) | `-66,67 %` | `70.541` |
| `mba_sub32` | `32` | `29` | `(arg0 + ((~arg1) + 0x00000001))` (`6n`) | **nein** | **`x - y` (`3n`)** | **`-89,66 %`** | `70.541` |
| `mba_and32` | `32` | `31` | `(arg0 & arg1)` (`3n`) | ja | `x & y` (`3n`) | `-90,32 %` | `70.541` |
| `mba_or32` | `32` | `43` | `(((arg0 \| arg1) * 0x00000002) - (arg0 \| arg1))` (`9n`) | **nein** | **`x \| y` (`3n`)** | **`-93,02 %`** | `70.541` |
| **`mba_xor32`** | `32` | **`233`** | `(((~(arg0 & arg1)) + 1) + (((arg0 \| arg1) * 2) - (arg0 \| arg1)))` (`16n`) | **nein** | **`x ^ y` (`3n`)** | **`-98,71 %`** | **`70.541`** |
| `mba_add64` | `64` | `9` | *(nur 32-Bit)* | — | **`x + y` (`3n`)** | `-66,67 %` | `70.541` |
| `mba_sub64` | `64` | `29` | *(nur 32-Bit)* | — | **`x - y` (`3n`)** | `-89,66 %` | `70.541` |

*Bilanz:* **`mini_lifter.py` löst `3/6` 32-Bit-Bausteine exakt** und scheitert an nicht kodierten Restformen wie `2*t - t` und `a + (~b + 1)`. **Nested-SiMBA löst `8/8` (`32`- und `64`-Bit) exakt auf den kanonischen Minimalausdruck** — und erzeugt für jeden Baustein einen validierten `QF_BV`-Miter.

---

## 3. Mod-$2^w$-Affine-Inversion & Permutation-Polynomials

Eine affine Kodierung $y \equiv a \cdot x + b \pmod{2^w}$ ist genau dann über $\mathbb{Z}/2^w\mathbb{Z}$ umkehrbar, wenn $\gcd(a, 2^w) = 1$, also **$a$ ungerade** ist. Mit dem erweiterten Euklidischen Algorithmus (`egcd` / `modinv_pow2`) ergibt sich eindeutig:

$$x \equiv a^{-1} \cdot (y - b) \equiv a^{-1} \cdot y + (-a^{-1} \cdot b \bmod 2^w) \pmod{2^w}$$

### 3.1 Geprüfte `BV32`-Konstanten (inkl. `obf_bench.c`-Multiplikatoren)

| $a$ | $b$ | $a^{-1} \bmod 2^{32}$ | $b_{\text{inv}} = (-a^{-1} \cdot b) \bmod 2^{32}$ | Roundtrip |
| :--- | :--- | :--- | :--- | :---: |
| `0x45d9f3b` (`obf_bench.c:114`) | `0x12345678` | `0x119de1f3` | `0xb8ba7418` | `2.007/2.007` |
| `0x9e3779b1` (`2654435761`, `obf_bench.c:109`) | `0x3c6ef35f` | `0xe8b2f51` | `0x2ba18df1` | `2.007/2.007` |
| `0x85ebca77` (`2246822519`, `obf_bench.c:109`) | `0xc2b2ae3d` | `0xb6c92f47` | `0x68f7a15` | `2.007/2.007` |
| `0x19660d` (`1664525`) | `0x3c6ef35f` | `0xfee058c5` | `0x25d60fe5` | `2.007/2.007` |
| `0x41c64e6d` (`1103515245`) | `0x3039` | `0xeeb9eb65` | `0xfc77a683` | `2.007/2.007` |
| `0x27d4eb2d` | `0x165667b1` | `0xfb699ca5` | `0xe0864eeb` | `2.007/2.007` |
| `0x1000193` (`FNV-1a`-Prime) | `0x811c9dc5` | `0x359c449b` | `0x4cb825b9` | `2.007/2.007` |
| `0x5bd1e995` (`Murmur2`) | `0xdeadbeef` | `0xe59b19bd` | `0x3c5fb28d` | `2.007/2.007` |
| `0x3` | `0x7` | `0xaaaaaaab` | `0x55555553` | `2.007/2.007` |
| `0xfffffffd` (`-3`) | `0x55aa55aa` | `0x55555555` | `0x1c8e1c8e` | `2.007/2.007` |
| **`0x12345678` (gerade)** | `0x7` | `null` | `null` | **`not_invertible` (`even_multiplier`)** |

*Zweistufige affine Kette:* `(0x45d9f3b, 0x13579bdf) ∘ (0x9e3779b1, 0x2468ace0)` komponiert zu `A = 0xe4aafacb`, `B = 0xb90d90f` und invertiert geschlossen zu `A^{-1} = 0x88611ae3`, `B_inv = 0xd1d501b3` (`2.007/2.007` Roundtrips OK).

### 3.2 Permutation-Polynomials mod $2^w$ (Rivest 1999 / Klimov–Shamir 2002)

Ein Polynom $P(x) = a_0 + a_1 x + a_2 x^2 + \dots + a_d x^d$ ist auf $\mathbb{Z}/2^w\mathbb{Z}$ ($w \ge 2$) genau dann bijektiv, wenn:
1. $a_1$ **ungerade**,
2. $a_2 + a_4 + a_6 + \dots$ **gerade**, und
3. $a_3 + a_5 + a_7 + \dots$ **gerade** ist.

| Polynom | $a_1$ ungerade? | gerade Grade $\ge 2$ gerade? | ungerade Grade $\ge 3$ gerade? | Ergebnis (`BV8`) |
| :--- | :---: | :---: | :---: | :--- |
| $2x^2 + x + 1$ | ja | ja (`2`) | ja (`0`) | **`bijective_permutation_poly`** (`256/256` per Hensel-Lifting invertiert) |
| $x^2 + x + 1$ | ja | **nein (`1`)** | ja (`0`) | **`not_invertible`** |

---

## 4. Grenzen

- **Reine nicht-lineare Polynome ohne lineare Teilbäume** wie `(x ^ y)^2 = (x ^ y) * (x ^ y)` enthalten keine reduzierbaren linearen Unterknoten; sie werden ehrlich als `non_linear_residual` belassen.
- **Unbekannte Multi-Runden-Substitutionen** mit Bit-Rotationen, Modulo-Primzahlen (`% 0xFFFFFFFB`) oder Daten-S-Boxen lassen sich nicht allein per `egcd` oder Rivest-Kriterium invertieren.
- **Subtree-Abstraktion ist konservativ:** Da jedes `_t_i` als unabhängig behandelt wird, erkennt sie nur Identitäten, die unabhängig vom Inhalt der opaken Teilbäume gelten (Soundness vor Aggressivität — kein falsches Folding).

---

## 5. CLI-Aufrufe

```bash
# Verschachtelte MBA vereinfachen (+ SMT-LIB2)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/poly_mba_and_affine_solver.py \
  --expr "((x^y)+2*(x&y)) * ((x|y)-(x&y))" --vars x,y --bits 32 --smt2

# Affine Kodierung invertieren (+ JSON / SMT-LIB2)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/poly_mba_and_affine_solver.py \
  --invert-affine --a 0x45D9F3B --b 0x12345678 --bits 32 --json

# Gesamte Suite (Nested + obf_bench.c-Vergleich + Affine + PermPoly)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/poly_mba_and_affine_solver.py --bench --json

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_poly_mba.py -v
```
