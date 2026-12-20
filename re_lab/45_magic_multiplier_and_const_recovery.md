# Magic-Multiplier-Division/Modulo-Recovery & Constant Unfolding (`magic_div_and_const_pass.py`)

Dieses Dokument beschreibt den Granlund–Montgomery-Inverter, den automatischen LLVM-IR-Erkennungspass für unsere realen `fn04`/`cff_mix`-Artefakte und den Constant-Unfolding-Pass in [magic_div_and_const_pass.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/magic_div_and_const_pass.py) samt Testsuite [test_magic_div.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_magic_div.py).

---

## 1. Mathematik: Granlund–Montgomery-Inversion (`unsigned`)

Compiler ersetzen teure `div`-Befehle durch konstante Divisoren $d$ mittels Fixpunkt-Multiplikation über doppelter Bitbreite $2w$:

- **Standard-Shift-Variante** ($M < 2^w$):
  $$q(n) = \left\lfloor \frac{n \cdot M}{2^{w + s}} \right\rfloor = \text{lshr}\bigl(\text{hi}_{w}(n \cdot M),\ s\bigr)$$
- **Add-Shift-Variante** (Überlauf $M_{\text{eff}} = 2^w + M_{\text{lo}} \ge 2^w$, z. B. $d = 7$ auf `32`-Bit):
  $$t = \text{hi}_{w}(n \cdot M_{\text{lo}}), \qquad q(n) = \left\lfloor \frac{\lfloor (n - t)/2 \rfloor + t}{2^s} \right\rfloor = \left\lfloor \frac{n \cdot (2^w + M_{\text{lo}})}{2^{w + s + 1}} \right\rfloor$$

### Inversion & $O(1)$-Exaktheitsbeweis über alle $2^w$ Eingaben

Mit $L = w + s$ (bzw. $w + s + 1$ bei `add_flag=True`) und $M_{\text{eff}} \approx 2^L / d$ liegt der gesuchte Divisor direkt bei $\lceil 2^L / M_{\text{eff}} \rceil$ bzw. $\lfloor 2^L / M_{\text{eff}} \rfloor$.

Für eine Kandidaten-Divisor $d$ gilt $q(n) = \lfloor n / d \rfloor$ für **alle** $0 \le n < 2^w$ (also auch für $w = 64$, wo Brute-Force unmöglich ist) genau dann, wenn:
1. $M_{\text{eff}} \cdot d \ge 2^L$ (untere Schranke: $q(n) \ge \lfloor n / d \rfloor$), und
2. $q(n)$ an den Extrempunkten **höchster voller Bucket** $n_1 = d \cdot \lfloor 2^w / d \rfloor - 1$ sowie **Maximalwert** $n_2 = 2^w - 1$ exakt übereinstimmt (da der Überschuss $k (M_{\text{eff}} d - 2^L) + j M_{\text{eff}}$ dort sein globales Maximum erreicht).

Für Modulo-Ausdrücke folgt anschließend direkt aus $r = n - q \cdot d$:

$$n - \left(\text{magic\_div}(n, M, s)\right) \cdot d \equiv n \bmod d$$

Der `QF_BV`-SMT-LIB2-Exporter beweist dies über die **Euklidische Eindeutigkeit** `(assert (not (and (= (bvadd (bvmul q_magic d) r_magic) n) (bvult r_magic d))))` (`:status unsat`), sodass `validate_smt2()` aus [equiv_checker_smt2.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/equiv_checker_smt2.py#L525-L670) ohne Änderung `valid=True` bestätigt.

---

## 2. Klassische Magic-Divisoren (`BV32`) & Negativtest

| Divisor $d$ | Hex | Magic $M$ | Shift $s$ | `add_flag` | Status | Geprüfte Vektoren | SMT-LIB2 |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `3` | `0x3` | `0xaaaaaaab` | `1` | `False` | `resolved` | `50.012` | `valid` |
| `5` | `0x5` | `0xcccccccd` | `2` | `False` | `resolved` | `50.012` | `valid` |
| **`7`** | **`0x7`** | **`0x24924925`** | **`2`** | **`True`** | **`resolved`** | **`50.012`** | **`valid`** |
| `10` | `0xa` | `0xcccccccd` | `3` | `False` | `resolved` | `50.012` | `valid` |
| `13` | `0xd` | `0x4ec4ec4f` | `2` | `False` | `resolved` | `50.012` | `valid` |
| `25` | `0x19` | `0x51eb851f` | `3` | `False` | `resolved` | `50.012` | `valid` |
| `100` | `0x64` | `0x51eb851f` | `5` | `False` | `resolved` | `50.012` | `valid` |
| `1000` | `0x3e8` | `0x10624dd3` | `6` | `False` | `resolved` | `50.012` | `valid` |
| `65537` | `0x10001` | `0xffff0001` | `16` | `False` | `resolved` | `50.012` | `valid` |
| `4294967291` | `0xfffffffb` | `0x80000003` | `31` | `False` | `resolved` | `50.012` | `valid` |
| *(nicht-magic)* | — | `0x12345678` | `3` | `False` | **`unresolved`** | `0` | — |

*(Gesamt: **10/10** exakt rekonstruiert in `< 1 s`, inkl. `d=7`-Add-Shift und exakter `2^32`-Randprüfung; nicht-magic `M` wie `0x12345678`, `0x1337BEEF`, `0xAAAAAAAA` werden sauber als `unresolved` abgewiesen.)*

---

## 3. Echter Fund in unseren 3 `fn04`/`cff_mix`-LLVM-IR-Dateien

Ohne jegliches Hardcoding erkennt `recover_magic_in_ll_file()` über den Read-Only-Parser `parse_opt_ir()` aus [ssa_mba_optimizer.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/ssa_mba_optimizer.py#L171) in **allen drei** realen IR-Artefakten automatisch dieselbe GCC-64-Bit-Magic-Konstante `9223372047592194061` (`0x800000028000000d`, `shr = 64 + 31 = 95`) als `% 0xFFFFFFFB` (`4294967291`, identisch zu [obf_bench.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/obf_bench.c#L110)):

| Datei | Dividend | Rest-Register | Vorher (`i128` + `i64`) | Nachher (`1` Inst.) | `BV64`-Checks |
| :--- | :---: | :---: | :---: | :--- | :---: |
| [fn04_mix_disk_params.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/fn04_mix_disk_params.ll#L22-L29) | `%v25` | `%v35` | `8` Inst. (`%v26..%v35`) | `%v35 = urem i64 %v25, 4294967291` | `10.012` + `O(1)` |
| [win_fn04_from_trace.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/win_fn04_from_trace.ll#L24-L31) | `%v17` | `%v25` | `8` Inst. (`%v18..%v25`) | `%v25 = urem i64 %v17, 4294967291` | `10.012` + `O(1)` |
| [obf_cff_mix.ll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/out/obf_cff_mix.ll#L23-L30) | `%v16` | `%v24` | `8` Inst. (`%v17..%v24`) | `%v24 = urem i64 %v16, 4294967291` | `10.012` + `O(1)` |

### Vorher / Nachher (`fn04_mix_disk_params.ll`, 8 -> 1 Instruktion, `-87,50 %`)

```llvm
; Vorher (GCC-Magic-Division in i128 + Subtraktion des Produkts):
  %v26 = zext i64 %v25 to i128 ; mul %rdx
  %v27 = zext i64 9223372047592194061 to i128
  %v28 = mul i128 %v26, %v27
  %v30 = lshr i128 %v28, 64
  %v31 = trunc i128 %v30 to i64
  %v32 = lshr i64 %v31, 31 ; shr $0x1f,%rdx
  %v34 = mul i64 %v32, 4294967291 ; imul %rax,%rdx
  %v35 = sub i64 %v25, %v34 ; sub %rdx,%r9

; Nachher (rekonstruiert aus M=0x800000028000000d, shr=64+31=95):
  %v35 = urem i64 %v25, 4294967291 ; d = 0xfffffffb
```

---

## 4. Constant-Unfolding-Pass (ohne `eval()`)

`unfold_constant_expr()` parst künstlich zerlegte Konstanten-Ausdrücke sicher per Recursive-Descent, faltet sie auf `1` Konstante und exportiert auf Wunsch einen validierten `QF_BV`-SMT-LIB2-Miter:

| ID | Ausdruck | `raw -> folded` Knoten | Gefalteter Wert | SMT-LIB2 |
| :--- | :--- | :---: | :--- | :---: |
| `xor_const` | `0x12345678 ^ 0x1669C943` | `3 -> 1` | `0x45d9f3b` (`73244475`) | `valid` |
| `add_xor_const` | `(0x22ECF9D + 0x32ECF9D) - (0x22ECF9D ^ 0x32ECF9D)` | `7 -> 1` | `0x45d9f3a` (`73244474`) | `valid` |
| `rotl_const` | `rotl32(0x45D9F3B0, 4)` | `3 -> 1` | `0x5d9f3b04` (`1570716420`) | `valid` |
| `mixed_const` | `(0xdead0000 \| 0x0000beef) ^ rotl32(0x00001234, 8)` | `7 -> 1` | `0xdebf8aef` (`3737094895`) | `valid` |

---

## 5. CLI-Aufrufe

```bash
# Vollstaendige Benchmark-Suite (10 Klassiker + 3 reale .ll-Dateien + Unfolding + Negativtest)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/magic_div_and_const_pass.py --bench --json

# Einzelne Magic-Konstante invertieren (+ SMT-LIB2)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/magic_div_and_const_pass.py \
  --invert-magic --magic 0x800000028000000d --shift 31 --bits 64 --smt2

# Einzelne IR-Datei scannen
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/magic_div_and_const_pass.py \
  --scan-ir re_lab/out/obf_cff_mix.ll --json

# Konstanten-Ausdruck falten
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/magic_div_and_const_pass.py \
  --unfold "rotl32(0x45D9F3B0, 4)" --smt2

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_magic_div.py -v
```
