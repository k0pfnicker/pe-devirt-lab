# 68 – Z3-Bijektivitätsbeweise für affine Abbildungen, Permutationspolynome & Hash-Finalizer

Dieses Dokument beschreibt **RE-Lab Welle 23 (`re-z3-bitblast-synth-and-docs`)**: [`z3_perm_poly_and_affine_prover.py`](z3_perm_poly_and_affine_prover.py) nutzt `z3-solver==5.5.0.0` (`.venv/`, **read-only**, kein `pip install`) zusammen mit [`poly_mba_and_affine_solver.py`](poly_mba_and_affine_solver.py) (read-only), um:

1. **affine `mod 2^w`-Abbildungen** (`BV32`/`BV64`) auf Bijektivität, Roundtrip-Inversen (`unsat`) und Kollisionspaare (`sat`) zu beweisen,
2. **Rivest/Klimov–Shamir-Permutationspolynome** (`BV8`, `BV16`, `BV32`, `BV64`) direkt und per **Hensel-Induktion** zu prüfen sowie bei verletztem Kriterium echte `BV32`-Kollisionen zu erzeugen,
3. **reale reversible Hash-Finalizer** (Murmur3 `fmix32`, [`toy_fwd_provider.c`](toy_fwd_provider.c):`prov_hash_u32`, SplitMix64 / `prov_mix_u64`) **End-to-End** in Z3 zurückzuinvertieren, Eindeutigkeit (`unsat`) zu beweisen und gegen die geschlossene algebraische Inverse (`modinv_pow2` + Xorshift-Unwind) abzugleichen.

## 1. CLI-Verwendung

Unter System-`python3` delegiert das Skript automatisch an `.venv/bin/python -B` (abschaltbar über `--no-venv`):

```bash
# Vollständiger Lauf (affine Abbildungen + Permutationspolynome + Hash-Finalizer)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_perm_poly_and_affine_prover.py --bench --invert-hash

# Maschinenlesbares JSON & Nur-Hash-Textmodus
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_perm_poly_and_affine_prover.py --bench --invert-hash --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_perm_poly_and_affine_prover.py --invert-hash

# Fallback ohne .venv & Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/z3_perm_poly_and_affine_prover.py --no-venv --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_z3_perm_poly.py -v
```

## 2. Affine Abbildungen (`a * x + b mod 2^w`, `5/5 OK`)

Für ungerades `a` beweist Z3 `∃x≠y: P(x)==P(y)` als **`unsat`** sowie beide Roundtrips `P_inv(P(x)) == x` und `P(P_inv(x)) == x` als **`unsat`**. Für gerades `a` liefert Z3 ein konkretes, in Python nachgerechnetes Kollisionspaar (`sat`):

| Name | Breite | `a` / `b` | `a⁻¹` / `b⁻¹` | Bijektiv (`∃x≠y`) | Roundtrip | Zeit (ms) | Kollision `(x, y) → P` |
|---|---|---|---|---|---|---:|---|
| `aff32_obf_mix_odd` | `BV32` | `0x45d9f3b` / `0x12345678` | `0x119de1f3` / `0xb8ba7418` | `unsat` | `unsat / unsat` | `0.51` | – |
| `aff64_golden_odd` | `BV64` | `0x9e3779b97f4a7c15` / `0xbf58476d1ce4e5b9` | `0xf1de83e19937733d` / `0x4b0161f35e8427eb` | `unsat` | `unsat / unsat` | `0.29` | – |
| `aff32_even_a` | `BV32` | `0x45d9f3a` / `0x12345678` | – | **`sat`** | – | `41.14` | `(0x8004006f, 0x4006f) → 0x73b4609e` |
| `aff32_even_10002` | `BV32` | `0x10002` / `0x33` | – | **`sat`** | – | `4.40` | `(0x23c2d673, 0xa3c2d673) → 0x1df8ad19` |
| `aff32_chain_2stage` | `BV32` | `0x14d6a5e1` / `0x69ea3dd7` | `0x14ec5e21` / `0x87e51549` | `unsat` | `unsat / unsat` | `0.23` | – |

## 3. Permutationspolynome (Rivest / Klimov–Shamir, `10/10 OK`)

> [!NOTE]
> **Ehrliche Bit-Blast-Grenze:** Naives `QF_BV`-Bit-Blasting von `∃x≠y: P(x)==P(y)` auf `BV32` läuft bei kubischen/quadratischen Polynomen über das 8-s-Timeout (`unknown`). Mit **Hensel-Induktion** — `(1)` bijektiv mod `4` (`BV2` = `unsat`) **und** `(2)` `∀x ∈ BV{w}: P'(x)` ungerade (`(P'(x) & 1) == 0` = `unsat`) — beweist Z3 exakt die Bijektivität über alle $2^{32}$ bzw. $2^{64}$ Werte in **`5–7 ms`** (da für jedes kleinste Differenzbit `k ≥ 2` gilt `P(x + t·2^k) - P(x) ≡ t·2^k·P'(x) (mod 2^{k+1})`). Bei `poly32_bad_a2_plus_a3_odd` liefert `P'(x0)` gerade zuerst den Seed `x0 = 0x1`, mit dem Z3 sofort eine echte `BV32`-Kollision findet.

| Name | Breite | Koeff. `[a0,a1,…]` | Methode | Bijektiv | Hensel-Preimage (`uniq`) | Zeit (ms) | Kollision `(x, y) → P` |
|---|---|---|---|---|---|---:|---|
| `poly8_ks_quad` | `BV8` | `[0, 1, 2]` | `direct_qfbv` | `unsat` | `0x5d` (`unsat`) | `9.14` | – |
| `poly16_ks_quad` | `BV16` | `[0, 1, 2]` | `direct_qfbv` | `unsat` | `0x2f5d` (`unsat`) | `1902.18` | – |
| `poly32_ks_quad` | `BV32` | `[0, 1, 2]` | `hensel_induction_qfbv` | `unsat` | `0x8b1249f6` (`unsat`) | `5.07` | – |
| `poly8_rivest_cubic` | `BV8` | `[5, 3, 2, 4]` | `direct_qfbv` | `unsat` | `0x96` (`unsat`) | `13.30` | – |
| `poly16_rivest_cubic` | `BV16` | `[5, 3, 2, 4]` | `direct_qfbv` | `unsat` | `0x8d96` (`unsat`) | `2504.52` | – |
| `poly32_rivest_cubic` | `BV32` | `[5, 3, 2, 4]` | `hensel_induction_qfbv` | `unsat` | `0x35ecb691` (`unsat`) | `5.49` | – |
| `poly64_rivest_cubic` | `BV64` | `[5, 3, 2, 4]` | `hensel_induction_qfbv` | `unsat` | `0xe73f56db3b768d96` (`unsat`) | `7.04` | – |
| `poly32_bad_a1_even` | `BV32` | `[1, 2, 2, 4]` | `direct_qfbv` | **`sat`** | – | `46.49` | `(0x4431fd39, 0x580003ac) → 0xf621d179` |
| `poly32_bad_a2_odd` | `BV32` | `[1, 3, 3, 4]` | `direct_qfbv` | **`sat`** | – | `45.91` | `(0x100000ee, 0xe3fd270d) → 0x73396f77` |
| `poly32_bad_a2_plus_a3_odd` | `BV32` | `[1, 3, 2, 3]` | `deriv_guided_qfbv` | **`sat`** | – | `69.15` | `(0x1, 0x455af4d1) → 0x9` |

## 4. End-to-End-Inversion reversibler Hash-Finalizer (`3/3 OK`)

Alle drei realen Avalanche-Finalizer werden **ohne Stufen-Fallback** direkt End-to-End in Z3 invertiert, ihre **Eindeutigkeit** (`f(x') == y_target ∧ x' != x_true → unsat`) formal bewiesen und exakt gegen die geschlossene algebraische Inverse (`modinv_pow2` + iteriertes Xorshift-Unwind) verifiziert:

| Finalizer (Quelle) | Breite | `x_true` | `y_target` | Z3-Preimage (`ms`) | Eindeutigkeit (`ms`) | Algebra-Inverse |
|---|---|---|---|---|---|---|
| `murmur3_fmix32` | `BV32` | `0x13579bdf` | `0xd71daa72` | `0x13579bdf` (`10.60 ms`) | **`unsat`** (`9.88 ms`) | identisch (`True`) |
| `prov_hash_u32` ([`toy_fwd_provider.c`](toy_fwd_provider.c)) | `BV32` | `0xdeadbeef` | `0xe628c683` | `0xdeadbeef` (`10.50 ms`) | **`unsat`** (`9.47 ms`) | identisch (`True`) |
| `splitmix64_prov_mix` ([`toy_fwd_provider.c`](toy_fwd_provider.c)) | `BV64` | `0x123456789abcdef` | `0xb2c058e4ebb5112c` | `0x123456789abcdef` (`74.49 ms`) | **`unsat`** (`149.20 ms`) | identisch (`True`) |

## 5. Querverweise (Welle 22 / 23)

- Vorläufer: [42_nested_and_affine_mba_deobf.md](42_nested_and_affine_mba_deobf.md) (`poly_mba_and_affine_solver.py`), [57_z3_formal_equivalence_and_mba_synth.md](57_z3_formal_equivalence_and_mba_synth.md) (`z3_formal_verifier.py`), [65_z3_cegis_mba_synthesis_and_index.md](65_z3_cegis_mba_synthesis_and_index.md) (`z3_cegis_deobf.py`).
- Welle-22-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [63_unicorn_coverage_diff_and_oracle.md](63_unicorn_coverage_diff_and_oracle.md) (Unicorn-2 Diff-Fuzzer & `UC_HOOK_BLOCK`-Coverage) und [64_lief_vs_stdlib_pe_rebuild_and_diff.md](64_lief_vs_stdlib_pe_rebuild_and_diff.md) (`LIEF` `PE.Builder` vs. Stdlib-PE64-Rebuild).
