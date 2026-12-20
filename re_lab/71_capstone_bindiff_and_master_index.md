# 71 – `objdump`-freier Weisfeiler-Lehman CFG-BinDiff (`Capstone 5`) & Welle-23/24-Index

Dieses Dokument beschreibt **RE-Lab Welle 24 (`re-pe-cfg-diff-and-docs`)**: [`capstone_wl_cfg_diff.py`](capstone_wl_cfg_diff.py) implementiert einen **`objdump`-freien Weisfeiler-Lehman-(WL-)CFG-BinDiff** über `k = 3` Runden gerichtetes *Color Refinement* (`blake2b`-64-Bit-Farben) auf Basis von [`capstone_cfg_builder.py`](capstone_cfg_builder.py) ([67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md), read-only) und `Capstone 5` (`detail=True`, `.venv/` read-only, **kein** `pip install`).

- **Abstrakte Block-Labels (register- & adressinvariant):** Jede Nicht-NOP-Instruktion wird in eine grobe Semantikklasse abgebildet (`ALU`, `BIT`, `SHIFT`, `MUL`, `MEM`, `MOV`, `CMOV`, `CMP`, `CBR`, `UBR`, `IBR`, `CALL`, `RET`, `STACK`, `OTHER`). Register-Renaming, Adressverschiebungen und Block-Reordering verändern weder die Block-Histogramme noch die WL-Farben.
- **Vergleichsbasis:** Flache Mnemonic-N-Gram-Ähnlichkeit wird read-only über [`pe_patch_and_diff.py`](pe_patch_and_diff.py) ([20_binary_diff_and_similarity.md](20_binary_diff_and_similarity.md)) gegengemessen.

## 1. CLI-Verwendung

Unter System-`python3` delegiert das Skript automatisch an `.venv/bin/python -B` (abschaltbar über `--no-venv`):

```bash
# Vollständiger Benchmark (10 feste Paare + Invarianztests)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_wl_cfg_diff.py --bench

# Einzelpaar & maschinenlesbares JSON
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_wl_cfg_diff.py --pair obf_bench.dll:clean_mix vmp_c_demo_sdk.dll:fn04_mix_disk_params
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_wl_cfg_diff.py --bench --json

# Fallback ohne .venv & Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_wl_cfg_diff.py --no-venv --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_capstone_wl_diff.py -v
```

## 2. WL-CFG vs. N-Gram (`10` feste Paare, `k = 3`, `Capstone 5.0.7`)

| Vergleichspaar | `WL-Cos` | `WL-Jac` | Runden `r0..r3` (`Cos`) | `Struct` | `N-Gram` | `NG-Cls` |
|---|---:|---:|---|---:|---:|---|
| `obf_bench.dll:clean_mix` vs. `vmp_c_demo_sdk.dll:fn04_mix_disk_params` | **`1.0000`** | **`1.0000`** | `[1.0, 1.0, 1.0, 1.0]` | `1.0000` | `1.0000` | `identical` |
| `vmp_c_demo.dll:fn07` vs. `vmp_c_demo_sdk.dll:fn07` | `0.4194` | `0.2857` | `[0.801, 0.501, 0.2505, 0.1252]` | `0.9708` | `0.8462` | `patched_marker` |
| `obf_bench.dll:clean_bitwise` vs. `mba_bitwise` | `0.0000` | `0.0000` | `[0.0, 0.0, 0.0, 0.0]` | `0.6565` | `0.2772` | `mba_rewritten` |
| `obf_bench.dll:clean_bitwise` vs. `cff_bitwise` | `0.0000` | `0.0000` | `[0.0, 0.0, 0.0, 0.0]` | `0.0481` | `0.2665` | `cff_flattened` |
| `obf_bench.dll:mba_bitwise` vs. `cff_bitwise` | `0.0377` | `0.0069` | `[0.151, 0.0, 0.0, 0.0]` | `0.0987` | **`0.5565`** | `cff_flattened` |
| `obf_bench.dll:clean_mix` vs. `cff_mix` | `0.0000` | `0.0000` | `[0.0, 0.0, 0.0, 0.0]` | `0.0151` | **`0.4015`** | `cff_flattened` |
| `toy_stack_vm.dll:vm_exec` vs. `toy_reg_vm.dll:reg_vm_exec` | `0.1442` | `0.0261` | `[0.5768, 0.0, 0.0, 0.0]` | `0.4521` | `0.5051` | `unrelated` |
| `toy_stack_vm.dll:vm_exec` vs. `toy_nested_vm_demo.dll:inner_stack_vm_exec` | **`0.2024`** | `0.0383` | `[0.8097, 0.0, 0.0, 0.0]` | `0.3228` | `0.4722` | `cff_flattened` |
| `toy_reg_vm.dll:reg_vm_exec` vs. `toy_nested_vm_demo.dll:outer_reg_vm_exec` | `0.1865` | `0.0740` | `[0.7461, 0.0, 0.0, 0.0]` | `0.6077` | `0.5769` | `unrelated` |
| `toy_fwd_provider.dll:prov_hash_u32` vs. `api_hash_demo.dll:demo_hash_fnv1a` | `0.0000` | `0.0000` | `[0.0, 0.0, 0.0, 0.0]` | `0.4847` | `0.1871` | `unrelated` |

### Zentrale Erkenntnisse

1. **Trennschärfe gegen CFF & N-Gram-Täuschung:** Bei `mba_bitwise` vs. `cff_bitwise` täuscht der gemeinsame MBA-Mnemonic-Vorrat die flache N-Gram-Ähnlichkeit hoch (`0.5565`), während WL-CFG das Flattening sofort auf **`0.0377`** (`r1..r3 = 0.0`) trennt — ebenso `clean_mix` vs. `cff_mix` (`0.0000` vs. `0.4015`).
2. **Wachsendes WL-Rezeptivfeld:** Bei `fn07` (2 injizierte VMP-Marker) fällt `r0 → r3` sauber (`0.801 → 0.501 → 0.2505 → 0.1252`), während `Struct = 0.9708` die praktisch unveränderte Größe spiegelt.
3. **VM-Architekturfamilien in Runde 0:** Die artverwandten Interpreter teilen deutlich höhere `r0`-Block-Verteilungen (`stack vs. nested_inner = 0.8097`, `reg vs. nested_outer = 0.7461`) als der Kreuzvergleich `stack vs. reg` (`0.5768`).
4. **Ehrliche Grenze (exakte Block-Histogramme):** Bei `clean_bitwise` vs. `mba_bitwise` führt der exakte Instruktionsklassen-Count zu `WL-Cos = 0.0000`, obwohl die 3-Block-Topologie identisch bleibt (`Struct = 0.6565`) — WL-CFG misst hier bewusst *Struktur + Block-Semantik* gemeinsam.

## 3. Invarianz- & Mutationstests (`all_invariance_ok = True`)

| Testfall | `WL-Cos` | `WL-Jac` | Erwartung |
|---|---:|---:|---|
| Synthetischer CFG + zufällige Block-Permutation / Renaming | **`1.0000`** | **`1.0000`** | `== 1.0000` (OK) |
| Reales `vmp_c_demo_sdk.dll:fn07` + gemischte Block-IDs | **`1.0000`** | **`1.0000`** | `== 1.0000` (OK) |
| Synthetischer CFG + 1 eingefügter Branch-Block | `0.4108` | `0.3271` | `< 1.0000` (OK) |

## 4. Welle-23-Querverweise

- Welle-23-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [66_unicorn_taint_and_mem_rw_trace.md](66_unicorn_taint_and_mem_rw_trace.md) (Unicorn-2 `UC_HOOK_MEM_READ`/`WRITE` & Taint-Tracker), [67_capstone_cfg_and_xref_crosscheck.md](67_capstone_cfg_and_xref_crosscheck.md) (`objdump`-freier Capstone-5-CFG-Builder) und [68_z3_affine_and_modular_inv_proofs.md](68_z3_affine_and_modular_inv_proofs.md) (Z3-Affine/PermPoly/Hash-Finalizer).
