# BinDiff-ähnlicher Windows-PE64-Funktionsvergleich (`re_lab`)

Dieses Dokument beschreibt das Vergleichs- und Patch-Diff-Werkzeug [pe_patch_and_diff.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/pe_patch_and_diff.py) sowie die zugehörige Testsuite [test_pe_diff.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_pe_diff.py). Es baut lesend auf [pe_disasm_cfg.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/pe_disasm_cfg.py) auf und vergleicht ausschließlich **eigene ungeschützte Windows-x64-DLLs** (`vmp_c_demo.dll`, `vmp_c_demo_sdk.dll`, `vmp_c_demo_sdk_all.dll`, `re_lab/obf_bench.dll`, `re_lab/toy_stack_vm.dll`).

> **Abgrenzung:** Rein statische Analyse eigener ungeschützter DLLs (Python-3-Stdlib + `x86_64-w64-mingw32-objdump`/`-nm`). Kein VMProtect-Disassembly, keine `pip`-Installationen.

## 1. Scoring-Modell & Klassifikation

```bash
./re_lab/pe_patch_and_diff.py --dll-a vmp_c_demo.dll --func-a fn07_fold_hwid_and_disk \
  --dll-b vmp_c_demo_sdk.dll --func-b fn07_fold_hwid_and_disk [--json]
./re_lab/pe_patch_and_diff.py --matrix [--json]
```

**Komponenten (`0.000 .. 1.000`, Alignment-NOPs werden vorab ausgefiltert):**
- **Mnemonic-N-Gram (`ngram_score`, Gewicht `0,45`):** `0,40 * Unigram-Cosine + 0,35 * Bigram-Jaccard + 0,25 * Trigram-Jaccard`.
- **Konstanten-Overlap (`const_jaccard`, Gewicht `0,25`):** Jaccard-Ähnlichkeit auf nicht-trivialen Immediate-Konstanten (`|imm| >= 0x10`); fehlen solche auf beiden Seiten, gilt `1.0` nur bei identischer Mnemonic-Sequenz (sonst `ngram_score`).
- **CFG-Struktur (`cfg_sim`, Gewicht `0,30`):** Gewichtete normierte L1-Ähnlichkeit `1 - |a - b| / max(a, b, 1)` über `blocks (0,20)`, `edges (0,20)`, `cc (0,25)`, `loops (0,15)`, `indirect_jmps (0,08)`, `calls (0,07)` und `jump_tables (0,05)`.
- **Klassifikation:** `identical` (exakte Übereinstimmung, Score `1.000`), `patched_marker` (`vmp_marker_calls`-Differenz bei hoher CFG-/Gesamtähnlichkeit), `cff_flattened` (`Δindirect_jmps ≥ 1`, `Δloops ≥ 1`, Block-Faktor `≥ 3,0` und Mindestbezug `const_jac ≥ 0,25 ∨ cfg_sim ≥ 0,05`), `mba_rewritten` (`Δindirect_jmps = 0`, `Δloops = 0`, Instruktionsfaktor `≥ 2,0`, `ngram_score < 0,90`), `similar` (`≥ 0,65`) oder `unrelated`.

## 2. Patch-/Marker-Vergleich: `vmp_c_demo*.dll` (`fn01..fn10`)

| Funktion | `Base vs. SDK` (`Score` / Klasse) | `Base vs. SDK_ALL` (`Uni / Bi / Tri / Const / CFG / Score` / Klasse) | `SDK vs. SDK_ALL` (`Score` / Klasse) |
| :--- | :---: | :---: | :---: |
| `fn01_fetch_and_store_hwid` | **`1.000`** (`identical`) | `0.992 / 0.840 / 0.746 / 1.000 / 0.920 /` **`0.921`** (`patched_marker`) | `0.921` (`patched_marker`) |
| `fn02_hash_hwid_param` | **`1.000`** (`identical`) | `0.983 / 0.727 / 0.647 / 1.000 / 0.885 /` **`0.880`** (`patched_marker`) | `0.880` (`patched_marker`) |
| `fn03_fetch_disk_into_struct` | **`1.000`** (`identical`) | `0.995 / 0.909 / 0.853 / 1.000 / 0.889 /` **`0.935`** (`patched_marker`) | `0.935` (`patched_marker`) |
| `fn04_mix_disk_params` | **`1.000`** (`identical`) | `0.939 / 0.674 / 0.597 / 0.917 / 0.597 /` **`0.750`** (`patched_marker`) | `0.750` (`patched_marker`) |
| `fn05_derive_hwid_key_inplace` | **`1.000`** (`identical`) | `0.990 / 0.761 / 0.696 / 0.667 / 0.795 /` **`0.782`** (`patched_marker`) | `0.782` (`patched_marker`) |
| `fn06_fetch_system_score` | **`1.000`** (`identical`) | `0.995 / 0.912 / 0.857 / 1.000 / 0.916 /` **`0.944`** (`patched_marker`) | `0.944` (`patched_marker`) |
| `fn07_fold_hwid_and_disk` | **`0.856`** (`patched_marker`)* | `0.979 / 0.800 / 0.699 / 0.833 / 0.889 /` **`0.856`** (`patched_marker`) | **`1.000`** (`identical`) |
| `fn08_fetch_and_scramble_hostinfo` | **`1.000`** (`identical`) | `0.998 / 0.952 / 0.907 / 1.000 / 0.945 /` **`0.965`** (`patched_marker`) | `0.965` (`patched_marker`) |
| `fn09_fetch_cpu_ram_fingerprint` | **`1.000`** (`identical`) | `0.980 / 0.891 / 0.682 / 0.714 / 0.859 /` **`0.830`** (`patched_marker`) | `0.830` (`patched_marker`) |
| `fn10_update_session_state` | **`1.000`** (`identical`) | `0.997 / 0.859 / 0.814 / 0.947 / 0.887 /` **`0.909`** (`patched_marker`) | `0.909` (`patched_marker`) |

*\*`fn07` in `Base vs. SDK`: `Uni = 0.979`, `Bi = 0.800`, `Tri = 0.699`, `Const = 0.833`, `CFG = 0.889`, `Score = 0.856`.*

- **`Base vs. SDK` (`-DVMP_TARGET_FN=7`):** exakt **9/10 `identical` (`1.000`)**, nur **`fn07`** wird als `patched_marker` (`0.856`) isoliert.
- **`Base vs. SDK_ALL` (`-DVMP_TARGET_FN=0`):** exakt **10/10 `patched_marker`** (`0.750..0.965`). Die kleinste Funktion (`fn04`, vorher 1-Block-Leaf) fällt durch den neu benötigten Prolog/Epilog + Block-Splits am stärksten ab (`CFG = 0.597`, `Score = 0.750`).
- **`SDK vs. SDK_ALL`:** exakt **1/10 `identical` (`fn07`)**, die übrigen `9/10` als `patched_marker`.

## 3. Obfuskations-Matrix & Heatmap (`obf_bench.dll` + Kreuzvergleiche)

Legende: `█` `0.80–1.00` · `▓` `0.50–0.79` · `▒` `0.25–0.49` · `░` `0.00–0.24`

| Vergleichspaar | `Uni` | `Bi` | `Tri` | `Const` | `CFG` | `Score` | Band | Klasse |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `clean_bitwise vs clean_bitwise` | `1.000` | `1.000` | `1.000` | `1.000` | `1.000` | **`1.000`** | `█` | `identical` |
| `clean_bitwise vs mba_bitwise` | `0.643` | `0.057` | `0.000` | `0.000` | **`0.632`** | `0.314` | `▒` | `mba_rewritten` |
| `clean_bitwise vs cff_bitwise` | `0.626` | `0.046` | `0.000` | `0.000` | **`0.187`** | `0.176` | `░` | `cff_flattened` |
| `mba_bitwise vs cff_bitwise` | `0.986` | `0.279` | `0.257` | `0.000` | `0.285` | `0.336` | `▒` | `cff_flattened` |
| `clean_mix vs clean_mix` | `1.000` | `1.000` | `1.000` | `1.000` | `1.000` | **`1.000`** | `█` | `identical` |
| `clean_mix vs mba_mix` | `0.842` | `0.197` | `0.080` | **`0.833`** | **`0.430`** | `0.529` | `▓` | `mba_rewritten` |
| `clean_mix vs cff_mix` | `0.826` | `0.150` | `0.074` | `0.611` | **`0.118`** | `0.369` | `▒` | `cff_flattened` |
| `mba_mix vs cff_mix` | `0.994` | `0.516` | `0.421` | `0.526` | `0.284` | `0.524` | `▓` | `cff_flattened` |
| `obf_bench:clean_mix vs sdk:fn04` | `1.000` | `1.000` | `1.000` | `1.000` | `1.000` | **`1.000`** | `█` | `identical` |
| `obf_bench:clean_mix vs base:fn04` | `1.000` | `1.000` | `1.000` | `1.000` | `1.000` | **`1.000`** | `█` | `identical` |
| `sdk:fn04 vs toy_stack_vm:vm_exec` | `0.712` | `0.030` | `0.007` | `0.120` | `0.005` | `0.165` | `░` | `unrelated` |
| `obf_bench:clean_bitwise vs sdk:fn07` | `0.674` | `0.017` | `0.000` | `0.000` | `0.254` | `0.200` | `░` | `unrelated` |

**Quantitative Einordnung:**
- **MBA allein** zerstört Bigram-/Trigram-Sequenzen (`Tri`: `1.000 → 0.000` bzw. `0.080`), lässt aber **Konstanten (`0.833` bei `mba_mix`)** und die grobe **CFG-Struktur (`0.632` bzw. `0.430`)** weitgehend erkennbar.
- **CFF** zerstört **zusätzlich den CFG** (`0.632 → 0.187` bei `bitwise`, `0.430 → 0.118` bei `mix`); das Unigram-Cosine-Rauschen bleibt hoch (`0.626..0.994`), weil auf x86-64 weiterhin primär `mov`/`add`/`sub`/`xor` dominieren — deshalb sind N-Grams + CFG zwingend nötig.
- **Kreuz-DLL-Match:** `obf_bench.dll:clean_mix` und `vmp_c_demo_sdk.dll:fn04_mix_disk_params` erreichen trotz getrennter Übersetzung exakt **`1.000` (`identical`)**.

## 4. Verifikation & Grenzen

- **Testsuite:** `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_diff.py -v` → **`Ran 4 tests in 4.089s — OK`** (Selbstähnlichkeit `1.0`, `Base vs. SDK`/`SDK_ALL`, `obf_bench` + Kreuz-DLL + Negativtest `fn04 vs. vm_exec`, CLI `--json` & `--matrix`).
- **Grenzen:** Unigram-Cosine allein ist schwach trennend (`fn04 vs. vm_exec` hat trotzdem `Uni = 0.712`). Register-Renaming oder andere Optimierungsstufen (`-O0` vs. `-O3`) verschieben Bigrams/Trigrams; industrielle BinDiff-Tools ergänzen daher **Small-Primes-Product-Hashing**, **Callgraph-Matching** und **Dominator-Isomorphie**.
