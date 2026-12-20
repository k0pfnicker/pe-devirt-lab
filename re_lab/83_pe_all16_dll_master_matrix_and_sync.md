# 83 – 16-DLL Gesundheits-, Feature- & Regressions-Matrix (`pe_all16_regression_matrix.py`)

Dieses Dokument beschreibt **RE-Lab Welle 28 (`re-pe-reloc-and-iat-fixer-audit`)**: [`pe_all16_regression_matrix.py`](pe_all16_regression_matrix.py) aggregiert rein lesend über die **feste Liste aller 16 W27-DLLs** (`15` W19-DLLs + neue [`toy_multistage_demo.dll`](toy_multistage_demo.dll), **kein** `glob()`/`rglob()`) unsere bestehenden Struktur-, Integritäts-, Unwind-, Ressourcen- und Entropie-Analyzer — ergänzt um optionale `pefile`-`get_imphash()`-Kreuzprüfung (`.venv/`, read-only).

## 1. CLI-Verwendung

```bash
# Kompakte Übersicht (delegiert optional an .venv/bin/python -B für pefile-Imphash)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all16_regression_matrix.py --summary

# Markdown-Tabelle, JSON und reiner Stdlib-Fallback
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all16_regression_matrix.py --markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all16_regression_matrix.py --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all16_regression_matrix.py --no-venv --summary

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_all16_matrix.py -v
```

## 2. Gesamtergebnis

- **Integrität:** **`16 / 16 clean=True`**, **`0` Fehler/Warnungen** (`err_warn = 0`), **`2` erwartete `info`-Hinweise** (`EXPORT_FORWARDER` auf [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll): `fwd_hash_u32` & `fwd_mix_u64` → `toy_fwd_provider`).
- **Mandiant-`Imphash` (`pefile` vs. Stdlib):** **`16 / 16` MD5-Match** (`toy_multistage_demo.dll` reiht sich mit `50978d96003b39f1fc0cbea5dacee1f1` als **11.** DLL in den MinGW-Standard-Cluster ein; die übrigen `5` DLLs bleiben Unikate).

## 3. Vollständige 16-DLL-Matrix

| DLL | Größe (B) | SHA-256 | `CheckSum` | Clean | Exp/Fwd | Dly | TLS | `.pdata`/EH | `.rsrc` | `DIR64` | Peak-H | Cave (B) | Feature-Tags |
|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `vmp_c_demo.dll` | `135741` | `74ea51bdc719` | `0x23306` | `OK` | `10/0` | `0` | `2` | `49/0` | `0` | `24` | `.text:6.02` | `448` | `CODE_CAVE` |
| `vmp_c_demo_sdk.dll` | `137291` | `bbada22fa25e` | `0x23d9f` | `OK` | `10/0` | `0` | `2` | `49/0` | `0` | `24` | `.text:6.05` | `352` | `SDK_MARKERS`, `CODE_CAVE` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll) | `118502` | `64967c1c2a20` | `0x2a8de` | `OK` | `8/0` | `0` | `2` | `45/0` | `0` | `24` | `.text:6.02` | `368` | `CODE_CAVE` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll) | `105705` | `2d30f8962862` | `0x1dba1` | `OK` | `6/0` | `0` | `2` | `42/0` | `0` | `24` | `.text:5.89` | `432` | `CODE_CAVE` |
| [`obf_bench.dll`](obf_bench.dll) | `108680` | `e06ef3b8b4e2` | `0x1c173` | `OK` | `6/0` | `0` | `2` | `43/0` | `0` | `24` | `.text:5.78` | `208` | `CODE_CAVE` |
| [`api_hash_demo.dll`](api_hash_demo.dll) | `103492` | `a21988ae7406` | `0x23e60` | `OK` | `5/0` | `0` | `2` | `41/0` | `0` | `24` | `.text:6.08` | `48` | `CODE_CAVE` |
| [`toy_packed_demo.dll`](toy_packed_demo.dll) | `104016` | `57e320611aba` | `0x28ae3` | `OK` | `4/0` | `0` | `2` | `40/0` | `0` | `24` | `.text:5.91` | `208` | `PACKED_PAYLD`, `CODE_CAVE` |
| [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll) | `105616` | `865434ee0812` | `0x25ab5` | `OK` | `3/0` | `0` | `2` | `39/0` | `0` | `24` | `.text:6.06` | `0` | – |
| [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | `105242` | `8870caf5b6c5` | `0x22e79` | `OK` | `2/0` | `0` | `2` | `40/0` | `0` | `28` | `.text:6.03` | `208` | `CODE_CAVE` |
| [`toy_dynload_demo.dll`](toy_dynload_demo.dll) | `103883` | `de96dd963df2` | `0x23b7f` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `.text:5.72` | `496` | `CODE_CAVE` |
| [`toy_tls_demo.dll`](toy_tls_demo.dll) | `103791` | `19ccac3ee724` | `0x29499` | `OK` | `2/0` | `0` | `4` | `41/0` | `0` | `26` | `.text:5.95` | `144` | `TLS_CUSTOM`, `CODE_CAVE` |
| [`toy_fwd_provider.dll`](toy_fwd_provider.dll) | `103313` | `f88fc3a4d50b` | `0x24e1f` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `.text:5.83` | `368` | `CODE_CAVE` |
| [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) | `126862` | `d52a5bd1dd03` | `0x284c8` | `OK` | `3/2` | `1` | `2` | `41/0` | `0` | `27` | `.text:5.99` | `128` | `DELAY_IMPORT`, `FORWARDER`, `CODE_CAVE` |
| [`toy_eh_demo.dll`](toy_eh_demo.dll) | `103431` | `2a98bdd74147` | `0x1ae4f` | `OK` | `4/0` | `0` | `2` | `41/1` | `0` | `24` | `.text:5.98` | `176` | `SEH_EHANDLER`, `CODE_CAVE` |
| [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) | `106185` | `b006f484e402` | `0x1c1d0` | `OK` | `2/0` | `0` | `2` | `38/0` | `4` | `24` | `.text:5.90` | `208` | `RSRC`, `CODE_CAVE` |
| [`toy_multistage_demo.dll`](toy_multistage_demo.dll) | `106527` | `eb69e9f78508` | `0x292d9` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `.text:5.77` | `448` | `CODE_CAVE`, `MULTISTAGE_WIPE` |

## 4. Anomalie- & Hinweis-Status + Welle-27-Querverweise

- `pe_integrity_and_clone_cluster.py` liefert auf `toy_fwd_proxy.dll` zwei `severity="info"`-Meldungen (`EXPORT_FORWARDER` für `fwd_hash_u32` und `fwd_mix_u64`), weshalb `pe_all16_regression_matrix.py` sauber zwischen `error_warn_anomalies=0` und `info_notices=2` trennt — alle `16/16` DLLs sind `clean=True`.
- Welle-27-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [78_z3_auto_vm_handler_semantics.md](78_z3_auto_vm_handler_semantics.md) (Black-Box VM-Handler-Semantik & Z3-`QF_BV`-Disassembler) und [79_unicorn_smc_and_multistage_decrypt.md](79_unicorn_smc_and_multistage_decrypt.md) (2-Stage Rolling-Key & Wipe-Epoch-Dumper auf `toy_multistage_demo.dll`).
- Verwandte Übersichten: [61_pefile_lief_vs_stdlib_crosscheck.md](61_pefile_lief_vs_stdlib_crosscheck.md), [77_pe_import_graph_and_api_surface.md](77_pe_import_graph_and_api_surface.md), [80_pe_cross_dll_entropy_and_sections_atlas.md](80_pe_cross_dll_entropy_and_sections_atlas.md).
