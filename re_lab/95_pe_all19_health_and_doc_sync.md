# 95 – 19-DLL Gesundheits-, Imphash- & COFF-Paritäts-Check (`pe_all19_health_check.py`)

Dieses Dokument beschreibt **RE-Lab Welle 32 (`re-pe-export-ordinal-and-rich-sync`)**: [`pe_all19_health_check.py`](pe_all19_health_check.py) prüft rein lesend die **feste Liste aller 19 W31-DLLs** (`16` W27-DLLs aus [83_pe_all16_dll_master_matrix_and_sync.md](83_pe_all16_dll_master_matrix_and_sync.md) + `3` neue DLLs aus W28–W30, **kein** `glob()`/`rglob()`) auf Integrität, `CheckSum`, `pefile`-`Imphash`-Parität und **COFF-vs-`nm`-Parität** ([`pe_coff_symtab_analyzer.py`](pe_coff_symtab_analyzer.py)).

## 1. CLI-Verwendung

```bash
# Gesamt-Check (delegiert optional an .venv/bin/python -B für pefile-Imphash)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all19_health_check.py --summary

# Markdown-Tabelle, JSON & reiner Stdlib-Fallback
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all19_health_check.py --markdown
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all19_health_check.py --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_all19_health_check.py --no-venv --summary

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_all19_health.py -v
```

## 2. Gesamtergebnis & Delta gegenüber `83_` (`3` neue DLLs)

- **Integrität:** **`19/19 clean=True`**, **`19/19 CheckSum OK`**, **`err_warn=0`**, **`info=2`** (`EXPORT_FORWARDER` auf [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll)).
- **COFF-vs-`nm`-Parität:** **`19/19` (`100 %`)**.
- **`pefile`-`Imphash`-Parität:** **`19/19` (`6` Cluster)**.

| Neue DLL (seit `83_`) | Größe (B) | `CheckSum` | `Exp/Fwd` | `.pdata` | `DIR64` | COFF/`nm` | Peak-H | Cave (B) | Feature-Tags |
|---|---:|---|---:|---:|---:|---|---:|---:|---|
| [`toy_str_enc_demo.dll`](toy_str_enc_demo.dll) *(W28)* | `106637` | `0x22495` | `4/0` | `40` | `26` | `53/53` | `.text:5.88` | `320` | `CODE_CAVE`, `STRING_ENC` |
| [`toy_vtable_demo.dll`](toy_vtable_demo.dll) *(W29)* | `106798` | `0x28ba5` | `3/0` | `46` | `35` | `59/59` | `.text:5.98` | `160` | `CODE_CAVE`, `VTABLE_DEMO` |
| [`toy_enc_vm_demo.dll`](toy_enc_vm_demo.dll) *(W30)* | `106440` | `0x21bb6` | `2/0` | `38` | `24` | `51/51` | `.text:5.85` | `384` | `CODE_CAVE`, `ENC_VM_WIPE` |

## 3. Vollständige 19-DLL-Matrix

| DLL | Größe (B) | SHA-256 | `CheckSum` | Clean | Exp/Fwd | Dly | TLS | `.pdata`/EH | `.rsrc` | `DIR64` | COFF/`nm` | Peak-H | Cave | Tags |
|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---|
| `vmp_c_demo.dll` | `135741` | `74ea51bdc719` | `0x23306` | `OK` | `10/0` | `0` | `2` | `49/0` | `0` | `24` | `64/64` | `.text:6.02` | `448` | `CODE_CAVE` |
| `vmp_c_demo_sdk.dll` | `137291` | `bbada22fa25e` | `0x23d9f` | `OK` | `10/0` | `0` | `2` | `49/0` | `0` | `24` | `64/64` | `.text:6.05` | `352` | `SDK_MARKERS`, `CODE_CAVE` |
| [`toy_stack_vm.dll`](toy_stack_vm.dll) | `118502` | `64967c1c2a20` | `0x2a8de` | `OK` | `8/0` | `0` | `2` | `45/0` | `0` | `24` | `58/58` | `.text:6.02` | `368` | `CODE_CAVE` |
| [`toy_reg_vm.dll`](toy_reg_vm.dll) | `105705` | `2d30f8962862` | `0x1dba1` | `OK` | `6/0` | `0` | `2` | `42/0` | `0` | `24` | `55/55` | `.text:5.89` | `432` | `CODE_CAVE` |
| [`obf_bench.dll`](obf_bench.dll) | `108680` | `e06ef3b8b4e2` | `0x1c173` | `OK` | `6/0` | `0` | `2` | `43/0` | `0` | `24` | `56/56` | `.text:5.78` | `208` | `CODE_CAVE` |
| [`api_hash_demo.dll`](api_hash_demo.dll) | `103492` | `a21988ae7406` | `0x23e60` | `OK` | `5/0` | `0` | `2` | `41/0` | `0` | `24` | `54/54` | `.text:6.08` | `48` | `CODE_CAVE` |
| [`toy_packed_demo.dll`](toy_packed_demo.dll) | `104016` | `57e320611aba` | `0x28ae3` | `OK` | `4/0` | `0` | `2` | `40/0` | `0` | `24` | `53/53` | `.text:5.91` | `208` | `PACKED_PAYLD`, `CODE_CAVE` |
| [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll) | `105616` | `865434ee0812` | `0x25ab5` | `OK` | `3/0` | `0` | `2` | `39/0` | `0` | `24` | `52/52` | `.text:6.06` | `0` | – |
| [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) | `105242` | `8870caf5b6c5` | `0x22e79` | `OK` | `2/0` | `0` | `2` | `40/0` | `0` | `28` | `53/53` | `.text:6.03` | `208` | `CODE_CAVE` |
| [`toy_dynload_demo.dll`](toy_dynload_demo.dll) | `103883` | `de96dd963df2` | `0x23b7f` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `51/51` | `.text:5.72` | `496` | `CODE_CAVE` |
| [`toy_tls_demo.dll`](toy_tls_demo.dll) | `103791` | `19ccac3ee724` | `0x29499` | `OK` | `2/0` | `0` | `4` | `41/0` | `0` | `26` | `54/54` | `.text:5.95` | `144` | `TLS_CUSTOM`, `CODE_CAVE` |
| [`toy_fwd_provider.dll`](toy_fwd_provider.dll) | `103313` | `f88fc3a4d50b` | `0x24e1f` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `51/51` | `.text:5.83` | `368` | `CODE_CAVE` |
| [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) | `126862` | `d52a5bd1dd03` | `0x284c8` | `OK` | `3/2` | `1` | `2` | `41/0` | `0` | `27` | `54/54` | `.text:5.99` | `128` | `DELAY_IMPORT`, `FORWARDER`, `CODE_CAVE` |
| [`toy_eh_demo.dll`](toy_eh_demo.dll) | `103431` | `2a98bdd74147` | `0x1ae4f` | `OK` | `4/0` | `0` | `2` | `41/1` | `0` | `24` | `54/54` | `.text:5.98` | `176` | `SEH_EHANDLER`, `CODE_CAVE` |
| [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) | `106185` | `b006f484e402` | `0x1c1d0` | `OK` | `2/0` | `0` | `2` | `38/0` | `4` | `24` | `51/51` | `.text:5.90` | `208` | `RSRC`, `CODE_CAVE` |
| [`toy_multistage_demo.dll`](toy_multistage_demo.dll) | `106527` | `eb69e9f78508` | `0x292d9` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `51/51` | `.text:5.77` | `448` | `CODE_CAVE`, `MULTISTAGE_WIPE` |
| [`toy_str_enc_demo.dll`](toy_str_enc_demo.dll) *(neu)* | `106637` | `f1102c000a0b` | `0x22495` | `OK` | `4/0` | `0` | `2` | `40/0` | `0` | `26` | `53/53` | `.text:5.88` | `320` | `CODE_CAVE`, `STRING_ENC` |
| [`toy_vtable_demo.dll`](toy_vtable_demo.dll) *(neu)* | `106798` | `2eb5983e6498` | `0x28ba5` | `OK` | `3/0` | `0` | `2` | `46/0` | `0` | `35` | `59/59` | `.text:5.98` | `160` | `CODE_CAVE`, `VTABLE_DEMO` |
| [`toy_enc_vm_demo.dll`](toy_enc_vm_demo.dll) *(neu)* | `106440` | `4fafd65337dd` | `0x21bb6` | `OK` | `2/0` | `0` | `2` | `38/0` | `0` | `24` | `51/51` | `.text:5.85` | `384` | `CODE_CAVE`, `ENC_VM_WIPE` |

## 4. Welle-31-Querverweise

- Welle-31-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [90_encrypted_vm_to_ir_and_z3.md](90_encrypted_vm_to_ir_and_z3.md) (Encrypted-Bytecode-VM → SSA-IR → C11 + Z3-`unsat`) und [91_pe_coff_symbols_and_dwarf_crosscheck.md](91_pe_coff_symbols_and_dwarf_crosscheck.md) (reiner Stdlib PE/COFF-Symboltabellen-Parser & `strip`-Überlebensanalyse).
