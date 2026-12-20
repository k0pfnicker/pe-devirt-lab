# 86 – Ein-Befehl-Analysten-Triage-CLI (`pe_one_shot_triage.py`) & Welle-28-Sync

Dieses Dokument beschreibt **RE-Lab Welle 29 (`re-pe-full-auto-triage-cli-and-sync`)**: [`pe_one_shot_triage.py`](pe_one_shot_triage.py) bündelt unsere zentralen statischen und optional dynamischen Analyzer (`0 glob/rglob`, alle DLLs & Altmodule read-only) in **einem Kommando** und erzeugt für jede übergebene PE64-DLL ein kompaktes **Analysten-Dossier** (Identität, Struktur-Audit, DataDirectories, Entropie/Code-Caves, YARA-Hits, Obfuskations-/VM-Scoring, optional Unicorn-2-VM-Probe).

- **Statisch ohne Abhängigkeiten:** Mit `--no-venv` läuft die komplette Triage rein auf Python-3-Stdlib.
- **Mit `.venv/` (automatische Delegation):** Ergänzt `pefile`-`Imphash`-Kreuzprüfung und unter `--dynamic` eine fehlertolerante Black-Box-VM-Klassifikation via [`auto_vm_dumper_and_disasm.py`](auto_vm_dumper_and_disasm.py).

## 1. CLI-Verwendung

```bash
# Default-4-DLL-Benchmark inkl. Markdown-Dossiers und Unicorn-2-VM-Probe
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_one_shot_triage.py --dynamic --markdown

# Einzelne DLL (rein statisch / JSON)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_one_shot_triage.py --no-venv --dll re_lab/obf_bench.dll
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_one_shot_triage.py --dynamic --json

# Unit-Tests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_one_shot_triage.py -v
```

## 2. Beispiel-Dossiers (4 repräsentative Archetypen, `--dynamic --markdown`)

### Dossier: `toy_fwd_proxy.dll`

| Sektion | Befund |
|---|---|
| **Identität** | `126862 B`, `SHA-256=d52a5bd1dd03bdb1…`, `CheckSum=0x284c8` (`ok=True`), `Imphash`=`6e6b41a254a7759a57e38e6ebea521cc` (`pefile` OK) |
| **Struktur-Audit** | `clean=True`, `err_warn=0`, `info=2` |
| **DataDirectories** | `Exp/Fwd=3/2`, `Delay=1`, `TLS=2`, `.pdata/EH=41/0`, `.rsrc=0`, `DIR64=27` |
| **Entropie / Caves** | Peak `.text`: `H=5.9941` (`win_max=5.8779`), Caves=`1` (`128 B`, max `128 B`) |
| **YARA-Signaturen** | *(keine)* |
| **Obf-/VM-Scorer** | `dll_score=9.0` (`CLEAN`): `prov_hash_u32`=9.0 (`CLEAN`); `proxy_lazy_hash_u32`=0.0 (`CLEAN`) |
| **Dynamic VM (`--dynamic`)** | `error_or_api_dependent` (`proxy_lazy_hash_u32`): `UcError: Unhandled CPU exception (UC_ERR_EXCEPTION)` |

### Dossier: `obf_bench.dll`

| Sektion | Befund |
|---|---|
| **Identität** | `108680 B`, `SHA-256=e06ef3b8b4e2cc37…`, `CheckSum=0x1c173` (`ok=True`), `Imphash`=`50978d96003b39f1fc0cbea5dacee1f1` (`pefile` OK) |
| **Struktur-Audit** | `clean=True`, `err_warn=0`, `info=0` |
| **DataDirectories** | `Exp/Fwd=6/0`, `Delay=0`, `TLS=2`, `.pdata/EH=43/0`, `.rsrc=0`, `DIR64=24` |
| **Entropie / Caves** | Peak `.text`: `H=5.7767` (`win_max=5.8933`), Caves=`1` (`208 B`, max `208 B`) |
| **YARA-Signaturen** | `Own_ObfBench_CFF_DLL` |
| **Obf-/VM-Scorer** | `dll_score=96.5` (`CFF_OBFUSCATED`): `cff_mix`=91.5 (`CFF_OBFUSCATED`); `cff_bitwise`=88.6 (`CFF_OBFUSCATED`); `clean_mix`=10.9 (`LIGHT_MATH`) |
| **Dynamic VM (`--dynamic`)** | `clean_mix` → **`NOT_A_VM`** (`is_vm=False`, `steps=42`, `dispatches=0`, `bc_spans=0`) |

### Dossier: `toy_stack_vm.dll`

| Sektion | Befund |
|---|---|
| **Identität** | `118502 B`, `SHA-256=64967c1c2a206905…`, `CheckSum=0x2a8de` (`ok=True`), `Imphash`=`50978d96003b39f1fc0cbea5dacee1f1` (`pefile` OK) |
| **Struktur-Audit** | `clean=True`, `err_warn=0`, `info=0` |
| **DataDirectories** | `Exp/Fwd=8/0`, `Delay=0`, `TLS=2`, `.pdata/EH=45/0`, `.rsrc=0`, `DIR64=24` |
| **Entropie / Caves** | Peak `.text`: `H=6.0194` (`win_max=5.8780`), Caves=`1` (`368 B`, max `368 B`) |
| **YARA-Signaturen** | `Own_ToyStackVM_DLL` |
| **Obf-/VM-Scorer** | `dll_score=82.3` (`VM_DISPATCHER`): `vm_exec`=77.3 (`VM_DISPATCHER`); `vm_opcode_name`=52.8 (`LIGHT_MATH`); `vm_opcode_len`=0.9 (`CLEAN`) |
| **Dynamic VM (`--dynamic`)** | `vm_pure_mix` → **`STACK_VM_1B`** (`is_vm=True`, `steps=3436`, `dispatches=69`, `bc_spans=1`) |

### Dossier: `toy_tls_demo.dll`

| Sektion | Befund |
|---|---|
| **Identität** | `103791 B`, `SHA-256=19ccac3ee724a7ef…`, `CheckSum=0x29499` (`ok=True`), `Imphash`=`50978d96003b39f1fc0cbea5dacee1f1` (`pefile` OK) |
| **Struktur-Audit** | `clean=True`, `err_warn=0`, `info=0` |
| **DataDirectories** | `Exp/Fwd=2/0`, `Delay=0`, `TLS=4`, `.pdata/EH=41/0`, `.rsrc=0`, `DIR64=26` |
| **Entropie / Caves** | Peak `.text`: `H=5.9481` (`win_max=5.8769`), Caves=`1` (`144 B`, max `144 B`) |
| **YARA-Signaturen** | *(keine)* |
| **Obf-/VM-Scorer** | `dll_score=4.8` (`CLEAN`): `tls_get_log`=4.8 (`CLEAN`); `append_log`=0.0 (`CLEAN`); `tls_cb_stage1`=0.0 (`CLEAN`) |
| **Dynamic VM (`--dynamic`)** | `tls_get_count` → **`NOT_A_VM`** (`is_vm=False`, `steps=2`, `dispatches=0`, `bc_spans=0`) |

## 3. Verknüpfte Module & Welle-28-Querverweise

- Statische Quellen (read-only): [`pe_metadata_triage.py`](pe_metadata_triage.py), [`pe_integrity_and_clone_cluster.py`](pe_integrity_and_clone_cluster.py), [`pe_exception_pdata_analyzer.py`](pe_exception_pdata_analyzer.py), [`pe_section_entropy_atlas.py`](pe_section_entropy_atlas.py), [`pe_yara_style_rules.py`](pe_yara_style_rules.py), [`pe_obf_heuristic_scorer.py`](pe_obf_heuristic_scorer.py), [`pe_rsrc_parser_and_emu.py`](pe_rsrc_parser_and_emu.py).
- Welle-28-Berichte jetzt im Index ([`re_lab/README.md`](README.md)): [81_learned_vm_disasm_to_llvm_ir.md](81_learned_vm_disasm_to_llvm_ir.md) (Black-Box Semantics-Lifting → SSA-IR → C11 + Z3 `unsat`) und [82_pe_rolling_string_decrypt_auto_recovery.md](82_pe_rolling_string_decrypt_auto_recovery.md) (4-Idiom String-Obfuskation & blindes Unicorn-2-Harvesting).
- Vorgänger-Matrix: [83_pe_all16_dll_master_matrix_and_sync.md](83_pe_all16_dll_master_matrix_and_sync.md).
