# 56 — Erklärbarer Multi-Feature Obfuskations- & VM-Triage-Scorer

Dieses Dokument beschreibt [pe_obf_heuristic_scorer.py](pe_obf_heuristic_scorer.py) und die zugehörige Testsuite [test_obf_scorer.py](test_obf_scorer.py). Der Scorer bewertet eine **explizite feste Liste der 14 Welle-18-DLLs** (kein `glob`, somit race-frei) ausschließlich mittels Python-3-Stdlib und *read-only*-Imports von [pe_disasm_cfg.py](pe_disasm_cfg.py), [deobf_cfg_analyzer.py](deobf_cfg_analyzer.py), [pe_control_dep_and_slice.py](pe_control_dep_and_slice.py), [pe_metadata_triage.py](pe_metadata_triage.py) und [pe_yara_style_rules.py](pe_yara_style_rules.py).

## 1. Offengelegte Gewichte (`WEIGHTS`, Endscore `0..100`)

| Komponente | Formel / Cap | Gewicht / Max |
|---|---|---:|
| `size_cc` | `max(0, (insns - 30) * 0.05) + max(0, (cc - 2) * 0.45)` | `15.0` |
| `loops_indirect` | `loops * 3.0 + indirect_jmps * 9.0 + jump_tables * 4.0` | `20.0` |
| `cdg_hub` | `max(0, (cdg_max_fanout - 3) * 1.1)` | `15.0` |
| `dispatcher` | `28.0 * cff_dispatcher_score` (`1.0` bei `deobf_cfg_analyzer`, `0.90` strukturell) | `28.0` |
| `opaque` | `opaque_predicates * 2.5` | `18.0` |
| `mba` | `max(0, (mba_ratio - 0.30) * 35.0)` (nur `insns >= 40` und `loops == 0`) | `16.0` |
| `api_hash` | FNV-1a-Basis+Prime oder `ror $0xd` (`insns <= 80`) | `12.0` |
| `packed` | `6.0` pro Funktion bei `packed_flag + loops + api_hash`; DLL-Bonus `15.0` | `6.0` / DLL `15.0` |
| `yara_dll_bonus` | `len(yara_hits) * 5.0` *(nur auf DLL-Score, nicht auf saubere Utility-Exporte!)* | DLL `10.0` |

## 2. DLL-Triage-Übersicht (14 feste Welle-18-DLLs)

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_obf_heuristic_scorer.py --summary
```

| DLL | `DLL_S` | `MaxF` | Top-Funktion | Top-Klasse | `MaxEnt` | Custom Sections / YARA |
|---|---:|---:|---|---|---:|---|
| `re_lab/obf_bench.dll` | **`96.5`** | `91.5` | `cff_mix` | **`CFF_OBFUSCATED`** | `5.777` | `Own_ObfBench_CFF_DLL` |
| `re_lab/toy_stack_vm.dll` | **`82.3`** | `77.3` | `vm_exec` | **`VM_DISPATCHER`** | `6.019` | `Own_ToyStackVM_DLL` |
| `re_lab/toy_vm_with_api_demo.dll` | **`75.6`** | `75.6` | `vm_hybrid_exec` | **`VM_DISPATCHER`** | `6.060` | `—` |
| `re_lab/toy_reg_vm.dll` | **`74.4`** | `69.4` | `reg_vm_exec` | **`VM_DISPATCHER`** | `5.892` | `Own_ToyRegVM_DLL` |
| `re_lab/toy_nested_vm_demo.dll` | **`62.8`** | `62.8` | `inner_stack_vm_exec` | **`VM_DISPATCHER`** | `6.028` | `—` |
| `re_lab/toy_packed_demo.dll` | **`41.9`** | `21.9` | `toy_verify_checksum` | **`PACKED_STUB`** | `5.905` | `.payld: 1.7931`, `Own_PackedDemo_Payld` |
| `vmp_c_demo_sdk.dll` | `33.4` | `28.4` | `read_sys_resources_internal` | `LIGHT_MATH` | `6.055` | `Own_VmpDemo_SDK_Ref` |
| `vmp_c_demo.dll` | `28.4` | `28.4` | `read_sys_resources_internal` | `LIGHT_MATH` | `6.018` | `—` |
| `re_lab/toy_dynload_demo.dll` | `23.9` | `23.9` | `dyn_collect_host_digest` | `LIGHT_MATH` | `5.716` | `—` |
| `re_lab/api_hash_demo.dll` | `20.9` | `15.9` | `demo_hash_fnv1a` | **`API_HASH_UTIL`** | `6.076` | `Own_ApiHash_Demo_DLL` |
| `re_lab/toy_fwd_proxy.dll` | `9.0` | `9.0` | `prov_hash_u32` *(Delay-Stub)* | `CLEAN` | `5.994` | `.didat: 0.0815` |
| `re_lab/toy_tls_demo.dll` | `4.8` | `4.8` | `tls_get_log` | `CLEAN` | `5.948` | `—` |
| `re_lab/toy_eh_demo.dll` | `2.9` | `2.9` | `eh_custom_handler` | `CLEAN` | `5.979` | `—` |
| `re_lab/toy_fwd_provider.dll` | `0.0` | `0.0` | `prov_hash_u32` | `CLEAN` | `5.830` | `—` |

## 3. Qualitäts- & Trennungsmatrix (ausgewählte Funktionen)

| DLL : Funktion | Score | Klasse | Zentrale Begründung (`reasons`) |
|---|---:|---|---|
| `obf_bench.dll:cff_mix*` | **`91.5`** | `CFF_OBFUSCATED` | `cff_dispatcher`, `opq=7`, `fo=25`, `ind=1`, `lp=1` |
| `obf_bench.dll:cff_bitwise*` | **`88.6`** | `CFF_OBFUSCATED` | `cff_dispatcher`, `opq=7`, `fo=14`, `ind=1`, `lp=1` |
| `toy_stack_vm.dll:vm_exec*` | **`77.3`** | `VM_DISPATCHER` | `vm_interpreter_dispatcher`, `cc=79`, `lp=3`, `ind=2`, `fo=16` |
| `toy_vm_with_api_demo.dll:vm_hybrid_exec*` | **`75.6`** | `VM_DISPATCHER` | Struktureller Dispatcher (`cc=26`, `lp=2`, `ind=1`, `fo=7`, +FNV-1a `api_hash`) |
| `toy_reg_vm.dll:reg_vm_exec*` | **`69.4`** | `VM_DISPATCHER` | Struktureller Dispatcher (`hoisted_jt_edges=15`, `cc=28`, `lp=1`, `ind=1`, `fo=15`) |
| `toy_nested_vm_demo.dll:inner_stack_vm_exec` | **`62.8`** | `VM_DISPATCHER` | Struktureller Dispatcher (`cc=27`, `lp=1`, `ind=1`, `fo=9`) |
| `toy_nested_vm_demo.dll:outer_reg_vm_exec` | **`61.7`** | `VM_DISPATCHER` | Struktureller Dispatcher (`cc=24`, `lp=1`, `ind=1`, `fo=8`) |
| `toy_packed_demo.dll:toy_verify_checksum*` | **`21.9`** | `PACKED_STUB` | `fnv1a_basis/prime`, `lp=1`, `.payld` |
| `api_hash_demo.dll:demo_hash_fnv1a*` / `_ror13*` | **`15.9`** | `API_HASH_UTIL` | `fnv1a_basis/prime` bzw. `ror13_step`, `lp=1` |
| `obf_bench.dll:mba_mix` / `mba_bitwise` | `9.2` / `3.9` | `MBA_HEAVY` | `insns=181/75`, `loops=0`, `mba_ratio=0.35/0.33` |
| `vmp_c_demo_sdk.dll:fn04_mix_disk_params*` | `10.9` | `LIGHT_MATH` | `loops=0`, `ind=0`, `mba_ratio=0.60` *(0 CFF/VM-Fehlalarm)* |
| `obf_bench.dll:clean_mix*` / `clean_bitwise*` | `10.9` / `0.0` | `LIGHT_MATH` / `CLEAN` | `loops=0`, `ind=0` *(0 CFF/VM-Fehlalarm)* |
| `toy_fwd_provider.dll:prov_hash_u32*` | `0.0` | `CLEAN` | reiner Straight-Line-Hash |
| `toy_tls_demo.dll:tls_get_count*` | `0.0` | `CLEAN` | Minimal-Getter |

## 4. Ehrliche Randbefunde (bewusst nicht überfittet!)

- **Opcode-Namen-Tabellen (`vm_opcode_name` `52.8`, `reg_vm_opcode_name` `48.2`, `vm_hybrid_opcode_name` `35.5`):** Hohe Werte durch `switch`-Jump-Table (`ind=1`, `fo=20/15/7`), aber `loops=0` verhindert korrekt eine Fehlklassifikation als `VM_DISPATCHER` (`LIGHT_MATH`).
- **`fn09_fetch_cpu_ram_fingerprint` (`16.8`, `API_HASH_UTIL`):** Die `ror $0xd`-Mischkonstante in der Fingerprint-Schleife löst die einfache `ror13_step`-Heuristik aus (klassischer Trade-off kleiner konstanter Heuristiken).
- **`toy_packed_demo.dll:toy_unpack_stub` (`5.0`, `CLEAN`):** Reiner kurzer XOR-Entpack-Loop ohne FNV-1a-Prime; die Checksum-Funktion `toy_verify_checksum` (`21.9`) hebt stattdessen die `.payld`-Eigenschaft als `PACKED_STUB` hervor.
- **`toy_fwd_proxy.dll:prov_hash_u32` (`9.0`, `CLEAN`):** Das von `dlltool --output-delaylib` erzeugte Delay-Load-Trampolin (`jmp *__imp_prov_hash_u32; lea; jmp __tailMerge_...`) enthält einen indirekten Sprung (`ind=1`), bleibt aber klar unter `10.0`.
- **`.payld`-Entropie (`1.7931`):** Die unverschlüsselte Demo-Sektion wird sauber über den Custom-Section-Check hervorgehoben (`packed_flag=True`), ohne die niedrige Entropie künstlich hochzurechnen.

## 5. Verifikation

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_obf_scorer.py -v
```

Geprüft werden die feste 14-DLL-Liste (kein `glob`/`rglob`), `0` Fehlalarme auf den sauberen Utility-Exporten, exakte Trennung `CFF_OBFUSCATED` / `MBA_HEAVY` / `VM_DISPATCHER` (alle 5 Interpreter) / `API_HASH_UTIL` / `PACKED_STUB` sowie `--dll`/`--min-score`/`--json`/`--summary`.
