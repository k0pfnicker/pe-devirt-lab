# 50 — PE64-Integritäts-/Anomalie-Audit & Cross-DLL Function-Clone-Clustering

Dieses Dokument beschreibt [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py) und die zugehörige Testsuite [test_pe_integrity.py](test_pe_integrity.py). Die Analyse läuft über eine **explizite feste Liste der 11 Welle-16-DLLs** (kein blindes `glob`, somit race-frei gegenüber parallelen Builds) und nutzt ausschließlich Python-3-Stdlib sowie *read-only*-Imports von [win_pe_emu_harness.py](win_pe_emu_harness.py), [pe_patch_and_diff.py](pe_patch_and_diff.py), [pe_exception_pdata_analyzer.py](pe_exception_pdata_analyzer.py) und [../analyze_artifact.py](../analyze_artifact.py).

> [!NOTE]
> **Dateinamen-Abgleich:** Das in der Welle-17-Aufgabe referenzierte `toy_hybrid_vm_api_demo.dll` liegt im Welle-16-Bestand unter dem realen Namen [toy_vm_with_api_demo.dll](toy_vm_with_api_demo.dll).

## 1. PE64-Strukturaudit (alle 11 festen Welle-16-DLLs)

Geprüft werden pro Datei: `CheckSum`, `.reloc` (`PageRVA`-Alignment, Blockgrößen, erlaubte Typen `ABSOLUTE`/`DIR64`, keine Bounds-Überschreitung/Straddling, keine doppelten RVAs), Export-Directory (Sortierung, keine doppelten Namen/Ordinals, Bounds, Forwarder-Erkennung, ausführbare Section), Import-Directory (NUL-terminierte DLL-Namen, 8-B-Thunk-Alignment, Terminierung), TLS-Directory (Callback-Array gemappt, jeder Slot per `DIR64` reloziert & ausführbar) sowie `.pdata`-Konsistenz.

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_integrity_and_clone_cluster.py --audit --clusters
```

| DLL | Status | `CheckSum` | `DIR64`-Relocs | Exports | Import-DLLs | TLS-Callbacks | `.pdata`-Einträge |
|---|---|---|---:|---:|---:|---:|---:|
| `vmp_c_demo.dll` | **CLEAN** | OK | `24` | `10` | `8` | `2` | `49` |
| `vmp_c_demo_sdk.dll` | **CLEAN** | OK | `24` | `10` | `9` | `2` | `49` |
| `re_lab/toy_stack_vm.dll` | **CLEAN** | OK | `24` | `8` | `6` | `2` | `45` |
| `re_lab/toy_reg_vm.dll` | **CLEAN** | OK | `24` | `6` | `6` | `2` | `42` |
| `re_lab/obf_bench.dll` | **CLEAN** | OK | `24` | `6` | `6` | `2` | `43` |
| `re_lab/api_hash_demo.dll` | **CLEAN** | OK | `24` | `5` | `6` | `2` | `41` |
| `re_lab/toy_packed_demo.dll` | **CLEAN** | OK | `24` | `4` | `6` | `2` | `40` |
| `re_lab/toy_vm_with_api_demo.dll` | **CLEAN** | OK | `24` | `3` | `6` | `2` | `39` |
| `re_lab/toy_nested_vm_demo.dll` | **CLEAN** | OK | `28` | `2` | `6` | `2` | `40` |
| `re_lab/toy_dynload_demo.dll` | **CLEAN** | OK | `24` | `2` | `6` | `2` | `38` |
| `re_lab/toy_tls_demo.dll` | **CLEAN** | OK | `26` | `2` | `6` | `4` | `41` |

Alle **11/11** eigenen DLLs weisen `0` strukturelle Fehler, `0` doppelte `.reloc`-RVAs und konsistente `.pdata`-Tabellen auf. Bei `toy_tls_demo.dll` werden exakt `4` TLS-Callbacks (`2` eigene + `2` MinGW-CRT) inklusive ihrer `DIR64`-Relocation-Abdeckung und Ausführbarkeit bestätigt.

## 2. Synthetische In-Memory-Negativtests

In [test_pe_integrity.py](test_pe_integrity.py) wird `api_hash_demo.dll` **ausschließlich im Speicher** (`bytearray`) gezielt mutiert — keine Datei auf der Platte wird verändert:

| Mutation | Erwarteter Anomalie-Code | Status |
|---|---|---|
| XOR auf PE-`CheckSum` | `CHECKSUM_MISMATCH` | erkannt |
| Doppelter Eintrag in `.reloc` | `RELOC_DUPLICATE_RVA` | erkannt |
| `page_rva = 0x00FF0000` außerhalb Sections | `RELOC_OOB` | erkannt |
| Vertauschte Export-Namen | `EXPORT_NAMES_UNSORTED` | erkannt |
| Doppelter Ordinal-Index | `EXPORT_DUPLICATE_ORDINAL` | erkannt |
| RVA innerhalb `[ExportDir.RVA, +Size)` (`"other.foo"`) | `EXPORT_FORWARDER` (`forwarder_count=1`, *Info*) | erkannt |

## 3. Cross-DLL Function-Clone-Clustering (`threshold = 0.75`)

Über die **`58` exportierten Funktionen** aller 11 DLLs wurden alle **`1.653` ungeordneten Paare** via `pe_patch_and_diff.compare_features` bewertet (`23` Treffer `>= 0.75`, **`16` Cluster**, davon **`14` Cross-DLL**):

| Cluster | Größe | Mitglieder | Bedeutung / Score-Beleg |
|---|---:|---|---|
| `C1` | `4` | `reg_vm_get_bitwise_code`, `reg_vm_get_pure_mix_code`, `vm_get_bitwise_bytecode`, `vm_get_pure_mix_bytecode` | Identische Bytecode-Getter (`score=0.7500`, `ng=1.0`, `cfg=1.0`) |
| `C2` | `3` | `obf_bench.dll:clean_mix`, `vmp_c_demo.dll:fn04_mix_disk_params`, `vmp_c_demo_sdk.dll:fn04_mix_disk_params` | **Exakt identische** Mischfunktion (`score=1.0000`) |
| `C3` | `2` | `api_hash_demo.dll:demo_hash_fnv1a`, `toy_packed_demo.dll:toy_verify_checksum` | **FNV-1a-32-Klon** über verschiedene Labs (`score=0.7521`, `const=1.000`) |
| `C4` | `2` | `toy_packed_demo.dll:toy_get_payload_size`, `toy_tls_demo.dll:tls_get_count` | Minimale Global-Getter (`score=0.7500`, `ng=1.0`, `cfg=1.0`) |
| `C5` | `2` | `toy_reg_vm.dll:reg_vm_bitwise_func`, `toy_reg_vm.dll:reg_vm_pure_mix` | Intra-DLL-Wrapper (`reg_vm_exec`) |
| `C6` | `2` | `toy_reg_vm.dll:reg_vm_opcode_name`, `toy_stack_vm.dll:vm_opcode_name` | Fast identische Jump-Table-Switch-Mapper (`score=0.9547`) |
| `C7` | `2` | `toy_stack_vm.dll:vm_bitwise_func`, `toy_stack_vm.dll:vm_pure_mix` | Intra-DLL-Wrapper (`vm_exec`) |
| `C8..C16` | `je 2` | `vmp_c_demo.dll` vs. `vmp_c_demo_sdk.dll` (`fn01..fn03, fn05..fn10`) | `8× identical (1.0000)`, `fn07` **`patched_marker (0.8558)`** |

## 4. Verifikation

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_integrity.py -v
```

Geprüft werden alle 11 Welle-16-DLLs (`CLEAN`, `0` Fehler, `4` TLS-Callbacks bei `toy_tls_demo.dll`), die 6 synthetischen In-Memory-Mutationen, das Cross-DLL-Clustering (`58` Funktionen, `C2`, `C3`, `C6`, `fn07`) sowie die CLI-Ausgabe `--audit --clusters --threshold 0.75 --json`.
