# 35 — Windows-PE64 Interprozeduraler Call-Graph & RIP-Relative Data-XRefs

Dieses Dokument beschreibt [pe_callgraph_and_xrefs.py](pe_callgraph_and_xrefs.py) und die zugehörige Testsuite [test_callgraph.py](test_callgraph.py). Beide analysieren ausschließlich **unsere eigenen, ungeschützten Windows-x64-DLLs** (`vmp_c_demo_sdk.dll`, `toy_stack_vm.dll`, `toy_reg_vm.dll`, `obf_bench.dll`, `api_hash_demo.dll`) mittels Python-3-Stdlib und [pe_disasm_cfg.py](pe_disasm_cfg.py) (`x86_64-w64-mingw32-nm` / `-objdump`) — ohne VMProtect-Disassembly, ohne `pip`-Pakete und ohne Laufzeitausführung.

## 1. Analyseverfahren

| Komponente | Implementierung | Zweck |
|---|---|---|
| Symbol- & Intervall-Schnitt | Single-Pass `objdump -d --no-show-raw-insn` + sortierte `nm -n`-Grenzen | Schneidet jede Funktion exakt vor dem nächsten `.text`-Symbol ab (verhindert Überlaufen z. B. von `fn10` in die `0x180002400`-Thunks) |
| Import-Thunks & IAT-Auflösung | Erkennung von 1-Instruktions-`jmp *disp(%rip)`-Stubs + `PeImageInfo.iat_map` | Löst sowohl direkte `call *disp(%rip)` (auch wenn `objdump` `<__IAT_start__>` druckt) als auch Thunk-Calls exakt als `DLL!API` auf |
| Interprozedurale Kanten | `call`, Tail-`jmp`/`jcc` außerhalb `[start, end)`, indirekte `call *%reg` | Trennt Projekt-Call-Graph, IAT-API-Calls, statisch gelinkte CRT-Calls (z. B. `snprintf`) und indirekte Hooks (`*%r14`, `*%r12`) |
| RIP-relative Daten-XRefs | `(%rip)`-Klassifikation (`READ`, `WRITE`, `READ_WRITE`, `LEA`) | Löst Ziel-VA in Section + Symbol (`.rdata` nur exakt, `.data`/`.bss` mit Offset), C-String (`lea`-only) oder Jump-Table (mit `stop_vas`-Begrenzung) auf |
| Graph-Metriken | Tarjan-SCCs, längster Pfad im Kondensations-DAG, Leaf-Erkennung, API-Hubs | Identifiziert Rekursion, Aufruftiefe, geteilte Globals (Producer→Consumer) und meistgenutzte Win32-APIs |

> [!TIP]
> **Präzisions-Details aus realen DLLs:**
> 1. In `vmp_c_demo_sdk.dll` liegt das statische Array `hex.0` (`0x180005140`, `.rdata`) direkt vor anonymen GCC-`double`-Konstanten (`0x180005158`, `0x180005160`, `0x180005180`). Nur exakte VA-Treffer in `.rdata` verhindern falsche `hex.0`-Zuordnungen; zusätzlich werden C-Strings ausschließlich bei `lea`-Zugriffen geprüft, damit `mulsd` auf `0x180005180` (`9.2`, IEEE-754-Bytes `'ffffff"@'`) nicht als String fehlklassifiziert wird.
> 2. In `toy_stack_vm.dll` liegen zwei `int32`-Jump-Tables in `.rdata` unmittelbar hintereinander (`0x180004194` und `0x1800041b4`). Durch Begrenzung an anderen `.rdata`-`lea`-Zielen derselben Funktion (`stop_vas`) werden sie sauber in **8** und **36** Einträge getrennt.

## 2. Gesamtübersicht über alle 5 Windows-x64-DLLs

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_callgraph_and_xrefs.py --dll <DLL> --json
```

| DLL | Funktionen (Exports) | IAT-Thunks | Call-Edges | IAT-Sites | CRT-Sites | Indirekte Calls | Data-XRefs | `max_depth` | Leaves | Rekursive SCCs | Shared Globals | Jump-Tables |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `vmp_c_demo_sdk.dll` | `13` (`10`) | `41` | `4` | `20` | `1` | `0` | `30` | `2` | `9` | `0` | `1` | `0` |
| `toy_stack_vm.dll` | `10` (`8`) | `27` | `4` | `0` | `0` | `1` | `33` | `2` | `7` | `0` | `4` | `3` |
| `toy_reg_vm.dll` | `7` (`6`) | `27` | `2` | `0` | `0` | `2` | `21` | `1` | `5` | `0` | `2` | `2` |
| `obf_bench.dll` | `8` (`6`) | `27` | `4` | `0` | `0` | `0` | `2` | `1` | `4` | `0` | `0` | `2` |
| `api_hash_demo.dll` | `6` (`5`) | `27` | `0` | `0` | `0` | `0` | `0` | `0` | `6` | `0` | `0` | `0` |

## 3. Detailbefunde je DLL

### 3.1 `vmp_c_demo_sdk.dll`

- **Interprozedurale Kanten (`4`):** `fn01_fetch_and_store_hwid -> read_reg_string_a`, `read_sys_resources_internal -> read_reg_string_a`, `fn06_fetch_system_score -> read_sys_resources_internal`, `fn09_fetch_cpu_ram_fingerprint -> read_sys_resources_internal`. Zusätzlich `1` CRT-Call: `fn08_fetch_and_scramble_hostinfo -> snprintf`.
- **Shared Global (Producer → Consumer):** `g_cached_hwid_hash` (`.bss 0x180009100`) wird von `fn01_fetch_and_store_hwid` **geschrieben** (`WRITE`) und von `fn10_update_session_state` **gelesen** (`READ`).
- **Weitere Modul-Globals:** `g_cached_hwid_raw` (`.bss 0x180009080`, `9` XRefs, `WRITE`+`LEA` ausschließlich in `fn01_fetch_and_store_hwid`, inkl. Offset `+0x7f`), `hex.0` (`.rdata 0x180005140`, `1` `LEA` in `fn08_fetch_and_scramble_hostinfo`).
- **Top IAT-Hubs:** `api-ms-win-crt-string-l1-1-0.dll!strlen` (`3` Caller / `3` Sites), `KERNEL32.dll!GetComputerNameA` (`2`/`2`), `KERNEL32.dll!GetDiskFreeSpaceExA` (`2`/`2`), `ADVAPI32.dll!RegCloseKey` (`1`/`2`), `ADVAPI32.dll!RegQueryValueExA` (`1`/`2`), `ADVAPI32.dll!RegOpenKeyExA` (`1`/`1`).
- **VMProtect-Marker-Calls in `fn07_fold_hwid_and_disk`:** `VMProtectSDK64.dll!VMProtectBeginVirtualization` und `VMProtectSDK64.dll!VMProtectEnd`, dazu `LEA` auf den Marker-String `"fn07_fold_hwid_and_disk"` @ `0x180005110`.
- **Aufgelöste `.rdata`-Strings:** `"C:\\"` (`0x180005050`), `"CurrentBuild"` (`0x180005054`), `"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"` (`0x180005068`), `"ProcessorNameString"` (`0x180005095`), `"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"` (`0x1800050b0`), `"MachineGuid"` (`0x1800050df`), `"SOFTWARE\\Microsoft\\Cryptography"` (`0x1800050f0`), `"fn07_fold_hwid_and_disk"` (`0x180005110`), `"%s|%s|%s"` (`0x180005128`).

### 3.2 `toy_stack_vm.dll` vs. `toy_reg_vm.dll`

- **`toy_stack_vm.dll`:** `vm_pure_mix` und `vm_bitwise_func` rufen `vm_exec`; `vm_exec` ruft `read_le32` und `vm_opcode_len` sowie `1` indirekten Hook-Call (`*%r14`). `4` Shared Globals: `g_trace_cb` (`.bss 0x180008088`, `W=['vm_set_trace_hook']`, `R=['vm_bitwise_func', 'vm_pure_mix']`), `g_trace_ctx` (`.bss 0x180008080`, analog), `k_bytecode_bitwise` (`.rdata 0x180004260`), `k_bytecode_pure_mix` (`.rdata 0x180004320`). Jump-Tables: `vm_opcode_name -> 0x180004104 (36)`, `vm_exec -> 0x180004194 (8)`, `vm_exec -> 0x1800041b4 (36)`.
- **`toy_reg_vm.dll`:** `reg_vm_pure_mix` und `reg_vm_bitwise_func` rufen `reg_vm_exec` (`max_depth=1`, kein Helper-Call; `2` indirekte Hook-Calls `*%r12`). Keine `.bss`-Globals (Trace-Hook als Parameter statt globalem Zustand!). `2` geteilte `.rdata`-Arrays: `k_reg_bitwise_code` (`0x180004240`), `k_reg_pure_mix_code` (`0x1800042a0`). Jump-Tables: `reg_vm_exec -> 0x180004060 (36)`, `reg_vm_opcode_name -> 0x1800041a4 (36)`.

### 3.3 `obf_bench.dll` & `api_hash_demo.dll`

- **`obf_bench.dll`:** Alle 4 obfuskierten Varianten (`mba_bitwise`, `mba_mix`, `cff_bitwise`, `cff_mix`) rufen das gemeinsame Leaf `mba_xor32`; die beiden `clean_*`-Funktionen sind Leaves ohne Calls. Die einzigen `2` RIP-relativen Daten-XRefs sind die gehoisteten Jump-Tables `cff_bitwise -> .rdata 0x180005050 (7 Einträge)` und `cff_mix -> .rdata 0x18000506c (9 Einträge)`.
- **`api_hash_demo.dll`:** `6` reine Leaf-Funktionen mit **`0` Calls, `0` IAT-Sites, `0` CRT-Sites und `0` Data-XRefs** — alle Demo-Strings werden inline als Stack-Strings aufgebaut, alle Hashes inline berechnet (bestätigt das Null-Klartext-Leak-Design aus [26_api_hashing_and_stack_strings.md](26_api_hashing_and_stack_strings.md)).

## 4. Visualisierung (Mermaid)

### 4.1 `vmp_c_demo_sdk.dll` (`--mermaid`)

```mermaid
flowchart TD
    F_read_reg_string_a["read_reg_string_a [LEAF]"]
    F_read_sys_resources_internal["read_sys_resources_internal"]
    F_DllMain["DllMain [LEAF]"]
    F_fn01_fetch_and_store_hwid["fn01_fetch_and_store_hwid [EXP]"]
    F_fn02_hash_hwid_param["fn02_hash_hwid_param [EXP, LEAF]"]
    F_fn03_fetch_disk_into_struct["fn03_fetch_disk_into_struct [EXP, LEAF]"]
    F_fn04_mix_disk_params["fn04_mix_disk_params [EXP, LEAF]"]
    F_fn05_derive_hwid_key_inplace["fn05_derive_hwid_key_inplace [EXP, LEAF]"]
    F_fn06_fetch_system_score["fn06_fetch_system_score [EXP]"]
    F_fn07_fold_hwid_and_disk["fn07_fold_hwid_and_disk [EXP, LEAF]"]
    F_fn08_fetch_and_scramble_hostinfo["fn08_fetch_and_scramble_hostinfo [EXP, LEAF]"]
    F_fn09_fetch_cpu_ram_fingerprint["fn09_fetch_cpu_ram_fingerprint [EXP]"]
    F_fn10_update_session_state["fn10_update_session_state [EXP, LEAF]"]
    F_read_sys_resources_internal --> F_read_reg_string_a
    F_fn01_fetch_and_store_hwid --> F_read_reg_string_a
    F_fn06_fetch_system_score --> F_read_sys_resources_internal
    F_fn09_fetch_cpu_ram_fingerprint --> F_read_sys_resources_internal
    G_g_cached_hwid_hash[("g_cached_hwid_hash (.bss)")]
    F_fn01_fetch_and_store_hwid -->|W| G_g_cached_hwid_hash
    G_g_cached_hwid_hash -->|R| F_fn10_update_session_state
    A_KERNEL32_dll_GetComputerNameA(["KERNEL32.dll!GetComputerNameA"])
    F_fn01_fetch_and_store_hwid -.->|IAT| A_KERNEL32_dll_GetComputerNameA
    F_fn08_fetch_and_scramble_hostinfo -.->|IAT| A_KERNEL32_dll_GetComputerNameA
    A_KERNEL32_dll_GetDiskFreeSpaceExA(["KERNEL32.dll!GetDiskFreeSpaceExA"])
    F_fn03_fetch_disk_into_struct -.->|IAT| A_KERNEL32_dll_GetDiskFreeSpaceExA
    F_read_sys_resources_internal -.->|IAT| A_KERNEL32_dll_GetDiskFreeSpaceExA
    A_ADVAPI32_dll_RegCloseKey(["ADVAPI32.dll!RegCloseKey"])
    F_read_reg_string_a -.->|IAT| A_ADVAPI32_dll_RegCloseKey
    A_ADVAPI32_dll_RegQueryValueExA(["ADVAPI32.dll!RegQueryValueExA"])
    F_read_reg_string_a -.->|IAT| A_ADVAPI32_dll_RegQueryValueExA
    A_ADVAPI32_dll_RegOpenKeyExA(["ADVAPI32.dll!RegOpenKeyExA"])
    F_read_reg_string_a -.->|IAT| A_ADVAPI32_dll_RegOpenKeyExA
    A_KERNEL32_dll_DisableThreadLibraryCalls(["KERNEL32.dll!DisableThreadLibraryCalls"])
    F_DllMain -.->|IAT| A_KERNEL32_dll_DisableThreadLibraryCalls
    A_KERNEL32_dll_GetNativeSystemInfo(["KERNEL32.dll!GetNativeSystemInfo"])
    F_fn08_fetch_and_scramble_hostinfo -.->|IAT| A_KERNEL32_dll_GetNativeSystemInfo
    A_KERNEL32_dll_GetSystemInfo(["KERNEL32.dll!GetSystemInfo"])
    F_read_sys_resources_internal -.->|IAT| A_KERNEL32_dll_GetSystemInfo
    A_KERNEL32_dll_GetVolumeInformationA(["KERNEL32.dll!GetVolumeInformationA"])
    F_fn03_fetch_disk_into_struct -.->|IAT| A_KERNEL32_dll_GetVolumeInformationA
    A_KERNEL32_dll_GlobalMemoryStatusEx(["KERNEL32.dll!GlobalMemoryStatusEx"])
    F_read_sys_resources_internal -.->|IAT| A_KERNEL32_dll_GlobalMemoryStatusEx
    A_VMProtectSDK64_dll_VMProtectBeginVirtualization(["VMProtectSDK64.dll!VMProtectBeginVirtualization"])
    F_fn07_fold_hwid_and_disk -.->|IAT| A_VMProtectSDK64_dll_VMProtectBeginVirtualization
    A_VMProtectSDK64_dll_VMProtectEnd(["VMProtectSDK64.dll!VMProtectEnd"])
    F_fn07_fold_hwid_and_disk -.->|IAT| A_VMProtectSDK64_dll_VMProtectEnd
```

### 4.2 `toy_stack_vm.dll` (`--mermaid`)

```mermaid
flowchart TD
    F_read_le32["read_le32 [LEAF]"]
    F_vm_opcode_name["vm_opcode_name [EXP, LEAF]"]
    F_vm_opcode_len["vm_opcode_len [EXP, LEAF]"]
    F_vm_set_trace_hook["vm_set_trace_hook [EXP, LEAF]"]
    F_vm_get_pure_mix_bytecode["vm_get_pure_mix_bytecode [EXP, LEAF]"]
    F_vm_get_bitwise_bytecode["vm_get_bitwise_bytecode [EXP, LEAF]"]
    F_vm_exec["vm_exec [EXP]"]
    F_vm_pure_mix["vm_pure_mix [EXP]"]
    F_vm_bitwise_func["vm_bitwise_func [EXP]"]
    F_DllMain["DllMain [LEAF]"]
    F_vm_exec --> F_read_le32
    F_vm_exec --> F_vm_opcode_len
    F_vm_pure_mix --> F_vm_exec
    F_vm_bitwise_func --> F_vm_exec
    G_g_trace_cb[("g_trace_cb (.bss)")]
    F_vm_set_trace_hook -->|W| G_g_trace_cb
    G_g_trace_cb -->|R| F_vm_bitwise_func
    G_g_trace_cb -->|R| F_vm_pure_mix
    G_g_trace_ctx[("g_trace_ctx (.bss)")]
    F_vm_set_trace_hook -->|W| G_g_trace_ctx
    G_g_trace_ctx -->|R| F_vm_bitwise_func
    G_g_trace_ctx -->|R| F_vm_pure_mix
    G_k_bytecode_bitwise[("k_bytecode_bitwise (.rdata)")]
    F_vm_bitwise_func -.->|LEA| G_k_bytecode_bitwise
    F_vm_get_bitwise_bytecode -.->|LEA| G_k_bytecode_bitwise
    G_k_bytecode_pure_mix[("k_bytecode_pure_mix (.rdata)")]
    F_vm_get_pure_mix_bytecode -.->|LEA| G_k_bytecode_pure_mix
    F_vm_pure_mix -.->|LEA| G_k_bytecode_pure_mix
```

## 5. Verifikation & Grenzen

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_callgraph.py -v
```

Ergebnis: **`Ran 5 tests in 0.968s — OK`**. Geprüft werden:

- `vmp_c_demo_sdk.dll`: exakte Call-Edges, `fn01` `WRITE` / `fn10` `READ` auf `g_cached_hwid_hash`, kein falsches `hex.0`-Sharing, `fn07` Marker-String & `VMProtectBeginVirtualization`/`VMProtectEnd`, keine falsche String-Erkennung bei `mulsd`/`movsd`, `fn08 -> snprintf`.
- `toy_stack_vm.dll` & `toy_reg_vm.dll`: `vm_pure_mix`/`vm_bitwise_func -> vm_exec`, `g_trace_cb`-Fluss, getrennte Jump-Tables `0x180004194 (8)`/`0x1800041b4 (36)` sowie `reg_vm_exec` (`0x180004060 (36)`, `2` indirekte Calls).
- `obf_bench.dll` (`mba_xor32`-Kanten, Jump-Tables `0x180005050 (7)` & `0x18000506c (9)`) und `api_hash_demo.dll` (`0` Calls, `0` XRefs, `6` Leaves).
- Synthetischer Tarjan-SCC- & DAG-Tiefentest (gegenseitige Rekursion `b <-> c` + Selbstrekursion `d -> d`).
- CLI-Smoke-Tests (`--json`, `--mermaid`, Textausgabe).

**Grenzen:** Indirekte Funktionsaufrufe über Funktionszeiger/Callbacks (`call *%r14`, `call *%r12`) werden gezählt, aber statisch nicht auf konkrete Zieladressen aufgelöst. `LEA`-Übergaben an Helferfunktionen (z. B. `g_cached_hwid_raw` an `read_reg_string_a` oder `strlen`) werden bewusst als `LEA` statt spekulativ als `READ`/`WRITE` markiert.
