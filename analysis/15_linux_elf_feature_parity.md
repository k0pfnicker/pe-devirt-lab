# Linux-ELF-Feature-Parität zu Windows PE (`vmprotect_con` auf `.so`)

## 1. Versuchsaufbau und Methodik

- **Direkter CLI-Aufruf:** `/home/sule/Downloads/VMProtectDemo/vmprotect_con` (`VMProtect Ultimate v 3.12.0 (build 2903) Demo Version`) mit eigenen `.vmp`/`.vms` unter `analysis/_work_w6_options/`.
- **Temp-Eingabe-`.so`-Fixtures** (aus Kopien von `sys_ops.c` mit `Makefile`-Flags `-std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden -DUSE_VMP_SDK -DVMP_TARGET_FN=7 -DVMP_MARKER_STYLE=0`, **0 Warnungen**):
  - `so_strip_debug.so` (`strip --strip-debug`): **`21.056 B`**, `28` Sections, `dynsym = 37`
  - `so_strip_s.so` (`strip -s`): **`18.480 B`**, `26` Sections, `dynsym = 37`
  - `wf_fn07_{gen,virt,mut,ultra}.so` + `wf_fn07_virt_s.so` (`strip -s`, `18.472 B`): Ganzfunktions-Marker auf exportierter `fn07`
  - `wf_static_g.so` (`48.272 B`, `-g` + `-Wl,-Map=...map`, `NOINLINE static void read_machine_id_internal` mit `VMProtectFunctionVirtualization()`, `nm`: `0x1280 t read_machine_id_internal`) + `wf_static_s.so` (`strip -s`)
  - `so_decrypt.so` (`48.952 B`, `dynsym = 39`): `VMProtectDecryptStringA` + `VMProtectFreeString` auf `/etc/machine-id`, `/sys/block` *(exaktes Literal in `opendir`)* und `/proc/cpuinfo`
  - `api_{none,is_prot,is_dbg_false,is_dbg_true,is_vm,is_crc,get_hwid}.so`: exportierte `fn11_vmp_api_probe(char *buf, size_t cap)` mit je genau 1 SDK-Aufruf (`dynsym = 38` bzw. `39`)
  - `<DLLBox>`-Dateien: `dummy_4k.txt` (**4.096 B** ASCII mit `VMP_DLLBOX_MARKER_987654`) und `dummy_32b.txt` (**32 B** ASCII)
- **Umfang:** **32 Läufe** (`4` `strip` + `7` `VMProtectFunction*` + `2` `VMProtectDecryptStringA` + `11` SDK-Util-APIs + `4` `<DLLBox>` + `4` `-we`/`OnAfterSaveFile`). Rein statisch (eigener Python-ELF64-Parser), **keine Laufzeittests, kein VMProtect-Disassembly, keine Lizenz-Umgehung**.

---

## 2. `strip --strip-debug` und `strip -s` auf `libvmp_c_demo_sdk.so`

| Lauf | Input (B / SH) | Maske (`Pack`) | Gesamt Out (B) | `LOAD[4]` Raw / Mem | `LOAD[5]` Raw / Mem | `dynsym` | Marker erkannt | Warn / Err |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `strip_dbg_p0` | 21.056 / 28 | `332288` (0) | 1.782.624 | 1.470.823 / 1.470.823 | 265.712 / 265.712 | 130 | `[V] 00001D4D` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_dbg_p1` | 21.056 / 28 | `332544` (1) | 905.520 | 0 / 1.465.431 | 875.632 / 875.632 | 130 | `[V] 00001D4D` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_s_p0` | 18.480 / 26 | `332288` (0) | 1.782.624 | 1.470.741 / 1.470.741 | 265.792 / 265.792 | 130 | `[V] 00001D4D` `"fn07_fold_hwid_and_disk"` | 0 / 0 |
| `strip_s_p1` | 18.480 / 26 | `332544` (1) | 946.672 | 0 / 1.466.822 | 916.592 / 916.592 | 130 | `[V] 00001D4D` `"fn07_fold_hwid_and_disk"` | 0 / 0 |

**Befund:** Vollständige Parität zu PE ([10_reproducibility_strings_and_strip.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/10_reproducibility_strings_and_strip.md)): Weder `strip --strip-debug` noch `strip -s` stören die Erkennung von `VMProtectBeginVirtualization` inkl. Markernamen (`.dynsym` und `.rodata` bleiben bei `strip -s` erhalten).

---

## 3. `VMProtectFunction*()` auf exportierter `fn07` und `static read_machine_id_internal` (`Pack=0`, `332288`)

| Lauf | Ziel / Modus | Input | Gesamt Out (B) | `LOAD[4]` MemSiz | `LOAD[5]` FileSiz | Erkennung / Warnungen |
|---|---|---|---:|---:|---:|---|
| `wf_fn07_gen` | `fn07` / `VMProtectFunction()` | `-g` | 1.786.560 | 1.476.049 | 264.576 | `[V] 00001D04 fn07_fold_hwid_and_disk` (`type=0`), 0 Warn. |
| `wf_fn07_virt` | `fn07` / `FunctionVirtualization()` | `-g` | 1.774.304 | 1.469.162 | 259.184 | `[V] 00001D04 fn07_fold_hwid_and_disk` (`type=0`), 0 Warn. |
| `wf_fn07_mut` | `fn07` / `FunctionMutation()` | `-g` | 1.778.640 | **1.464.831** | 267.616 | `[M] 00001D04 fn07_fold_hwid_and_disk` (`type=1`), 0 Warn. |
| `wf_fn07_ultra` | `fn07` / `FunctionUltra()` | `-g` | 1.790.576 | **1.482.005** | 262.720 | `[U] 00001D04 fn07_fold_hwid_and_disk` (`type=2`), 0 Warn. |
| `wf_fn07_virt_s` | `fn07` / `FunctionVirtualization()` | **`strip -s`** | 1.782.496 | 1.471.928 | 264.608 | **`[V] 00001D04 fn07_fold_hwid_and_disk` (`type=0`), 0 Warn.** |
| **`wf_static_g`** | **`static read_machine_id_internal`** | **`-g` + `.map`** | **1.786.784** | **1.479.197** *(+18 KB)* | 261.440 | **`[V] 00001280 read_machine_id_internal` (`type=0`), 0 Warn.!** |
| **`wf_static_s`** | **`static read_machine_id_internal`** | **`strip -s`** | 1.770.312 | 1.461.922 *(≈ 0M)* | 262.320 | **`[V] ???????? VMProtectFunction "000012AA"` + 2 Warnungen** |

*(Exakte Warnungen bei `wf_static_s`: `[Warnung] Functions for protection not selected` und `[Warnung] Funktion "VMProtectFunction "000012AA"" wurde nicht`.)*

**Wichtiger Unterschied zu Windows PE:**
- Auf **exportierter `fn07`** funktioniert `VMProtectFunction*()` auch auf ELF selbst nach `strip -s` fehlerfrei (über `.dynsym`!). `M < V < U` spiegelt sich klar in `LOAD[4]` (`1.464,8 < 1.469,2 < 1.482,0 KB`).
- Auf einer **`static` nicht-exportierten Funktion** (`read_machine_id_internal`, mit `NOINLINE`) **scheiterte** `VMProtectFunction*()` auf **PE** ([06_generic_markers_and_variants.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/06_generic_markers_and_variants.md)) selbst mit `-g`/`.map` (`8000149B`) — auf **Linux ELF mit `-g` (`.symtab`)** wird sie dagegen **exakt erkannt** (`[V] 00001280 read_machine_id_internal`, `0 Warnungen`) und erst nach `strip -s` verloren!

---

## 4. `VMProtectDecryptStringA` auf `/etc/machine-id`, `/sys/block`, `/proc/cpuinfo`

Eingabe `so_decrypt.so`: alle 3 Zielliterale `1×` vorhanden (`dynsym = 39`, `48.952 B`).

| Lauf | Maske (`Pack`) | Gesamt (B) | `LOAD[4]` MemSiz | `LOAD[5]` FileSiz | `/etc/machine-id` | `/sys/block` *(exakt)* | `/proc/cpuinfo` | `/var/lib/dbus/machine-id` *(Kontrolle)* | `/sys/block/%s/size` *(Kontrolle)* | `fn07` *(`.dynsym`)* | Warn. |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `dec_p0` | `332288` (0) | 1.774.464 | 1.468.417 | 259.904 | **`0`** | **`0`** | **`0`** | `1` | `1` | `1` | 0 |
| `dec_p1` | `332544` (1) | 905.520 | 1.465.972 | 875.632 | **`0`** | **`0`** | **`0`** | `0` | `0` | `1` | 0 |

*(CLI-Log in beiden Läufen: `Lade [V] 00003002 string "/proc/cpuinfo"`, `Lade [V] 0000301D string "/etc/machine-id"`, `Lade [V] 00003046 string "/sys/block"`, `Lade [V] 00001DED VMProtectMarker "fn07_fold_hwid_and_disk"`, `count=4`. `VMProtectSDK64` ist überall `0`.)*

**Befund:** Volle Parität zu PE ([10_reproducibility_strings_and_strip.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/10_reproducibility_strings_and_strip.md)): Alle 3 mit `VMProtectDecryptStringA` + `VMProtectFreeString` umschlossenen Strings verschwinden **auch bei `Pack=0` vollständig** (`0`), während nicht umschlossene Kontrollstrings (`/var/lib/dbus/machine-id`, `/sys/block/%s/size`) bei `Pack=0` im Klartext bleiben und erst unter `Pack=1` verschwinden.

---

## 5. Die 6 SDK-Util-APIs auf Linux `.so`

Eingaben `api_*.so`: jeweils `38` (`api_none`) bzw. `39` `.dynsym`-Einträge (1 zusätzliche `VMProtect*`-Referenz), `3` `DT_NEEDED` (inkl. `libVMProtectSDK64.so`).

| Lauf | Maske | Gesamt (B) | `LOAD[4]` MemSiz | `LOAD[5]` FileSiz | `DT_NEEDED` | `dynsym` | `VMProtect*` in `.dynsym` | `VMProtectSDK64`-String | Warn. |
|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| `api_none_262k` | `262144` | 943.240 | 757.788 | 143.168 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_prot_262k` | `262144` | 951.448 | 761.105 | 148.016 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_dbg_false_262k` | `262144` | 943.256 | 756.233 | 144.704 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_dbg_true_262k` | `262144` | 951.448 | 760.946 | 148.176 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_vm_262k` | `262144` | 943.256 | 758.369 | 142.560 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_crc_262k` | `262144` | 955.544 | 764.339 | 148.880 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_get_hwid_262k` | `262144` | 951.448 | 760.613 | 148.512 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_none_332k` | `332288` | 1.778.568 | 1.468.922 | 263.520 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_prot_332k` | `332288` | 1.770.344 | 1.466.306 | 257.920 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_is_dbg_true_332k` | `332288` | 1.774.424 | 1.467.950 | 260.384 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |
| `api_get_hwid_332k` | `332288` | 1.774.584 | 1.468.361 | 259.968 | 5 *(ohne SDK)* | 131 | `[]` | 0 | 0 |

**Befund:** Volle Parität zu PE: Alle 6 SDK-Util-APIs werden sauber aufgelöst, `libVMProtectSDK64.so` und sämtliche `VMProtect*`-Symbole verschwinden restlos aus `DT_NEEDED` und `.dynsym` (`131` = `130` Standard + exportiertes `fn11_vmp_api_probe`), `0` Warnungen. (`262144`: Gesamt `943–956 KB`, `332288`: `1.770–1.779 KB`, kein großer Einzel-Overhead; einzig `api_is_crc_262k` liegt `+6,6 KB` in `LOAD[4]` über `api_none_262k` — knapp im Bereich der Randomisierungsstreuung.)

---

## 6. `<DLLBox>` (`<DLL Name="..." FileName="..." Action="0"/>`) auf Linux `.so`

| Lauf | Datei | Maske (`Pack`) | Gesamt (B) | `LOAD[4]` MemSiz | `LOAD[5]` FileSiz | `LOAD[6]` | `files_count` / Log | Marker / Name | Warn. |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| `db_262k_32b` | `32 B` | `262144` (0) | 939.072 | 754.951 | 141.904 | 848 | `1`, `Lade dummy_32b.txt` | `0 / (n/a)` | 0 |
| `db_262k_4k` | `4.096 B` | `262144` (0) | 947.264 | **761.539** *(+6,6 KB)* | 143.504 | 848 | `1`, `Lade dummy_4k.txt` | **`0 / 0`** | 0 |
| `db_332k_p0_4k` | `4.096 B` | `332288` (0) | 1.794.992 | **1.479.517** *(+12,7 KB)* | 269.312 | 4.796 | `1`, `Lade dummy_4k.txt` | **`0 / 0`** | 0 |
| `db_332k_p1_4k` | `4.096 B` | `332544` (1) | 971.344 | **1.474.044** *(+6,7 KB)* | 941.168 | 4.948 | `1`, `Lade dummy_4k.txt` | **`0 / 0`** | 0 |

*(Vergleichsbasen aus [04_linux_elf_options_diff.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/04_linux_elf_options_diff.md): `base_r1..r3` `LOAD[4] = 756.187–760.372 B`, `def_pack0` `LOAD[4] = 1.466.854 B`, `def_r3` `LOAD[4] = 1.467.329 B`.)*

**Wichtiger Unterschied zu Windows PE:** Auch auf ELF `.so` wird `<DLL Name="..." FileName="..." Action="0"/>` sauber akzeptiert (`files_count=1`, `[Informationen] Lade dummy_4k.txt`, `0 Warnungen`), und weder `VMP_DLLBOX_MARKER_987654` noch `dummy_4k.txt` erscheinen im Klartext (`0 / 0`). Jedoch **fehlt der auf PE beobachtete massive VFS-Loader-Sprung** (`+73 KB` bereits bei `32 B`, `+112–114 KB` bei `4 KB` + `+72 .pdata`-Einträge): Auf ELF liegt `32 B` komplett im Rauschen und `4 KB` nur **`+6,6 bis +12,7 KB`** in `LOAD[4]` über den Vergleichswerten.

---

## 7. `-we` auf 0-Marker-`.so` und `OnAfterSaveFile`-Segment-Umbenennung

| Lauf | Input / Konfiguration | `rc` | Ausgabe (B) | Exakte Log-Ausgabe / Befund |
|---|---|---:|---:|---|
| `we_off` | `libvmp_c_demo.so` (0 Marker), ohne `-we` | **0** | 1.769.880 | `[Warnung] Functions for protection not selected` (`L4 = 1.461.645 B`, `dynsym = 127`) |
| `we_on` | `libvmp_c_demo.so` (0 Marker), **mit `-we`** | **1** | keine | **`[Fehler] Functions for protection not selected`** |
| `hook_after_p0` | `libvmp_c_demo_sdk.so`, `Pack=0`, `seg:setName()` | **1** | keine | `seg_count=12`, `seg[1] 'PT_LOAD' -> '.ren00'`, **`[Fehler] Script error: ... attempt to call a nil value (method 'setName')`** |
| `hook_after_p1` | `libvmp_c_demo_sdk.so`, `Pack=1`, `seg:setName()` | **1** | keine | identisch *(nach `Komprimierung... 100%`)* |

**Befund:**
- **`-we`:** Volle Parität zu PE — verwandelt echte Warnungen sauber von `rc=0` + Ausgabe in `rc=1` ohne Datei.
- **`OnAfterSaveFile` / `setName()`:** **Auf ELF nicht unterstützt!** `outputArchitecture():segments()` liefert auf ELF die **12 Program Headers (`PT_LOAD`, …)** statt PE-Sections, und diese besitzen keine `setName`-Methode (`attempt to call a nil value`).

---

## 8. Direkte PE-vs.-ELF-Feature-Paritätsmatrix

| Feature (Berichte `06`, `07`, `10`, `13` vs. `15`) | Windows PE (`.dll`) | Linux ELF (`.so`) | Parität |
|---|---|---|---|
| `strip --strip-debug` & `strip -s` auf SDK-Marker | 100 % erhalten (`fn07` @ `180001E40`) | 100 % erhalten (`fn07` @ `00001D4D`) | **Identisch** |
| `VMProtectFunction*()` auf exportierter `fn07` (`-g` & `-s`) | Funktioniert auch nach `strip -s` (`.edata`) | Funktioniert auch nach `strip -s` (`.dynsym`, `M < V < U`) | **Identisch** |
| `VMProtectFunction*()` auf **`static`** Funktion | **Scheitert** selbst mit `-g`/`.map` (`8000149B`) | **Funktioniert mit `-g` (`.symtab`)**, scheitert erst nach `strip -s` | **Unterschied (ELF > PE!)** |
| `VMProtectDecryptStringA` + `FreeString` (`Pack=0`) | Alle 3 Strings `0/0`, 0 Warn. | Alle 3 Strings `0/0`, 0 Warn. | **Identisch** |
| 6 SDK-Util-APIs | Alle sauber entfernt (`VMProtectSDK64.dll` weg), kaum Overhead | Alle sauber entfernt (`.dynsym` `vmp=[]`, `DT_NEEDED=5`), kaum Overhead | **Identisch** |
| `<DLLBox>` (`<DLL Name="…" FileName="…" Action="0"/>`) | Lädt; `+73 KB` Fix-Overhead (32 B) / `+112–114 KB` (4 KB) + `+72 .pdata`, Klartext `0/0` | Lädt (`files_count=1`, 0 Warn.); kein 73-KB-Sprung (`32 B` ≈ 0, `4 KB` `+6,6–12,7 KB`), Klartext `0/0` | **Teilweise (Overhead differiert)** |
| `-we` auf 0-Marker-Binary | `rc=0` + Warnung → `rc=1`, keine Datei | `rc=0` + Warnung → `rc=1`, keine Datei | **Identisch** |
| `OnAfterSaveFile` + `seg:setName()` | **Funktioniert** (PE-Sections, `CheckSum` gültig) | **Scheitert** (`PT_LOAD`, Methode `setName` ist `nil`, `rc=1`) | **Unterschied (nur PE)** |
