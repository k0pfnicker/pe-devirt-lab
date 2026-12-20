# Welle 4: Statisches Analysetool `analyze_artifact.py` und Compiler-Hardening-Varianten

**Neue Dateien:**
- Tool: [analyze_artifact.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analyze_artifact.py) (`chmod +x`, reine Python-3-Standardbibliothek, **kein** Disassembly, **keine** Ausführung untersuchter Binaries).
- Bericht: [12_artifact_tool_and_compiler_hardening.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/12_artifact_tool_and_compiler_hardening.md).

**Unverändert:** Sämtliche bestehenden Projektdateien (`sys_ops.*`, `vmp_markers.h`, `Makefile`, `protect.sh`, `test_so.py`, `README.md`, alle `.so`/`.dll`), `dist/`, `dist_win/` sowie Berichte `01`–`09`. Temp-Ordner `analysis/_work_w4_markers/` vor Abschluss komplett gelöscht. **Keine Laufzeittests, kein VMProtect-Disassembly.**

---

## 1. `analyze_artifact.py` — Architektur & CLI-Funktionen

Verwendete Module (ausschließlich Python-3-Standardbibliothek): `argparse`, `collections.Counter`, `hashlib`, `json`, `math`, `pathlib`, `struct`, `sys`, `zlib`.

- **Unterstützte Formate:** PE32+ (`0x20b`, `.dll`/`.exe`) und ELF64 Little-Endian (`.so`/ELF).
- **Ausgabemodi:**
  - `analyze_artifact.py <datei...>` — Markdown-Tabellen (Format, Architektur, Größe, SHA-256, `ImageBase`/`e_type`, `CheckSum`-Prüfung, `DllCharacteristics`, `EntryPoint` + Section/Segment, Sections bzw. `PT_LOAD`-Segmente mit VAddr/VSize/RawSize/Flags/Entropie/`zlib-9`/Null-%, `DataDirectories` bzw. `.dynamic`-Kurzwerte, `fn01..fn10`-Export-Check, Import-DLLs bzw. `DT_NEEDED`/`.dynsym`/`UND`).
  - `--json` — vollständige maschinenlesbare JSON-Ausgabe (Einzelobjekt bei 1 Datei, Array bei mehreren, Diff-Objekt bei `--compare`).
  - `--strings` — Scan auf 23 bekannte `sys_ops.c`-Klartext-Strings (13 Pfade/Literale + `fn01_...`..`fn10_...`) in ASCII und UTF-16LE inkl. Trefferanzahl und Offset-Beispielen.
  - `--compare <vorher> <nachher>` — kompakter Diff (Größe, Delta, EntryPoint, Importe, Sections/`PT_LOAD`, `fn01..fn10`-RVAs, entfernte vs. überlebende `sys_ops.c`-Strings).
- **Fehlerbehandlung (`ArtifactError` → `stderr`, Exit-Code `1`):** Datei fehlt, Verzeichnis statt regulärer Datei, unbekannte Signatur (weder `MZ` noch `\x7fELF`), abgeschnittene Header, nicht-PE32+/ELF64-Dateien.
- **Syntax-/Fehler-Checks:**
  - `python3 -m py_compile analyze_artifact.py` → **OK**.
  - `./analyze_artifact.py README.md` → `Fehler: Unbekanntes Format (weder PE/MZ noch ELF): README.md` (`rc=1`).
  - `./analyze_artifact.py does_not_exist.dll` → `Fehler: Datei nicht gefunden: does_not_exist.dll` (`rc=1`).
  - `./analyze_artifact.py dist_win` → `Fehler: Kein regulaeres File: dist_win` (`rc=1`).

---

## 2. Validierung gegen alle 9 vorhandenen Artefakte

### 2.1 Kurzübersicht (`./analyze_artifact.py --json ...`)

| Artefakt | Format | Größe (B) | EntryPoint (Ort) | CheckSum OK | `fn01..fn10` | Importe / `DT_NEEDED` | Sections / `LOAD` |
|---|---|---:|---|---|---|---|---:|
| `vmp_c_demo.dll` | PE32+ | 135.741 | `0x11f0` (`.text`) | `True` | 10 / 10 | 8 / 39 | 20 |
| `vmp_c_demo_sdk.dll` | PE32+ | 137.291 | `0x11f0` (`.text`) | `True` | 10 / 10 | 9 / 41 | 20 |
| `vmp_c_demo_sdk_all.dll` | PE32+ | 141.297 | `0x11f0` (`.text`) | `True` | 10 / 10 | 9 / 43 | 20 |
| `dist_win/vmp_c_demo_sdk_protected.dll` | PE32+ | 1.108.992 | `0x268eaf` (`.vmp2`) | `True` | 10 / 10 | 10 / 15 | 14 |
| `dist_win/vmp_c_demo_sdk_all_protected.dll` | PE32+ | 1.164.800 | `0x285c65` (`.vmp2`) | `True` | 10 / 10 | 10 / 15 | 14 |
| `libvmp_c_demo.so` | ELF64 | 47.448 | `0x0` (`LOAD[0]`) | — | 10 / 10 | 2 (`UND`: 21, `.dynsym`: 32) | 4 |
| `libvmp_c_demo_sdk.so` | ELF64 | 48.112 | `0x0` (`LOAD[0]`) | — | 10 / 10 | 3 (`UND`: 23, `.dynsym`: 37) | 4 |
| `libvmp_c_demo_sdk_all.so` | ELF64 | 50.120 | `0x0` (`LOAD[0]`) | — | 10 / 10 | 3 (`UND`: 25, `.dynsym`: 39) | 4 |
| `dist/libvmp_c_demo_sdk_protected.so` | ELF64 | 938.352 | `0x1872f3` (`LOAD[5]`) | — | 10 / 10 | 5 (`UND`: 116, `.dynsym`: 130) | 8 |

### 2.2 Kompakte `--compare`- und `--strings`-Auszüge

- **PE (`./analyze_artifact.py --compare vmp_c_demo_sdk.dll dist_win/vmp_c_demo_sdk_protected.dll`):**
  - Größe: `137.291 → 1.108.992 B` (`+971.701`), EntryPoint: `0x11f0 (.text) → 0x268eaf (.vmp2)`.
  - Importe: `9 / 41 → 10 / 15` (`VMProtectSDK64.dll` entfernt, `KERNEL32.dll` 3× gelistet).
  - Sections: `.text`..`.tls` Raw → `0`, `/4` → `.eh_fram`, 9 `/14`–`/123` entfernt, `.reloc` `64 → 36 B`, `.vmp0` VSize `1.644.935` / Raw `0`, `.vmp1` `208 / 512` (`H=0.8569`), `.vmp2` `1.106.248 / 1.106.432` (`H=7.6250`).
  - Exporte `fn01..fn10`: **10 / 10** unveränderte RVAs.
  - Strings: **8 entfernt** (`MachineGuid`, `SOFTWARE\Microsoft\Cryptography`, `ProcessorNameString`, `CurrentBuild`, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, `C:\`, `0123456789ABCDEF`); **10 überlebend** (`fn01_...`..`fn10_...` als Export-Namen).
- **ELF (`./analyze_artifact.py --compare libvmp_c_demo_sdk.so dist/libvmp_c_demo_sdk_protected.so`):**
  - Größe: `48.112 → 938.352 B` (`+890.240`), EntryPoint: `0x0 (LOAD[0]) → 0x1872f3 (LOAD[5])`.
  - Importe: `3 / 23 → 5 / 116` (`libVMProtectSDK64.so` entfernt; `libdl.so.2`, `libstdc++.so.6`, `libgcc_s.so.1` neu).
  - `PT_LOAD`: `LOAD[1..4]` Raw → `0`, `LOAD[5]` `908.400 B` (`H=7.7724`), `LOAD[6]` `4.732 B` (`H=6.1507`), `LOAD[7]` `24.016 B` (`H=4.4869`).
  - Exporte `fn01..fn10`: **10 / 10** unveränderte RVAs.
  - Strings: **5 entfernt** (`/etc/machine-id`, `/var/lib/dbus/machine-id`, `/sys/block`, `/proc/cpuinfo`, `0123456789ABCDEF`); **10 überlebend** (`fn01_...`..`fn10_...`).
- **`--strings vmp_c_demo_sdk.dll`:** Alle 8 Windows-Literale (`ASCII=1`, `UTF-16LE=0`), `fn01..fn10` je `3×` (Export, `.debug_*`, COFF-Strtab), `fn07` **`4×`** (zusätzlich `.rdata`-Markerstring bei `0x2f10`). Die 5 nicht gefundenen Strings sind die 4 Linux-Pfade sowie `fallback-win-0000` (von GCC `-O1` als `movabs`-Immediates gefaltet).

*(Sämtliche Kennzahlen decken sich exakt mit den Berichten `01`–`08` und `11`.)*

---

## 3. Compiler-Hardening-Studie (`x86_64-w64-mingw32-gcc`, `-O1`, `VMP_TARGET_FN=7`)

Alle 5 Builds kompilierten unter `-std=c11 -Wall -Wextra -Werror -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer -DUSE_VMP_SDK -DVMP_TARGET_FN=7` warnungsfrei und wurden direkt mit `vmprotect_con` (`OPT_PACK=0`, `Options=332288`) geschützt und über `./analyze_artifact.py --json` ausgewertet.

### 3.1 Ungeschützte Builds

| Variante / Flag | Datei (B) | `.text` V/R (B) | `.pdata` V/R (B) [Eintr.] | `.xdata` V/R (B) | `.idata` V/R (B) | Importe (DLL / Syms) | `fn07` RVA (Span) | Auffälligkeit |
|---|---:|---:|---:|---:|---:|---|---|---|
| `h_base` *(Makefile)* | 137.291 | 9.376 / 9.728 | 588 / 1.024 [49] | 492 / 512 | 2.164 / 2.560 | 9 / 41 | `0x1e01` (310 B) | Referenz |
| `h_lto` (`-flto`) | **134.904** | 9.376 / 9.728 | 588 / 1.024 [49] | 492 / 512 | 2.192 / 2.560 | 9 / **42** | `0x1e01` (310 B) | `.debug_info` −2.560 B Raw; **+`sqrt`-Import** in `crt-math` |
| `h_v2` (`-march=x86-64-v2`) | 137.803 | 9.376 / 9.728 | 588 / 1.024 [49] | 496 / 512 | 2.164 / 2.560 | 9 / 41 | `0x1e05` (306 B) | **2× Hardware-`popcnt`** statt Software-Schleife |
| `h_ssp` (`-fstack-protector-strong`) | **142.456** | **9.776 / 10.240** | 600 / 1.024 [50] | 504 / 512 | **2.396 / 2.560** | **11 / 44** | `0x1eda` (285 B) | **+`libssp-0.dll` (2)** & **`crt-utility` (`rand_s`)**; 7 Fkt. mit Canary |
| `h_nouw` (`-fno-asynchronous-unwind-tables`) | 136.707 | 9.376 / 9.728 | **432 / 512 [36]** | **304 / 512** | 2.164 / 2.560 | 9 / 41 | `0x1e1d` (333 B) | **13 `.pdata`-Einträge weg (`fn07` fehlt!)**; nur CRT-Unwind bleibt |

*Detailprüfung `h_ssp` (`-fstack-protector-strong`):* Linkt auch mit `-static-libgcc` dynamisch gegen `libssp-0.dll` (`__stack_chk_fail`, `__stack_chk_guard`) und `api-ms-win-crt-utility-l1-1-0.dll` (`rand_s`). Im eigenen Code erhalten genau die 7 Funktionen mit adressierten Stack-Puffern/Structs einen Canary (`read_reg_string_a`, `read_sys_resources_internal`, `fn01`, `fn03`, `fn06`, `fn08`, `fn09`), **`fn07` jedoch nicht** (kein Stack-Array).

### 3.2 Nach `vmprotect_con` (`OPT_PACK=0`, `Options=332288`)

| Variante | CLI-Marker (`rc=0`, 0 Warnungen) | Output (B) | `.vmp0` V/R (B) | `.vmp1` V/R (B) | `.vmp2` V/R (B) | `EntryPoint` (`.vmp2`) | Importe (DLL / Syms) | `Exception` DD (B) [Eintr.] | `fn07` (`.text`) |
|---|---|---:|---:|---:|---:|---|---|---:|---|
| `h_base` | `Lade [V] 180001E40` | 2.067.456 | 1.644.932 / 1.645.056 | 200 / 512 | 401.064 / 401.408 | `0x1ec899` | 10 / 15 | 12.552 [1.046] | `0x1e01` |
| `h_lto` | `Lade [V] 180001E40` | 2.064.384 | 1.643.382 / 1.643.520 | 200 / 512 | 399.560 / 399.872 | `0x1b2a12` | 10 / 15 | 12.552 [1.046] | `0x1e01` |
| `h_v2` | `Lade [V] 180001E44` | 2.073.600 | 1.647.757 / 1.648.128 | 200 / 512 | 404.152 / 404.480 | `0x1b3f5e` | 10 / 15 | 12.552 [1.046] | `0x1e05` |
| `h_ssp` | `Lade [V] 180001F19` | 2.070.528 | 1.646.381 / 1.646.592 | **232 / 512** | 402.388 / 402.432 | `0x1dd654` | **12 / 17** | 12.564 [1.047] | `0x1eda` |
| `h_nouw` | `Lade [V] 180001E66` | 2.067.968 | 1.645.747 / 1.646.080 | 200 / 512 | 401.280 / 401.408 | `0x1b34a3` | 10 / 15 | **12.384 [1.032]** | `0x1e1d` |

**Bewertung:**
- **Marker-Überleben:** In **allen 5 Varianten** erkennt VMProtect 3.12.0 den `VMProtectBeginVirtualization`-Marker warnungsfrei (`rc=0`), berechnet gültige PE-`CheckSum`s (`checksum_valid=True`), belässt `.vmp2` bei `RXNP` (`0x68000060`) und lässt `fn07` unverändert in `.text`.
- **Größenunterschiede** (`2.064,4–2.073,6 KB`, `.vmp0` Raw `1.643,5–1.648,1 KB`) liegen sämtlich im Bereich der bekannten VMProtect-Randomisierung (~8 KB).
- **Wesentlicher Deployment-Befund bei `-fstack-protector-strong`:** Auch nach `ImportProtection=1` bleiben **`libssp-0.dll` (1)** und **`api-ms-win-crt-utility-l1-1-0.dll` (1)** als zusätzliche Importe in `.vmp1` (`200 → 232 B`) sichtbar — für eigenständige Windows-DLLs ohne `libssp-0.dll` im Zielsystem wäre statisches Linken von `libssp` nötig.
- **`-fno-asynchronous-unwind-tables`** entfernt `fn07` (und 12 weitere Einträge) sauber aus `.pdata`, bricht die Marker-Erkennung durch VMProtect jedoch **nicht** (`Exception` DD schrumpft entsprechend von `12.552 B` auf `12.384 B`).
