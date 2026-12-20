# Welle 2: Generische Marker, Ganzfunktions-Marker, Compiler-Flags und Patch-Vorschlag

**Projekt:** `/home/sule/.gemini/antigravity/scratch/vmp_c_demo`  
**Ausgangsbasis:** [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c), [sys_ops.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.h), [vmp_markers.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h), [Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile), [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh); `VMProtect Ultimate v 3.12.0 (build 2903)` (`Demo Version`).  
**Toolchain:** `x86_64-w64-mingw32-gcc (GCC) 16.2.0`, `x86_64-w64-mingw32-objdump`, `x86_64-w64-mingw32-nm`, Python 3 (PE-Header-Parser ohne Drittpakete).  
**Methodik / Grenzen:** Rein statisch — **keine Laufzeittests / kein Wine**, **kein VMProtect-Disassembly**. Alle Varianten wurden ausschließlich aus temporären Kopien unter `analysis/_work_w2_markers/` erzeugt; bestehende Projektdateien, `dist/`, `dist_win/` und die Berichte `01`–`03` blieben unverändert. Schutzläufe einheitlich mit `OPT_PACK=0`, `Options=332288` (`ImportProtection`, `MemoryProtection`, `ResourceProtection`, `StripDebugInfo`), `KEEP_CONFIG_FILES=0`.

*(Hinweis zur Section-Konsistenz: In allen 51 geschützten Welle-2-Läufen gilt einheitlich `.vmp0` = `0x60000020` [RX], `.vmp1` = `0xc0000040` [RW, 200 / 512 B], `.vmp2` = `0x68000060` [RX + `MEM_NOT_PAGED`, **kein** `MEM_WRITE`], `AddressOfEntryPoint` in `.vmp2`, `fn07`-Export-RVA unverändert in `.text`.)*

---

## Kurzfassung der Kernbefunde

1. **Präzisierung zu Welle 1 (`#10` / [03_markers_and_compiler.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/03_markers_and_compiler.md)) — Lua vs. XML:**
   - **Explizite Marker** (`VMProtectBeginMutation/Virtualization/Ultra` sowie `VMProtectFunctionMutation/Virtualization/Ultra`) sperren den Modus komplett: **weder** Lua `fn:setCompilationType()` (kein `Ändern [...]`, `ct` bleibt unverändert) **noch** XML `<Procedure CompilationType="..."/>` (`Lade [V]`, `ct=0`) schalten sie um.
   - **Generische Marker** (`VMProtectBegin(name)` sowie `VMProtectFunction()`) **drucken** mit Lua `fn:setCompilationType(1|2)` in `OnBeforeCompilation()` zwar `Ändern [M]` bzw. `Ändern [U]` und ändern `fn:compilationType()` — **das kompilierte `.vmp0` bleibt aber überraschenderweise auf Virtualization-Größe!** (10× `VMProtectBegin` mit Lua `ct=1`: `.vmp0` Raw = **1.746.432 B**, identisch zu `V` = 1.745.920 B; Lua `ct=2`: **1.746.944 B**).
   - **Erst XML `<Procedure MapAddress="..." Options="0" CompilationType="0|1|2"/>` auf generischen Markern schaltet die Kompilierung *tatsächlich* um** — belegt durch `Lade [M]/[V]/[U]` **und** die realen `.vmp0`-Sprünge auf 10 Markern: `ct=1` (`M`) = **1.638.912 B** (**−107,5 KB**), `ct=0` (`V`) = **1.746.432 B**, `ct=2` (`U`) = **1.828.352 B** (**+81,9 KB**)!
2. **Ganzfunktions-Marker (`VMProtectFunction*`):**
   - Auf der **exportierten** Funktion `fn07_fold_hwid_and_disk` werden **alle 4 Varianten** (`VMProtectFunction`, `...Virtualization`, `...Mutation`, `...Ultra`) in **allen 4 Symbol-Modi** (`-g`, `-Wl,-Map=...`, `-s`, `-s + .map`) sauber als `180001E01 fn07_fold_hwid_and_disk` erkannt — sogar komplett gestrippt (`19.456 B`, `syms=0`, `dbg=0`, keine `.map`).
   - Gegenprobe auf der **nicht exportierten** `static`-Funktion `read_reg_string_a`: **scheitert in allen 3 Modi (`-g`, GNU `.map`, `-s`)** mit `Lade [V] ???????? VMProtectFunction "8000149B"` und `[Warnung] Funktion "VMProtectFunction "8000149B"" wurde nicht` — obwohl `read_reg_string_a` in `.pdata`, COFF-Symbolen, 9 `.debug_*`-Sections und GNU-`.map` vorhanden ist. Auf MinGW-PE löst VMProtect 3.12.0 `VMProtectFunction*()` somit **ausschließlich über `.edata` (Exports)** auf (weder DWARF noch GNU-ld-`.map`).
3. **Compiler-Flags (`-O0`, `-O1`, `-O2`, `-O3`, `-Os`, Frame-Pointer):**
   - **`-O3`** entrollt die beiden CRC32-Schleifen in `fn07` **72-fach** (`8 + 8×8` Vorkommen von `0xedb88320`), bläht `fn07` von **279 B** (`-O1`) auf **1.525 B** (**557 Instruktionen**, Faktor **5,5×**) auf und hebt die geschützte DLL reproduzierbar auf **2.090.496–2.091.520 B** (`.vmp0` Raw = **1.665.024–1.665.536 B**, **+19 KB `.vmp0`** über `-O1`, **+23 KB** über `-Os -fomit-frame-pointer`).
   - **`-Os`** erzeugt den kleinsten Code (`.text` **8.400 B**, `fn07` **259 B** bzw. **251 B** ohne Frame-Pointer, **0 B NOPs**).
   - **`-fomit-frame-pointer`** gibt `rbp` als GPR frei, spart in `fn07` `push/pop r12` + `lea rbp,[rsp+0x20]` (**−11 B** bei `-O1`/`-O2`, **−8 B** bei `-Os`); VMProtect erkennt den Marker in **allen 8 Varianten** fehlerfrei.
4. **Patch-Vorschlag (nicht angewendet):** Ein bloßer Wechsel auf `VMProtectBegin` in `vmp_markers.h` reicht **nicht**, weil `protect.sh` bisher Lua `fn:setCompilationType()` nutzt. Abschnitt 3 liefert einen konkreten Unified-Diff für `vmp_markers.h`, `Makefile` und `protect.sh` (`VMP_MARKER_STYLE=explicit|generic|function` + XML-`<Procedures>`-Erzeugung).

---

## 1. Generische Marker (`VMProtectBegin`) und Ganzfunktions-Marker (`VMProtectFunction*`)

### 1.1 Steuerung über Lua (`OnBeforeCompilation`) vs. XML (`<Procedures>`)

Referenzwert **0 Marker** (`vmp_c_demo.dll`, `OPT_PACK=0`, `332288`, aus Welle 1): Gesamt **2.058.240 B**, `.vmp0` Raw = **1.636.352 B**, `.vmp2` Raw = **401.408 B**.

#### A) Einzelmarker `fn07` (`VMP_TARGET_FN=7`, Input `137.775 B` generisch / `137.291 B` explizit)

| Test | Marker im Quellcode | Steuerweg | `Lade`-Typ → Lua/XML-Typ | `Ändern`-Zeile | Output (B) | `.vmp0` VSize / Raw (B) | `.vmp2` Raw (B) | `EntryPoint` |
|---|---|---|---|---|---:|---:|---:|---|
| `g1_fn07_keep` | `VMProtectBegin` | `protect.sh` `keep` | `[V]` → `virtualization` | 0 | 2.066.432 | 1.644.367 / 1.644.544 | 400.896 | `0x1d59db` |
| `g1_fn07_virt` | `VMProtectBegin` | Lua `ct=0` | `[V]` → `virtualization` | 0 | 2.066.432 | 1.644.353 / 1.644.544 | 400.896 | `0x1d4fa1` |
| `g1_fn07_mut` | `VMProtectBegin` | Lua `ct=1` | `[V]` → `mutation` | **1 (`[M]`)** | 2.066.432 | 1.644.502 / 1.644.544 | 400.896 | `0x1aeece` |
| `g1_fn07_ultra` | `VMProtectBegin` | Lua `ct=2` | `[V]` → `ultra` | **1 (`[U]`)** | 2.072.064 | 1.646.739 / 1.647.104 | 403.968 | `0x1b9951` |
| `xml_gen_ct0` | `VMProtectBegin` | **XML `ct=0`** | `[V]` → `ct=0` (`V`) | 0 | 2.064.896 | 1.643.454 / 1.643.520 | 400.384 | `0x1ceebf` |
| `xml_gen_ct1` | `VMProtectBegin` | **XML `ct=1`** | **`[M]` → `ct=1` (`M`)** | 0 | **2.059.776** | 1.637.069 / **1.637.376** | 401.408 | `0x1f1278` |
| `xml_gen_ct2` | `VMProtectBegin` | **XML `ct=2`** | **`[U]` → `ct=2` (`U`)** | 0 | **2.075.648** | 1.652.153 / **1.652.224** | 402.432 | `0x1e8560` |
| `xml_exp_ct1` | `VMProtectBeginVirtualization` | XML `ct=1` | `[V]` → **`ct=0` (ignoriert)** | 0 | 2.071.552 | 1.646.995 / 1.647.104 | 403.456 | `0x1be99c` |
| `xml_exp_ct2` | `VMProtectBeginVirtualization` | XML `ct=2` | `[V]` → **`ct=0` (ignoriert)** | 0 | 2.066.944 | 1.644.598 / 1.645.056 | 400.896 | `0x1ac4ac` |

*(Einzelmarker-Effekte überlappen teilweise mit ~8 KB Randomisierung — den eindeutigen Beweis liefert die 10-Marker-Matrix unten.)*

#### B) Alle 10 Marker (`all_generic.dll`, `10× VMProtectBegin`) — Beweis Lua-No-Op vs. XML-Wirkung

| Test | Steuerweg | `Lade`-Typ / `Ändern`-Zeilen | Output (B) | Δ vs. 0M (B) | `.vmp0` VSize / Raw (B) | Δ `.vmp0` vs. 0M (B) | `.vmp2` Raw (B) | Effektiv kompilierter Modus |
|---|---|---|---:|---:|---:|---:|---:|---|
| `g1_all_keep` | `protect.sh` `keep` | `10× [V]` / 0 | 2.173.440 | +115.200 | 1.748.246 / 1.748.480 | +112.128 | 402.944 | **V** (Default) |
| `g1_all_virt` | Lua `ct=0` | `10× [V]` / 0 | 2.168.320 | +110.080 | 1.745.692 / 1.745.920 | +109.568 | 400.384 | **V** |
| `g1_all_mut` | Lua `ct=1` (`OnBeforeCompilation`) | `10× [V]` / **10 (`Ändern [M]`)** | **2.169.344** | **+111.104** | 1.746.012 / **1.746.432** | **+110.080** | 400.896 | **weiterhin V!** *(Lua wirkungslos!)* |
| `lua_events_test` | Lua `ct=1` + `setNeedCompile(true)` | `10× [V]` / `fn1 ct=1` | **2.168.832** | **+110.592** | 1.745.532 / **1.745.920** | **+109.568** | — | **weiterhin V!** *(auch mit `setNeedCompile`)* |
| `g1_all_ultra` | Lua `ct=2` (`OnBeforeCompilation`) | `10× [V]` / **10 (`Ändern [U]`)** | **2.170.880** | **+112.640** | 1.746.694 / **1.746.944** | **+110.592** | 401.920 | **weiterhin V!** *(Lua wirkungslos!)* |
| `xml_all_ct0` | **XML `ct=0`** | **`10× Lade [V]`** / 0 | **2.169.856** | **+111.616** | 1.746.393 / **1.746.432** | **+110.080** | 401.408 | **echt V** *(≈ Welle 1 `all_src_virt`: 1.748.992)* |
| `xml_all_ct1` | **XML `ct=1`** | **`10× Lade [M]`** / 0 | **2.061.824** | **+3.584** | 1.638.774 / **1.638.912** | **+2.560** | 400.896 | **echt M** *(≈ Welle 1 `all_src_mut`: 1.637.888)* |
| `xml_all_ct2` | **XML `ct=2`** | **`10× Lade [U]`** / 0 | **2.250.752** | **+192.512** | 1.828.240 / **1.828.352** | **+192.000** | 400.384 | **echt U** *(≈ Welle 1 `all_src_ultra`: 1.831.424)* |

*(Zusatztest `lua_all_mut_check`: `OnAfterCompilation()` sieht `inputArchitecture() == nil`, wodurch das Diagnoseskript `rc=1` lieferte; `.vmp0` war dennoch `1.750.016 B` — erneut V-Größe. Unbenutzter `<Procedure>`-Eintrag in XML [`xml_unused_proc`] erzeugt `[Warnung] Funktion "VMProtectMarker "fn01_fetch_and_store_hwid"" wurde nicht`, kompiliert aber den passenden Marker `fn07` korrekt als `[M]` → `2.060.288 B`.)*

### 1.2 Ganzfunktions-Marker (`VMProtectFunction*`) — Symbol-Anforderungen und Steuerbarkeit

In temporären Kopien von `sys_ops.c` wurde `VMProtectFunction*()` direkt an den Anfang von `fn07_fold_hwid_and_disk` (vor dem Null-Check, ohne `VMP_END(7)`) gesetzt. Ungeschützt (`-O1 -g`): `fn07` schrumpft gegenüber `VMP_BEGIN_VIRT` von 310 B auf **272 B** (1 Call auf `0x1e1c` statt 2 Calls + String in `.rdata`).

**Beobachtung zu den Build-Modi:** `-g` → 137.587–137.615 B (`std=18.432`, `dbg(9)=85.504`, `syms=1.461`); `-Wl,-Map=...` (ohne `-g` auf `sys_ops.c`) → 117.295–117.323 B (`dbg(9)=65.536` aus `libgcc`/`libmingw`, `syms=1.443`); `-s` und `-s -Wl,-Map=...` → **19.456 B** (`dbg(0)=0`, `syms=0`).

| Variante (`fn07`, exportiert) | Modus (`-g` / `.map` / `-s` / `-s+.map`) | CLI-Erkennung | Output (B) | `.vmp0` Raw (B) | `.vmp2` Raw (B) | `EntryPoint` |
|---|---|---|---:|---:|---:|---|
| `VMProtectFunction` (`keep`) | `-g` | `Lade [V] 180001E01 fn07_fold_hwid_and_disk` | 2.066.432 | 1.645.568 | 399.872 | `0x1c15df` |
| `VMProtectFunction` (`keep`) | `.map` | `Lade [V] 180001E01 fn07_fold_hwid_and_disk` | 2.066.944 | 1.646.080 | 399.872 | `0x1c8518` |
| `VMProtectFunction` (`keep`) | `-s` | `Lade [V] 180001E01 fn07_fold_hwid_and_disk` | 2.068.480 | 1.646.592 | 401.408 | `0x1e2aff` |
| `VMProtectFunction` (`keep`) | `-s + .map` | `Lade [V] 180001E01 fn07_fold_hwid_and_disk` | 2.066.944 | 1.646.080 | 400.384 | `0x1dcc07` |
| `VMProtectFunctionVirtualization` (`keep`) | `-g` / `.map` / `-s` / `-s+.map` | `Lade [V] 180001E01 fn07_fold_hwid_and_disk` | 2.072.064 / 2.070.016 / 2.067.968 / 2.068.992 | 1.648.640 / 1.647.104 / 1.646.592 / 1.647.104 | 400.896–402.432 | alle `.vmp2` |
| `VMProtectFunctionMutation` (`keep`) | `-g` / `.map` / `-s` / `-s+.map` | `Lade [M] 180001E01 fn07_fold_hwid_and_disk` | 2.066.944 / 2.062.336 / 2.061.824 / 2.057.728 | 1.640.960 / 1.638.400 / 1.638.400 / 1.636.352 | 400.896–404.992 | alle `.vmp2` |
| `VMProtectFunctionUltra` (`keep`) | `-g` / `.map` / `-s` / `-s+.map` | `Lade [U] 180001E01 fn07_fold_hwid_and_disk` | 2.080.768 / 2.078.208 / 2.076.160 / 2.079.744 | 1.657.344 / 1.656.320 / 1.654.272 / 1.657.344 | 400.896–402.432 | alle `.vmp2` |

**Steuerbarkeit von `VMProtectFunction*` & Gegenprobe auf `static`-Funktion:**

| Test | Ziel / Modus | CLI-Log | Output (B) | `.vmp0` Raw (B) | Bewertung |
|---|---|---|---:|---:|---|
| `wf_gen_g_mut` | `fn07`, `VMProtectFunction` + Lua `ct=1` | `Ändern [M]` → `mutation` | 2.071.552 | 1.648.128 | Lua-Anzeige wechselt, `.vmp0` bleibt auf V-Niveau! |
| `wf_gen_g_ultra` | `fn07`, `VMProtectFunction` + Lua `ct=2` | `Ändern [U]` → `ultra` | 2.071.552 | 1.648.128 | dito |
| **`xml_wf_gen_ct1`** | `fn07`, `VMProtectFunction` + **XML `ct=1`** | **`Lade [M] 180001E01 fn07_fold_hwid_and_disk`** | **2.062.336** | **1.638.400** | **Wirksam!** Identisch zu `fn07_src_mut` (Welle 1) |
| `wf_virt_g_mut` | `fn07`, `VMProtectFunctionVirtualization` + Lua `ct=1` | kein `Ändern`, bleibt `virtualization` | 2.067.968 | 1.646.080 | expliziter Marker sperrt Override |
| `static_wf_g` | `static read_reg_string_a`, `-g` | `Lade [V] ???????? VMProtectFunction "8000149B"` + 2 Warnungen | 2.063.360 | 1.638.912 | **nicht geschützt** (trotz `.pdata` + COFF + DWARF!) |
| `static_wf_map` | `static read_reg_string_a`, GNU `.map` | identisch (`"8000149B"` + 2 Warnungen) | 2.062.336 | 1.637.888 | **nicht geschützt** (GNU-ld-`.map` wird ignoriert) |
| `static_wf_strip` | `static read_reg_string_a`, `-s` | identisch (`"8000149B"` + 2 Warnungen) | 2.061.312 | 1.637.888 | **nicht geschützt** |

*Konkrete Warnungen bei `static_wf_*`:* `[Warnung] Functions for protection not selected` sowie `[Warnung] Funktion "VMProtectFunction "8000149B"" wurde nicht` (im deutschen Locale abgeschnitten). In `static_wf_g.dll` ist `read_reg_string_a` (`0x180001480`–`0x1800015c7`) sowohl in `.pdata` (`0x7054`) als auch in der COFF-Symboltabelle (`nm`) vorhanden — VMProtect 3.12.0 benötigt bei MinGW-PE-DLLs für `VMProtectFunction*()` also zwingend einen **Export-Namen** in `.edata` (oder ein unterstütztes PDB/MSVC-MAP-Format).

---

## 2. Compiler-Flags (`-O0`, `-O1`, `-O2`, `-O3`, `-Os` & Frame-Pointer)

Alle Builds mit identischen Makefile-Basisflags (`-std=c11 -Wall -Wextra -Werror -Wno-unknown-pragmas -g -DUSE_VMP_SDK -DVMP_TARGET_FN=7`, expliziter `VMP_BEGIN_VIRT`), anschließend `protect.sh` (`OPT_PACK=0`, `Options=332288`, `COMPILATION_MODE=virtualization`).

### 2.1 Ungeschützte Builds (`sys_ops.c` → DLL)

| Build-Flags | Datei (B) | Std inkl. `.eh_frame` (B) | 9 `.debug_*` (B) | `.text` V / R (B) | `fn07` RVA | `fn07` `code` / `non_nop` (B) | `in_nop` / `tail` (B) | `fn07` Insn. | Marker-Aufrufe (`Begin` / `End`) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| `-O0 -fno-omit-fp` | 132.366 | 20.992 | 76.800 | 11.312 / 11.776 | `0x2448` | **400 / 400** | 0 / 0 | 110 | indirekt `mov rax,[rip]; call rax` (`0x2489` / `0x25c4`) |
| `-O1 -fno-omit-fp` | 137.291 | 18.432 | 84.992 | 9.376 / 9.728 | `0x1e01` | 310 / **279** | 31 / 0 | 88 | direkt `call [rip]` (`0x1e40` / `0x1f10`) |
| `-O1 -fomit-fp` | 137.291 | 18.432 | 84.992 | 9.440 / 9.728 | `0x1e46` | 303 / **268** | 35 / 0 | 85 | direkt `call [rip]` (`0x1e7e` / `0x1f50`) |
| `-O2 -fno-omit-fp` | 137.827 | 18.432 | 85.504 | 9.312 / 9.728 | `0x1e20` | 308 / **272** | 36 / 12 | 89 | direkt `call [rip]` (`0x1e5f` / `0x1f30`) |
| `-O2 -fomit-fp` | 137.827 | 18.432 | 85.504 | 9.376 / 9.728 | `0x1de0` | 306 / **261** | 45 / 14 | 87 | direkt `call [rip]` (`0x1e18` / `0x1ef0`) |
| **`-O3 -fno-omit-fp`** | **196.707** | 20.480 | **142.336** | **11.360 / 11.776** | `0x1e20` | **1.528 / 1.525** | 3 / 8 | **557** | direkt `call [rip]` (`0x1e5f` / `0x23f3`) |
| `-Os -fno-omit-fp` | 135.615 | 17.408 | 83.968 | **8.400 / 8.704** | `0x1b6c` | 259 / **259** | 0 / 0 | 82 | direkt `call [rip]` (`0x1bab` / `0x1c55`) |
| **`-Os -fomit-fp`** | 136.127 | 17.408 | 84.480 | **8.400 / 8.704** | `0x1b6c` | 251 / **251** | 0 / 0 | **79** | direkt `call [rip]` (`0x1ba4` / `0x1c4f`) |

*(In allen 8 Builds beträgt `/4` `.eh_frame` exakt 512 B Raw; `NOINLINE` auf `fn01..fn10` bleibt durchgehend wirksam. Bei `-O3` enthält `fn07` **72×** die CRC32-Konstante `0xedb88320` — beide inneren Schleifen [8 Bit für `hwid[i]` und 8×8 Bit für `total_bytes`] wurden vollständig entrollt.)*

### 2.2 Reaktion nach `protect.sh` (`OPT_PACK=0`, `Options=332288`)

| Build-Flags | CLI-Marker-Zeile | Output (B) | `.text` V / R (B) | `.vmp0` VSize / Raw (B) | `.vmp2` Raw (B) | `EntryPoint` | `fn07`-Export (`.text`) |
|---|---|---:|---:|---:|---:|---|---|
| `-O0 -fno-omit-fp` | `Lade [V] 180002490` | 2.077.184 | 11.312 / 11.776 | 1.650.357 / 1.650.688 | 402.944 | `0x1b6e46` | `0x2448` |
| `-O1 -fno-omit-fp` | `Lade [V] 180001E40` | 2.070.528 | 9.376 / 9.728 | 1.646.130 / 1.646.592 | 402.944 | `0x1ab914` | `0x1e01` |
| `-O1 -fomit-fp` | `Lade [V] 180001E7E` | 2.065.920 | 9.440 / 9.728 | 1.644.361 / 1.644.544 | 400.384 | `0x1eea96` | `0x1e46` |
| `-O2 -fno-omit-fp` | `Lade [V] 180001E5F` | 2.068.992 | 9.312 / 9.728 | 1.645.555 / 1.645.568 | 402.432 | `0x1a70ac` | `0x1e20` |
| `-O2 -fomit-fp` | `Lade [V] 180001E18` | 2.066.432 | 9.376 / 9.728 | 1.644.084 / 1.644.544 | 400.896 | `0x1e2d04` | `0x1de0` |
| **`-O3 -fno-omit-fp` (r1)** | `Lade [V] 180001E5F` | **2.091.520** | 11.360 / 11.776 | 1.665.076 / **1.665.536** | 402.944 | `0x1cdc3c` | `0x1e20` |
| **`-O3 -fno-omit-fp` (r2)** | `Lade [V] 180001E5F` | **2.090.496** | 11.360 / 11.776 | 1.664.985 / **1.665.024** | 402.432 | `0x1ff021` | `0x1e20` |
| `-Os -fno-omit-fp` | `Lade [V] 180001BAB` | 2.069.504 | 8.400 / 8.704 | 1.646.300 / 1.646.592 | 402.944 | `0x1acee9` | `0x1b6c` |
| `-Os -fomit-fp` | `Lade [V] 180001BA4` | 2.060.800 | 8.400 / 8.704 | 1.641.958 / 1.641.984 | 398.848 | `0x1beffa` | `0x1b6c` |

**Bewertung:**
- Alle 8 Flag-Kombinationen kompilieren fehler- und warnungsfrei (`rc=0`); das Weglassen von `-fno-omit-frame-pointer` stört die Marker-Erkennung **nicht**, sondern verkleinert `fn07` um 8–11 B (ohne `r12`-Sicherung).
- Zwischen `-O0`, `-O1`, `-O2` und `-Os` (2.060,8–2.077,2 KB) dominiert bei 1 Marker noch die ~8-KB-Randomisierung von VMProtect.
- **`-O3`** sticht durch den Wiederholungslauf (**2.091.520** vs. **2.090.496 B**, Δ nur 1.024 B!) eindeutig als echtes Signal hervor: Das 72-fache Schleifen-Unrolling vergrößert den virtualisierten Bytecode in `.vmp0` messbar um **~+19 KB** gegenüber `-O1` (bzw. **~+23 KB** gegenüber `-Os -fomit-fp`).

---

## 3. Konkreter Patch-Vorschlag (noch **nicht** angewendet!)

Damit `COMPILATION_MODE=virtualization|mutation|ultra` in `protect.sh` tatsächlich wirksam wird, müssen **zwei** Voraussetzungen erfüllt sein:
1. **Generische Marker** (`VMProtectBegin(name)` oder `VMProtectFunction()` für exportierte Funktionen) über `VMP_MARKER_STYLE=explicit|generic|function`.
2. **XML-`<Procedures>`** in der generierten `.vmp`-Datei statt Lua `fn:setCompilationType()` (da Lua in VMProtect 3.12.0 Demo CLI `.vmp0` nicht umschaltet).

### 3.1 `vmp_markers.h`

```diff
--- a/vmp_markers.h
+++ b/vmp_markers.h
@@ -16,20 +16,45 @@
 #ifndef VMP_TARGET_FN
 #define VMP_TARGET_FN 7
 #endif
 
+/* 0 = explicit (BeginMutation/Virt/Ultra), 1 = generic (Begin), 2 = function (VMProtectFunction) */
+#ifndef VMP_MARKER_STYLE
+#define VMP_MARKER_STYLE 0
+#endif
+
 #define VMP_FN_ENABLED(id) ((VMP_TARGET_FN) == 0 || (VMP_TARGET_FN) == (id))
 
-#define VMP_BEGIN_MUT(id, name) \
-    do { if (VMP_FN_ENABLED(id)) VMProtectBeginMutation(name); } while (0)
+#if (VMP_MARKER_STYLE) == 1
+#define VMP_BEGIN_MUT(id, name)   do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)
+#define VMP_BEGIN_VIRT(id, name)  do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)
+#define VMP_BEGIN_ULTRA(id, name) do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)
+#define VMP_END(id)               do { if (VMP_FN_ENABLED(id)) VMProtectEnd(); } while (0)
+#elif (VMP_MARKER_STYLE) == 2
+/* Hinweis: auf MinGW-PE nur fuer exportierte Funktionen aufloesbar (.edata)! */
+#define VMP_BEGIN_MUT(id, name)   do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)
+#define VMP_BEGIN_VIRT(id, name)  do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)
+#define VMP_BEGIN_ULTRA(id, name) do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)
+#define VMP_END(id)               ((void)0)
+#else
+#define VMP_BEGIN_MUT(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectBeginMutation(name); } while (0)
 
 #define VMP_BEGIN_VIRT(id, name) \
     do { if (VMP_FN_ENABLED(id)) VMProtectBeginVirtualization(name); } while (0)
 
 #define VMP_BEGIN_ULTRA(id, name) \
     do { if (VMP_FN_ENABLED(id)) VMProtectBeginUltra(name); } while (0)
 
 #define VMP_END(id) \
     do { if (VMP_FN_ENABLED(id)) VMProtectEnd(); } while (0)
+#endif
```

*(Hinweis: Bei `VMP_MARKER_STYLE=2` bleibt `VMP_BEGIN_*` in `sys_ops.c` hinter dem Null-Check; für exakte Ganzfunktions-Platzierung vor dem Guard wäre optional eine eigene `VMP_FUNC_MARKER(id)`-Stelle direkt nach `{` sauberer — unser Test zeigte jedoch, dass VMProtect auch innerhalb des Funktionskörpers den Funktionsstart auflöst.)*

### 3.2 `Makefile`

```diff
--- a/Makefile
+++ b/Makefile
@@ -10,6 +10,16 @@
 VMP_LINUX_LIB := $(VMP_DIR)/Lib/Linux
 VMP_WIN_MINGW_LIB := $(VMP_DIR)/Lib/Windows/MinGW
 VMP_FN ?= 7
+VMP_MARKER_STYLE ?= explicit
+
+ifeq ($(VMP_MARKER_STYLE),explicit)
+VMP_STYLE_NUM := 0
+else ifeq ($(VMP_MARKER_STYLE),generic)
+VMP_STYLE_NUM := 1
+else ifeq ($(VMP_MARKER_STYLE),function)
+VMP_STYLE_NUM := 2
+else
+$(error Ungueltiger VMP_MARKER_STYLE='$(VMP_MARKER_STYLE)' (erlaubt: explicit | generic | function))
+endif
+VMP_STYLE_FLAG := -DVMP_MARKER_STYLE=$(VMP_STYLE_NUM)
 
 DLL_LDFLAGS := -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000
@@ -38,14 +48,14 @@
 so-sdk: $(SRC) $(HDRS)
 	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) -I$(VMP_INC) \
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I$(VMP_INC) \
 		-o $(SO_SDK) $(SRC) \
 		-L$(VMP_LINUX_LIB) -Wl,-rpath,$(VMP_LINUX_LIB) -lVMProtectSDK64 $(LDLIBS)
 
 so-sdk-all: $(SRC) $(HDRS)
 	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 -I$(VMP_INC) \
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I$(VMP_INC) \
 		-o $(SO_SDK_ALL) $(SRC) \
 		-L$(VMP_LINUX_LIB) -Wl,-rpath,$(VMP_LINUX_LIB) -lVMProtectSDK64 $(LDLIBS)
@@ -55,12 +65,12 @@
 dll-sdk: $(SRC) $(HDRS)
 	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) -I$(VMP_INC) \
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I$(VMP_INC) \
 		-o $(DLL_SDK) $(SRC) $(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a -ladvapi32 $(LDLIBS)
 
 dll-sdk-all: $(SRC) $(HDRS)
 	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 -I$(VMP_INC) \
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I$(VMP_INC) \
 		-o $(DLL_SDK_ALL) $(SRC) $(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a -ladvapi32 $(LDLIBS)
```

### 3.3 `protect.sh`

```diff
--- a/protect.sh
+++ b/protect.sh
@@ -55,32 +55,35 @@
 # Optionaler Vorab-Build: 0 | so | so-all | dll | dll-all (1 = alias fuer so)
 AUTO_BUILD="${AUTO_BUILD:-0}"
 VMP_FN="${VMP_FN:-7}"                          # Marker-Nummer fuer single-marker Build (1..10)
+VMP_MARKER_STYLE="${VMP_MARKER_STYLE:-explicit}" # explicit | generic | function
+VMP_PROCEDURES="${VMP_PROCEDURES:-}"           # optional: kommaseparierte MapAddress-Liste fuer XML
 
 case "$AUTO_BUILD" in
     0|"") ;;
     1|so)
-        make -C "$SCRIPT_DIR" so-sdk VMP_FN="$VMP_FN"
+        make -C "$SCRIPT_DIR" so-sdk VMP_FN="$VMP_FN" VMP_MARKER_STYLE="$VMP_MARKER_STYLE"
         ...
     so-all)
-        make -C "$SCRIPT_DIR" so-sdk-all
+        make -C "$SCRIPT_DIR" so-sdk-all VMP_MARKER_STYLE="$VMP_MARKER_STYLE"
         ...
     dll)
-        make -C "$SCRIPT_DIR" dll-sdk VMP_FN="$VMP_FN"
+        make -C "$SCRIPT_DIR" dll-sdk VMP_FN="$VMP_FN" VMP_MARKER_STYLE="$VMP_MARKER_STYLE"
         ...
     dll-all)
-        make -C "$SCRIPT_DIR" dll-sdk-all
+        make -C "$SCRIPT_DIR" dll-sdk-all VMP_MARKER_STYLE="$VMP_MARKER_STYLE"
         ...
 esac
```

Und für die XML-`<Procedures>`-Erzeugung (ersetzt das in 3.12.0 wirkungslose Lua `fn:setCompilationType()`):

```diff
--- a/protect.sh
+++ b/protect.sh
@@ -177,11 +180,41 @@
     printf '%s' "$s"
 }
 
+if [[ "$COMPILATION_MODE" != "keep" && "$VMP_MARKER_STYLE" == "explicit" ]]; then
+    echo "[!] Warnung: VMP_MARKER_STYLE=explicit sperrt Marker-Typen; COMPILATION_MODE='$COMPILATION_MODE' hat keine Wirkung." >&2
+    echo "    Tipp: VMP_MARKER_STYLE=generic (oder function fuer exportierte Funktionen) + passende VMP_PROCEDURES setzen." >&2
+fi
+
+PROCEDURES_XML=""
+if [[ "$MODE_NUM" -ge 0 && "$VMP_MARKER_STYLE" != "explicit" ]]; then
+    PROC_LIST="$VMP_PROCEDURES"
+    if [[ -z "$PROC_LIST" ]]; then
+        DEMO_FNS=(
+            fn01_fetch_and_store_hwid fn02_hash_hwid_param fn03_fetch_disk_into_struct
+            fn04_mix_disk_params fn05_derive_hwid_key_inplace fn06_fetch_system_score
+            fn07_fold_hwid_and_disk fn08_fetch_and_scramble_hostinfo
+            fn09_fetch_cpu_ram_fingerprint fn10_update_session_state
+        )
+        fmt_proc() {
+            if [[ "$VMP_MARKER_STYLE" == "function" ]]; then printf '%s' "$1"
+            else printf 'VMProtectMarker "%s"' "$1"; fi
+        }
+        if [[ "$AUTO_BUILD" == "so-all" || "$AUTO_BUILD" == "dll-all" ]]; then
+            for f in "${DEMO_FNS[@]}"; do PROC_LIST+="${PROC_LIST:+,}$(fmt_proc "$f")"; done
+        elif [[ "$AUTO_BUILD" == "1" || "$AUTO_BUILD" == "so" || "$AUTO_BUILD" == "dll" ]]; then
+            PROC_LIST="$(fmt_proc "${DEMO_FNS[$((VMP_FN - 1))]}")"
+        fi
+    fi
+    if [[ -n "$PROC_LIST" ]]; then
+        PROCEDURES_XML=$'\t\t<Procedures>\n'
+        IFS=',' read -r -a _procs <<< "$PROC_LIST"
+        for p in "${_procs[@]}"; do
+            PROCEDURES_XML+=$'\t\t\t<Procedure MapAddress="'"$(xml_escape "$p")"$'" Options="0" CompilationType="'"$MODE_NUM"$'"/>\n'
+        done
+        PROCEDURES_XML+=$'\t\t</Procedures>\n'
+    fi
+fi
+
 cat > "$VMP_PROJECT_FILE" <<EOF
 <?xml version="1.0" encoding="UTF-8"?>
 <Document>
 	<Protection InputFileName="$(xml_escape "$INPUT_ABS")" OutputFileName="$(xml_escape "$OUTPUT_ABS")" Options="$OPTIONS_MASK" CheckKernelDebugger="$CHECK_KDBG_XML" CompressionMode="$COMP_MODE_XML" VMCodeSectionName="$(xml_escape "$VM_SECTION_NAME")" VMExecutorCount="$VM_EXECUTOR_COUNT" LicenseDataFileName="" WaterMarkName="$(xml_escape "$WATERMARK")" RunParameters="">
+${PROCEDURES_XML}	</Protection>
 	<DLLBox/>
 	<Script IncludedInCompilation="true"></Script>
 </Document>
 EOF
```

Und im Lua-Block (`.vms`) das irrelevante `fn:setCompilationType($MODE_NUM)` entfernen, damit die Log-Ausgabe nicht fälschlich `Ändern [M]/[U]` suggeriert, während `.vmp0` unverändert bleibt:

```diff
--- a/protect.sh
+++ b/protect.sh
@@ -205,9 +238,6 @@
     print(string.format("[Lua] Options=%d | Erkannte Marker/Funktionen=%d | Modus=$COMPILATION_MODE", core:options(), funcs:count()))
     for i = 1, funcs:count() do
         local fn = funcs:item(i)
-        if $MODE_NUM >= 0 then
-            fn:setCompilationType($MODE_NUM)
-        end
         local cur = fn:compilationType()
         print(string.format("[Lua]   [%d] %s -> %s", i, fn:name(), MODE_NAMES[cur] or tostring(cur)))
     end
```

*(Hinweis: Auf **Linux ELF** sollte vor produktivem Einsatz des XML-Overrides geprüft werden, ob `VMProtectMarker "fn..."` bzw. Funktionsnamen im `<Procedures>`-Block dort analog zu PE reagieren — die Tests oben wurden ausschließlich auf Windows-PE durchgeführt. Bei `AUTO_BUILD=0` ohne `VMP_PROCEDURES` bliebe `<Procedures>` leer, um `[Warnung] ... wurde nicht` für ungenutzte Marker zu vermeiden.)*
