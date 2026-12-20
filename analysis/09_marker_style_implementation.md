# Welle 3: Umsetzung von `VMP_STYLE` und XML-`<Procedures>` in `vmp_markers.h`, `Makefile` und `protect.sh`

**Geänderte Dateien:** [vmp_markers.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h), [Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile), [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh).  
**Unverändert:** [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c), [sys_ops.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.h), `README.md`, `dist/`, `dist_win/`, bereits gebaute `.so`/`.dll` im Projektstamm sowie die Berichte `01`–`06`.  
**Test-/Verifikationsbasis:** Rein statisch (`bash -n`, `make -n`, 12 Temp-Builds mit `-std=c11 -Wall -Wextra -Werror`, `protect.sh` + `vmprotect_con` 3.12.0 Demo mit `OPT_PACK=0`, `Options=332288`) unter `analysis/_work_w3_markers/` (vor Abschluss gelöscht). **Keine Laufzeittests (kein `make test`, kein Wine), kein VMProtect-Disassembly.**

---

## 1. Zusammenfassung & Design-Entscheidungen

1. **`vmp_markers.h` (100 % abwärtskompatibel, `sys_ops.c` unverändert):**
   - Neue numerische Konstanten `VMP_MARKER_STYLE_EXPLICIT` (`0`, Default), `VMP_MARKER_STYLE_GENERIC` (`1`) und `VMP_MARKER_STYLE_FUNCTION` (`2`).
   - `explicit` (`0`): unverändert `VMProtectBeginMutation/Virtualization/Ultra(name)` + `VMProtectEnd()`.
   - `generic` (`1`): alle drei Makros expandieren zu `VMProtectBegin(name)` + `VMProtectEnd()`.
   - `function` (`2`): alle drei Makros expandieren zu `VMProtectFunction()`, `VMP_END(id)` wird zu `((void)0)` — alle 10 gepaarten Aufrufstellen in [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) (Zeilen 361–651) funktionieren dadurch ohne Änderung an `sys_ops.c`. Auf MinGW-PE löst VMProtect 3.12.0 `VMProtectFunction()` allerdings nur für exportierte Funktionen (`.edata`) auf (siehe [06_generic_markers_and_variants.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/06_generic_markers_and_variants.md)).
   - Ungültige Werte lösen ein `#error` zur Compile-Zeit aus.
2. **`Makefile`:**
   - Neue Variable `VMP_STYLE ?= explicit` (`explicit | generic | function`), gemappt auf `-DVMP_MARKER_STYLE=0|1|2`, durchgereicht an `so-sdk`, `so-sdk-all`, `dll-sdk`, `dll-sdk-all`.
   - Ungültige Werte brechen mit `$(error ...)` ab. Alle bestehenden Targets (`all`, `so`, `so-sdk`, `so-sdk-all`, `dll`, `dll-sdk`, `dll-sdk-all`, `all-libs`, `test`, `clean`, `distclean`) bleiben unverändert kompatibel.
3. **`protect.sh` — XML-`<Procedures>` statt wirkungslosem Lua `setCompilationType()` + Bugfix in `xml_escape()`:**
   - Neue Variablen `VMP_STYLE="${VMP_STYLE:-explicit}"` (Validierung + Durchreichung bei `AUTO_BUILD`) und `VMP_PROCEDURES="${VMP_PROCEDURES:-}"` (optional kommaseparierte `MapAddress`-Liste, die den Discovery-Lauf überspringt).
   - **Zweistufiges Verfahren bei `COMPILATION_MODE != keep` (0 s Overhead bei `keep` oder gesetztem `VMP_PROCEDURES`):**
     - *Pass 1 (Discovery):* `vmprotect_con` lädt das Binary mit einer minimalen `.vmp`/`.vms` in einem `mktemp -d`-Ordner, loggt je Eintrag `[VMP-DISC] <fn:name()>` und bricht unmittelbar vor `Kompiliere...` via `error("__VMP_DISCOVERY_DONE__")` ab (keine Ausgabedatei, funktioniert für beliebige PE- und ELF-Binaries ohne fest verdrahtete Funktionsliste). Ein fehlendes `__VMP_DISCOVERY_DONE__` führt sauber zum Abbruch (`exit 1`).
     - *Pass 2 (Kompilierung):* Schreibt die deduplizierten Einträge über `xml_escape()` als `<Procedures><Procedure MapAddress="..." Options="0" CompilationType="$MODE_NUM"/></Procedures>` in die `.vmp`-Datei.
   - **Lua-Skript (`.vms`) bereinigt:** Das irreführende `fn:setCompilationType($MODE_NUM)` wurde entfernt (siehe Welle 2: druckte `Ändern [M]/[U]` ohne Wirkung auf `.vmp0`). Stattdessen zählt Lua nach dem Laden Abweichungen (`cur ~= $MODE_NUM`) und gibt einen klaren `[Lua] Hinweis:` aus, falls explizite SDK-Marker den Override sperren.
   - **Wichtiger mitgefundener Bugfix in `xml_escape()`:** Die bisherige Implementierung `s="${s//\"/&quot;}"` expandiert in Bash 5.2+ (`shopt -s patsub_replacement`) das `&` im Ersatztext zum Match (`"`), sodass `VMProtectMarker "fn01_..."` zu `VMProtectMarker "quot;fn01_..."quot;` kaputt-escaped wurde — VMProtect konnte die XML-Projektdatei dann nicht parsen und fiel auf Defaults (`Pack=1`, `.vmp0` = `None` / ~1,14–1,23 MB) zurück! Ersetzt durch portables `sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'`.
   - `cleanup_temp()` wurde vor die Discovery verschoben und räumt `DISC_TMP_DIR` via `EXIT`-Trap garantiert auf.

---

## 2. Statische Verifikation

### 2.1 Syntax, `make -n` und Temp-Builds (`-std=c11 -Wall -Wextra -Werror`)

| Prüfung | Ergebnis |
|---|---|
| `bash -n protect.sh` | **OK** |
| `xml_escape` Unit-Test (`VMProtectMarker "a&b<c>d"`) | `VMProtectMarker &quot;a&amp;b&lt;c&gt;d&quot;` (**PASS**) |
| `make -n so-sdk` / `dll-sdk VMP_STYLE=generic` / `dll-sdk-all VMP_STYLE=function` | Durchreichung `-DVMP_MARKER_STYLE=0` / `1` / `2` bestätigt |
| `make -n dll-sdk VMP_STYLE=bogus` | Fehler wie erwartet: `Ungueltiger VMP_STYLE='bogus'` |
| `make -n all-libs` | 18 Zeilen, fehlerfrei |
| 12 Temp-Builds (`{fn07,all}_s{0,1,2}.{dll,so}`) mit `-std=c11 -Wall -Wextra -Werror` | **Alle 12 mit 0 Warnungen kompiliert** |

**Abwärtskompatibilität (`VMP_MARKER_STYLE=0` vs. bestehende Repo-Binaries):**
- `fn07_s0.dll` = **137.291 B** (`vmp_c_demo_sdk.dll` = 137.291 B), `all_s0.dll` = **141.297 B** (`vmp_c_demo_sdk_all.dll` = 141.297 B).
- `fn07_s0.so` = **48.112 B** (`libvmp_c_demo_sdk.so` = 48.112 B), `all_s0.so` = **50.120 B** (`libvmp_c_demo_sdk_all.so` = 50.120 B).
- Variantengrößen: `fn07_s1.dll` = 137.263 B, `fn07_s2.dll` = 137.075 B, `all_s1.dll` = 140.847 B, `all_s2.dll` = 138.611 B, `fn07_s1.so` = 48.080 B, `fn07_s2.so` = 47.912 B, `all_s1.so` = 49.912 B, `all_s2.so` = 49.176 B.

### 2.2 End-to-End-Prüfung mit dem aktualisierten `protect.sh` (`OPT_PACK=0`, `Options=332288`)

| Test | Input / Stil | `COMPILATION_MODE` / Zusatz | Discovery / `Lade`-Typ | Gesamtgröße (B) | `.vmp0` VSize / Raw (B) | `.vmp2` Raw (B) | `EntryPoint` | Status |
|---|---|---|---|---:|---:|---:|---|---|
| `pe_0m_mut` | `vmp_c_demo.dll` (0M) | `mutation` | 0 Einträge, `Warnung: not selected` | 2.064.384 | 1.639.471 / 1.639.936 | 403.968 | `0x1e2495` | `rc=0` OK |
| `pe_all_s0_mut` | `all_s0.dll` (`explicit`) | `mutation` | 10 gefunden, `5M/4V/1U` + **`[Lua] Hinweis: 5 ...`** | 2.108.416 | 1.684.852 / 1.684.992 | 401.408 | `0x1bc7c5` | `rc=0` OK |
| `pe_all_s1_keep` | `all_s1.dll` (`generic`) | `keep` | *(kein Pass 1)*, `10× Lade [V]` | 2.174.976 | 1.748.898 / 1.748.992 | 403.968 | `0x1d0f87` | `rc=0` OK |
| **`pe_all_s1_mut`** | `all_s1.dll` (`generic`) | **`mutation`** (`KEEP_CONFIG_FILES=1`) | 10 gefunden, **`10× Lade [M]`** | **2.060.288** | 1.638.347 / **1.638.400** | 399.872 | `0x1cae02` | **`M`** OK |
| **`pe_all_s1_virt`** | `all_s1.dll` (`generic`) | **`virtualization`** | 10 gefunden, **`10× Lade [V]`** | **2.167.808** | 1.745.182 / **1.745.408** | 400.384 | `0x20590d` | **`V`** OK |
| **`pe_all_s1_ultra`** | `all_s1.dll` (`generic`) | **`ultra`** | 10 gefunden, **`10× Lade [U]`** | **2.257.920** | 1.832.366 / **1.832.448** | 403.456 | `0x1e8d48` | **`U`** OK |
| `pe_all_s1_manual` | `all_s1.dll` (`generic`) | `mutation` + `VMP_PROCEDURES` | *(Discovery übersprungen)*, `10× Lade [M]` | 2.062.336 | 1.639.007 / 1.639.424 | 400.896 | `0x1b3a74` | `rc=0` OK |
| **`pe_all_s2_mut`** | `all_s2.dll` (`function`) | **`mutation`** | 10 gefunden, **`10× Lade [M]`** | **2.071.552** | 1.644.252 / **1.644.544** | 406.016 | `0x1b06a4` | **`M`** OK |
| **`pe_all_s2_virt`** | `all_s2.dll` (`function`) | **`virtualization`** | 10 gefunden, **`10× Lade [V]`** | **2.182.144** | 1.758.792 / **1.759.232** | 401.920 | `0x1d98ec` | **`V`** OK |
| **`pe_all_s2_ultra`** | `all_s2.dll` (`function`) | **`ultra`** | 10 gefunden, **`10× Lade [U]`** | **2.285.056** | 1.858.322 / **1.858.560** | 405.504 | `0x22a074` | **`U`** OK |

**Gegenprobe Linux ELF (`all_s1.so`, `generic`, `OPT_PACK=0`, `Options=332288`):**

| Test | `COMPILATION_MODE` | Discovery / `Lade`-Typ | Gesamtgröße (B) | `e_entry` | `LOAD[5]` (`VAddr`, `FileSiz`) |
|---|---|---|---:|---|---|
| **`elf_all_s1_mut`** | **`mutation`** | 10 gefunden, **`10× Lade [M]`** | **1.766.712** | `0x184227` | `0x16c050`, 257.968 B |
| **`elf_all_s1_virt`** | **`virtualization`** | 10 gefunden, **`10× Lade [V]`** | **1.901.968** | `0x195fc4` | `0x18c5f0`, 260.624 B |
| **`elf_all_s1_ultra`** | **`ultra`** | 10 gefunden, **`10× Lade [U]`** | **1.987.824** | `0x1c328d` | `0x1a1d00`, 258.816 B |

**Nachweis `M < V < U` eindeutig auf beiden Plattformen:**
- **PE `generic` (10× `VMProtectBegin`):** `.vmp0` Raw = **1.638.400 B** (`M`) < **1.745.408 B** (`V`, +107.008 B) < **1.832.448 B** (`U`, +87.040 B über `V` / +194.048 B über `M`). Keine Warnungen, Fehler oder Hinweise.
- **PE `function` (10× `VMProtectFunction`):** `.vmp0` Raw = **1.644.544 B** (`M`) < **1.759.232 B** (`V`, +114.688 B) < **1.858.560 B** (`U`, +99.328 B über `V` / +214.016 B über `M`). Alle 10 Exportfunktionen sauber erkannt.
- **ELF `generic` (10× `VMProtectBegin`):** Gesamtgröße = **1.766.712 B** (`M`) < **1.901.968 B** (`V`, +135.256 B) < **1.987.824 B** (`U`, +85.856 B über `V` / +221.112 B über `M`).
- **Alle PE-`.vmp2`-Flags** in sämtlichen 10 PE-Läufen einheitlich `0x68000060` (RX + `MEM_NOT_PAGED`), `.vmp1` = `200 / 512 B`.

*Beispiel generierte `.vmp` (`pe_all_s1_mut/all_s1.dll.vmp`, korrekt escaped):*
```xml
		<Procedures>
			<Procedure MapAddress="VMProtectMarker &quot;fn01_fetch_and_store_hwid&quot;" Options="0" CompilationType="1"/>
			...
		</Procedures>
```

---

## 3. Finale Unified Diffs

### 3.1 `vmp_markers.h`

```diff
--- a/vmp_markers.h
+++ b/vmp_markers.h
@@ -8,6 +8,9 @@
  * - SDK-Build (-DUSE_VMP_SDK):
  *     VMP_TARGET_FN = 1..10 -> genau eine Funktion markieren (passt zur Demo)
  *     VMP_TARGET_FN = 0     -> alle 10 Funktionen markieren
+ *     VMP_MARKER_STYLE = 0 (explicit, Default) -> BeginMutation/Virtualization/Ultra + End
+ *     VMP_MARKER_STYLE = 1 (generic)           -> VMProtectBegin(name) + End
+ *     VMP_MARKER_STYLE = 2 (function)          -> VMProtectFunction() (End = No-Op; auf MinGW-PE nur fuer Exporte)
  */
 #ifdef USE_VMP_SDK
 #include <stdbool.h>
@@ -17,8 +20,18 @@
 #define VMP_TARGET_FN 7
 #endif
 
+#define VMP_MARKER_STYLE_EXPLICIT 0
+#define VMP_MARKER_STYLE_GENERIC  1
+#define VMP_MARKER_STYLE_FUNCTION 2
+
+#ifndef VMP_MARKER_STYLE
+#define VMP_MARKER_STYLE VMP_MARKER_STYLE_EXPLICIT
+#endif
+
 #define VMP_FN_ENABLED(id) ((VMP_TARGET_FN) == 0 || (VMP_TARGET_FN) == (id))
 
+#if (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_EXPLICIT
+
 #define VMP_BEGIN_MUT(id, name) \
     do { if (VMP_FN_ENABLED(id)) VMProtectBeginMutation(name); } while (0)
 
@@ -31,6 +44,37 @@
 #define VMP_END(id) \
     do { if (VMP_FN_ENABLED(id)) VMProtectEnd(); } while (0)
 
+#elif (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_GENERIC
+
+#define VMP_BEGIN_MUT(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)
+
+#define VMP_BEGIN_VIRT(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)
+
+#define VMP_BEGIN_ULTRA(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)
+
+#define VMP_END(id) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectEnd(); } while (0)
+
+#elif (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_FUNCTION
+
+#define VMP_BEGIN_MUT(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)
+
+#define VMP_BEGIN_VIRT(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)
+
+#define VMP_BEGIN_ULTRA(id, name) \
+    do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)
+
+#define VMP_END(id) ((void)0)
+
+#else
+#error "Ungueltiger VMP_MARKER_STYLE (erlaubt: 0=explicit, 1=generic, 2=function)"
+#endif /* VMP_MARKER_STYLE */
+
 #else
```

### 3.2 `Makefile`

```diff
--- a/Makefile
+++ b/Makefile
@@ -10,6 +10,18 @@
 VMP_LINUX_LIB := $(VMP_DIR)/Lib/Linux
 VMP_WIN_MINGW_LIB := $(VMP_DIR)/Lib/Windows/MinGW
 VMP_FN ?= 7
+VMP_STYLE ?= explicit
+
+ifeq ($(VMP_STYLE),explicit)
+VMP_STYLE_NUM := 0
+else ifeq ($(VMP_STYLE),generic)
+VMP_STYLE_NUM := 1
+else ifeq ($(VMP_STYLE),function)
+VMP_STYLE_NUM := 2
+else
+$(error Ungueltiger VMP_STYLE='$(VMP_STYLE)' (erlaubt: explicit | generic | function))
+endif
+VMP_STYLE_FLAG := -DVMP_MARKER_STYLE=$(VMP_STYLE_NUM)
 
 DLL_LDFLAGS := -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000
 
@@ -38,13 +50,13 @@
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
@@ -55,12 +67,12 @@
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

### 3.3 `protect.sh` (Kernänderungen)

```diff
--- a/protect.sh
+++ b/protect.sh
@@ -55,6 +55,16 @@
 AUTO_BUILD="${AUTO_BUILD:-0}"
 VMP_FN="${VMP_FN:-7}"                          # Marker-Nummer fuer single-marker Build (1..10)
+VMP_STYLE="${VMP_STYLE:-explicit}"             # explicit | generic | function (nur fuer AUTO_BUILD)
+VMP_PROCEDURES="${VMP_PROCEDURES:-}"           # optional: kommaseparierte MapAddress-Liste (ueberspringt Discovery)
+
+case "$VMP_STYLE" in
+    explicit|generic|function) ;;
+    *)
+        echo "[-] Ungueltiger VMP_STYLE='$VMP_STYLE' (erlaubt: explicit | generic | function)" >&2
+        exit 1
+        ;;
+esac
```
- Alle 4 `AUTO_BUILD`-Fälle (`1|so`, `so-all`, `dll`, `dll-all`) reichen `VMP_STYLE="$VMP_STYLE"` an `make` durch.
- `xml_escape()`: `sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'` statt fehlerhafter Bash-5.2-`patsub_replacement`-Syntax.
- `cleanup_temp()` + `trap cleanup_temp EXIT` räumt `DISC_TMP_DIR` sowie (bei `KEEP_CONFIG_FILES!=1`) `.vmp`/`.vms` auf.
- Bei `MODE_NUM >= 0`: liest entweder `VMP_PROCEDURES` (kommasepariert, getrimmt) oder führt Pass-1-Discovery (`error("__VMP_DISCOVERY_DONE__")` vor `Kompiliere...`) aus, dedupliziert über `SEEN_PROCS` und generiert `<Procedures><Procedure MapAddress="..." Options="0" CompilationType="$MODE_NUM"/></Procedures>` in der `.vmp`.
- Im `.vms`-Skript: `fn:setCompilationType()` entfernt; stattdessen read-only Logging + `[Lua] Hinweis:` bei gesperrten expliziten SDK-Markern (`cur ~= $MODE_NUM`).
