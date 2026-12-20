# Welle 7: Audit-Fixes in `sys_ops.c`, `vmp_markers.h`, `Makefile` und `protect.sh`

**Umfang:** Minimale, zielgerichtete Umsetzung der verifizierten Befunde aus [17_code_and_tool_audit.md](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/analysis/17_code_and_tool_audit.md) für die vier Dateien `sys_ops.c`, `vmp_markers.h`, `Makefile` und `protect.sh`. **Keine** Laufzeittests (kein Wine, keine Ausführung von `.so`/`.dll`, kein `make test`), **kein** Disassembly von VMProtect-Binaries oder `.vmp*`-Sections.

**Unverändert gelassen:** `sys_ops.h` (Export-Signaturen `fn01`..`fn10` identisch), `README.md`, `test_so.py`, `dist/`, `dist_win/`, bestehende Root-Binaries (`*.so`, `*.dll`), `analysis/00_index.md` sowie Berichte `01`–`17` (und die von anderen Agenten bearbeiteten Dateien).

---

## 1. Umsetzungsübersicht (`C-01`..`C-08`, `S-01`..`S-05`, `M-01`..`M-02`)

| ID | Prio | Datei | Status | Änderung (Kurzfassung) |
|---|---|---|---|---|
| **C-01** | **P1** | [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) | **behoben** | `read_reg_string_a()`: `if (!out \|\| cap == 0) return 0;` und `out[0] = '\0'` vor `RegOpenKeyExA`; `DWORD`-Clamp (`max_dword = (size_t)(~(DWORD)0)`); bei Fehler `out[0] = '\0'`; bei Erfolg exakte Terminierung `out[term] = '\0'` mit `term = ((size_t)size < cap) ? (size_t)size : (cap - 1)`. Stack-Puffer `build[64] = {0}` und `cpu_name[256] = {0}` zusätzlich genullt. |
| **C-02** | **P2** | [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) | **dokumentiert** | Hinweis-Kommentar über `g_cached_hwid_hash` / `g_cached_hwid_raw` (Single-Thread-Demo-Design; parallele Aufrufe auf `fn01`/`fn10` müssen vom Aufrufer synchronisiert werden). API/Signaturen unverändert. |
| **C-03** | **P2** | [vmp_markers.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h) | **behoben** | Token-Pasting-Prüfung (`VMP_STYLE_CHECK_0/1/2`, `VMP_STYLE_CAT2`/`VMP_STYLE_CAT`) vor dem `#if`-Verzweiger: `#if !VMP_STYLE_CAT(VMP_STYLE_CHECK_, VMP_MARKER_STYLE)` löst `#error` aus. Akzeptiert `0`, `1`, `2` und `VMP_MARKER_STYLE_*`, lehnt undefinierte Tokens (`generic`, `function`, `explicit`), `99` und leere Werte hart ab. |
| **C-04** | **P3** | [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) | **behoben** | Defensive Guards `if (!host \|\| host_cap == 0 \|\| !os_name \|\| os_cap == 0 \|\| !arch \|\| arch_cap == 0) return;` am Anfang beider `read_host_pair_internal()`-Varianten (Windows & POSIX); redundantes Ternary `host_cap > 0 ? ... : 0` unter Windows bereinigt. |
| **C-05** | **P3** | [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) | **behoben** | `memset(&st, 0, sizeof(st));` vor `statvfs("/", &st)` in POSIX `read_sys_resources_internal()`. |
| **C-06** | **P3** | [vmp_markers.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h) | **behoben** | `#include <stdbool.h>` in `#ifndef __cplusplus` gekapselt (saubere Inklusion innerhalb eines `extern "C"`-Blocks aus C++). |
| **C-07** | **P3** | [vmp_markers.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/vmp_markers.h) | **dokumentiert** | Kommentar im `VMP_MARKER_STYLE_FUNCTION`-Zweig: `VMP_BEGIN_*` stehen in `sys_ops.c` teils hinter einem `NULL`-Guard; VMProtect löst bei `VMProtectFunction()` dennoch den Start der umgebenden exportierten Funktion auf. |
| **C-08** | **P3** | [sys_ops.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/sys_ops.c) | **behoben** | `(void)DisableThreadLibraryCalls(hinstDLL);` als bewusster Ignore des Rückgabewerts. |
| **S-01** | **P2** | [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh) | **behoben** | Neue optionale Variable `VMP_PROCEDURES_SEP`. Ohne expliziten Wert automatische Trenner-Erkennung in der Reihenfolge Newline (`$'\n'`) → `;` → `,`; Splitting per Parameter-Expansion statt `IFS=',' read` (erhält Kommas in Marker-/C++-Template-Namen, unterstützt CRLF sowie mehrzeichenige Trenner wie `\|\|`). |
| **S-02** | **P3** | [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh) | **behoben** | `xml_escape()` entfernt `\r` (`tr -d '\r'`), puffert mehrzeilige Eingaben per `sed -e ':a' -e '$!{N;ba}'` (vermeidet GNU-`sed`-Abbruch bei Einzeilern) und escaped `&`, `<`, `>`, `"`, `'` (`&apos;`) sowie eingebettete `\n` als `&#10;`. |
| **S-03** | **P3** | [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh) | **behoben** | `\|\| true` an die `EP="$(x86_64-w64-mingw32-objdump -p ... \| awk ... \|\| true)"`-Pipeline unter `set -euo pipefail` angehängt. |
| **S-04** | **P3** | [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh) | **behoben** | Statisches Discovery-Sentinel `"__VMP_DISCOVERY_DONE__"` ersetzt durch laufspezifisches `DISC_SENTINEL="__VMP_DISC_DONE_${RANDOM}_${$}__"`. |
| **S-05** | **P3** | [protect.sh](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/protect.sh) | **behoben** | Discovery-`.vmp` nutzt `Options="0"` und `CompressionMode="0"` statt `$OPTIONS_MASK`/`$COMP_MODE_XML`. |
| **M-01** | **P3** | [Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile) | **behoben** | `-I"$(VMP_INC)"`, `-L"$(VMP_LINUX_LIB)"`, `-Wl,-rpath,"$(VMP_LINUX_LIB)"` und `"$(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a"` in `so-sdk`, `so-sdk-all`, `dll-sdk`, `dll-sdk-all` gequotet (sicher bei Leerzeichen in `HOME`/`VMP_DIR`). |
| **M-02** | **P3** | [Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/Makefile) | **zurückgestellt** | Bewusst nicht als Prerequisite ergänzt: alle Targets sind `.PHONY` (kein Stale-Build-Risiko), und Make-Prerequisites splitten Leerzeichen in `VMP_DIR` — das würde `M-01` konterkarieren. |

**Diff-Umfang** (gegen Backup vor Welle 7): `sys_ops.c` `+31 / -8`, `vmp_markers.h` `+21 / -0`, `Makefile` `+8 / -8`, `protect.sh` `+43 / -8`.

---

## 2. Statische Verifikation (in `_work_w7_markers/`, vor Abschluss gelöscht)

### 2.1 Syntax, `make -n`, Builds, Präprozessor & Exporte

| Prüfung | Ergebnis |
|---|---|
| `bash -n protect.sh` | **PASS** (Exit 0) |
| `make -n so-sdk`, `dll-sdk VMP_STYLE=generic`, `dll-sdk-all VMP_STYLE=function`, `all-libs` | **PASS** |
| `make -n so-sdk dll-sdk VMP_DIR="/tmp/dir with spaces"` | **PASS** — `-I"/tmp/dir with spaces/Include/C"`, `-L"/tmp/dir with spaces/Lib/Linux"`, `-Wl,-rpath,"/tmp/dir with spaces/Lib/Linux"`, `"/tmp/dir with spaces/Lib/Windows/MinGW/VMProtectSDK64.a"` |
| `make -n dll-sdk VMP_STYLE=bogus` | **PASS** (erwartet abgelehnt: `Makefile:22: *** Ungueltiger VMP_STYLE='bogus'`) |
| Linux `gcc` & MinGW `x86_64-w64-mingw32-gcc` (`-std=c11 -Wall -Wextra -Werror`, MinGW zus. `-Wno-unknown-pragmas`) | **PASS (15/15 Builds, 0 Warnungen)**: `base.{so,dll}` (`47.616` / `136.253 B`), `all_s_{0,1,2}.{so,dll}` & `all_s_VMP_MARKER_STYLE_{EXPLICIT,GENERIC,FUNCTION}.{so,dll}` (paarweise bytegleich: `50.288`/`142.321`, `50.080`/`141.871`, `49.344`/`140.147 B`), `fn07_s1.dll` (`138.287 B`) |
| Negative `#error`-Tests (`gcc -std=c11 -E -DUSE_VMP_SDK -DVMP_MARKER_STYLE=...`) | **PASS (5/5 abgelehnt)** an `vmp_markers.h:46`: `generic`, `function`, `explicit`, `99`, `<empty>` |
| `g++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only` (`sys_ops.h` + `vmp_markers.h` in `extern "C"`, `VMP_MARKER_STYLE=1`) | **PASS** (`C-06`) |
| Export-Check (`base.dll` `.edata` Name-Table & `base.so` `nm -D --defined-only`) | **PASS** — alle 10 Exporte `fn01_fetch_and_store_hwid`..`fn10_update_session_state` unverändert |

### 2.2 Pure-Bash-Unit-Tests für `protect.sh` (`S-01`, `S-02`, `S-03`, `S-04`)

| Funktion / Fall | Ergebnis |
|---|---|
| `xml_escape("")`, `xml_escape("abc_123")` | **PASS** (`""`, `"abc_123"`) |
| `xml_escape("a&b<c>d\"e'f")` | **PASS** (`a&amp;b&lt;c&gt;d&quot;e&apos;f`) |
| `xml_escape("line1&\r\nline2<>\nline3\"")` | **PASS** (`line1&amp;&#10;line2&lt;&gt;&#10;line3&quot;`) |
| `xml_escape("foo\rbar")`, `xml_escape("\"a&b\"")` | **PASS** (`foobar`, `&quot;a&amp;b&quot;`; keine Bash-5.2-`patsub_replacement`-Regression) |
| `VMP_PROCEDURES`: Komma-Default (`"fn01, fn02 , fn01, ,fn03"`) | **PASS** (`fn01`, `fn02`, `fn03` — getrimmt & dedupliziert) |
| `VMP_PROCEDURES`: `;` mit Komma im Namen (`'VMProtectMarker "a,b"; VMProtectMarker "c" ; '`) | **PASS** (`VMProtectMarker "a,b"`, `VMProtectMarker "c"`) |
| `VMP_PROCEDURES`: Newline/CRLF mit Komma (`"foo<int,int>\r\n bar,baz \nfoo<int,int>"`) | **PASS** (`foo<int,int>`, `bar,baz`) |
| `VMP_PROCEDURES_SEP="\|"` / `";"` (einzelner Name mit Komma) / `"||"` (mehrzeichenig) | **PASS** (3/3) |
| `S-03`: `EP="$(false \| awk '/x/' \|\| true)"` unter `set -euo pipefail` | **PASS** (Exit 0, `EP=""`) |
| `S-04`: Fake-`vmprotect_con` liefert altes `__VMP_DISCOVERY_DONE__` | **PASS** (abgelehnt mit `[-] Marker-Discovery fehlgeschlagen`) |

### 2.3 Statische `protect.sh`-End-to-End-Prüfläufe (`all_s_1.dll`, `COMPILATION_MODE=mutation`, `OPT_PACK=0`)

| Lauf | Modus / `VMP_PROCEDURES` | Größe (Input → Output) | `.vmp0` / `.vmp1` / `.vmp2` (VSize) | `EP` (RVA) | CLI-Befund |
|---|---|---|---|---|---|
| **A (Auto-Discovery)** | leer → Discovery (`Options="0"`, `CompressionMode="0"`, zufälliges `DISC_SENTINEL`) | `141.871 → 2.072.576 B` | `1.643.920` (`0x191590`) / `200` (`0xc8`) / `405.508` (`0x63004`) | `0x1f40d4` | `10` `<Procedure>` in `.vmp`, **10× `Lade [M]`**, 10/10 Lua `-> mutation` |
| **B (Manuell `;`)** | `'VMProtectMarker "fn01_fetch_and_store_hwid"; VMProtectMarker "fn07_fold_hwid_and_disk"'` | `141.871 → 2.153.472 B` | `1.729.052` (`0x1a621c`) / `200` (`0xc8`) / `401.092` (`0x61ec4`) | `0x2059af` | Discovery übersprungen, **2** `<Procedure>` (`ct=1`), `fn01` & `fn07` **`[M]`**, übrige 8 **`[V]`** |

---

## 3. Kompakte Unified Diffs

### 3.1 `sys_ops.c` (`+31 / -8`)

```diff
@@ -20,15 +20,19 @@
 #include <unistd.h>
 #endif
 
-/* Interner Cache, der von fn01 befuellt und von fn10 gelesen wird */
+/*
+ * Interner Cache, der von fn01 befuellt und von fn10 gelesen wird.
+ * Hinweis (Demo-Design): nicht threadsicher; parallele Aufrufe auf fn01/fn10
+ * muessen durch den Aufrufer synchronisiert werden.
+ */
 static uint64_t g_cached_hwid_hash = 0;
 static char g_cached_hwid_raw[128] = {0};
 
 #ifdef _WIN32
 BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
     (void)lpvReserved;
     if (fdwReason == DLL_PROCESS_ATTACH) {
-        DisableThreadLibraryCalls(hinstDLL);
+        (void)DisableThreadLibraryCalls(hinstDLL);
     }
     return TRUE;
 }
@@ -80,18 +84,30 @@
 static int read_reg_string_a(HKEY root, const char *subkey, const char *value_name, char *out, size_t cap) {
+    if (!out || cap == 0) {
+        return 0;
+    }
+    out[0] = '\0';
+
     HKEY hkey = NULL;
     if (RegOpenKeyExA(root, subkey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) {
         return 0;
     }
     DWORD type = 0;
-    DWORD size = (DWORD)(cap > 0 ? cap - 1 : 0);
+    size_t max_bytes = cap - 1;
+    const size_t max_dword = (size_t)(~(DWORD)0);
+    if (max_bytes > max_dword) {
+        max_bytes = max_dword;
+    }
+    DWORD size = (DWORD)max_bytes;
     LONG rc = RegQueryValueExA(hkey, value_name, NULL, &type, (LPBYTE)out, &size);
     RegCloseKey(hkey);
-    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || cap == 0) {
+    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
+        out[0] = '\0';
         return 0;
     }
-    out[cap - 1] = '\0';
+    size_t term = ((size_t)size < cap) ? (size_t)size : (cap - 1);
+    out[term] = '\0';
     trim_newline(out);
     return out[0] != '\0';
 }
@@ -138,7 +154,10 @@
 static void read_host_pair_internal(char *host, size_t host_cap, char *os_name, size_t os_cap, char *arch, size_t arch_cap) {
-    DWORD n = (DWORD)(host_cap > 0 ? host_cap - 1 : 0);
+    if (!host || host_cap == 0 || !os_name || os_cap == 0 || !arch || arch_cap == 0) {
+        return;
+    }
+    DWORD n = (DWORD)(host_cap - 1);
@@ -185,7 +204,7 @@
-    char build[64];
+    char build[64] = {0};
@@ -194,7 +213,7 @@
-    char cpu_name[256];
+    char cpu_name[256] = {0};
@@ -292,6 +311,9 @@
 static void read_host_pair_internal(char *host, size_t host_cap, char *os_name, size_t os_cap, char *arch, size_t arch_cap) {
+    if (!host || host_cap == 0 || !os_name || os_cap == 0 || !arch || arch_cap == 0) {
+        return;
+    }
     if (gethostname(host, host_cap - 1) != 0) {
@@ -319,6 +341,7 @@
     struct statvfs st;
+    memset(&st, 0, sizeof(st));
     if (statvfs("/", &st) == 0 && st.f_blocks > 0) {
```

### 3.2 `vmp_markers.h` (`+21 / -0`)

```diff
@@ -13,7 +13,9 @@
 #ifdef USE_VMP_SDK
+#ifndef __cplusplus
 #include <stdbool.h>
+#endif
 #include "VMProtectSDK.h"
@@ -30,6 +32,20 @@
 #define VMP_FN_ENABLED(id) ((VMP_TARGET_FN) == 0 || (VMP_TARGET_FN) == (id))
 
+/*
+ * Absicherung gegen symbolische/undefinierte Werte wie -DVMP_MARKER_STYLE=generic
+ * (im C-Praeprozessor wuerde 'generic' sonst still zu 0 == explicit ausgewertet).
+ */
+#define VMP_STYLE_CHECK_0 1
+#define VMP_STYLE_CHECK_1 1
+#define VMP_STYLE_CHECK_2 1
+#define VMP_STYLE_CAT2(a, b) a##b
+#define VMP_STYLE_CAT(a, b)  VMP_STYLE_CAT2(a, b)
+
+#if !VMP_STYLE_CAT(VMP_STYLE_CHECK_, VMP_MARKER_STYLE)
+#error "Ungueltiger VMP_MARKER_STYLE (erlaubt: 0=explicit, 1=generic, 2=function oder VMP_MARKER_STYLE_*)"
+#endif
+
 #if (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_EXPLICIT
@@ -60,6 +76,11 @@
 #elif (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_FUNCTION
 
+/*
+ * Hinweis: In sys_ops.c stehen VMP_BEGIN_* teils hinter einem NULL-Guard;
+ * VMProtect loest bei VMProtectFunction() dennoch den Start der umgebenden
+ * exportierten Funktion auf.
+ */
 #define VMP_BEGIN_MUT(id, name) \
```

### 3.3 `Makefile` (`+8 / -8`)

```diff
@@ -50,15 +50,15 @@
 so-sdk: $(SRC) $(HDRS)
 	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I$(VMP_INC) \
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
 		-o $(SO_SDK) $(SRC) \
-		-L$(VMP_LINUX_LIB) -Wl,-rpath,$(VMP_LINUX_LIB) -lVMProtectSDK64 $(LDLIBS)
+		-L"$(VMP_LINUX_LIB)" -Wl,-rpath,"$(VMP_LINUX_LIB)" -lVMProtectSDK64 $(LDLIBS)
 
 so-sdk-all: $(SRC) $(HDRS)
 	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I$(VMP_INC) \
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
 		-o $(SO_SDK_ALL) $(SRC) \
-		-L$(VMP_LINUX_LIB) -Wl,-rpath,$(VMP_LINUX_LIB) -lVMProtectSDK64 $(LDLIBS)
+		-L"$(VMP_LINUX_LIB)" -Wl,-rpath,"$(VMP_LINUX_LIB)" -lVMProtectSDK64 $(LDLIBS)
@@ -67,13 +67,13 @@
 dll-sdk: $(SRC) $(HDRS)
 	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I$(VMP_INC) \
-		-o $(DLL_SDK) $(SRC) $(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a -ladvapi32 $(LDLIBS)
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
+		-o $(DLL_SDK) $(SRC) "$(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a" -ladvapi32 $(LDLIBS)
 
 dll-sdk-all: $(SRC) $(HDRS)
 	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
-		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I$(VMP_INC) \
-		-o $(DLL_SDK_ALL) $(SRC) $(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a -ladvapi32 $(LDLIBS)
+		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
+		-o $(DLL_SDK_ALL) $(SRC) "$(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a" -ladvapi32 $(LDLIBS)
```

### 3.4 `protect.sh` (`+43 / -8`)

```diff
@@ -56,7 +56,8 @@
-VMP_PROCEDURES="${VMP_PROCEDURES:-}"           # optional: kommaseparierte MapAddress-Liste (ueberspringt Discovery)
+VMP_PROCEDURES="${VMP_PROCEDURES:-}"           # optional: MapAddress-Liste (ueberspringt Discovery; Auto-Trenner: Newline, ';', sonst ',')
+VMP_PROCEDURES_SEP="${VMP_PROCEDURES_SEP:-}"   # optional: explizites Trennzeichen fuer VMP_PROCEDURES (z. B. ';', '|' oder Newline)
@@ -179,7 +180,13 @@
 xml_escape() {
-    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
+    printf '%s' "$1" | tr -d '\r' | sed -e ':a' -e '$!{N;ba}' \
+        -e 's/&/\&amp;/g' \
+        -e 's/</\&lt;/g' \
+        -e 's/>/\&gt;/g' \
+        -e 's/"/\&quot;/g' \
+        -e "s/'/\&apos;/g" \
+        -e 's/\n/\&#10;/g'
 }
@@ -214,8 +221,35 @@
     if [[ -n "$VMP_PROCEDURES" ]]; then
-        IFS=',' read -r -a _manual_procs <<< "$VMP_PROCEDURES"
+        _proc_sep="$VMP_PROCEDURES_SEP"
+        if [[ -z "$_proc_sep" ]]; then
+            if [[ "$VMP_PROCEDURES" == *$'\n'* ]]; then
+                _proc_sep=$'\n'
+            elif [[ "$VMP_PROCEDURES" == *';'* ]]; then
+                _proc_sep=';'
+            else
+                _proc_sep=','
+            fi
+        fi
+        _manual_procs=()
+        if [[ "$_proc_sep" == $'\n' ]]; then
+            while IFS= read -r p || [[ -n "$p" ]]; do
+                _manual_procs+=("$p")
+            done <<< "$VMP_PROCEDURES"
+        else
+            _rest="$VMP_PROCEDURES"
+            while :; do
+                if [[ "$_rest" == *"$_proc_sep"* ]]; then
+                    _manual_procs+=("${_rest%%"$_proc_sep"*}")
+                    _rest="${_rest#*"$_proc_sep"}"
+                else
+                    _manual_procs+=("$_rest")
+                    break
+                fi
+            done
+        fi
         for p in "${_manual_procs[@]}"; do
+            p="${p%$'\r'}"
             p="${p#"${p%%[![:space:]]*}"}"
             p="${p%"${p##*[![:space:]]}"}"
             add_proc "$p"
@@ -225,16 +259,17 @@
         DISC_OUT_DUMMY="$DISC_TMP_DIR/never_written.bin"
+        DISC_SENTINEL="__VMP_DISC_DONE_${RANDOM}_${$}__"
         cat > "$DISC_VMP" <<EOF
-	<Protection InputFileName="$(xml_escape "$INPUT_ABS")" OutputFileName="$(xml_escape "$DISC_OUT_DUMMY")" Options="$OPTIONS_MASK" CheckKernelDebugger="$CHECK_KDBG_XML" CompressionMode="$COMP_MODE_XML" VMCodeSectionName="$(xml_escape "$VM_SECTION_NAME")" VMExecutorCount="$VM_EXECUTOR_COUNT" LicenseDataFileName="" WaterMarkName="$(xml_escape "$WATERMARK")" RunParameters="">
+	<Protection InputFileName="$(xml_escape "$INPUT_ABS")" OutputFileName="$(xml_escape "$DISC_OUT_DUMMY")" Options="0" CheckKernelDebugger="$CHECK_KDBG_XML" CompressionMode="0" VMCodeSectionName="$(xml_escape "$VM_SECTION_NAME")" VMExecutorCount="$VM_EXECUTOR_COUNT" LicenseDataFileName="" WaterMarkName="$(xml_escape "$WATERMARK")" RunParameters="">
@@ -237,7 +272,7 @@
-        cat > "$DISC_VMS" <<'EOF'
+        cat > "$DISC_VMS" <<EOF
@@ -243,7 +278,7 @@
-    error("__VMP_DISCOVERY_DONE__")
+    error("$DISC_SENTINEL")
@@ -251,7 +286,7 @@
-        if [[ "$DISC_LOG" != *"__VMP_DISCOVERY_DONE__"* ]]; then
+        if [[ "$DISC_LOG" != *"$DISC_SENTINEL"* ]]; then
@@ -370,7 +405,7 @@
-            EP="$(x86_64-w64-mingw32-objdump -p "$OUTPUT_ABS" 2>/dev/null | awk '/AddressOfEntryPoint/ && !seen {print $2; seen=1}')"
+            EP="$(x86_64-w64-mingw32-objdump -p "$OUTPUT_ABS" 2>/dev/null | awk '/AddressOfEntryPoint/ && !seen {print $2; seen=1}' || true)"
```
