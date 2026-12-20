#!/usr/bin/env bash
# ==============================================================================
# protect.sh — Vorkonfiguriertes Build-/Schutz-Skript fuer VMProtect Demo CLI
# (Linux-Gegenstueck zu einer Windows .bat- oder .ps1-Datei)
#
# Aufruf:
#   ./protect.sh                         # nutzt die Einstellungen unten
#   ./protect.sh ./meine.dll ./ausgabe   # optional Eingabedatei & Ausgabeordner
#   COMPILATION_MODE=ultra OPT_CHECK_DEBUGGER=1 ./protect.sh
#   AUTO_BUILD=dll ./protect.sh          # baut vmp_c_demo_sdk.dll & schuetzt sie
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ------------------------------------------------------------------------------
# KONFIGURATION (hier anpassen oder per Umgebungsvariable ueberschreiben)
# ------------------------------------------------------------------------------
VMP_DIR="${VMP_DIR:-$HOME/Downloads/VMProtectDemo}"
VMP_CON="${VMP_CON:-$VMP_DIR/vmprotect_con}"

INPUT_FILE="${1:-${INPUT_FILE:-$SCRIPT_DIR/libvmp_c_demo_sdk.so}}"
OUTPUT_DIR="${2:-${OUTPUT_DIR:-$SCRIPT_DIR/dist}}"
OUTPUT_NAME="${OUTPUT_NAME:-}"                 # leer => <name>_protected.<ext>

# Schutzmodus fuer erkannte Marker/Funktionen:
#   keep           -> laesst die im Code gesetzten Marker-Typen (M/V/U) unveraendert
#   virtualization -> ueberschreibt alle Marker mit Virtualization
#   mutation       -> ueberschreibt alle Marker mit Mutation
#   ultra          -> ueberschreibt alle Marker mit Ultra
COMPILATION_MODE="${COMPILATION_MODE:-keep}"

# Globale Schutz-Optionen (1 = an, 0 = aus)
# Standardwerte entsprechen den Defaults von VMProtect 3.12.0 (332544)
OPT_PACK="${OPT_PACK:-1}"
OPT_IMPORT_PROTECTION="${OPT_IMPORT_PROTECTION:-1}"
OPT_MEMORY_PROTECTION="${OPT_MEMORY_PROTECTION:-1}"
OPT_RESOURCE_PROTECTION="${OPT_RESOURCE_PROTECTION:-1}"
OPT_STRIP_DEBUG_INFO="${OPT_STRIP_DEBUG_INFO:-1}"
OPT_STRIP_FIXUPS="${OPT_STRIP_FIXUPS:-0}"
OPT_CHECK_DEBUGGER="${OPT_CHECK_DEBUGGER:-0}"
OPT_CHECK_KERNEL_DEBUGGER="${OPT_CHECK_KERNEL_DEBUGGER:-0}"
OPT_CHECK_VIRTUAL_MACHINE="${OPT_CHECK_VIRTUAL_MACHINE:-0}"
OPT_CET_COMPAT="${OPT_CET_COMPAT:-0}"

# Weitere VMProtect-Parameter
VM_SECTION_NAME="${VM_SECTION_NAME:-.vmp}"
VM_EXECUTOR_COUNT="${VM_EXECUTOR_COUNT:-1}"
BUILD_DATE="${BUILD_DATE:-}"                   # optional: YYYY-MM-DD (-bd)
WATERMARK="${WATERMARK:-}"                     # optional (-wm)
WARNINGS_AS_ERRORS="${WARNINGS_AS_ERRORS:-0}"  # 1 => -we
KEEP_CONFIG_FILES="${KEEP_CONFIG_FILES:-1}"    # 1 => .vmp & .vms in OUTPUT_DIR speichern

# Optionaler Vorab-Build: 0 | so | so-all | dll | dll-all (1 = alias fuer so)
AUTO_BUILD="${AUTO_BUILD:-0}"
VMP_FN="${VMP_FN:-7}"                          # Marker-Nummer fuer single-marker Build (1..10)
VMP_STYLE="${VMP_STYLE:-explicit}"             # explicit | generic | function (nur fuer AUTO_BUILD)
VMP_PROCEDURES="${VMP_PROCEDURES:-}"           # optional: MapAddress-Liste (ueberspringt Discovery; Auto-Trenner: Newline, ';', sonst ',')
VMP_PROCEDURES_SEP="${VMP_PROCEDURES_SEP:-}"   # optional: explizites Trennzeichen fuer VMP_PROCEDURES (z. B. ';', '|' oder Newline)

case "$VMP_STYLE" in
    explicit|generic|function) ;;
    *)
        echo "[-] Ungueltiger VMP_STYLE='$VMP_STYLE' (erlaubt: explicit | generic | function)" >&2
        exit 1
        ;;
esac

# ------------------------------------------------------------------------------
# Optionaler Vorab-Build
# ------------------------------------------------------------------------------
case "$AUTO_BUILD" in
    0|"") ;;
    1|so)
        echo "[*] Baue Linux .so vorab (make so-sdk VMP_FN=$VMP_FN VMP_STYLE=$VMP_STYLE)..."
        make -C "$SCRIPT_DIR" so-sdk VMP_FN="$VMP_FN" VMP_STYLE="$VMP_STYLE"
        [[ -z "${1:-}" ]] && INPUT_FILE="$SCRIPT_DIR/libvmp_c_demo_sdk.so"
        ;;
    so-all)
        echo "[*] Baue Linux .so mit allen 10 Markern (make so-sdk-all VMP_STYLE=$VMP_STYLE)..."
        make -C "$SCRIPT_DIR" so-sdk-all VMP_STYLE="$VMP_STYLE"
        [[ -z "${1:-}" ]] && INPUT_FILE="$SCRIPT_DIR/libvmp_c_demo_sdk_all.so"
        ;;
    dll)
        echo "[*] Baue Windows .dll vorab (make dll-sdk VMP_FN=$VMP_FN VMP_STYLE=$VMP_STYLE)..."
        make -C "$SCRIPT_DIR" dll-sdk VMP_FN="$VMP_FN" VMP_STYLE="$VMP_STYLE"
        [[ -z "${1:-}" ]] && INPUT_FILE="$SCRIPT_DIR/vmp_c_demo_sdk.dll"
        [[ -z "${2:-}" ]] && OUTPUT_DIR="$SCRIPT_DIR/dist_win"
        ;;
    dll-all)
        echo "[*] Baue Windows .dll mit allen 10 Markern (make dll-sdk-all VMP_STYLE=$VMP_STYLE)..."
        make -C "$SCRIPT_DIR" dll-sdk-all VMP_STYLE="$VMP_STYLE"
        [[ -z "${1:-}" ]] && INPUT_FILE="$SCRIPT_DIR/vmp_c_demo_sdk_all.dll"
        [[ -z "${2:-}" ]] && OUTPUT_DIR="$SCRIPT_DIR/dist_win"
        ;;
    *)
        echo "[-] Ungueltiger AUTO_BUILD='$AUTO_BUILD' (erlaubt: 0 | so | so-all | dll | dll-all)" >&2
        exit 1
        ;;
esac

# ------------------------------------------------------------------------------
# Vorab-Pruefungen
# ------------------------------------------------------------------------------
if [[ ! -x "$VMP_CON" ]]; then
    echo "[-] vmprotect_con nicht gefunden oder nicht ausfuehrbar: $VMP_CON" >&2
    exit 1
fi

if [[ ! -f "$INPUT_FILE" ]]; then
    echo "[-] Eingabedatei nicht gefunden: $INPUT_FILE" >&2
    echo "    Tipp: Erst 'make so-sdk' / 'make dll-sdk' (oder AUTO_BUILD=so|dll ./protect.sh) ausfuehren." >&2
    exit 1
fi

case "$COMPILATION_MODE" in
    keep)           MODE_NUM=-1 ;;
    virtualization) MODE_NUM=0 ;;
    mutation)       MODE_NUM=1 ;;
    ultra)          MODE_NUM=2 ;;
    *)
        echo "[-] Ungueltiger COMPILATION_MODE='$COMPILATION_MODE' (erlaubt: keep | virtualization | mutation | ultra)" >&2
        exit 1
        ;;
esac

mkdir -p "$OUTPUT_DIR"
INPUT_ABS="$(realpath "$INPUT_FILE")"
OUTPUT_DIR_ABS="$(realpath "$OUTPUT_DIR")"
INPUT_BASE="$(basename "$INPUT_ABS")"

if [[ -z "$OUTPUT_NAME" ]]; then
    if [[ "$INPUT_BASE" == *.* ]]; then
        EXT=".${INPUT_BASE##*.}"
        STEM="${INPUT_BASE%.*}"
        OUTPUT_NAME="${STEM}_protected${EXT}"
    else
        OUTPUT_NAME="${INPUT_BASE}_protected"
    fi
fi

OUTPUT_ABS="$OUTPUT_DIR_ABS/$OUTPUT_NAME"
VMP_PROJECT_FILE="$OUTPUT_DIR_ABS/${INPUT_BASE}.vmp"
VMS_SCRIPT_FILE="$OUTPUT_DIR_ABS/${INPUT_BASE}.vms"

# ------------------------------------------------------------------------------
# ProjectOption-Bitmaske berechnen (Werte aus VMProtect 3.12.0)
# ------------------------------------------------------------------------------
OPTIONS_MASK=0
ACTIVE_FLAGS=()

add_opt() {
    local enabled="$1"
    local bit="$2"
    local label="$3"
    if [[ "$enabled" == "1" ]]; then
        OPTIONS_MASK=$((OPTIONS_MASK | bit))
        ACTIVE_FLAGS+=("$label")
    fi
}

add_opt "$OPT_PACK"                  256     "Pack"
add_opt "$OPT_IMPORT_PROTECTION"     512     "ImportProtection"
add_opt "$OPT_CHECK_DEBUGGER"        1024    "CheckDebugger"
add_opt "$OPT_CHECK_VIRTUAL_MACHINE" 2048    "CheckVirtualMachine"
add_opt "$OPT_MEMORY_PROTECTION"     4096    "MemoryProtection"
add_opt "$OPT_STRIP_FIXUPS"          32768   "StripFixups"
add_opt "$OPT_RESOURCE_PROTECTION"   65536   "ResourceProtection"
add_opt "$OPT_CHECK_KERNEL_DEBUGGER" 131072  "CheckKernelDebugger"
add_opt "$OPT_STRIP_DEBUG_INFO"      262144  "StripDebugInfo"
add_opt "$OPT_CET_COMPAT"            1048576 "CETCompat"

CHECK_KDBG_XML="false"
[[ "$OPT_CHECK_KERNEL_DEBUGGER" == "1" ]] && CHECK_KDBG_XML="true"
COMP_MODE_XML=0
[[ "$OPT_PACK" == "1" ]] && COMP_MODE_XML=1

# ------------------------------------------------------------------------------
# Projektdatei (.vmp) und Lua-Skript (.vms) erzeugen
# ------------------------------------------------------------------------------
xml_escape() {
    printf '%s' "$1" | tr -d '\r' | sed -e ':a' -e '$!{N;ba}' \
        -e 's/&/\&amp;/g' \
        -e 's/</\&lt;/g' \
        -e 's/>/\&gt;/g' \
        -e 's/"/\&quot;/g' \
        -e "s/'/\&apos;/g" \
        -e 's/\n/\&#10;/g'
}

DISC_TMP_DIR=""
cleanup_temp() {
    if [[ -n "$DISC_TMP_DIR" && -d "$DISC_TMP_DIR" ]]; then
        rm -rf "$DISC_TMP_DIR"
    fi
    if [[ "$KEEP_CONFIG_FILES" != "1" ]]; then
        rm -f "$VMP_PROJECT_FILE" "$VMS_SCRIPT_FILE"
    fi
}
trap cleanup_temp EXIT

# ------------------------------------------------------------------------------
# Marker-/Funktions-Discovery & XML-<Procedures> fuer COMPILATION_MODE != keep
# (VMProtect 3.12.0 Demo CLI wendet fn:setCompilationType() in OnBeforeCompilation
#  zwar optisch an ["Aendern"], kompiliert generische Marker aber nur ueber XML
#  <Procedures><Procedure MapAddress="..." Options="0" CompilationType="..."/>.)
# ------------------------------------------------------------------------------
PROCEDURES_XML=""
DISCOVERED_PROCS=()
declare -A SEEN_PROCS=()

add_proc() {
    local p="$1"
    p="${p%$'\r'}"
    if [[ -n "$p" && -z "${SEEN_PROCS[$p]+x}" ]]; then
        SEEN_PROCS["$p"]=1
        DISCOVERED_PROCS+=("$p")
    fi
}

if [[ "$MODE_NUM" -ge 0 ]]; then
    if [[ -n "$VMP_PROCEDURES" ]]; then
        _proc_sep="$VMP_PROCEDURES_SEP"
        if [[ -z "$_proc_sep" ]]; then
            if [[ "$VMP_PROCEDURES" == *$'\n'* ]]; then
                _proc_sep=$'\n'
            elif [[ "$VMP_PROCEDURES" == *';'* ]]; then
                _proc_sep=';'
            else
                _proc_sep=','
            fi
        fi
        _manual_procs=()
        if [[ "$_proc_sep" == $'\n' ]]; then
            while IFS= read -r p || [[ -n "$p" ]]; do
                _manual_procs+=("$p")
            done <<< "$VMP_PROCEDURES"
        else
            _rest="$VMP_PROCEDURES"
            while :; do
                if [[ "$_rest" == *"$_proc_sep"* ]]; then
                    _manual_procs+=("${_rest%%"$_proc_sep"*}")
                    _rest="${_rest#*"$_proc_sep"}"
                else
                    _manual_procs+=("$_rest")
                    break
                fi
            done
        fi
        for p in "${_manual_procs[@]}"; do
            p="${p%$'\r'}"
            p="${p#"${p%%[![:space:]]*}"}"
            p="${p%"${p##*[![:space:]]}"}"
            add_proc "$p"
        done
    else
        DISC_TMP_DIR="$(mktemp -d)"
        DISC_VMP="$DISC_TMP_DIR/discover.vmp"
        DISC_VMS="$DISC_TMP_DIR/discover.vms"
        DISC_OUT_DUMMY="$DISC_TMP_DIR/never_written.bin"
        DISC_SENTINEL="__VMP_DISC_DONE_${RANDOM}_${$}__"
        cat > "$DISC_VMP" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<Document>
	<Protection InputFileName="$(xml_escape "$INPUT_ABS")" OutputFileName="$(xml_escape "$DISC_OUT_DUMMY")" Options="0" CheckKernelDebugger="$CHECK_KDBG_XML" CompressionMode="0" VMCodeSectionName="$(xml_escape "$VM_SECTION_NAME")" VMExecutorCount="$VM_EXECUTOR_COUNT" LicenseDataFileName="" WaterMarkName="$(xml_escape "$WATERMARK")" RunParameters="">
	</Protection>
	<DLLBox/>
	<Script IncludedInCompilation="true"></Script>
</Document>
EOF
        cat > "$DISC_VMS" <<EOF
function OnBeforeCompilation()
    local arch = vmprotect.core():inputArchitecture()
    if arch then
        local funcs = arch:functions()
        for i = 1, funcs:count() do
            print("[VMP-DISC] " .. funcs:item(i):name())
        end
    end
    error("$DISC_SENTINEL")
end
EOF
        echo "[*] Ermittle vorhandene Marker/Funktionen fuer XML-<Procedures>..."
        DISC_LOG=""
        if DISC_LOG="$("$VMP_CON" "$INPUT_ABS" "$DISC_OUT_DUMMY" "-pf" "$DISC_VMP" "-sf" "$DISC_VMS" 2>&1)"; then
            :
        fi
        if [[ "$DISC_LOG" != *"$DISC_SENTINEL"* ]]; then
            echo "[-] Marker-Discovery fehlgeschlagen:" >&2
            printf '%s\n' "$DISC_LOG" >&2
            exit 1
        fi
        while IFS= read -r line; do
            line="${line%$'\r'}"
            if [[ "$line" == "[Skript] [VMP-DISC] "* ]]; then
                add_proc "${line#"[Skript] [VMP-DISC] "}"
            fi
        done <<< "$DISC_LOG"
        echo "[*] Gefundene Eintraege fuer Override ($COMPILATION_MODE / ct=$MODE_NUM): ${#DISCOVERED_PROCS[@]}"
        rm -rf "$DISC_TMP_DIR"
        DISC_TMP_DIR=""
    fi

    if [[ "${#DISCOVERED_PROCS[@]}" -gt 0 ]]; then
        PROCEDURES_XML=$'\t\t<Procedures>\n'
        for p in "${DISCOVERED_PROCS[@]}"; do
            PROCEDURES_XML+=$'\t\t\t<Procedure MapAddress="'"$(xml_escape "$p")"$'" Options="0" CompilationType="'"$MODE_NUM"$'"/>\n'
        done
        PROCEDURES_XML+=$'\t\t</Procedures>\n'
    fi
fi

cat > "$VMP_PROJECT_FILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<Document>
	<Protection InputFileName="$(xml_escape "$INPUT_ABS")" OutputFileName="$(xml_escape "$OUTPUT_ABS")" Options="$OPTIONS_MASK" CheckKernelDebugger="$CHECK_KDBG_XML" CompressionMode="$COMP_MODE_XML" VMCodeSectionName="$(xml_escape "$VM_SECTION_NAME")" VMExecutorCount="$VM_EXECUTOR_COUNT" LicenseDataFileName="" WaterMarkName="$(xml_escape "$WATERMARK")" RunParameters="">
${PROCEDURES_XML}	</Protection>
	<DLLBox/>
	<Script IncludedInCompilation="true"></Script>
</Document>
EOF

cat > "$VMS_SCRIPT_FILE" <<EOF
-- Automatisch erzeugt von protect.sh
local MODE_NAMES = { [0] = "virtualization", [1] = "mutation", [2] = "ultra" }

function OnBeforeCompilation()
    local core = vmprotect.core()
    core:setOptions($OPTIONS_MASK)

    local arch = core:inputArchitecture()
    if not arch then
        print("[Lua] Keine Architektur im Ziel-Binary gefunden.")
        return
    end

    local funcs = arch:functions()
    local locked = 0
    print(string.format("[Lua] Options=%d | Erkannte Marker/Funktionen=%d | Modus=$COMPILATION_MODE", core:options(), funcs:count()))
    for i = 1, funcs:count() do
        local fn = funcs:item(i)
        local cur = fn:compilationType()
        print(string.format("[Lua]   [%d] %s -> %s", i, fn:name(), MODE_NAMES[cur] or tostring(cur)))
        if $MODE_NUM >= 0 and cur ~= $MODE_NUM then
            locked = locked + 1
        end
    end
    if locked > 0 then
        print(string.format("[Lua] Hinweis: %d Eintrag/Eintraege blieben beim Quellcode-Typ (explizite SDK-Marker sperren Override; fuer COMPILATION_MODE mit VMP_STYLE=generic oder function bauen).", locked))
    end
end
EOF

# ------------------------------------------------------------------------------
# CLI-Argumente zusammenbauen und starten
# ------------------------------------------------------------------------------
CMD=("$VMP_CON" "$INPUT_ABS" "$OUTPUT_ABS" "-pf" "$VMP_PROJECT_FILE" "-sf" "$VMS_SCRIPT_FILE")
[[ -n "$BUILD_DATE" ]] && CMD+=("-bd" "$BUILD_DATE")
[[ -n "$WATERMARK" ]] && CMD+=("-wm" "$WATERMARK")
[[ "$WARNINGS_AS_ERRORS" == "1" ]] && CMD+=("-we")

echo "================================================================"
echo "  VMProtect CLI Wrapper (protect.sh)"
echo "================================================================"
echo "  Input   : $INPUT_ABS"
echo "  Output  : $OUTPUT_ABS"
echo "  Modus   : $COMPILATION_MODE"
echo "  Options : $OPTIONS_MASK [${ACTIVE_FLAGS[*]:-None}]"
echo "  Section : $VM_SECTION_NAME | Executors: $VM_EXECUTOR_COUNT"
echo "  Projekt : $VMP_PROJECT_FILE"
echo "  Skript  : $VMS_SCRIPT_FILE"
echo "----------------------------------------------------------------"
printf "  Befehl  :"
printf " %q" "${CMD[@]}"
printf "\n================================================================\n\n"

"${CMD[@]}"

# ------------------------------------------------------------------------------
# Ergebnis-Zusammenfassung (inkl. kurzer PE- / ELF-Inspektion)
# ------------------------------------------------------------------------------
IN_SIZE="$(stat -c%s "$INPUT_ABS")"
OUT_SIZE="$(stat -c%s "$OUTPUT_ABS")"
IN_SHA="$(sha256sum "$INPUT_ABS" | awk '{print $1}')"
OUT_SHA="$(sha256sum "$OUTPUT_ABS" | awk '{print $1}')"

echo ""
echo "================================================================"
echo "  Fertig!"
echo "================================================================"
echo "  Ausgabe : $OUTPUT_ABS"
echo "  Groesse : $IN_SIZE Bytes -> $OUT_SIZE Bytes"
echo "  SHA256  : $OUT_SHA"
echo "  (Input  : $IN_SHA)"
if [[ "$KEEP_CONFIG_FILES" == "1" ]]; then
    echo "  Config  : $VMP_PROJECT_FILE"
    echo "            $VMS_SCRIPT_FILE"
fi

case "${OUTPUT_ABS,,}" in
    *.dll|*.exe)
        if command -v x86_64-w64-mingw32-objdump >/dev/null 2>&1; then
            echo "----------------------------------------------------------------"
            echo "  PE-Sections:"
            x86_64-w64-mingw32-objdump -h "$OUTPUT_ABS" 2>/dev/null \
                | grep -E "^\s*[0-9]+ \.?[^ ]+" | sed 's/^/    /' || true
            EP="$(x86_64-w64-mingw32-objdump -p "$OUTPUT_ABS" 2>/dev/null | awk '/AddressOfEntryPoint/ && !seen {print $2; seen=1}' || true)"
            [[ -n "$EP" ]] && echo "  EntryPoint: $EP"
        fi
        ;;
    *.so|*.so.*)
        if command -v readelf >/dev/null 2>&1; then
            echo "----------------------------------------------------------------"
            echo "  ELF-Entry / LOAD-Segmente:"
            readelf -h "$OUTPUT_ABS" 2>/dev/null | awk '/Entry point/{print "    " $0}' || true
            readelf -l "$OUTPUT_ABS" 2>/dev/null | awk '/LOAD/{print "    " $0}' || true
        fi
        ;;
esac
echo "================================================================"
