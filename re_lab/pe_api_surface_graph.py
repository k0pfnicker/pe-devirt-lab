#!/usr/bin/env python3
"""Cross-DLL Import-/Delay-/Forwarder-Graph & Win32-API-/Mock-Coverage-Analyzer.

Analysiert ausschliesslich die feste Liste der 15 eigenen W19-DLLs (kein
`glob()`/`rglob()`, kein VMProtect-Disassembly, alle DLLs & Altmodule rein
lesend). Erfasst alle drei Kantenarten:
  1. Statische Importe (IAT / `DIRECTORY_ENTRY_IMPORT`),
  2. `Entry 13` Delay-Importe (`DIRECTORY_ENTRY_DELAY_IMPORT`),
  3. Export-Forwarder (`toy_fwd_proxy.dll -> toy_fwd_provider.dll`).

Kategorisiert alle eindeutigen Win32-/UCRT-APIs und ermittelt per Read-Only-
AST-Scan der 6 Mock-Module (`emu_win32_impure.py`, `emu_all_10_win32.py`,
`emu_dynload_demo.py`, `emu_tls_loader.py`, `pe_rsrc_parser_and_emu.py`,
`unicorn_win32_sandbox.py`), welche APIs live gemockt sind.

Nutzt `pefile` optional aus `.venv/` (automatische Delegation abschaltbar mit
`--no-venv`; besitzt zudem einen Stdlib-PE32+-Fallback-Parser).
"""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

# Feste 15-DLL-Liste aus Welle 21 (#250) — bewusst ohne glob()/rglob()!
FIXED_15_DLLS: tuple[str, ...] = (
    "vmp_c_demo.dll",
    "vmp_c_demo_sdk.dll",
    "re_lab/toy_stack_vm.dll",
    "re_lab/toy_reg_vm.dll",
    "re_lab/obf_bench.dll",
    "re_lab/api_hash_demo.dll",
    "re_lab/toy_packed_demo.dll",
    "re_lab/toy_vm_with_api_demo.dll",
    "re_lab/toy_nested_vm_demo.dll",
    "re_lab/toy_dynload_demo.dll",
    "re_lab/toy_tls_demo.dll",
    "re_lab/toy_fwd_provider.dll",
    "re_lab/toy_fwd_proxy.dll",
    "re_lab/toy_eh_demo.dll",
    "re_lab/toy_rsrc_demo.dll",
)

MOCK_SOURCE_FILES: tuple[str, ...] = (
    "re_lab/emu_win32_impure.py",
    "re_lab/emu_all_10_win32.py",
    "re_lab/emu_dynload_demo.py",
    "re_lab/emu_tls_loader.py",
    "re_lab/pe_rsrc_parser_and_emu.py",
    "re_lab/unicorn_win32_sandbox.py",
)

API_CATEGORY_MAP: dict[str, str] = {
    # Registry
    "RegOpenKeyExA": "Registry",
    "RegQueryValueExA": "Registry",
    "RegCloseKey": "Registry",
    # SystemInfo/HWID
    "GetComputerNameA": "SystemInfo/HWID",
    "GetNativeSystemInfo": "SystemInfo/HWID",
    "GetSystemInfo": "SystemInfo/HWID",
    "GlobalMemoryStatusEx": "SystemInfo/HWID",
    # Volume/File
    "GetDiskFreeSpaceExA": "Volume/File",
    "GetVolumeInformationA": "Volume/File",
    # Memory
    "LocalAlloc": "Memory",
    "LocalFree": "Memory",
    "VirtualProtect": "Memory",
    "VirtualQuery": "Memory",
    # Timing
    "Sleep": "Timing",
    # DynamicLoader
    "LoadLibraryA": "DynamicLoader",
    "FreeLibrary": "DynamicLoader",
    "GetModuleHandleA": "DynamicLoader",
    "GetProcAddress": "DynamicLoader",
    # Resource
    "FindResourceA": "Resource",
    "LoadResource": "Resource",
    "LockResource": "Resource",
    "SizeofResource": "Resource",
    # Sync/TLS/SEH
    "DeleteCriticalSection": "Sync/TLS/SEH",
    "DisableThreadLibraryCalls": "Sync/TLS/SEH",
    "EnterCriticalSection": "Sync/TLS/SEH",
    "GetLastError": "Sync/TLS/SEH",
    "InitializeCriticalSection": "Sync/TLS/SEH",
    "LeaveCriticalSection": "Sync/TLS/SEH",
    "RaiseException": "Sync/TLS/SEH",
    "TlsGetValue": "Sync/TLS/SEH",
    # SDKMarker
    "VMProtectBeginVirtualization": "SDKMarker",
    "VMProtectEnd": "SDKMarker",
    # CRT/Math/Stdio
    "__acrt_iob_func": "CRT/Math/Stdio",
    "__stdio_common_vfprintf": "CRT/Math/Stdio",
    "__stdio_common_vsprintf": "CRT/Math/Stdio",
    "_execute_onexit_table": "CRT/Math/Stdio",
    "_exit": "CRT/Math/Stdio",
    "_initialize_onexit_table": "CRT/Math/Stdio",
    "_initterm": "CRT/Math/Stdio",
    "_initterm_e": "CRT/Math/Stdio",
    "_register_onexit_function": "CRT/Math/Stdio",
    "abort": "CRT/Math/Stdio",
    "calloc": "CRT/Math/Stdio",
    "free": "CRT/Math/Stdio",
    "log2": "CRT/Math/Stdio",
    "memcpy": "CRT/Math/Stdio",
    "strlen": "CRT/Math/Stdio",
    "strncmp": "CRT/Math/Stdio",
}

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import pefile  # type: ignore

    PEFILE_AVAILABLE = True
    PEFILE_VERSION = getattr(pefile, "__version__", "unknown")
except ImportError:
    pefile = None  # type: ignore
    PEFILE_AVAILABLE = False
    PEFILE_VERSION = None


def find_pefile_python() -> Optional[Path]:
    """Liefert den Python-Interpreter mit verfuegbarem `pefile` oder `None`."""
    if PEFILE_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _categorize_api(name: str) -> str:
    """Ordnet einen API-Namen einer stabilen Funktionskategorie zu."""
    return API_CATEGORY_MAP.get(name, "Other")


def _parse_pe64_edges_stdlib(path: Path) -> dict[str, Any]:
    """Stdlib-Fallback zum Auslesen von Importen, Delay-Importen und Export-Forwardern."""
    data = path.read_bytes()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    dd_off = opt_off + 112
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    imp_rva, imp_sz = struct.unpack_from("<II", data, dd_off + 8)
    dly_rva, dly_sz = struct.unpack_from("<II", data, dd_off + 13 * 8)

    sh_off = opt_off + opt_sz
    secs: list[tuple[int, int, int, int]] = []
    for i in range(nsec):
        off = sh_off + i * 40
        vsz, va, rsz, roff = struct.unpack_from("<IIII", data, off + 8)
        secs.append((va, vsz, roff, rsz))

    def rva_to_off(rva: int) -> Optional[int]:
        """Rechnet eine RVA in einen gueltigen Datei-Offset um."""
        for va, vsz, roff, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                cand = roff + (rva - va)
                if cand < roff + rsz:
                    return cand
        return None

    def read_cstr(rva: int) -> str:
        """Liest einen nullterminierten ASCII-String ab der gegebenen RVA."""
        off = rva_to_off(rva)
        if off is None:
            return ""
        end = data.find(b"\x00", off)
        return data[off : end if end != -1 else len(data)].decode("ascii", errors="replace")

    static_imports: dict[str, list[str]] = {}
    if imp_rva and imp_sz:
        off = rva_to_off(imp_rva)
        if off is not None:
            while off + 20 <= len(data):
                ilt, _ts, _fc, name_rva, iat = struct.unpack_from("<IIIII", data, off)
                if name_rva == 0 and ilt == 0 and iat == 0:
                    break
                dll_name = read_cstr(name_rva)
                tbl_rva = ilt or iat
                t_off = rva_to_off(tbl_rva)
                syms: list[str] = []
                if t_off is not None:
                    while t_off + 8 <= len(data):
                        val = struct.unpack_from("<Q", data, t_off)[0]
                        if val == 0:
                            break
                        if val & (1 << 63):
                            syms.append(f"ord#{val & 0xFFFF}")
                        else:
                            syms.append(read_cstr((val & 0x7FFFFFFF) + 2))
                        t_off += 8
                static_imports[dll_name] = syms
                off += 20

    delay_imports: list[dict[str, Any]] = []
    if dly_rva and dly_sz:
        off = rva_to_off(dly_rva)
        if off is not None:
            while off + 32 <= len(data):
                _attrs, name_rva, _hmod, _iat, int_rva, _biat, _uiat, _ts = struct.unpack_from("<IIIIIIII", data, off)
                if name_rva == 0:
                    break
                dll_name = read_cstr(name_rva)
                syms = []
                t_off = rva_to_off(int_rva)
                if t_off is not None:
                    while t_off + 8 <= len(data):
                        val = struct.unpack_from("<Q", data, t_off)[0]
                        if val == 0:
                            break
                        if val & (1 << 63):
                            syms.append(f"ord#{val & 0xFFFF}")
                        else:
                            syms.append(read_cstr((val & 0x7FFFFFFF) + 2))
                        t_off += 8
                delay_imports.append({"target_dll": dll_name, "symbols": syms})
                off += 32

    forwarders: list[dict[str, str]] = []
    if exp_rva and exp_sz:
        off = rva_to_off(exp_rva)
        if off is not None:
            _fl, _ts, _mj, _mn, _nm, _base, n_funcs, n_names, addr_f, addr_n, addr_o = struct.unpack_from(
                "<IIHHIIIIIII", data, off
            )
            f_off = rva_to_off(addr_f)
            n_off = rva_to_off(addr_n)
            o_off = rva_to_off(addr_o)
            if f_off is not None and n_off is not None and o_off is not None:
                for i in range(n_names):
                    nrva = struct.unpack_from("<I", data, n_off + i * 4)[0]
                    oi = struct.unpack_from("<H", data, o_off + i * 2)[0]
                    if oi < n_funcs:
                        frva = struct.unpack_from("<I", data, f_off + oi * 4)[0]
                        if exp_rva <= frva < exp_rva + exp_sz:
                            fwd = read_cstr(frva)
                            target_dll = fwd.split(".", 1)[0] + ".dll" if "." in fwd else fwd
                            forwarders.append({"export": read_cstr(nrva), "forwarder": fwd, "target_dll": target_dll})

    return {
        "static_imports": static_imports,
        "delay_imports": delay_imports,
        "forwarders": forwarders,
        "parser": "stdlib",
    }


def _parse_pe64_edges_pefile(path: Path) -> dict[str, Any]:
    """Liest statische Importe, Delay-Importe und Export-Forwarder ueber `pefile`."""
    pe = pefile.PE(str(path))
    static_imports: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dn = entry.dll.decode("ascii", errors="replace")
        syms = [
            s.name.decode("ascii", errors="replace") if s.name else f"ord#{s.ordinal}"
            for s in entry.imports
        ]
        static_imports[dn] = syms

    delay_imports: list[dict[str, Any]] = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
        dn = entry.dll.decode("ascii", errors="replace")
        syms = [
            s.name.decode("ascii", errors="replace") if s.name else f"ord#{s.ordinal}"
            for s in entry.imports
        ]
        delay_imports.append({"target_dll": dn, "symbols": syms})

    forwarders: list[dict[str, str]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.forwarder:
                fwd = exp.forwarder.decode("ascii", errors="replace")
                target_dll = fwd.split(".", 1)[0] + ".dll" if "." in fwd else fwd
                exp_name = exp.name.decode("ascii", errors="replace") if exp.name else f"ord#{exp.ordinal}"
                forwarders.append({"export": exp_name, "forwarder": fwd, "target_dll": target_dll})

    return {
        "static_imports": static_imports,
        "delay_imports": delay_imports,
        "forwarders": forwarders,
        "parser": f"pefile-{PEFILE_VERSION}",
    }


def scan_mock_coverage(unique_apis: set[str]) -> dict[str, Any]:
    """Ermittelt per Read-Only-AST-Scan, welche importierten APIs in `re_lab/` gemockt sind."""
    api_to_modules: dict[str, set[str]] = defaultdict(set)
    per_module: dict[str, list[str]] = {}

    for rel in MOCK_SOURCE_FILES:
        path = ROOT_DIR / rel
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                if val in unique_apis:
                    found.add(val)
                elif "!" in val and val.split("!", 1)[1] in unique_apis:
                    found.add(val.split("!", 1)[1])
                elif val == "VMProtectBegin":
                    for api in unique_apis:
                        if api.startswith("VMProtectBegin"):
                            found.add(api)
        per_module[Path(rel).name] = sorted(found)
        for api in found:
            api_to_modules[api].add(Path(rel).name)

    # unicorn_win32_sandbox.py delegiert an emu_all_10_win32.py / emu_win32_impure.py (+ sqrt)
    inherited_note = (
        "unicorn_win32_sandbox.py delegiert Win32-/UCRT-Mocks an emu_all_10_win32.py "
        "und emu_win32_impure.py und ergaenzt sqrt (nicht ueber IAT importiert)."
    )

    mocked = sorted(api_to_modules.keys())
    unmocked = sorted(unique_apis - set(mocked))
    return {
        "mock_files_scanned": [Path(r).name for r in MOCK_SOURCE_FILES],
        "unique_api_total": len(unique_apis),
        "mocked_count": len(mocked),
        "unmocked_count": len(unmocked),
        "coverage_pct": round(100.0 * len(mocked) / max(len(unique_apis), 1), 1),
        "per_module": per_module,
        "api_to_modules": {k: sorted(v) for k, v in sorted(api_to_modules.items())},
        "unmocked_apis": unmocked,
        "notes": [inherited_note],
    }


def analyze_api_surface() -> dict[str, Any]:
    """Baut den vollstaendigen Cross-DLL-Graphen und die API-/Mock-Matrix ueber 15 DLLs."""
    import pe_metadata_triage as pmt  # noqa: E402

    dll_records: list[dict[str, Any]] = []
    static_edges: list[dict[str, Any]] = []
    delay_edges: list[dict[str, Any]] = []
    forwarder_edges: list[dict[str, Any]] = []
    imported_dlls: dict[str, set[str]] = defaultdict(set)
    api_to_dlls: dict[str, set[str]] = defaultdict(set)
    imphash_clusters: dict[str, list[str]] = defaultdict(list)

    for rel in FIXED_15_DLLS:
        path = ROOT_DIR / rel
        if not path.is_file():
            raise FileNotFoundError(f"Pflicht-DLL fehlt: {rel}")
        parsed = _parse_pe64_edges_pefile(path) if PEFILE_AVAILABLE else _parse_pe64_edges_stdlib(path)
        tri = pmt.triage_dll(path)
        name = path.name
        imphash = tri["imports"]["imphash_md5"]
        imphash_clusters[imphash].append(name)

        for tgt_dll, syms in sorted(parsed["static_imports"].items()):
            low = tgt_dll.lower()
            imported_dlls[low].add(name)
            static_edges.append({"src": name, "dst": tgt_dll, "kind": "static_import", "sym_count": len(syms)})
            for sym in syms:
                api_to_dlls[sym].add(name)

        for di in parsed["delay_imports"]:
            delay_edges.append({
                "src": name,
                "dst": di["target_dll"],
                "kind": "delay_import",
                "symbols": di["symbols"],
            })

        fwd_by_tgt: dict[str, list[str]] = defaultdict(list)
        for fw in parsed["forwarders"]:
            fwd_by_tgt[fw["target_dll"]].append(f"{fw['export']}->{fw['forwarder']}")
        for tgt_dll, flist in sorted(fwd_by_tgt.items()):
            forwarder_edges.append({
                "src": name,
                "dst": tgt_dll,
                "kind": "export_forwarder",
                "count": len(flist),
                "mappings": sorted(flist),
            })

        dll_records.append({
            "dll": name,
            "path": rel,
            "imphash_md5": imphash,
            "static_dll_count": len(parsed["static_imports"]),
            "static_api_count": sum(len(v) for v in parsed["static_imports"].values()),
            "delay_import_count": len(parsed["delay_imports"]),
            "forwarder_count": len(parsed["forwarders"]),
            "parser": parsed["parser"],
        })

    unique_apis = set(api_to_dlls.keys())
    mock_cov = scan_mock_coverage(unique_apis)

    # API-Kategorietabelle inkl. Mock-Abdeckung je Kategorie
    cat_apis: dict[str, list[str]] = defaultdict(list)
    for api in sorted(unique_apis):
        cat_apis[_categorize_api(api)].append(api)

    categories: list[dict[str, Any]] = []
    for cat in sorted(cat_apis.keys()):
        apis = cat_apis[cat]
        mocked_in_cat = [a for a in apis if a in mock_cov["api_to_modules"]]
        categories.append({
            "category": cat,
            "total_apis": len(apis),
            "mocked_apis": len(mocked_in_cat),
            "apis": apis,
            "mocked": mocked_in_cat,
        })

    return {
        "schema": "re_lab.pe_api_surface_graph.v1",
        "parser_mode": f"pefile-{PEFILE_VERSION}" if PEFILE_AVAILABLE else "stdlib",
        "dll_count": len(dll_records),
        "unique_imported_dlls": len(imported_dlls),
        "imported_dll_summary": {k: len(v) for k, v in sorted(imported_dlls.items())},
        "unique_api_count": len(unique_apis),
        "static_edge_count": len(static_edges),
        "delay_edge_count": len(delay_edges),
        "forwarder_edge_count": len(forwarder_edges),
        "imphash_cluster_count": len(imphash_clusters),
        "imphash_clusters": {k: sorted(v) for k, v in sorted(imphash_clusters.items())},
        "dlls": dll_records,
        "edges": {
            "static_imports": static_edges,
            "delay_imports": delay_edges,
            "export_forwarders": forwarder_edges,
        },
        "categories": categories,
        "mock_coverage": mock_cov,
    }


def render_mermaid(report: dict[str, Any]) -> str:
    """Erzeugt ein uebersichtliches Mermaid-`flowchart LR` mit allen 3 Kantenarten."""
    lines = ["flowchart LR"]
    lines.append('    K32["kernel32.dll (15/15 DLLs)"]')
    lines.append('    UCRT["UCRT api-ms-win-crt-* (5 DLLs)"]')
    lines.append('    ADV["advapi32.dll"]')
    lines.append('    MATH["api-ms-win-crt-math-l1-1-0.dll"]')
    lines.append('    SDK["VMProtectSDK64.dll"]')
    lines.append('    ALL15["11 weitere eigene DLLs"]')
    lines.append('    DEMO["vmp_c_demo.dll"]')
    lines.append('    DEMOSDK["vmp_c_demo_sdk.dll"]')
    lines.append('    PRX["toy_fwd_proxy.dll"]')
    lines.append('    PRV["toy_fwd_provider.dll"]')
    lines.append("    ALL15 --> K32")
    lines.append("    ALL15 --> UCRT")
    lines.append("    DEMO --> K32")
    lines.append("    DEMO --> UCRT")
    lines.append("    DEMO --> ADV")
    lines.append("    DEMO --> MATH")
    lines.append("    DEMOSDK --> K32")
    lines.append("    DEMOSDK --> UCRT")
    lines.append("    DEMOSDK --> ADV")
    lines.append("    DEMOSDK --> MATH")
    lines.append("    DEMOSDK --> SDK")
    lines.append("    PRX --> K32")
    lines.append("    PRX --> UCRT")
    lines.append("    PRV --> K32")
    lines.append("    PRV --> UCRT")

    for de in report["edges"]["delay_imports"]:
        syms = ",".join(de["symbols"])
        lines.append(f'    PRX -.->|"delay Entry 13: {syms}"| PRV')
    for fe in report["edges"]["export_forwarders"]:
        lines.append(f'    PRX ==>|"forwarder ({fe["count"]} Syms)"| PRV')
    return "\n".join(lines)


def _print_summary(report: dict[str, Any], *, show_mocks: bool) -> None:
    """Gibt kompakte Uebersichts- und optional Mock-Coverage-Tabellen aus."""
    mc = report["mock_coverage"]
    print(
        f"=== PE64 API Surface Graph ({report['dll_count']} DLLs, parser={report['parser_mode']}) ===\n"
        f"  Importierte DLLs: {report['unique_imported_dlls']} | Eindeutige APIs: {report['unique_api_count']} | "
        f"Kanten: static={report['static_edge_count']}, delay={report['delay_edge_count']}, fwd={report['forwarder_edge_count']} | "
        f"Imphash-Cluster: {report['imphash_cluster_count']}"
    )
    for de in report["edges"]["delay_imports"]:
        print(f"  [DELAY] {de['src']} -> {de['dst']}: {de['symbols']}")
    for fe in report["edges"]["export_forwarders"]:
        print(f"  [FWD]   {fe['src']} -> {fe['dst']} ({fe['count']}): {fe['mappings']}")
    print("  Kategorien:")
    for cat in report["categories"]:
        print(f"    {cat['category']:<18} {cat['mocked_apis']:>2}/{cat['total_apis']:<2} gemockt")
    if show_mocks:
        print(f"  Mock-Coverage gesamt: {mc['mocked_count']}/{mc['unique_api_total']} ({mc['coverage_pct']:.1f}%)")
        for mod, apis in mc["per_module"].items():
            print(f"    {mod:<30} {len(apis):>2}: {apis}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit optionaler Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="Cross-DLL Import-/Delay-/Forwarder-Graph & API-Mock-Coverage.")
    ap.add_argument("--summary", action="store_true", help="Kompakte Textzusammenfassung ausgeben")
    ap.add_argument("--mermaid", action="store_true", help="Mermaid-flowchart LR des DLL-Graphen ausgeben")
    ap.add_argument("--mocks", action="store_true", help="Detaillierte Mock-Coverage-Aufschluesselung")
    ap.add_argument("--no-venv", action="store_true", help="Stdlib-Fallback ohne .venv-Delegation nutzen")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not PEFILE_AVAILABLE and not args.no_venv and VENV_PYTHON.is_file():
        proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
        return proc.returncode

    report = analyze_api_surface()
    if args.json:
        if args.mermaid:
            report["mermaid"] = render_mermaid(report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        if args.summary or args.mocks or not args.mermaid:
            _print_summary(report, show_mocks=args.mocks)
        if args.mermaid:
            print("```mermaid")
            print(render_mermaid(report))
            print("```")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
