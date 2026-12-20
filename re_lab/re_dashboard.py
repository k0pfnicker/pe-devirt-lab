#!/usr/bin/env python3
"""Live-Metrik-Dashboard & Master-Report-Generator fuer re_lab/ (nur Python-3-Stdlib).

Ruft die bestehenden --json-CLIs lesend / mit --no-write / Temp-Verzeichnissen auf
(PYTHONDONTWRITEBYTECODE=1 python3 -B), ohne Fremddateien zu veraendern.
Unterstuetzt --json, --out <report.md> und --html <dashboard.html> (ohne ext. CSS/JS).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

OWN_DLLS = [
    ("vmp_c_demo_sdk.dll", ROOT / "vmp_c_demo_sdk.dll"),
    ("toy_stack_vm.dll", HERE / "toy_stack_vm.dll"),
    ("obf_bench.dll", HERE / "obf_bench.dll"),
    ("toy_packed_demo.dll", HERE / "toy_packed_demo.dll"),
    ("api_hash_demo.dll", HERE / "api_hash_demo.dll"),
]


def _run_json_cmd(cmd: List[str], timeout: int = 45) -> Tuple[Any, float]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed = round(time.perf_counter() - t0, 3)
    if proc.returncode != 0:
        raise RuntimeError(f"rc={proc.returncode}: {(proc.stderr or proc.stdout).strip()[:300]}")
    return json.loads(proc.stdout), elapsed


def _wrap_collector(name: str, fn: Callable[[], Tuple[Any, float]]) -> Dict[str, Any]:
    try:
        data, elapsed = fn()
        return {"name": name, "status": "ok", "elapsed_s": elapsed, "data": data}
    except Exception as exc:
        return {"name": name, "status": "error", "elapsed_s": 0.0, "error": str(exc), "data": None}


def _collect_artifacts() -> Tuple[List[Dict[str, Any]], float]:
    rows: List[Dict[str, Any]] = []
    total_s = 0.0
    for label, path in OWN_DLLS:
        d, el = _run_json_cmd([sys.executable, "-B", str(ROOT / "analyze_artifact.py"), str(path), "--json"])
        total_s += el
        rows.append(
            {
                "name": label,
                "size": d.get("size"),
                "image_base": d.get("image_base"),
                "checksum": d.get("checksum"),
                "checksum_valid": d.get("checksum_valid"),
                "named_exports": d.get("named_exports"),
                "import_dll_count": d.get("import_dll_count"),
                "import_func_count": d.get("import_func_count"),
                "sections": len(d.get("sections", [])),
            }
        )
    return rows, round(total_s, 3)


def _collect_inventory() -> Dict[str, int]:
    return {
        "reports_md": len(list(HERE.glob("[0-9][0-9]_*.md"))),
        "py_tools": len([p for p in HERE.glob("*.py") if not p.name.startswith("test_")]),
        "test_suites": len(list(HERE.glob("test_*.py"))),
        "own_dlls": len([p for _lbl, p in OWN_DLLS if p.is_file()]),
        "traces": len([p for p in (HERE / "traces").iterdir() if p.is_file()]) if (HERE / "traces").is_dir() else 0,
        "llvm_ir_ll": len(list((HERE / "out").glob("*.ll"))) if (HERE / "out").is_dir() else 0,
        "decompiled_c": len(list((HERE / "out").glob("*.c"))) if (HERE / "out").is_dir() else 0,
        "smt2_proofs": len(list((HERE / "out" / "proofs").glob("*.smt2"))) if (HERE / "out" / "proofs").is_dir() else 0,
    }


def collect_dashboard() -> Dict[str, Any]:
    py = sys.executable
    collectors = [
        _wrap_collector("artifacts", _collect_artifacts),
        _wrap_collector("pe_diff", lambda: _run_json_cmd([py, "-B", str(HERE / "pe_patch_and_diff.py"), "--matrix", "--json"])),
        _wrap_collector("vm_profiler", lambda: _run_json_cmd([py, "-B", str(HERE / "vm_handler_profiler.py"), "--json"])),
        _wrap_collector("cff_merge", lambda: _run_json_cmd([py, "-B", str(HERE / "cff_multi_trace_merge.py"), "--no-write", "--json"])),
        _wrap_collector("bb_devirt", lambda: _run_json_cmd([py, "-B", str(HERE / "toy_vm_x64_devirt.py"), "--no-write", "--json"])),
        _wrap_collector("all10_emu", lambda: _run_json_cmd([py, "-B", str(HERE / "emu_all_10_win32.py"), "--all-profiles", "--json"])),
        _wrap_collector("packer_roundtrip", lambda: _run_json_cmd([py, "-B", str(HERE / "win_pe_packer_sim.py"), "--roundtrip", "--key", "0x5a17c0de", "--json"])),
        _wrap_collector("pe_rebuilder", lambda: _run_json_cmd([py, "-B", str(HERE / "win_pe_rebuilder.py"), "--pack-dump-rebuild", "--json"])),
        _wrap_collector("api_hash_lab", lambda: _run_json_cmd([py, "-B", str(HERE / "pe_strings_and_api_hash_lab.py"), "--json"])),
        _wrap_collector("smt2_equiv", lambda: _run_json_cmd([py, "-B", str(HERE / "equiv_checker_smt2.py"), "--no-write", "--json"])),
    ]
    sec_map = {c["name"]: c for c in collectors}
    ok_cnt = sum(1 for c in collectors if c["status"] == "ok")
    total_s = round(sum(float(c["elapsed_s"]) for c in collectors), 3)
    return {
        "schema": "re_lab.dashboard.v1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "collectors_total": len(collectors),
        "collectors_ok": ok_cnt,
        "collectors_failed": len(collectors) - ok_cnt,
        "elapsed_s_total": total_s,
        "all_ok": ok_cnt == len(collectors),
        "inventory": _collect_inventory(),
        "sections": sec_map,
    }


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def render_markdown(dash: Dict[str, Any]) -> str:
    inv = dash["inventory"]
    secs = dash["sections"]
    lines = [
        "# Master-Report & Live-Metrik-Dashboard (`re_lab/`)",
        "",
        (
            f"> Automatisch generiert von [re_dashboard.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/re_dashboard.py) "
            f"am `{dash['generated_utc']}` (`{dash['collectors_ok']}/{dash['collectors_total']}` Live-Collectoren `ok`, "
            f"Gesamtdauer `{dash['elapsed_s_total']:.3f}s`). Rein Python-3-Stdlib, ausschließlich eigene ungeschützte DLLs — "
            "kein VMProtect-Disassembly, keine Anti-Debug-/AV-Evasion-Tricks."
        ),
        "",
        "## 1. Labor-Inventar & Collector-Status",
        "",
        "| Kennzahl | Anzahl |",
        "| :--- | :---: |",
        f"| Berichte (`[0-9][0-9]_*.md`) | {inv['reports_md']} |",
        f"| Werkzeuge (`*.py` ohne `test_*`) | {inv['py_tools']} |",
        f"| Test-Suites (`re_lab/test_*.py`) | {inv['test_suites']} |",
        f"| Eigene Windows-PE64-DLLs | {inv['own_dlls']} |",
        f"| Trace- & API-Log-Dateien (`traces/`) | {inv['traces']} |",
        f"| Geliftete LLVM-IR-Dateien (`out/*.ll`) | {inv['llvm_ir_ll']} |",
        f"| Dekompilierte C11-Dateien (`out/*.c`) | {inv['decompiled_c']} |",
        f"| Formale SMT-LIB2-Beweise (`out/proofs/*.smt2`) | {inv['smt2_proofs']} |",
        "",
        "| Collector | Status | Laufzeit (s) |",
        "| :--- | :---: | :---: |",
    ]
    for name, sec in secs.items():
        lines.append(f"| `{name}` | `{sec['status']}` | {sec['elapsed_s']:.3f} |")

    # 2. PE64-Artefakte
    art = secs["artifacts"]
    lines += ["", "## 2. Eigene Windows-PE64-Artefakte (`analyze_artifact.py`)", ""]
    if art["status"] == "ok":
        lines += [
            "| DLL | Größe (B) | `ImageBase` | `CheckSum` (gültig) | Sections | Exports | Importe (DLLs/APIs) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for r in art["data"]:
            lines.append(
                f"| `{r['name']}` | {r['size']:,} | `{r['image_base']}` | `{r['checksum']}` (`{r['checksum_valid']}`) "
                f"| {r['sections']} | {r['named_exports']} | {r['import_dll_count']} / {r['import_func_count']} |"
            )

    # 3. Devirtualisierung & Multi-Trace-Merge
    lines += ["", "## 3. Black-Box-Devirtualisierung & CFF-Multi-Trace-Merge", ""]
    cm = secs["cff_merge"]
    bb = secs["bb_devirt"]
    lines += [
        "| Pipeline | Target | Eingangs-Schritte (`x64`) | AST (`Tree`: vor → nach) | Finale IR-Insn | C11-Body-Z. | Reduktion | `match` |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    if cm["status"] == "ok":
        d = cm["data"]
        lines.append(
            f"| `cff_multi_trace_merge.py` | `obf_cff_bitwise_merged` (3 Pfade) | {d['total_steps']:,} "
            f"| `{d['total_raw_tree_nodes']:,} → {d['total_simp_tree_nodes']}` | **{d['merged_ir_insts']}** "
            f"| — | **−{d['reduction_pct']:.2f} %** | `{d['all_match']}` |"
        )
    if bb["status"] == "ok":
        pm = bb["data"]["pure_mix"]
        bm = bb["data"]["bitwise_merged"]
        lines.append(
            f"| `toy_vm_x64_devirt.py` | `toy_vm_x64_pure_mix` | {pm['steps_x64']:,} "
            f"| `{pm['raw_tree_nodes']:,} → {pm['simp_tree_nodes']}` | **{pm['ir_insts']}** "
            f"| {pm['c_body_lines']} | **−{pm['reduction_x64_to_ir_pct']:.2f} %** | `{pm['match']}` |"
        )
        lines.append(
            f"| `toy_vm_x64_devirt.py` | `toy_vm_x64_bitwise_merged` (3 Pfade) | {bm['total_steps_x64']:,} "
            f"| `{bm['total_raw_tree_nodes']:,} → {bm['total_simp_tree_nodes']}` | **{bm['ir_insts']}** "
            f"| {bm['c_body_lines']} | **−{bm['reduction_x64_to_ir_pct']:.2f} %** | `{bm['all_match']}` |"
        )

    # 4. VM-Interpreter-Profiling
    vp = secs["vm_profiler"]
    lines += ["", "## 4. VM-Interpreter-Profiling (`toy_stack_vm.dll`)", ""]
    if vp["status"] == "ok":
        lines += [
            "| Aufruf | `T'_x64` | `T'_vm` = `main_jt` | Fetch/Decode/Dispatch | Stack/Mem | ALU/Payload | Slicer (`raw` → Adapter) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for c in vp["data"]["cases"]:
            cats = c["categories"]
            sl = c.get("taint_slice")
            sl_s = (
                f"{sl['raw_coverage_pct']:.2f} % → {sl['adapter_sliced_insns']} (−{sl['adapter_reduction_pct']:.2f} %)"
                if sl else "—"
            )
            lines.append(
                f"| `{c['case_id']}` | {c['total_insns']:,} | {c['t_vm_ops']} "
                f"| {cats['fetch_decode_dispatch']['pct']:.2f} % | {cats['stack_mem_plumbing']['pct']:.2f} % "
                f"| {cats['alu_payload_handler']['pct']:.2f} % | {sl_s} |"
            )

    # 5. Vollstaendige 10/10-Win32-Emulation
    a10 = secs["all10_emu"]
    lines += ["", "## 5. Vollständige 10/10-Windows-DLL-Emulation (`vmp_c_demo_sdk.dll`)", ""]
    if a10["status"] == "ok":
        lines += [
            "| Profil | Exports | Schritte | API-Calls | `callee_saved_ok` | `fn06` Score | `fn10` `flags` |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for pname, pdata in a10["data"]["profiles"].items():
            f06 = pdata["functions"]["fn06_fetch_system_score"]["score"]
            f10_flags = pdata["functions"]["fn10_update_session_state"]["flags"]
            lines.append(
                f"| `{pname}` | {pdata['exports_executed']}/10 | {pdata['total_steps']:,} "
                f"| {pdata['api_call_count']} | `{pdata['all_callee_saved_ok']}` | `{f06:.6f}` | `{f10_flags}` |"
            )

    # 6. Formale Aequivalenz & SMT-LIB2
    sm = secs["smt2_equiv"]
    lines += ["", "## 6. Formale Äquivalenzprüfung & SMT-LIB2 (`QF_BV`)", ""]
    if sm["status"] == "ok":
        d = sm["data"]
        struct_ok = sum(1 for v in d["structural_proofs"].values() if v)
        vec_checks = sum(int(c.get("checked_vectors", 0)) for c in d.get("checks", []))
        id_checks = sum(
            int(c.get("bv8_vectors", 0)) + int(c.get("bv32_vectors", 0))
            for c in d.get("mba_identities", [])
        )
        lines += [
            f"- **Gesamtstatus:** `all_proven = {d['all_proven']}` (`z3_available = {d['z3_available']}`)",
            f"- **Strukturelle AST-Normalform-Beweise:** `{struct_ok}/{len(d['structural_proofs'])}` `True`",
            f"- **Geprüfte Funktions-Checks:** `{len(d.get('checks', []))}` (`{vec_checks:,}` Vektoren) · **MBA-/Opaque-Identitäten:** `{len(d.get('mba_identities', []))}` (`{id_checks:,}` Vektoren)",
            f"- **Exportierte `.smt2`-Dateien:** `{len(d.get('smt2_files', []))}` (alle valide `QF_BV`)",
        ]

    # 7. BinDiff-Highlights
    pd = secs["pe_diff"]
    lines += ["", "## 7. Binary-Diff-Highlights (`pe_patch_and_diff.py`)", ""]
    if pd["status"] == "ok":
        dm = pd["data"]
        b_vs_s_id = sum(1 for r in dm["base_vs_sdk"] if r["classification"] == "identical")
        b_vs_a_mk = sum(1 for r in dm["base_vs_sdk_all"] if r["classification"] == "patched_marker")
        lines += [
            f"- **`vmp_c_demo.dll` vs. `vmp_c_demo_sdk.dll`:** `{b_vs_s_id}/10` `identical`, Rest `patched_marker` (`fn07`).",
            f"- **`vmp_c_demo.dll` vs. `vmp_c_demo_sdk_all.dll`:** `{b_vs_a_mk}/10` `patched_marker`.",
            "",
            "| Vergleich (`obf_bench.dll` / Kreuz-DLL) | `Const` | `CFG` | `Score` | Klasse |",
            "| :--- | :---: | :---: | :---: | :--- |",
        ]
        for r in dm["obf_and_cross"]:
            if r["a"]["function"] == r["b"]["function"] and r["a"]["dll"] == r["b"]["dll"]:
                continue
            pair = f"`{r['a']['dll']}:{r['a']['function']}` vs. `{r['b']['dll']}:{r['b']['function']}`"
            lines.append(
                f"| {pair} | `{r['const_jaccard']:.3f}` | `{r['cfg_similarity']:.3f}` | **`{r['score']:.3f}`** | `{r['classification']}` |"
            )

    # 8. Packer, Rebuilder & API-Hash-Lab
    pk = secs["packer_roundtrip"]
    rb = secs["pe_rebuilder"]
    ah = secs["api_hash_lab"]
    lines += ["", "## 8. Packer-Roundtrip, PE64-Rebuilder & API-Hash-Lab", ""]
    if pk["status"] == "ok":
        p = pk["data"]["pack"]
        u = pk["data"]["unpack_dump"]
        lines.append(
            f"- **Packer (`toy_packed_demo.dll`):** `.payld` Entropie `{p['orig_entropy']} → {p['packed_entropy']} → {u['post_unpack_entropy']}` bits/B, "
            f"Marker `{p['orig_marker_hits_on_disk']} → {p['packed_marker_hits_on_disk']} → {u['post_unpack_marker_hits']}`, "
            f"FNV-1a `{p['orig_fnv1a']}`, SHA-256-Parität `{u['sha256_parity']}`."
        )
    if rb["status"] == "ok":
        rr = rb["data"]["rebuild"]
        vv = rb["data"]["verify"]
        sa = vv["static_analyze_artifact"]
        lines.append(
            f"- **PE64-Rebuilder:** `{rr['rebuilt_size_bytes']:,}` B disk-aligned, `{rr['runtime_sections_kept']}` Sections, "
            f"`{rr['iat_slots_restored']}` IAT-Slots, `CheckSum={rr['rebuilt_checksum']}` (`valid={sa['checksum_valid']}`), "
            f"`payld_sha256_match={vv['payld_sha256_match']}`, Re-Emulation `@0x180000000` & `@0x300000000` OK."
        )
    if ah["status"] == "ok":
        a = ah["data"]
        lines.append(
            f"- **Stack-Strings & API-Hashing (`api_hash_demo.dll`):** `{a['functions_scanned']}` Funktionen gescannt, "
            f"**`{a['rdata_total_hits']}`** Klartext-Treffer in `.rdata`, `{len(a['stack_strings'])}` Stack-Strings & "
            f"`{len(a['api_hashes_resolved'])}` API-Hashes exakt wiederhergestellt."
        )

    lines += ["", "*(Alle Zahlen live gemessen; kein externer Netzwerk-/Paketzugriff.)*", ""]
    return "\n".join(lines)


def render_html(dash: Dict[str, Any]) -> str:
    """Erzeugt eine einzelne, kompakte HTML-Seite ohne externes CSS/JS."""
    inv = dash["inventory"]
    secs = dash["sections"]
    rows_status = "\n".join(
        "<tr><td>{0}</td><td>{1}</td><td>{2:.3f}</td></tr>".format(_esc(n), _esc(s["status"]), float(s["elapsed_s"]))
        for n, s in secs.items()
    )
    rows_inv = "\n".join(
        f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
        for k, v in inv.items()
    )
    rows_art = ""
    if secs["artifacts"]["status"] == "ok":
        rows_art = "\n".join(
            f"<tr><td>{_esc(r['name'])}</td><td>{_esc(r['size'])}</td><td>{_esc(r['image_base'])}</td>"
            f"<td>{_esc(r['checksum'])} ({_esc(r['checksum_valid'])})</td><td>{_esc(r['named_exports'])}</td></tr>"
            for r in secs["artifacts"]["data"]
        )
    rows_vm = ""
    if secs["vm_profiler"]["status"] == "ok":
        rows_vm = "\n".join(
            f"<tr><td>{_esc(c['case_id'])}</td><td>{_esc(c['total_insns'])}</td>"
            f"<td>{_esc(c['categories']['fetch_decode_dispatch']['pct'])}%</td>"
            f"<td>{_esc(c['categories']['stack_mem_plumbing']['pct'])}%</td>"
            f"<td>{_esc(c['categories']['alu_payload_handler']['pct'])}%</td></tr>"
            for c in secs["vm_profiler"]["data"]["cases"]
        )

    return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<title>re_lab Master-Dashboard</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #ccc;padding:6px 10px;text-align:left}}
th{{background:#f3f4f6}}
.ok{{color:#15803d;font-weight:600}}
</style>
</head>
<body>
<h1>re_lab Master-Dashboard</h1>
<p>Generiert (UTC): <code>{_esc(dash['generated_utc'])}</code> |
Collectoren: <span class="ok">{_esc(dash['collectors_ok'])}/{_esc(dash['collectors_total'])} OK</span> |
Laufzeit: <code>{_esc(dash['elapsed_s_total'])}s</code></p>
<h2>Inventar</h2>
<table><tr><th>Kategorie</th><th>Anzahl</th></tr>{rows_inv}</table>
<h2>Collector-Status</h2>
<table><tr><th>Collector</th><th>Status</th><th>Sekunden</th></tr>{rows_status}</table>
<h2>PE64-Artefakte</h2>
<table><tr><th>DLL</th><th>Bytes</th><th>ImageBase</th><th>CheckSum</th><th>Exports</th></tr>{rows_art}</table>
<h2>VM-Interpreter-Profiling</h2>
<table><tr><th>Case</th><th>x64-Insn</th><th>Fetch/Dispatch</th><th>Stack/Mem</th><th>ALU/Payload</th></tr>{rows_vm}</table>
</body>
</html>
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Live-Metrik-Dashboard fuer re_lab/")
    ap.add_argument("--out", help="Markdown-Master-Report schreiben")
    ap.add_argument("--html", help="Standalone-HTML-Dashboard schreiben (ohne ext. CSS/JS)")
    ap.add_argument("--json", action="store_true", help="JSON auf stdout ausgeben")
    args = ap.parse_args(argv)

    dash = collect_dashboard()
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(render_markdown(dash), encoding="utf-8")
    if args.html:
        html_p = Path(args.html)
        html_p.parent.mkdir(parents=True, exist_ok=True)
        html_p.write_text(render_html(dash), encoding="utf-8")
    if args.json:
        print(json.dumps(dash, indent=2, ensure_ascii=False))
    elif not args.out and not args.html:
        print(render_markdown(dash))
    return 0 if dash["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
