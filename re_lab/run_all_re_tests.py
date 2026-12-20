#!/usr/bin/env python3
"""Einheitlicher Test- und Benchmark-Runner fuer re_lab/ (nur Python-3-Stdlib).

Entdeckt dynamisch alle re_lab/test_*.py und fuehrt sie isoliert via
PYTHONDONTWRITEBYTECODE=1 python3 -B aus. Mit --include-root werden optional
auch test_analyze.py und test_protect.py aus dem Projekt-Root aufgenommen
(test_so.py wird bewusst nie automatisch gestartet).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RAN_RE = re.compile(r"Ran\s+(\d+)\s+tests?\s+in\s+([0-9.]+)s")


def discover_suites(include_root: bool = False) -> List[Path]:
    suites = sorted(p for p in HERE.glob("test_*.py") if p.is_file())
    if include_root:
        for name in ("test_analyze.py", "test_protect.py"):
            cand = ROOT / name
            if cand.is_file():
                suites.append(cand)
    return suites


def run_suite(path: Path) -> Dict[str, object]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-B", str(path), "-v"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    ran_m = RAN_RE.search(combined)
    tests_run = int(ran_m.group(1)) if ran_m else 0
    unittest_secs = float(ran_m.group(2)) if ran_m else elapsed
    ok = proc.returncode == 0
    label = str(path.relative_to(ROOT))
    return {
        "suite": label,
        "returncode": proc.returncode,
        "status": "OK" if ok else "FAIL",
        "tests": tests_run,
        "unittest_seconds": round(unittest_secs, 3),
        "wall_seconds": round(elapsed, 3),
        "output": combined.strip(),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Einheitlicher Test-Runner fuer alle re_lab/test_*.py")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    ap.add_argument(
        "--include-root",
        action="store_true",
        help="Zusaetzlich Root-Suites test_analyze.py und test_protect.py ausfuehren (ohne test_so.py)",
    )
    ap.add_argument("--verbose", action="store_true", help="Vollstaendige unittest-Ausgabe anzeigen")
    args = ap.parse_args(argv)

    suites = discover_suites(include_root=args.include_root)
    if not suites:
        print("Keine Test-Suites gefunden.", file=sys.stderr)
        return 1

    results: List[Dict[str, object]] = []
    t_total_0 = time.perf_counter()
    for suite in suites:
        results.append(run_suite(suite))
    wall_total = time.perf_counter() - t_total_0

    total_tests = sum(int(r["tests"]) for r in results)
    failed = sum(1 for r in results if r["status"] != "OK")
    sum_unit_secs = sum(float(r["unittest_seconds"]) for r in results)
    all_ok = failed == 0

    payload = {
        "include_root": args.include_root,
        "suites_total": len(results),
        "suites_ok": len(results) - failed,
        "suites_failed": failed,
        "tests_total": total_tests,
        "unittest_seconds_total": round(sum_unit_secs, 3),
        "wall_seconds_total": round(wall_total, 3),
        "all_ok": all_ok,
        "results": [
            {k: v for k, v in r.items() if k != "output" or r["status"] != "OK" or args.verbose}
            for r in results
        ],
    }

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{'Suite':<38s} {'Tests':>5s} {'Unit(s)':>8s} {'Wall(s)':>8s} {'Status':>7s}")
        print("-" * 70)
        for r in results:
            print(
                f"{r['suite']:<38s} {r['tests']:5d} {r['unittest_seconds']:8.3f} "
                f"{r['wall_seconds']:8.3f} {r['status']:>7s}"
            )
        print("-" * 70)
        print(
            f"{'GESAMT (' + str(len(results)) + ' Suites)':<38s} {total_tests:5d} "
            f"{sum_unit_secs:8.3f} {wall_total:8.3f} {'OK' if all_ok else 'FAIL':>7s}"
        )
        if args.verbose or not all_ok:
            for r in results:
                if args.verbose or r["status"] != "OK":
                    print(f"\n--- {r['suite']} ---\n{r['output']}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
