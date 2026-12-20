#!/usr/bin/env python3
"""Statische Unit-Tests fuer protect.sh mit einer Fake-vmprotect_con-Stub-Binary.

Es werden weder echte .so/.dll-Dateien noch das echte vmprotect_con ausgefuehrt.
Jeder Test arbeitet ausschliesslich in einem temporaeren Verzeichnis.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET


REPO_ROOT = Path(__file__).resolve().parent
PROTECT_SH = REPO_ROOT / "protect.sh"

STUB_SCRIPT = r"""#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="${FAKE_VMP_STATE_DIR:?}"
mkdir -p "$STATE_DIR"

CALL_FILE="$STATE_DIR/call_count"
COUNT=0
if [[ -f "$CALL_FILE" ]]; then
    COUNT="$(cat "$CALL_FILE")"
fi
COUNT=$((COUNT + 1))
printf '%s' "$COUNT" > "$CALL_FILE"

CALL_DIR="$STATE_DIR/call_$COUNT"
mkdir -p "$CALL_DIR"

# argv speichern (JSON-safe ueber python3)
python3 - "$CALL_DIR/argv.json" "$@" <<'PY'
import json, sys
out = sys.argv[1]
with open(out, "w", encoding="utf-8") as fh:
    json.dump(sys.argv[2:], fh)
PY

# -pf / -sf Dateien sichern, da discover.* von protect.sh danach geloescht wird
PF_PATH=""
SF_PATH=""
OUT_PATH="${2:-}"
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    if [[ "${args[$i]}" == "-pf" && $((i + 1)) -lt ${#args[@]} ]]; then
        PF_PATH="${args[$((i + 1))]}"
    elif [[ "${args[$i]}" == "-sf" && $((i + 1)) -lt ${#args[@]} ]]; then
        SF_PATH="${args[$((i + 1))]}"
    fi
done

if [[ -n "$PF_PATH" && -f "$PF_PATH" ]]; then
    cp "$PF_PATH" "$CALL_DIR/project.vmp"
    printf '%s' "$PF_PATH" > "$CALL_DIR/pf_path.txt"
fi
if [[ -n "$SF_PATH" && -f "$SF_PATH" ]]; then
    cp "$SF_PATH" "$CALL_DIR/script.vms"
    printf '%s' "$SF_PATH" > "$CALL_DIR/sf_path.txt"
fi

MODE="${FAKE_VMP_MODE:-normal}"
if [[ "$MODE" == "discover" && "$COUNT" -eq 1 ]]; then
    SENTINEL="$(sed -n 's/.*error("\([^"]*\)").*/\1/p' "$SF_PATH" | head -n1)"
    echo "[Skript] [VMP-DISC] VMProtectMarker \"fn07_fold_hwid_and_disk\""
    printf '[Skript] [VMP-DISC] VMProtectMarker "fn01_fetch_and_store_hwid"\r\n'
    echo "[Skript] [VMP-DISC] VMProtectMarker \"fn07_fold_hwid_and_disk\""
    echo "[Skript] [VMP-DISC] "
    echo "[Fehler] ${SENTINEL}"
    exit 1
elif [[ "$MODE" == "spoof" && "$COUNT" -eq 1 ]]; then
    echo '[Skript] [VMP-DISC] VMProtectMarker "__VMP_DISCOVERY_DONE__"'
    echo '[Fehler] __VMP_DISCOVERY_DONE__'
    exit 1
fi

if [[ -n "$OUT_PATH" ]]; then
    mkdir -p "$(dirname "$OUT_PATH")"
    printf 'FAKE_PROTECTED_ARTIFACT_%s\n' "$COUNT" > "$OUT_PATH"
fi
exit 0
"""

FAILING_OBJDUMP_SCRIPT = """#!/usr/bin/env bash
exit 1
"""


class ProtectShTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_protect_")
        self.tmp = Path(self._tmp.name)
        self.state_dir = self.tmp / "state"
        self.out_dir = self.tmp / "out"
        self.input_file = self.tmp / "dummy.dll"
        self.input_file.write_bytes(b"MZ_FAKE_INPUT")
        self.stub = self.tmp / "fake_vmprotect_con"
        self.stub.write_text(STUB_SCRIPT, encoding="utf-8")
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IXUSR)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_env(self, **overrides: str) -> dict[str, str]:
        env = os.environ.copy()
        # Bekannte Steuervariablen bereinigen, damit Host-Umgebung Tests nicht beeinflusst
        for key in list(env):
            if key.startswith(("OPT_", "VMP_", "AUTO_BUILD", "COMPILATION_MODE", "OUTPUT_", "VM_", "BUILD_DATE", "WATERMARK", "WARNINGS_AS_ERRORS", "KEEP_CONFIG_FILES")):
                env.pop(key, None)
        env["VMP_CON"] = str(self.stub)
        env["FAKE_VMP_STATE_DIR"] = str(self.state_dir)
        env["FAKE_VMP_MODE"] = "normal"
        env["INPUT_FILE"] = str(self.input_file)
        env["OUTPUT_DIR"] = str(self.out_dir)
        env.update(overrides)
        return env

    def _run(self, *args: str, **env_overrides: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(PROTECT_SH), *args],
            env=self._base_env(**env_overrides),
            capture_output=True,
            text=True,
            check=False,
        )

    def _call_count(self) -> int:
        cf = self.state_dir / "call_count"
        return int(cf.read_text(encoding="utf-8")) if cf.exists() else 0

    def _read_call(self, idx: int) -> tuple[list[str], str, str]:
        cd = self.state_dir / f"call_{idx}"
        argv = json.loads((cd / "argv.json").read_text(encoding="utf-8"))
        vmp = (cd / "project.vmp").read_text(encoding="utf-8")
        vms = (cd / "script.vms").read_text(encoding="utf-8")
        return argv, vmp, vms

    # 1. Fehlerfaelle / Eingabevalidierung
    def test_01_invalid_inputs_and_flags(self) -> None:
        r_mode = self._run(COMPILATION_MODE="bogus")
        self.assertNotEqual(r_mode.returncode, 0)
        self.assertIn("Ungueltiger COMPILATION_MODE", r_mode.stderr)

        r_auto = self._run(AUTO_BUILD="invalid")
        self.assertNotEqual(r_auto.returncode, 0)
        self.assertIn("Ungueltiger AUTO_BUILD", r_auto.stderr)

        r_style = self._run(VMP_STYLE="invalid")
        self.assertNotEqual(r_style.returncode, 0)
        self.assertIn("Ungueltiger VMP_STYLE", r_style.stderr)

        r_miss = self._run(str(self.tmp / "does_not_exist.dll"), str(self.out_dir))
        self.assertNotEqual(r_miss.returncode, 0)
        self.assertIn("Eingabedatei nicht gefunden", r_miss.stderr)

        non_exec = self.tmp / "not_executable"
        non_exec.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        non_exec.chmod(0o644)
        r_vmp = self._run(VMP_CON=str(non_exec))
        self.assertNotEqual(r_vmp.returncode, 0)
        self.assertIn("vmprotect_con nicht gefunden oder nicht ausfuehrbar", r_vmp.stderr)
        self.assertEqual(self._call_count(), 0)

    # 2. OPT_*-Bitmasken (0, Default 332544, Pack=0 332288, alle an)
    def test_02_option_bitmasks(self) -> None:
        all_off = {
            "OPT_PACK": "0",
            "OPT_IMPORT_PROTECTION": "0",
            "OPT_CHECK_DEBUGGER": "0",
            "OPT_CHECK_VIRTUAL_MACHINE": "0",
            "OPT_MEMORY_PROTECTION": "0",
            "OPT_STRIP_FIXUPS": "0",
            "OPT_RESOURCE_PROTECTION": "0",
            "OPT_CHECK_KERNEL_DEBUGGER": "0",
            "OPT_STRIP_DEBUG_INFO": "0",
            "OPT_CET_COMPAT": "0",
        }
        all_on = {k: "1" for k in all_off}
        expected_all_on = (
            256 | 512 | 1024 | 2048 | 4096 | 32768 | 65536 | 131072 | 262144 | 1048576
        )

        cases = [
            ("all_off", all_off, "0", "false", "0", []),
            ("default", {}, "332544", "false", "1", []),
            ("pack_off", {"OPT_PACK": "0"}, "332288", "false", "0", []),
            (
                "all_on",
                {**all_on, "BUILD_DATE": "2026-12-20", "WATERMARK": "wm1", "WARNINGS_AS_ERRORS": "1"},
                str(expected_all_on),
                "true",
                "1",
                ["-bd", "2026-12-20", "-wm", "wm1", "-we"],
            ),
        ]
        for label, extra_env, exp_opts, exp_kdbg, exp_comp, exp_flags in cases:
            with self.subTest(label=label):
                out_sub = self.tmp / f"out_{label}"
                state_sub = self.tmp / f"state_{label}"
                res = self._run(
                    OUTPUT_DIR=str(out_sub),
                    FAKE_VMP_STATE_DIR=str(state_sub),
                    **extra_env,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                argv = json.loads((state_sub / "call_1" / "argv.json").read_text(encoding="utf-8"))
                vmp = (state_sub / "call_1" / "project.vmp").read_text(encoding="utf-8")
                vms = (state_sub / "call_1" / "script.vms").read_text(encoding="utf-8")
                prot = ET.fromstring(vmp).find("Protection")
                self.assertIsNotNone(prot)
                assert prot is not None
                self.assertEqual(prot.attrib["Options"], exp_opts)
                self.assertEqual(prot.attrib["CheckKernelDebugger"], exp_kdbg)
                self.assertEqual(prot.attrib["CompressionMode"], exp_comp)
                self.assertIn(f"core:setOptions({exp_opts})", vms)
                for flag in exp_flags:
                    self.assertIn(flag, argv)

    # 3. xml_escape() mit & < > " ' + CR/LF sowie Pfaden mit Leerzeichen
    def test_03_xml_escape_and_spaces_in_paths(self) -> None:
        spaced_dir = self.tmp / "dir with spaces"
        spaced_out = self.tmp / "out with spaces"
        spaced_dir.mkdir()
        spaced_in = spaced_dir / "my input.dll"
        spaced_in.write_bytes(b"MZ_SPACED")

        evil_wm = "a&b<c>d\"e'f\r\nline2"
        evil_proc = "fn<int,int>&\"'x\r\nlineB"
        res = self._run(
            str(spaced_in),
            str(spaced_out),
            COMPILATION_MODE="ultra",
            WATERMARK=evil_wm,
            VMP_PROCEDURES=evil_proc,
            VMP_PROCEDURES_SEP=";",
            VM_SECTION_NAME=".v&x",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(self._call_count(), 1)
        argv, vmp, _ = self._read_call(1)
        self.assertEqual(argv[0], str(spaced_in.resolve()))
        self.assertEqual(argv[1], str((spaced_out / "my input_protected.dll").resolve()))

        # Rohes Escaping pruefen (inkl. &apos;, &#10;, kein CR, kein Bash-5.2 patsub-Bug)
        self.assertNotIn("\r", vmp)
        self.assertIn('WaterMarkName="a&amp;b&lt;c&gt;d&quot;e&apos;f&#10;line2"', vmp)
        self.assertIn('VMCodeSectionName=".v&amp;x"', vmp)
        self.assertIn('MapAddress="fn&lt;int,int&gt;&amp;&quot;&apos;x&#10;lineB"', vmp)

        root = ET.fromstring(vmp)
        prot = root.find("Protection")
        assert prot is not None
        self.assertEqual(prot.attrib["WaterMarkName"], "a&b<c>d\"e'f\nline2")
        self.assertEqual(prot.attrib["InputFileName"], str(spaced_in.resolve()))
        proc = root.find("./Protection/Procedures/Procedure")
        assert proc is not None
        self.assertEqual(proc.attrib["MapAddress"], "fn<int,int>&\"'x\nlineB")
        self.assertEqual(proc.attrib["Options"], "0")
        self.assertEqual(proc.attrib["CompilationType"], "2")

    # 4. VMP_PROCEDURES + VMP_PROCEDURES_SEP & CompilationType 0/1/2
    def test_04_vmp_procedures_separators_and_modes(self) -> None:
        cases = [
            (
                "comma_default",
                "virtualization",
                "0",
                "fn01, fn02 , fn01, ,fn03",
                "",
                ["fn01", "fn02", "fn03"],
            ),
            (
                "auto_semicolon_with_comma",
                "mutation",
                "1",
                'VMProtectMarker "a,b"; VMProtectMarker "c" ; ',
                "",
                ['VMProtectMarker "a,b"', 'VMProtectMarker "c"'],
            ),
            (
                "auto_newline_crlf",
                "ultra",
                "2",
                "foo<int,int>\r\n bar,baz \nfoo<int,int>",
                "",
                ["foo<int,int>", "bar,baz"],
            ),
            (
                "explicit_semicolon_single_comma",
                "mutation",
                "1",
                'VMProtectMarker "a,b"',
                ";",
                ['VMProtectMarker "a,b"'],
            ),
            (
                "explicit_pipe",
                "ultra",
                "2",
                "a,b;c|d|a,b;c",
                "|",
                ["a,b;c", "d"],
            ),
            (
                "explicit_multichar",
                "virtualization",
                "0",
                "alpha,1||beta;2||alpha,1",
                "||",
                ["alpha,1", "beta;2"],
            ),
        ]
        for label, mode, exp_ct, raw_procs, sep, expected in cases:
            with self.subTest(label=label):
                out_sub = self.tmp / f"out_{label}"
                state_sub = self.tmp / f"state_{label}"
                res = self._run(
                    OUTPUT_DIR=str(out_sub),
                    FAKE_VMP_STATE_DIR=str(state_sub),
                    COMPILATION_MODE=mode,
                    VMP_PROCEDURES=raw_procs,
                    VMP_PROCEDURES_SEP=sep,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertEqual(int((state_sub / "call_count").read_text(encoding="utf-8")), 1)
                vmp = (state_sub / "call_1" / "project.vmp").read_text(encoding="utf-8")
                root = ET.fromstring(vmp)
                procs = root.findall("./Protection/Procedures/Procedure")
                self.assertEqual([p.attrib["MapAddress"] for p in procs], expected)
                self.assertTrue(all(p.attrib["Options"] == "0" for p in procs))
                self.assertTrue(all(p.attrib["CompilationType"] == exp_ct for p in procs))

    # 5. COMPILATION_MODE=keep (kein Discovery, kein <Procedures>) + KEEP_CONFIG_FILES=0/1
    def test_05_keep_mode_and_config_cleanup(self) -> None:
        res_clean = self._run(COMPILATION_MODE="keep", KEEP_CONFIG_FILES="0")
        self.assertEqual(res_clean.returncode, 0, msg=res_clean.stderr)
        self.assertEqual(self._call_count(), 1)
        _, vmp, vms = self._read_call(1)
        root = ET.fromstring(vmp)
        self.assertIsNone(root.find("./Protection/Procedures"))
        self.assertIn("Modus=keep", vms)
        self.assertTrue((self.out_dir / "dummy_protected.dll").is_file())
        self.assertFalse((self.out_dir / "dummy.dll.vmp").exists())
        self.assertFalse((self.out_dir / "dummy.dll.vms").exists())

        out_keep = self.tmp / "out_keep"
        state_keep = self.tmp / "state_keep"
        res_keep = self._run(
            OUTPUT_DIR=str(out_keep),
            FAKE_VMP_STATE_DIR=str(state_keep),
            COMPILATION_MODE="keep",
            KEEP_CONFIG_FILES="1",
        )
        self.assertEqual(res_keep.returncode, 0, msg=res_keep.stderr)
        self.assertTrue((out_keep / "dummy_protected.dll").is_file())
        self.assertTrue((out_keep / "dummy.dll.vmp").is_file())
        self.assertTrue((out_keep / "dummy.dll.vms").is_file())

    # 6. Fake-Discovery (per-run Sentinel, Options=0/CompressionMode=0, Deduplizierung) + Spoof-Schutz
    def test_06_discovery_dedup_and_sentinel_spoof_rejection(self) -> None:
        res = self._run(
            COMPILATION_MODE="mutation",
            OPT_PACK="1",
            FAKE_VMP_MODE="discover",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(self._call_count(), 2)

        # Call 1 = Discovery-Pass
        _, disc_vmp, disc_vms = self._read_call(1)
        disc_pf_path = Path((self.state_dir / "call_1" / "pf_path.txt").read_text(encoding="utf-8"))
        self.assertFalse(disc_pf_path.parent.exists(), "Discovery-Temp-Ordner wurde nicht geloescht")

        disc_prot = ET.fromstring(disc_vmp).find("Protection")
        assert disc_prot is not None
        self.assertEqual(disc_prot.attrib["Options"], "0")
        self.assertEqual(disc_prot.attrib["CompressionMode"], "0")

        m = re.search(r'error\("([^"]+)"\)', disc_vms)
        self.assertIsNotNone(m)
        sentinel = m.group(1)  # type: ignore[union-attr]
        self.assertNotEqual(sentinel, "__VMP_DISCOVERY_DONE__")
        self.assertRegex(sentinel, r"^__VMP_DISC_DONE_\d+_\d+__$")

        # Call 2 = eigentlicher Schutzlauf mit deduplizierten <Procedures>
        _, final_vmp, _ = self._read_call(2)
        final_root = ET.fromstring(final_vmp)
        final_prot = final_root.find("Protection")
        assert final_prot is not None
        self.assertEqual(final_prot.attrib["Options"], "332544")
        self.assertEqual(final_prot.attrib["CompressionMode"], "1")
        procs = final_root.findall("./Protection/Procedures/Procedure")
        self.assertEqual(
            [p.attrib["MapAddress"] for p in procs],
            [
                'VMProtectMarker "fn07_fold_hwid_and_disk"',
                'VMProtectMarker "fn01_fetch_and_store_hwid"',
            ],
        )
        self.assertTrue(all(p.attrib["Options"] == "0" and p.attrib["CompilationType"] == "1" for p in procs))

        # Negativtest: gespooftes altes __VMP_DISCOVERY_DONE__ muss abgelehnt werden
        state_spoof = self.tmp / "state_spoof"
        out_spoof = self.tmp / "out_spoof"
        res_spoof = self._run(
            OUTPUT_DIR=str(out_spoof),
            FAKE_VMP_STATE_DIR=str(state_spoof),
            COMPILATION_MODE="mutation",
            FAKE_VMP_MODE="spoof",
        )
        self.assertNotEqual(res_spoof.returncode, 0)
        self.assertIn("Marker-Discovery fehlgeschlagen", res_spoof.stderr)
        self.assertEqual(int((state_spoof / "call_count").read_text(encoding="utf-8")), 1)
        spoof_pf_path = Path((state_spoof / "call_1" / "pf_path.txt").read_text(encoding="utf-8"))
        self.assertFalse(spoof_pf_path.parent.exists(), "Discovery-Temp-Ordner blieb nach Fehler bestehen")

    # 7. S-03: fehlendes/fehlschlagendes objdump -p darf protect.sh nicht nach erfolgreichem Lauf abbrechen
    def test_07_failing_objdump_ep_does_not_abort(self) -> None:
        fake_bin = self.tmp / "fake_bin"
        fake_bin.mkdir()
        fake_objdump = fake_bin / "x86_64-w64-mingw32-objdump"
        fake_objdump.write_text(FAILING_OBJDUMP_SCRIPT, encoding="utf-8")
        fake_objdump.chmod(fake_objdump.stat().st_mode | stat.S_IXUSR)

        res = self._run(
            COMPILATION_MODE="keep",
            PATH=f"{fake_bin}:{os.environ.get('PATH', '')}",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("Fertig!", res.stdout)
        self.assertNotIn("EntryPoint:", res.stdout)


if __name__ == "__main__":
    unittest.main()
