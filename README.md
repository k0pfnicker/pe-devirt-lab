# pe-devirt-lab — PE32/PE32+ Reverse-Engineering & Devirtualization Lab

Eigenständiges C- und Python-Laborprojekt rund um **Windows-PE-Analyse, Emulation, Deobfuskation, Black-Box-Devirtualisierung und formale Verifikation** — sowohl für **64-Bit (`PE32+`, x86-64)** als auch **32-Bit (`PE32`, x86-32 / i386)**.

Als Testziele dienen ausschließlich **eigene** C11-Bibliotheken (u. a. 10 exportierte Demo-Funktionen `fn01`–`fn10`, eigene CFF-/MBA-Benchmarks sowie eigene Stack-, Register-, Nested- und Encrypted-Bytecode-VMs). Zusätzlich enthält das Projekt ein Build-/Wrapper-Setup für die **VMProtect 3.12.0 Demo CLI** (`protect.sh`) und rein statische Außenanalysen der erzeugten Artefakte.

- **Status:** Abgeschlossen (Welle 34) — **`96/96` Testsuiten, `342/342` Tests OK** (Details in **[TESTS.md](TESTS.md)**)
- **Umfang:** `102` RE-Lab-Berichte (`01`–`102`), `21` statische Analyseberichte (`01`–`20`, `23`), `29` PE-DLLs (`PE32+` & `PE32`)
- **Abhängigkeiten:** Kernwerkzeuge laufen mit **reiner Python-3-Stdlib**; optionale Beschleuniger (`z3-solver`, `unicorn`, `capstone`, `pefile`, `lief`) liegen isoliert in `.venv/`

## Projektstruktur

```text
pe-devirt-lab/
├── sys_ops.{h,c}              # 10 exportierte C11-Demo-Funktionen (Win32 + POSIX)
├── vmp_markers.h              # Optionale VMProtect-SDK-Marker (explicit/generic/function)
├── Makefile                   # Builds für Linux (.so) und Windows x64 (.dll)
├── protect.sh                 # Automatisierter Wrapper für vmprotect_con
├── analyze_artifact.py        # Rein statischer PE32+/ELF64-Inspektor
├── test_analyze.py            # 13 Unit-Tests für analyze_artifact.py
├── test_protect.py            # 7 Unit-Tests für protect.sh (Stub-basiert)
├── test_so.py                 # Separater ctypes-Paritätstest für Linux-.so (make test)
├── analysis/                  # 21 statische VMProtect-Artefakt-Analysen (00_index.md)
├── dist/ & dist_win/          # Beispielhafte geschützte Referenz-Outputs (.so / .dll)
├── re_lab/                    # Hauptlabor: PE32+ (x64) & PE32 (x86-32) RE-Toolchain
│   ├── README.md              # Quickstart, CLI-Cheat-Sheet & Index aller 102 Berichte
│   ├── 102_final_complete_project_handbook.md  # Komplettes Abschluss-Handbuch
│   ├── requirements-re.txt    # Optionale .venv-Pakete (Z3, Unicorn, Capstone, pefile, LIEF)
│   └── run_all_re_tests.py    # Zentraler Testrunner (alle 96 Suiten mit --include-root)
├── TESTS.md                   # Übersicht aller Testsuiten, Orte & Ergebnisse
└── README.md                  # Diese Übersicht
```

## Dokumentation

| Thema | Einstieg |
|---|---|
| **Gesamthandbuch (`01`–`102`, `PE32` vs. `PE32+`, `29` DLLs)** | [re_lab/102_final_complete_project_handbook.md](re_lab/102_final_complete_project_handbook.md) |
| **RE-Lab Quickstart & vollständiger Berichts-Index** | [re_lab/README.md](re_lab/README.md) |
| **Testübersicht & Ergebnisse (`96/96` Suiten, `342/342` Tests)** | [TESTS.md](TESTS.md) |
| **Glossar wichtiger PE- & RE-Begriffe** | [re_lab/59_documentation_guide_and_glossary.md](re_lab/59_documentation_guide_and_glossary.md) |
| **Statische VMProtect-Analyse (`21` Berichte)** | [analysis/00_index.md](analysis/00_index.md) |

## Schnellstart

```bash
# 1. Gesamten verifizierten Testlauf ausführen (ohne test_so.py)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/run_all_re_tests.py --include-root

# 2. Optionale RE-Beschleuniger in isolierter .venv installieren
python3 -m venv .venv
.venv/bin/pip install -r re_lab/requirements-re.txt

# 3. Demo-Bibliotheken bauen (benötigt gcc bzw. x86_64-w64-mingw32-gcc)
make all-libs

# 4. Statische Artefakt-Analyse
./analyze_artifact.py --compare vmp_c_demo_sdk.dll dist_win/vmp_c_demo_sdk_protected.dll
```

Beispiele für das RE-Lab (vollständiges Cheat-Sheet in [re_lab/README.md](re_lab/README.md)):

```bash
python3 -B re_lab/pe_one_shot_triage.py --dll re_lab/toy_stack_vm.dll --dynamic
python3 -B re_lab/devirt_pipeline.py --target all
python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all
python3 -B re_lab/pe32_seh_pic_emulator.py
```

## Zentrale Ergebnisse

- **Black-Box-Devirtualisierung (`PE32+` & `PE32`):** Eigene Stack-, Register-, 2-Layer-Nested- (`Reg → Stack`) und im `.rdata` verschlüsselte/gewipete VMs werden ohne Quellcode- oder Opcode-Vorwissen nach SSA-LLVM-IR und rekompilierbarem C11 gehoben — formal bestätigt mit **Z3 `QF_BV` `unsat`** (inkl. Cross-Architektur-Beweis `x86-32 == x86-64`).
- **Windows-PE-Loader & Laufzeit-Emulation:** Live-Emulation von TLS-Callbacks vor `DllMain`, Export-Forwarding & `Entry 13` Delay-Imports, `.rsrc`-Bäumen, `x64`-`.pdata`/`UNWIND_INFO`-SEH, **`x86-32` `FS:[0]`-GDT-SEH & `call $+5; pop`-PIC**, Code-Cave-Detours, Packing/Unpacking/Rebuild sowie `10/10` Win32-APIs in Unicorn 2 (`PE32+` & `PE32`).
- **Analyse & Deobfuskation:** `objdump`-freier Capstone-CFG-Builder, Weisfeiler-Lehman-CFG-BinDiff, Z3-CEGIS-MBA-Synthese, `KnownBits`/`SCCP`-Optimizer, Magic-Multiplier-Recovery (`% 0xFFFFFFFB`), Loop-Rerolling (`phi`), Taint-Slicing, `pefile`/`LIEF`-Cross-Check und `.rdata`-Tabellen-Scanner (`CRC32`/`Base64`).
- **Statische VMProtect-Auswertung:** Vergleich von PE32+ vs. ELF64, `OPT_*`-Optionen, `.vmp0`/`.vmp1`/`.vmp2`-Layouts, Marker-Modi (`explicit`/`generic`/`function`) und XML/Lua-Verhalten in [analysis/00_index.md](analysis/00_index.md).

## Scope & Grenzen

- **Kein VMProtect-Disassembly:** Die VMProtect-Programme selbst (`vmprotect_con`, `vmprotect_gui`) und die eingebettete kommerzielle VM-Runtime wurden bewusst **nicht** disassembliert oder devirtualisiert (`license_en.txt` §4.1(f)).
- **Nur eigene Testziele:** Alle dynamischen Emulations-, Patching- und Devirtualisierungsergebnisse stammen ausschließlich aus den eigenen C11-/PE-DLLs im Repository.
- **Plattform:** Entwicklung & Verifikation liefen auf Arch Linux (`x86_64`) mit `gcc`, `x86_64-w64-mingw32-*` und `i686-w64-mingw32-*`.

> Hinweis: Die nach Welle 7 im Quellcode behobenen Audit-Details (`sys_ops.c`, `vmp_markers.h`, `Makefile`, `protect.sh`, `analyze_artifact.py`) sind in [analysis/18_audit_fixes_c_and_scripts.md](analysis/18_audit_fixes_c_and_scripts.md) und [analysis/19_analyze_artifact_fixes.md](analysis/19_analyze_artifact_fixes.md) dokumentiert; die älteren Root-Builds sowie `dist/`/`dist_win/` blieben unverändert als Referenz erhalten.
