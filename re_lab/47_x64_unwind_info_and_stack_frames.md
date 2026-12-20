# 47 — Windows-x64 `.pdata`/`.xdata` `UNWIND_INFO` & Stack-Frame-Reconstructor

Dieses Dokument beschreibt [pe_exception_pdata_analyzer.py](pe_exception_pdata_analyzer.py) und die zugehörige Testsuite [test_pdata_unwind.py](test_pdata_unwind.py). Das Werkzeug dekodiert **rein via Python-3-Stdlib (`struct`)** alle `RUNTIME_FUNCTION`-Einträge (`.pdata`), `UNWIND_INFO`-Header und `UNWIND_CODE`-Opcodes (`.xdata`) auf unseren **8 eigenen, ungeschützten Windows-x64-DLLs** — ohne VMProtect-Disassembly und ohne Drittpakete.

## 1. Übersicht über alle 8 eigenen DLLs

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_exception_pdata_analyzer.py --dll <DLL> --json
```

| DLL | `.pdata`-RVA (`Größe`) | `RUNTIME_FUNCTION` | Sort. / Nicht-überl. | Fehler | Chained / Handler | Exports wiedergefunden | `nm_all` (inkl. Thunks) |
|---|---|---:|---|---:|---:|---:|---:|
| `vmp_c_demo.dll` | `0x7000` (`588 B`) | `49` | `True / True` | `0` | `0 / 0` | **`10/10` (`100.0%`)** | `47/87` (`54.02%`) |
| `vmp_c_demo_sdk.dll` | `0x7000` (`588 B`) | `49` | `True / True` | `0` | `0 / 0` | **`10/10` (`100.0%`)** | `47/89` (`52.81%`) |
| `toy_stack_vm.dll` | `0x6000` (`540 B`) | `45` | `True / True` | `0` | `0 / 0` | **`8/8` (`100.0%`)** | `43/71` (`60.56%`) |
| `toy_reg_vm.dll` | `0x6000` (`504 B`) | `42` | `True / True` | `0` | `0 / 0` | **`6/6` (`100.0%`)** | `40/68` (`58.82%`) |
| `obf_bench.dll` | `0x7000` (`516 B`) | `43` | `True / True` | `0` | `0 / 0` | **`6/6` (`100.0%`)** | `41/69` (`59.42%`) |
| `api_hash_demo.dll` | `0x6000` (`492 B`) | `41` | `True / True` | `0` | `0 / 0` | **`5/5` (`100.0%`)** | `39/67` (`58.21%`) |
| `toy_packed_demo.dll` | `0x7000` (`480 B`) | `40` | `True / True` | `0` | `0 / 0` | **`4/4` (`100.0%`)** | `38/66` (`57.58%`) |
| `toy_dynload_demo.dll` | `0x6000` (`456 B`) | `38` | `True / True` | `0` | `0 / 0` | **`2/2` (`100.0%`)** | `36/64` (`56.25%`) |

> [!NOTE]
> **Warum `nm_all` ≈ `53–61%`?** In `vmp_c_demo_sdk.dll` sind exakt **`41` der `42` fehlenden `nm`-Symbole** einzeilige `jmp *__imp_*`-Import-Thunks (`VMProtectEnd`, `RegOpenKeyExA`, `strlen`, `GetComputerNameA`, ...) und das letzte Symbol ist der Assembler-Helper `___chkstk_ms`. Sämtliche **kompilierten C-Funktionen (`47/47`)** — einschließlich der Leaf-Exporte wie `fn04_mix_disk_params` — besitzen bei MinGW-GCC ein exaktes `.pdata`-Intervall.

## 2. `UNWIND_CODE`-Häufigkeiten

| DLL | `UWOP_PUSH_NONVOL` | `UWOP_ALLOC_SMALL` | `UWOP_ALLOC_LARGE` | `UWOP_SET_FPREG` | `UWOP_SAVE_XMM128` |
|---|---:|---:|---:|---:|---:|
| `vmp_c_demo.dll` | `79` | `25` | `2` | `15` | `2` |
| `vmp_c_demo_sdk.dll` | `82` | `26` | `2` | `15` | `2` |
| `toy_stack_vm.dll` | `52` | `20` | `1` | `6` | `1` |
| `toy_reg_vm.dll` | `50` | `21` | `0` | `3` | `0` |
| `obf_bench.dll` | `51` | `18` | `5` | `3` | `0` |
| `api_hash_demo.dll` | `42` | `21` | `0` | `3` | `0` |
| `toy_packed_demo.dll` | `42` | `19` | `0` | `3` | `0` |
| `toy_dynload_demo.dll` | `47` | `19` | `1` | `3` | `0` |

## 3. Rekonstruierte Stack-Frames ausgewählter Funktionen

| DLL | Funktion | Grenzen (`VA`, Größe) | Frame gesamt (`alloc` + `push`) | Non-Volatile Register | Frame-Reg |
|---|---|---|---:|---|---|
| `vmp_c_demo_sdk.dll` | `fn01_fetch_and_store_hwid` | `0x18000182f..0x180001972` (`323 B`) | `72 B` (`64 + 8`) | `rbp` | `rbp` |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` | `0x180001b4c..0x180001be3` (`151 B`) | `0 B` (`0 + 0`) | `—` | `None` |
| `vmp_c_demo_sdk.dll` | `fn06_fetch_system_score` | `0x180001c8a..0x180001e01` (`375 B`) | `136 B` (`128 + 8`) | `xmm7, xmm6, rbp` | `rbp` |
| `vmp_c_demo.dll` | `fn07_fold_hwid_and_disk` *(plain)* | `0x180001e01..0x180001f07` (`262 B`) | `16 B` (`0 + 16`) | `rbx, rbp` | `rbp` |
| `vmp_c_demo_sdk.dll` | `fn07_fold_hwid_and_disk` *(SDK)* | `0x180001e01..0x180001f37` (`310 B`) | `72 B` (`32 + 40`) | `rbx, rsi, rdi, r12, rbp` | `rbp` |
| `vmp_c_demo_sdk.dll` | `fn08_fetch_and_scramble_hostinfo` | `0x180001f37..0x18000216f` (`568 B`) | `712 B` (`688 + 24`) | `rbx, rsi, rbp` | `rbp` |
| `toy_stack_vm.dll` | `vm_exec` | `0x1800015ca..0x180001e07` (`2109 B`) | `568 B` (`504 + 64`) | `xmm6, rbx, rsi, rdi, r12, r13, r14, r15, rbp` | `rbp` |
| `toy_reg_vm.dll` | `reg_vm_exec` | `0x180001460..0x1800018e4` (`1156 B`) | `168 B` (`104 + 64`) | `rbx, rsi, rdi, rbp, r12, r13, r14, r15` | `None` |
| `obf_bench.dll` | `cff_bitwise` | `0x180001b0b..0x180001fb8` (`1197 B`) | `232 B` (`208 + 24`) | `rbx, rsi, rdi` | `None` |
| `obf_bench.dll` | `cff_mix` | `0x180001fb8..0x180002776` (`1982 B`) | `424 B` (`400 + 24`) | `rbx, rsi, rdi` | `None` |
| `toy_dynload_demo.dll` | `dyn_collect_host_digest` | `0x180001460..0x18000161c` (`444 B`) | `184 B` (`152 + 32`) | `rbx, rsi, rdi, rbp` | `None` |

Stichproben gegen `objdump -d` bestätigen die Frame-Summen byte-exakt:
- `fn01`: `push %rbp` (`8 B`) + `sub $0x40, %rsp` (`64 B`) = `72 B`.
- `fn07` (SDK): `5 × push` (`40 B`) + `sub $0x20, %rsp` (`32 B`) = `72 B` (gegenüber `16 B` / `262 B` ohne SDK-Marker).
- `cff_bitwise`: `3 × push` (`24 B`) + `sub $0xd0, %rsp` (`208 B`) = `232 B`.

## 4. Symbolfreies Function-Boundary-Recovery (`strip --strip-all`)

In [test_pdata_unwind.py](test_pdata_unwind.py) wird eine Kopie von `vmp_c_demo_sdk.dll` im `TemporaryDirectory` mit `x86_64-w64-mingw32-strip --strip-all` komplett von COFF-Symbolen befreit (`symbols_present = False`). Ergebnis: **`pe_exception_pdata_analyzer.py` liefert exakt dieselben `49` Einträge, Grenzen `[begin_rva, end_rva)`, Frame-Größen und gesicherten Non-Volatile-Register** wie auf der ungestrippten DLL.

## 5. Verifikation & Grenzen

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pdata_unwind.py -v
```

Geprüft werden `0` Parse-Fehler, Sortierungs- und Nicht-Überlappungs-Invarianten über alle 8 DLLs, exakte Frame-Größen/Register für `fn01`/`fn06`/`fn07`/`fn08`/`vm_exec`/`cff_bitwise`, die `strip --strip-all`-Äquivalenz sowie `--func`/`--json`.

**Grenze:** Strikt konforme x64-Leaf-Funktionen ohne Stack-Frame müssen laut MS-x64-ABI keinen `.pdata`-Eintrag tragen (andere Compiler wie MSVC/Clang lassen sie dort weg; MinGW-GCC legt sie hier mit `frame=0B` an). Import-Thunks (`jmp *__imp_*`) tauchen grundsätzlich nicht in `.pdata` auf. Chained-`UNWIND_INFO` (`CHAININFO`) und `EHANDLER`/`UHANDLER` sind im Parser implementiert, treten aber in diesen 8 C-DLLs nicht auf (`0 / 0`).
