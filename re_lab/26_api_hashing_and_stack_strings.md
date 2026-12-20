# Harmloses Stack-String- & API-Hash-Recovery-Lab (`re_lab`)

Dieses Dokument beschreibt unsere eigene Bildungs-DLL [api_hash_demo.dll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/api_hash_demo.dll) sowie den automatischen Extraktor/Resolver [pe_strings_and_api_hash_lab.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/pe_strings_and_api_hash_lab.py) und die Testsuite [test_api_hash_lab.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_api_hash_lab.py).

> **Abgrenzung:** 100 % harmloses Lehrmaterial — ausschließlich Standard-System-Info-APIs (`GetComputerNameA`, `GetSystemInfo`, `GlobalMemoryStatusEx`, `RegOpenKeyExA`, `GetVolumeInformationA`), keine offensiven APIs, kein VMProtect-Disassembly, keine `pip`-Installationen.

## 1. Artefakte & Build

| Datei | Zweck / Details |
| :--- | :--- |
| [api_hash_demo.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/api_hash_demo.h) | Deklaration der 5 exportierten `DEMO_NOINLINE`-Funktionen |
| [api_hash_demo.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/api_hash_demo.c) | Stack-Strings (Klartext & XOR `0x5A`), `FNV-1a-32`, `ROR13`, Hash-Switch-Prüfung, `DllMain` |
| [api_hash_demo.dll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/api_hash_demo.dll) | Windows-x64-PE-DLL (`103.492` B, `ImageBase = 0x180000000`, 5/5 benannte Exports) |
| [pe_strings_and_api_hash_lab.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/pe_strings_and_api_hash_lab.py) | Automatischer Stack-String-Extractor (inkl. Single-Byte-XOR-Auto-Detect) & API-Hash-Resolver (`FNV-1a-32`, `ROR13`, `DJB2`) |
| [test_api_hash_lab.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_api_hash_lab.py) | `unittest`: `0` Klartext-Leaks in `.rdata`/DLL, exakte Recovery, C-Laufzeitparität & CLI `--json` |

Build (`0` Warnungen):

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 \
  -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  -o re_lab/api_hash_demo.dll re_lab/api_hash_demo.c
```

## 2. Klartext-Abwesenheit & Recovery-Ergebnisse

```bash
./re_lab/pe_strings_and_api_hash_lab.py --dll re_lab/api_hash_demo.dll [--json]
```

Über `68` gescannte Funktionen in `api_hash_demo.dll` ergibt die `.rdata`- und Rohdatei-Prüfung exakt **`0` Klartext-Treffer** für alle 2 versteckten Strings und alle 5 Win32-API-Namen.

### 2.1 Wiederhergestellte Stack-Strings (`.text` → Stack-Stores `[rsp+disp]`)

| Funktion | Stack-Bereich | Kodierung | `xor_key` | Rekonstruierter String | `.rdata`-Treffer |
| :--- | :---: | :--- | :---: | :--- | :---: |
| `demo_stack_string_a` | `[rsp+0..19]` (`20 B`) | `plain` | — | `STACK_DEMO_TAG_2026` | `0` |
| `demo_stack_string_xor` | `[rsp+15..36]` (`22 B` inkl. Key-Byte) | `xor_single_byte` | `0x5a` | `XOR_DECODED_HOST_KEY` | `0` |

**Typisches Disassembly-Muster (`demo_stack_string_a`, `0x18000146f`):**

```asm
movl   $0x43415453,(%rsp)       ; "STAC"
movl   $0x45445f4b,0x4(%rsp)    ; "K_DE"
movl   $0x545f4f4d,0x8(%rsp)    ; "MO_T"
movl   $0x325f4741,0xc(%rsp)    ; "AG_2"
movl   $0x363230,0x10(%rsp)     ; "026\0"
```

### 2.2 Wiederhergestellte API-Hashes (`demo_check_known_hashes`)

| VA | Instruktion | Hash (hex) | Algorithmus | Aufgelöste Win32-API | Return-ID | `.rdata`-Treffer |
| :---: | :--- | :---: | :--- | :--- | :---: | :---: |
| `0x1800015f5` | `cmp $0x446eaa3c, %eax` | `0x446eaa3c` | `FNV-1a-32` | `GetComputerNameA` | `1` | `0` |
| `0x1800015dc` | `cmp $0xb6fb6126, %eax` | `0xb6fb6126` | `FNV-1a-32` | `GetSystemInfo` | `2` | `0` |
| `0x1800015fc` | `cmp $0x845ddef6, %eax` | `0x845ddef6` | `FNV-1a-32` | `GlobalMemoryStatusEx` | `3` | `0` |
| `0x1800015d5` | `cmp $0xa84aeb81, %eax` | `0xa84aeb81` | `ROR13` | `RegOpenKeyExA` | `4` | `0` |
| `0x1800015c7` | `cmp $0x8ab241a0, %eax` | `0x8ab241a0` | `ROR13` | `GetVolumeInformationA` | `5` | `0` |

`0` Fehlzuordnungen über alle `68` Funktionen der DLL (Katalog umfasst `20` harmlose Standard-System-Info-APIs × `3` Hash-Verfahren = `60` Hash-Einträge).

## 3. Verifikation & Grenzen

- **Testsuite:** `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_api_hash_lab.py -v` → **`Ran 4 tests in 0.347s — OK`** (PE-Exports `5/5`, `0` Klartext-Treffer in `.rdata` **und** ganzer DLL-Datei, exakte Stack-String-/Hash-Recovery, C11-Host-Laufzeitparität und CLI `--json`).
- **Grenzen:** Der statische Extractor erkennt zusammenhängende `movb`/`movw`/`movl`/`movq`-Immediate-Stores an `rsp`/`rbp` mit Klartext- oder Single-Byte-XOR-Maskierung. Mehr-Byte-Schlüssel, dynamisch berechnete Zeichen oder `xmm`/`movdqu`-Kopien erfordern Emulation/Tracing (wie in `mini_x64_emu.py` / `win_pe_taint_slicer.py`), und gesalzene API-Hashes benötigen die Extraktion des konkreten Hash-Seeds aus dem jeweiligen Resolver-Code.
