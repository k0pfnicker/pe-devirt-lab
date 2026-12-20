# 53 — PE64 Forensik-Metadaten, 16 DataDirectories, Overlay & Imphash-Triage

Dieses Dokument beschreibt [pe_metadata_triage.py](pe_metadata_triage.py) und die zugehörige Testsuite [test_pe_triage.py](test_pe_triage.py). Die Triage läuft über eine **explizite feste Liste der 13 Welle-17-DLLs** (kein `glob`, somit race-frei gegenüber parallelen Builds) und nutzt ausschließlich Python-3-Stdlib sowie [../analyze_artifact.py](../analyze_artifact.py) *read-only*.

## 1. Übersichtstabelle (alle 13 festen Welle-17-DLLs)

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_metadata_triage.py --summary --imphash
```

| DLL | Größe (B) | Linker | EP-Section | Exp / Fwd | Delay (`#13`) | TLS-CB | `.pdata` | COFF-Tail (`S`) | `Imphash[:12]` | Anomalien |
|---|---:|---:|---|---:|---:|---:|---:|---:|---|---|
| `vmp_c_demo.dll` | `135.741` | `2.47` | `.text` | `10 / 0` | `0` | `2` | `49` | `31.293S` | `3291a8e71332` | `—` |
| `vmp_c_demo_sdk.dll` | `137.291` | `2.47` | `.text` | `10 / 0` | `0` | `2` | `49` | `32.331S` | `0357fb5edf2e` | `—` |
| `re_lab/toy_stack_vm.dll` | `118.502` | `2.47` | `.text` | `8 / 0` | `0` | `2` | `45` | `26.854S` | `50978d96003b` | `—` |
| `re_lab/toy_reg_vm.dll` | `105.705` | `2.47` | `.text` | `6 / 0` | `0` | `2` | `42` | `26.345S` | `50978d96003b` | `—` |
| `re_lab/obf_bench.dll` | `108.680` | `2.47` | `.text` | `6 / 0` | `0` | `2` | `43` | `26.248S` | `50978d96003b` | `—` |
| `re_lab/api_hash_demo.dll` | `103.492` | `2.47` | `.text` | `5 / 0` | `0` | `2` | `41` | `26.180S` | `50978d96003b` | `—` |
| `re_lab/toy_packed_demo.dll` | `104.016` | `2.47` | `.text` | `4 / 0` | `0` | `2` | `40` | `26.192S` | `50978d96003b` | `—` |
| `re_lab/toy_vm_with_api_demo.dll` | `105.616` | `2.47` | `.text` | `3 / 0` | `0` | `2` | `39` | `26.768S` | `584681d48f13` | `—` |
| `re_lab/toy_nested_vm_demo.dll` | `105.242` | `2.47` | `.text` | `2 / 0` | `0` | `2` | `40` | `26.394S` | `50978d96003b` | `—` |
| `re_lab/toy_dynload_demo.dll` | `103.883` | `2.47` | `.text` | `2 / 0` | `0` | `2` | `38` | `26.059S` | `50978d96003b` | `—` |
| `re_lab/toy_tls_demo.dll` | `103.791` | `2.47` | `.text` | `2 / 0` | `0` | **`4`** | `41` | `26.479S` | `50978d96003b` | `—` |
| `re_lab/toy_fwd_provider.dll` | `103.313` | `2.47` | `.text` | `2 / 0` | `0` | `2` | `38` | `26.001S` | `50978d96003b` | `—` |
| `re_lab/toy_fwd_proxy.dll` | `126.862` | `2.47` | `.text` | **`3 / 2`** | **`1`** | `2` | `41` | `29.582S` | `6e6b41a254a7` | `—` |

> [!NOTE]
> **COFF-Symbol-Tail (`S`) vs. echtes Overlay:** Alle 13 ungestrippten MinGW-DLLs besitzen eine reguläre COFF-Symboltabelle hinter der letzten PE-Section (`PointerToSymbolTable >= last_sec_end`). Diese wird sauber über `is_coff_symbol_tail = True` von angehängten Fremd-Overlays (`HAS_OVERLAY`) unterschieden. `Debug`-Directories (`Entry 6`) sind bei allen 13 DLLs `0` (DWARF liegt in `/14`, `/29`, ...).

## 2. Highlight: `toy_fwd_proxy.dll` (16 DataDirectories)

- **COFF / Optional:** `x86_64` (`0x8664`), `21` Sections, `TimeDateStamp = 1797776960` (`2026-12-20T14:29:20+00:00`), `Characteristics = 0x2026`, `LinkerVersion = 2.47`, `Subsystem = WINDOWS_CUI (3)`, `DllCharacteristics = 0x160` (`HIGH_ENTROPY_VA`, `DYNAMIC_BASE/ASLR`, `NX_COMPAT/DEP`), `CheckSum = 0x284c8` (valide).
- **Belegte DataDirectories (`7/16`):** `Export (0)` `.edata` (`0x9000`, `194 B`), `Import (1)` `.idata` (`0xa000`, `1528 B`), `Exception (3)` `.pdata` (`0x6000`, `492 B`), `BaseReloc (5)` `.reloc` (`0xd000`, `80 B`), `TLS (9)` `.rdata` (`0x4080`, `40 B`), `IAT (12)` `.idata` (`0xa1b0`, `288 B`), **`DelayImport (13)` `.rdata` (`0x4620`, `32 B` -> `toy_fwd_provider.dll`, `grAttrs=0x1`, `int=0x4660`, `iat=0xb000`, `hmod=0x3020`)**.
- **Exports:** `3` gesamt, davon **`2` echte Forwarder** im Export-Directory-Bereich.

## 3. Imphash-Cluster (Mandiant-Schema MD5 + sortierter SHA-256)

Berechnung nach klassischem Mandiant-Schema (`md5` über kommagetrenntes `<dll_ohne_ext>.<func_lower>` in Importtabellen-Reihenfolge; Ordinals als `ord<N>`). Unabhängig gegen `x86_64-w64-mingw32-objdump -p re_lab/api_hash_demo.dll` gegengeprüft (`27` Einträge -> `50978d96003b39f1fc0cbea5dacee1f1`). Auch der reihenfolgeunabhängige `import_sha256_sorted` ergibt exakt dieselben `5` Cluster:

| `Imphash` (MD5) | Anzahl | DLLs | Forensische Einordnung |
|---|---:|---|---|
| `50978d96003b39f1fc0cbea5dacee1f1` | **`9`** | `api_hash_demo`, `obf_bench`, `toy_dynload_demo`, `toy_fwd_provider`, `toy_nested_vm_demo`, `toy_packed_demo`, `toy_reg_vm`, `toy_stack_vm`, `toy_tls_demo` | Reiner MinGW-CRT-Importsatz — **inkl. `toy_dynload_demo.dll`**, weil dynamisches `GetProcAddress` die 3 Win32-APIs im Imphash verbirgt! |
| `0357fb5edf2e5fe3be123286837b0479` | `1` | `vmp_c_demo_sdk.dll` | `ADVAPI32` + `KERNEL32` + `math` + `VMProtectSDK64.dll` |
| `3291a8e71332678895960885d17cc110` | `1` | `vmp_c_demo.dll` | `ADVAPI32` + `KERNEL32` + `math` |
| `584681d48f13afb13f7b379756d21a12` | `1` | `re_lab/toy_vm_with_api_demo.dll` | Statische Importe von `GetComputerNameA`/`GetSystemInfo`/`GetVolumeInformationA` |
| `6e6b41a254a7759a57e38e6ebea521cc` | `1` | `re_lab/toy_fwd_proxy.dll` | Delay-Load-Hilfsimporte in `.idata` |

## 4. Verifikation

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_triage.py -v
```

Geprüft werden alle 13 W17-DLLs (`0` Anomalien, `16` DataDirectories, `toy_fwd_proxy.dll` `Delay=1`/`Fwd=2`, `toy_tls_demo.dll` `TLS=4`), der `objdump -p`-abgeglichene `Imphash` (`50978d96003b39f1fc0cbea5dacee1f1`), 5 synthetische In-Memory-Mutationen (`HAS_OVERLAY`, `WX_SECTION:.text`, `ENTRY_POINT_NON_EXEC:.rdata`, `ENTRY_POINT_UNMAPPED`, `TIMESTAMP_ZERO`, Imphash-Reproduzierbarkeit vs. Mutation) sowie `--summary --imphash` / `--path` / `--json`.
