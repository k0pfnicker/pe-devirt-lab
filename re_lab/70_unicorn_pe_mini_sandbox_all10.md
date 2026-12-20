# 70 — Unicorn-2 PE64 Win32-API Mini-Sandbox (`fn01..fn10`, 30/30 Parität)

Diese Einheit ergänzt das RE-Lab um eine echte **Unicorn-2.1.4**-Ausführungsumgebung für alle 10 Exporte von [vmp_c_demo_sdk.dll](../vmp_c_demo_sdk.dll) (`fn01..fn10`) über alle 3 Hardware-Profile (`default`, `minimal-vm`, `high-spec`). Bestehende Altmodule ([win_pe_emu_harness.py](win_pe_emu_harness.py), [emu_all_10_win32.py](emu_all_10_win32.py)), die DLL und `.venv/` (`unicorn==2.1.4`, siehe [requirements-re.txt](requirements-re.txt)) werden ausschließlich **read-only** genutzt.

> **Abgrenzung:** Keine VMProtect-Binary-Disassembly/-Emulation, keine offensiven APIs, keine Anti-Debug-/Anti-VM-/Bypass-Logik und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [unicorn_win32_sandbox.py](unicorn_win32_sandbox.py) | Unicorn-2 PE64 Mini-Sandbox (`UnicornWin32Sandbox`, `UnicornMemoryAdapter`, `UnimplementedApiError`), automatische `.venv/bin/python -B`-Delegation |
| [test_unicorn_win32_sandbox.py](test_unicorn_win32_sandbox.py) | Stdlib-`unittest`-Suite (`2` Tests: 30/30-Parität + Negativproben sowie Einzelprofil-CLI mit `--no-venv --json`) |
| `70_unicorn_pe_mini_sandbox_all10.md` | Dieser Bericht |

```bash
# Vollvergleich über alle 3 Profile (delegiert automatisch an .venv/bin/python -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_win32_sandbox.py --profile all --compare-stdlib

# JSON-Ausgabe (wie für die Tabellen unten verwendet)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_win32_sandbox.py --profile all --compare-stdlib --json

# Einzelprofil direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/unicorn_win32_sandbox.py --profile default --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_win32_sandbox.py -v
```

## 2. Architektur & ABI-Brücke

```mermaid
flowchart LR
    DLL["vmp_c_demo_sdk.dll (Base 0x200000000, 24 DIR64-Relocs)"] --> PE["load_pe64_image (win_pe_emu_harness.py)"]
    PE --> UC["Unicorn 2.1.4 (Null-Page unmapped, persistentes .bss)"]
    UC -->|"UC_HOOK_CODE auf IAT_TRAP"| TRAP["_on_iat_trap (MS x64 ABI + XMM0)"]
    TRAP --> MEM["UnicornMemoryAdapter (read/write/cstr/u32/u64)"]
    MEM --> MOCK["FullLoggingWin32MockEnv (emu_all_10_win32.py)"]
    TRAP -->|"UCRT sqrt"| MATH["math.sqrt (XMM0 -> XMM0)"]
    TRAP -->|"unbekannter Slot / Fehler"| ERR["UnimplementedApiError (emu_stop)"]
```

Wesentliche Entwurfsdetails aus [unicorn_win32_sandbox.py](unicorn_win32_sandbox.py):

- **Relozierter Speicher & Schutzrechte:** Jede Region aus `load_pe64_image(dll_path, target_base=0x200000000)` wird mit passenden `UC_PROT_READ`/`UC_PROT_WRITE`/`UC_PROT_EXEC`-Flags in Unicorn gemappt (`relocs_applied=24`, `null_page_mapped=False`). Das `.bss`-Segment bleibt über die Aufrufkette `fn01 -> fn02 -> ... -> fn10` persistent.
- **Microsoft x64 `IAT_TRAP`-Hook:** Ein `UC_HOOK_CODE`-Hook auf dem Bereich `[iat_trap_base, iat_trap_base + iat_trap_size - 1]` liest Argumente aus `RCX`, `RDX`, `R8`, `R9` und Stack-Slots ab `RSP + 0x28`, leitet `current_call_va` und `xmm0_in` (untere 64 Bit von `XMM0`) an `FullLoggingWin32MockEnv.dispatch(...)` weiter, schreibt `RAX`/`xmm0_out` zurück und simuliert `ret` über `RSP += 8` und `RIP = [RSP]`.
- **UCRT-Mathematik:** `api-ms-win-crt-math-l1-1-0.dll!log2` läuft über `FullLoggingWin32MockEnv` (`xmm0_in` → `xmm0_out`), `api-ms-win-crt-math-l1-1-0.dll!sqrt` wird zusätzlich direkt in `_on_iat_trap` über `math.sqrt` auf `XMM0` abgebildet.
- **Fail-Loud-Verhalten:** Ein unbekannter Trap-Slot (`thunk is None`) oder eine Exception im API-Dispatch setzt `self.fatal_error = UnimplementedApiError(...)`, stoppt Unicorn via `uc.emu_stop()` und wird in `call_export()` laut weitergeworfen.
- **ABI-Kontrolle:** Vor jedem Export-Aufruf werden alle 8 nichtflüchtigen Register (`RBX`, `RBP`, `RDI`, `RSI`, `R12..R15`) mit Sentinels belegt und nach Rückkehr inklusive `RSP == rsp_start + 8` verifiziert (`all_callee_saved_ok=True`).

## 3. Vollparität (`10 × 3 = 30/30` Aufrufe)

Alle 30 Export-Aufrufe stimmen bit-exakt mit dem reinen Python-Emulator [emu_all_10_win32.py](emu_all_10_win32.py) überein (`all_parity_ok=True`, `diffs=[]`, `api_count_match=True` inklusive identischer Sequenz aller **36** Win32-/UCRT-API-Aufrufe je Profil, zusammen **108** API-Aufrufe).

| Export | Feld(er) | `default` | `minimal-vm` | `high-spec` |
|---|---|---|---|---|
| `fn01_fetch_and_store_hwid` | `cached_hwid_raw` | `00112233-4455-6677-8899-aabbccddeeff` | `aaaaaaaa-bbbb-cccc-dddd-000000000001` | `99999999-8888-7777-6666-555555555555` |
| `fn01_fetch_and_store_hwid` | `cached_hwid_hash` | `0x0c83ca885557f750` | `0xa4d0391d306a3bc7` | `0x41318f40273cb7c2` |
| `fn02_hash_hwid_param` | `hash` | `0x8a306d8d98220b83` | `0x601d11529457269b` | `0x1a2cb8e9d874c409` |
| `fn03_fetch_disk_into_struct` | `total` / `free` | `549755813888` / `274877906944` | `68719476736` / `8589934592` | `4398046511104` / `3298534883328` |
| `fn03_fetch_disk_into_struct` | `fs_id` / `sectors` | `0xaabbccdd` / `1073741824` | `0x11223344` / `134217728` | `0xfeedface` / `8589934592` |
| `fn03_fetch_disk_into_struct` | `derived_tag` | `0x53240825d1efe78d` | `0x6a648aee2ac5e874` | `0x992b07496d8001ac` |
| `fn04_mix_disk_params` | `mix` | `0x08b9caf5` | `0x8d837c47` | `0x1eb6b7b6` |
| `fn05_derive_hwid_key_inplace` | `derived_hex` (`RELAB-DEMO-KEY16`) | `41af9e579bd6e098e537d309a37014e8` | `2d97710f7895436935efad50a83ade46` | `a6b74f3d7e6ce36e97160045c29a8443` |
| `fn06_fetch_system_score` | `score` (`XMM0`) | `95.26391252091352` | `44.50695626045676` | `195.97983292135734` |
| `fn07_fold_hwid_and_disk` | `ret` / `out_crc` / `out_folded` | `0` / `0x13b47200` / `0xc4a8debeee8a954a` | `0` / `0x5ff27ef4` / `0xb734c220b5bed54e` | `0` / `0xae76acc6` / `0x714a8fe0d97f5f78` |
| `fn08_fetch_and_scramble_hostinfo` | `scrambled_host` | `1E1DA897C470BC3BA1B223FE284B16B1` | `8EDD98B173D1FADCD136911D58EBA630` | `DEDDAE1623D74B9C0584726DF85B2770` |
| `fn09_fetch_cpu_ram_fingerprint` | `fingerprint` (`salt=0x13579bdf`) | `0x13e21285874603ed` | `0x073a93f82c007063` | `0x85ced88b6cb87218` |
| `fn10_update_session_state` | `popcount_ret` (`extra_rounds=4`) | `31` | `31` | `31` |
| `fn10_update_session_state` | `session_token` | `0x5f24ef1a3b190a0b` | `0x06d0c44e3ba4bbba` | `0xacba5989065d870f` |
| `fn10_update_session_state` | `checksum` / `flags` | `0x0c4ccde8` / `0x07` | `0x55722063` / `0x03` | `0xa29d3322` / `0x07` |

## 4. Laufzeitvergleich (Unicorn 2 vs. Python-Emulator)

Einzelmessung über `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_win32_sandbox.py --profile all --compare-stdlib --json` (Reale Wall-Time inklusive Image-Mapping pro Profil; Schwankungen je nach Systemlast sind normal):

| Profil | API-Aufrufe | Callee-Saved OK | Diffs | Unicorn 2 | `emu_all_10_win32.py` | Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `default` *(inkl. Cold-Import `unicorn`)* | `36` | `True` | `0` | `27.82 ms` | `56.74 ms` | `2.0x` |
| `minimal-vm` *(warm)* | `36` | `True` | `0` | `9.69 ms` | `56.63 ms` | `5.8x` |
| `high-spec` *(warm)* | `36` | `True` | `0` | `8.99 ms` | `57.07 ms` | `6.3x` |
| **Gesamt** | **`108`** | **`True`** | **`0`** | **`46.50 ms`** | **`170.44 ms`** | **`3.7x`** |

Der Unterschied zwischen `default` (`27.82 ms`) und den Folgeprofilen (`9.69 ms` / `8.99 ms`) rührt vom einmaligen Cold-Import von `unicorn` innerhalb von `UnicornWin32Sandbox.__init__` her; im warmen Betrieb liegt die Sandbox etwa **`5.8x–6.3x`** über dem reinen Python-Interpreter.

## 5. Negativproben

| Probe | Ergebnis | Detail |
|---|---|---|
| Unbekannter Trap-Slot (`iat_trap_base + 0xF00`) | `unknown_trap_raised = True` | Löst `UnimplementedApiError` aus und stoppt Unicorn sofort |
| Leere Registry bei `fn01_fetch_and_store_hwid` | `no_registry_callee_ok = True` | Fallback `no_registry_cached_raw = "DEMO-WIN64"` nach `ADVAPI32.dll!RegOpenKeyExA` → `KERNEL32.dll!GetComputerNameA` → `api-ms-win-crt-string-l1-1-0.dll!strlen` |

## 6. Verifikation

- `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_win32_sandbox.py -v`: **`2/2 OK`** (prüft `30/30` Parität, `total_unicorn_ms < total_stdlib_ms`, `relocs_applied == 24`, `null_page_mapped == False`, `api_call_count == 36`, `api_count_match`, `diffs == []`, beide Negativproben sowie Einzelprofil-CLI mit `--no-venv --json`).
- Docstrings (`ast`-Prüfung): `mod_doc=True`, `missing_pub_doc=[]` für beide Python-Dateien.
- Siehe auch den Gesamtindex in [README.md](README.md).
