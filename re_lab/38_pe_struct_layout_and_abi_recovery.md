# 38 — MS-x64-ABI Parameter-, Rückgabetyp- & Struct-Offset-Recovery

Dieses Dokument beschreibt [pe_struct_and_proto_recovery.py](pe_struct_and_proto_recovery.py) und die zugehörige Testsuite [test_struct_recovery.py](test_struct_recovery.py). Das Werkzeug rekonstruiert **rein aus dem x86-64-Disassembly unserer eigenen, ungeschützten Windows-DLLs** (`vmp_c_demo_sdk.dll`, `toy_packed_demo.dll`, `obf_bench.dll`, `api_hash_demo.dll`) MS-x64-Funktionssignaturen, Rückgabetypen und C-Struct-Layouts — **ohne** `sys_ops.h` zu parsen oder Namen zu hardcoden, ohne VMProtect-Disassembly und ohne `pip`-Pakete.

## 1. Analyseverfahren (Vorwärts-Dataflow über Basic Blocks)

| Baustein | Mechanismus | Wirkung |
|---|---|---|
| CFG inkl. Hoisted-JT-Recovery | `_build_local_cfg` mit lokalem `lea`/`add`/`jmp *%reg`-Muster | Erschließt auch Switch-Cases in `cff_bitwise`/`cff_mix`, sodass Stack-Spills (`mov %rcx, 0x180(%rsp)`) in allen Cases sichtbar sind |
| Provenance & Lattice-Widening | Tupel `(class, slot, offset)` für `RCX/RDX/R8/R9`, `XMM0..3` und Stack-Slots | Verschiedene Offsets desselben Arg-Slots an Merge-Punkten werden auf `None` (Array/Byte-Zeiger) geweitet statt in Schleifen zu explodieren |
| Pointer-Dereferenzen | AT&T-Speicheroperanden + Breite aus Mnemonic/Partner-Reg + `R`/`W`/`RW` | Rekonstruiert Feld-Offsets, Mindestgröße (`min_struct_size`), `const`-Qualifizierer und trennt 1-Byte-Buffer-Walks (`uint8_t *`) von Structs |
| Interprozedurales 2-Pass-Forwarding | Fixpunkt über interne Aufrufe (`caller -> callee`) | Vererbt dereferenzierte Offsets weitergeleiteter Argumente (`RCX/RDX/R8/R9`) und Callee-Rückgabetypen zurück an den Aufrufer |
| Rückgabetyp-Erkennung | Letzter Schreibzugriff auf `RAX/EAX` vs. `XMM0` (inkl. `FP_MATH_DOUBLE_APIS`) | Unterscheidet `double` (`XMM0`), `uint32_t`, `uint64_t` und `void`; kennzeichnet Pfade ohne Return-Write als `[partial]` |
| C11-Header-Emission (`--emit-header`) | Generiert `typedef struct ...` mit expliziten `_pad_0x...[]`-Lücken | Direkt syntaxprüfbar unter `gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only` |

## 2. Vergleich: Rekonstruiert (Disassembly) vs. reales [../sys_ops.h](../sys_ops.h)

| Funktion | Reales `sys_ops.h` | Rekonstruiert aus x64 (`pe_struct_and_proto_recovery.py`) | Bewertung & ehrliche Abweichungen |
|---|---|---|---|
| `fn01_fetch_and_store_hwid` | `void (void)` | `uint64_t (void)` | Parameter exakt (`0`); `%rax` schreibt direkt vorher `g_cached_hwid_hash` → toter `RAX`-Wert statisch nicht von `uint64_t`-Return trennbar |
| `fn02_hash_hwid_param` | `uint64_t (const char *, size_t)` | `uint64_t (const uint8_t *, uint64_t)` | **Exakt** (Return, `const`-Ptr, Länge) |
| `fn03_fetch_disk_into_struct` | `void (DiskMetrics *)` (`40 B`) | `uint64_t [partial] (recovered_arg0_t *)` (`40 B`) | **Struct `5/5` Felder exakt (`40 B`)**; Null-Check-Pfad lässt `%rax` unbeschrieben → `[partial]` weist auf wahrscheinliches `void` hin |
| `fn04_mix_disk_params` | `uint32_t (uint64_t, uint64_t, uint64_t)` | `uint32_t (uint64_t, uint64_t, uint64_t)` | **Exakt** |
| `fn05_derive_hwid_key_inplace` | `void (uint8_t *, size_t, uint64_t)` | `uint32_t [partial] (uint8_t *, uint64_t, uint64_t)` | **Parameter exakt** (`uint8_t *` RW); Return `[partial]` |
| `fn06_fetch_system_score` | `double (void)` | `double (void)` | **Exakt** (`XMM0`-Return erkannt) |
| `fn07_fold_hwid_and_disk` | `int (const char *, uint64_t, uint32_t *, uint64_t *)` | `uint32_t (const uint8_t *, uint64_t, uint32_t *, uint64_t *)` | **Exakt** (`4` Params, `arg2` 4 B `W`, `arg3` 8 B `W`); Signedness `int`/`uint32_t` binär äquivalent |
| `fn08_fetch_and_scramble_hostinfo` | `void (char *, size_t)` | `uint64_t [partial] (uint8_t *, uint64_t)` | **Parameter exakt**; Return `[partial]` |
| `fn09_fetch_cpu_ram_fingerprint` | `uint64_t (uint32_t)` | `uint64_t (uint32_t)` | **Exakt** |
| `fn10_update_session_state` | `int (SessionState *, uint32_t)` (`88 B`) | `uint32_t (recovered_arg0_t *, uint32_t)` (`88 B`) | **Gesamtgröße `88/88 B` exakt**; 3 von `fn10` nicht gelesene `DiskMetrics`-Felder (`0x10..0x27`) erscheinen ehrlich als `_pad_0x10[24]` |

### 2.1 Struct-Abgleich: `DiskMetrics` (`fn03`) & `SessionState` (`fn10`)

| Struct / Offset | Reales Feld (`sys_ops.h`) | Rekonstruiert (`--emit-header`) | Breite / Modus |
|---|---|---|---|
| `DiskMetrics +0x00` | `uint64_t total_bytes` | `field_0x0` | `8 B`, `RW` |
| `DiskMetrics +0x08` | `uint64_t free_bytes` | `field_0x8` | `8 B`, `RW` |
| `DiskMetrics +0x10` | `uint64_t fs_id` | `field_0x10` | `8 B`, `W` |
| `DiskMetrics +0x18` | `uint64_t raw_block_sectors` | `field_0x18` | `8 B`, `W` |
| `DiskMetrics +0x20` | `uint64_t derived_tag` | `field_0x20` | `8 B`, `W` |
| **Gesamt `DiskMetrics`** | **`40 B` (`0x28`)** | **`40 B` (`_Static_assert` OK)** | **`5/5` Felder** |
| `SessionState +0x00` | `uint64_t hwid_hash` | `field_0x0` | `8 B`, `R` |
| `SessionState +0x08` | `DiskMetrics.total_bytes` | `field_0x8` | `8 B`, `R` |
| `SessionState +0x10..0x27` | `disk.{free_bytes, fs_id, raw_block_sectors}` | `uint8_t _pad_0x10[24]` | ungenutzt in `fn10` |
| `SessionState +0x28` | `DiskMetrics.derived_tag` | `field_0x28` | `8 B`, `R` |
| `SessionState +0x30` | `uint32_t disk_mix` | `field_0x30` | `4 B`, `R` |
| `SessionState +0x34` | `uint32_t hwid_crc` | `field_0x34` | `4 B`, `R` |
| `SessionState +0x38` | `uint64_t folded_pair` | `field_0x38` | `8 B`, `R` |
| `SessionState +0x40` | `uint64_t cpu_ram_fp` | `field_0x40` | `8 B`, `R` |
| `SessionState +0x48` | `uint64_t session_token` | `field_0x48` | `8 B`, `W` |
| `SessionState +0x50` | `uint32_t checksum` | `field_0x50` | `4 B`, `W` |
| `SessionState +0x54` | `uint32_t flags` | `field_0x54` | `4 B`, `RW` |
| **Gesamt `SessionState`** | **`88 B` (`0x58`)** | **`88 B` (`_Static_assert` OK)** | **10/13 Felder direkt sichtbar** |

## 3. Weitere 3 eigene Windows-x64-DLLs

| DLL | Funktion | Rekonstruierte Signatur | Bemerkung |
|---|---|---|---|
| `toy_packed_demo.dll` | `toy_verify_checksum` | `uint32_t (const uint8_t *, uint32_t)` | Exakt |
| `toy_packed_demo.dll` | `toy_unpack_stub` | `uint32_t (uint8_t *, uint32_t, uint32_t)` | Exakt |
| `toy_packed_demo.dll` | `toy_get_payload_ptr` | `uint64_t (void)` | `lea (%rip), %rax; ret` |
| `toy_packed_demo.dll` | `toy_get_payload_size` | `uint32_t (void)` | Exakt |
| `obf_bench.dll` | `clean_bitwise` / `mba_bitwise` / `cff_bitwise` | `uint32_t (uint32_t, uint32_t, uint32_t)` | **3/3 identisch** |
| `obf_bench.dll` | `clean_mix` / `mba_mix` / `cff_mix` | `uint32_t (uint64_t, uint64_t, uint64_t)` | **3/3 identisch** (dank Hoisted-JT-Recovery!) |
| `api_hash_demo.dll` | `demo_stack_string_a` / `_xor` | `uint32_t (uint8_t *, uint64_t)` | Output-Buffer + Kapazität |
| `api_hash_demo.dll` | `demo_hash_fnv1a` / `_ror13` | `uint32_t (const uint8_t *)` | Byte-Walk kollabiert via Widening |
| `api_hash_demo.dll` | `demo_check_known_hashes` | `uint32_t (uint32_t)` | Exakt |

## 4. Verifikation & Grenzen

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_struct_recovery.py -v
```

Ergebnis: **`Ran 5 tests in 1.646s — OK`**. Abgedeckt sind:

- Hygiene-Prüfung (`sys_ops.h`, `DiskMetrics`, `SessionState` kommen im Tool-Quelltext nicht vor).
- Exakte Signatur-, Offset- und Breiten-Assertions auf `fn02..fn10`, `obf_bench.dll` (Clean/MBA/CFF-Parität), `toy_packed_demo.dll` und `api_hash_demo.dll`.
- `--emit-header`: `gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only` auf allen 4 generierten C11-Headern plus `_Static_assert` auf `sizeof(DiskMetrics)==40`, `sizeof(SessionState)==88` sowie `offsetof` `0x48`/`0x54` im `TemporaryDirectory`.
- CLI-Test für `--func` und `--json`.

**Ehrliche Grenzen:**

- **Totes `RAX` bei `void`-Funktionen:** Auf x86-64 ist ein nicht genutzter Schreibzugriff auf `%rax` vor `ret` (z. B. `fn01`, `fn03`, `fn05`, `fn08`) ohne Call-Site-Liveness-Analyse aller Aufrufer nicht sicher von einem echten Rückgabewert unterscheidbar (`[partial]`-Markierung).
- **Ungenutzte Struct-Felder & Padding:** Felder, die eine Funktion nie berührt (z. B. `SessionState.disk.{free_bytes, fs_id, raw_block_sectors}` in `fn10`), erscheinen als `_pad_0x...[]` — erst das Zusammenführen über mehrere Funktionen (`fn03` + `fn10`) würde sie schließen.
- **Signedness & Pointer-vs-Integer bei externen Callees:** `int` vs. `uint32_t` sowie unaufgelöste Argumente, die unverändert an unbekannte Import-APIs oder indirekte Calls gereicht werden, können nicht eindeutig typisiert werden.
