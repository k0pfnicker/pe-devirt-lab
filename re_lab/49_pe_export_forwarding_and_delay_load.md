# 49 – PE64 Multi-DLL Export-Forwarding und echtes `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`

Dieser Bericht dokumentiert **Wave 17 (`re-export-fwd-delay`)** des RE-Labors: ein eigenes Multi-DLL-Paar aus [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) (`0x200000000`) und [`toy_fwd_provider.dll`](toy_fwd_provider.dll) (`0x210000000`) in **einem gemeinsamen, strikt typisierten `R/W/X`-Adressraum** (Null-Page unmapped, getrennte `DIR64`-Relocations). [`emu_multi_dll_loader.py`](emu_multi_dll_loader.py) demonstriert sowohl **echte PE32+-Export-Forwarder** (`[ExportDir.RVA, ExportDir.RVA + Size)`) als auch ein **echtes Delay-Import-Verzeichnis (`DataDirectory[13]`)** inklusive Cold-Start-Auflösung, Slot-Patching und Warm-Cache-Aufruf ([`traces/multi_dll_forward.json`](traces/multi_dll_forward.json), `3266` Bytes).

> **Abgrenzung:** Rein eigene harmlose C11-DLLs. Kein VMProtect-Disassembly, keine offensiven APIs, keine Anti-Debug-Tricks, keine Drittpakete (`pip`/`pacman`).

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | [`toy_fwd_proxy.dll`](toy_fwd_proxy.dll) | [`toy_fwd_provider.dll`](toy_fwd_provider.dll) |
|---|---|---|
| Quellen | [`toy_fwd_proxy.c`](toy_fwd_proxy.c), [`toy_fwd_proxy.def`](toy_fwd_proxy.def) | [`toy_fwd_provider.c`](toy_fwd_provider.c) |
| Dateigröße | `126862` Bytes | `103313` Bytes |
| Format / Architektur | `PE32+` / `x86_64` | `PE32+` / `x86_64` |
| `ImageBase` (Platte) / `SizeOfImage` | `0x180000000` / `0x26000` | `0x180000000` / `0x22000` |
| Emulierte Basis (`DIR64`) | **`0x200000000`** (`relocs_applied = 27`) | **`0x210000000`** (`relocs_applied = 24`) |
| PE-`CheckSum` | `0x284c8` (`checksum_valid = true`) | `0x24e1f` (`checksum_valid = true`) |
| `SHA-256` | `d52a5bd1dd03bdb1586f73d085d5fe1bea0730959c9098bc95460fb710d045e0` | `f88fc3a4d50b8e975b459f35bfe1d1d1c9d1b923f5b28f713cfb7c1fda697987` |
| Exporte | `3/3` (`fwd_hash_u32`, `fwd_mix_u64`, `proxy_lazy_hash_u32`) | `2/2` (`prov_hash_u32` `#1`, `prov_mix_u64` `#2`) |
| `ExportDir` (`Entry 0`) | `0x9000`, Größe `0xc2` (`[0x9000, 0x90c2)`) | `0x9000` |
| `DelayImportDir` (`Entry d`) | **`0x4620`, Größe `0x20` (`32` B)** | — |

---

## 2. Empirischer Befund zu MinGW-w64 (`ld` vs. `dlltool`)

1. **`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` (`DataDirectory[13]`):**
   - `x86_64-w64-mingw32-ld --help` bietet **kein** `--delayload`-Flag.
   - **`x86_64-w64-mingw32-dlltool -d prov.def --output-delaylib toy_fwd_provider_delay.a`** erzeugt hingegen **echtes PE32+-Directory #13** (`Entry d`, RVA `0x4620`, Größe `0x20`, `grAttrs = 1`), den zugehörigen `__tailMerge_toy_fwd_provider_delay_a`-Stub und linkt MinGWs `__delayLoadHelper2` ein. Ein manueller Fake-Deskriptor in `.rdata` war daher **nicht nötig**.
2. **Ordinal-Forwarder in `.def`-Dateien:**
   - GNU `ld` und `dlltool` erzeugen **echte Namens-Forwarder** (`fwd_hash_u32 = toy_fwd_provider.prov_hash_u32`), lehnen die MSVC-Syntax `toy_fwd_provider.#1` bzw. `.@1` in `.def` jedoch mit Syntaxfehler ab.
   - Der Resolver `resolve_export()` in [`emu_multi_dll_loader.py`](emu_multi_dll_loader.py) unterstützt sowohl Namens- als auch Ordinal-Forwarder (`#N`) inkl. Zykluserkennung; die Testfälle für `#1`, `cycle_detected`, `missing_dll` und `missing_export` werden in [`test_multi_dll_loader.py`](test_multi_dll_loader.py) geprüft.

---

## 3. Export-Forwarder & Delay-Import-Struktur in `toy_fwd_proxy.dll`

### `Export Directory` (`[0x9000, 0x90c2)`)

| Ordinal | Exportname | RVA | Typ | Ziel / Bedeutung |
|---:|---|---:|---|---|
| `1` | `fwd_hash_u32` | `0x9058` | **Forwarder RVA** (in `[0x9000, 0x90c2)`) | `"toy_fwd_provider.prov_hash_u32"` → `0x210001450` |
| `2` | `fwd_mix_u64` | `0x9084` | **Forwarder RVA** (in `[0x9000, 0x90c2)`) | `"toy_fwd_provider.prov_mix_u64"` → `0x210001472` |
| `3` | `proxy_lazy_hash_u32` | `0x1450` | Code-Export (`.text`) | Wrapper: `prov_hash_u32(x) ^ 0x5A5A5A5A` |

### `ImgDelayDescr` (`Entry d` @ RVA `0x4620`)

| Feld | Wert | Bedeutung nach Relocation (`0x200000000`) |
|---|---|---|
| `grAttrs` | `1` (`dlattrRva`) | Alle Adressfelder sind RVAs |
| `rvaDLLName` | `0x4680` | `"toy_fwd_provider.dll"` |
| `rvaHmod` | `0x3020` (`0x200003020`) | Modul-Handle-Cache: **`0x0` → `0x210000000`** |
| `rvaIAT` | `0xb000` (`0x20000b000`) | Lazy-IAT-Slot[0]: **`0x200001476` → `0x210001450`** |
| `rvaINT` | `0x4660` | Hint/Name @ `0x4670` → `"prov_hash_u32"` |

---

## 4. Ablauf im gemeinsamen Adressraum (`0x200000000` ↔ `0x210000000`)

```mermaid
flowchart LR
    P["toy_fwd_proxy.dll @ 0x200000000"] -->|"1. Export-Forwarder (RVA in ExportDir)"| PR["toy_fwd_provider.dll @ 0x210000000<br/>prov_hash_u32 @ 0x210001450<br/>prov_mix_u64 @ 0x210001472"]
    P -->|"2a. Cold Call proxy_lazy_hash_u32<br/>jmp [0x20000b000] = 0x200001476"| TM["__tailMerge -> __delayLoadHelper2<br/>LoadLibraryA + GetProcAddress"]
    TM -->|"patcht rvaHmod=0x210000000<br/>patcht rvaIAT=0x210001450"| PR
    P -->|"2b. Warm Call proxy_lazy_hash_u32<br/>jmp [0x20000b000] = 0x210001450"| PR
```

---

## 5. Verifizierte Messwerte ([`traces/multi_dll_forward.json`](traces/multi_dll_forward.json))

Alle vier Live-Ausführungen sind bit-exakt zur Python-/C-Referenz (`callee_saved_ok = true`, `null_page_mapped = false`):

| Aufruf | Auflösungs-/Aufrufpfad | Eingabe(n) | Ergebnis | x64-Schritte | Resolver-Events |
|---|---|---|---|---:|---:|
| `fwd_hash_u32` | `proxy!fwd_hash_u32 → provider!prov_hash_u32` (`0x210001450`) | `0x12345678` | **`0xf5e71c96`** | `12` | (static forward) |
| `fwd_mix_u64` | `proxy!fwd_mix_u64 → provider!prov_mix_u64` (`0x210001472`) | `0x1122334455667788`, `0xcafebabedeadbeef` | **`0x0d98b759dd4cf6a0`** | `17` | (static forward) |
| `proxy_lazy_hash_u32` (**Cold**) | `0x200001450 → 0x200001476 → __delayLoadHelper2 → 0x210001450` | `0x12345678` | **`0xafbd46cc`** (`0xf5e71c96 ^ 0x5a5a5a5a`) | **`143`** | **`2`** (`LoadLibraryA`, `GetProcAddress`) |
| `proxy_lazy_hash_u32` (**Warm**) | `0x200001450 → [0x20000b000] → 0x210001450` (Cache-Hit) | `0xdeadbeef` | **`0xbc729cd9`** | **`18`** | **`0`** |

- **Slot-Mutation nach dem Cold-Call:** `rvaHmod` (`0x200003020`): `0x0 → 0x210000000`; `rvaIAT[0]` (`0x20000b000`): `0x200001476 → 0x210001450`.
- **Cache-Effekt:** Der Warm-Call benötigt nur noch **`18` statt `143`** x86-64-Schritte (`7.94x` kürzer) und löst **null** `LoadLibraryA`-/`GetProcAddress`-Aufrufe aus.

### Ergänzte x86-64-Opcodes in `MultiDllX64Emulator`

Aufbauend read-only auf [`win_pe_emu_harness.py`](win_pe_emu_harness.py) und [`mini_x64_emu.py`](mini_x64_emu.py): `pxor` (`66 0F EF`), `movaps`/`movups` (`0F 28/29/10/11`), `xchg r/m64, r64` (`48 87`), `test r/m8, imm8` (`F6 /0`), `mov r/m32/64, imm32` (`C7 /0`), `call rel32` (`E8`), `imul r, r/m` (`0F AF`), `not r/m` (`F7 /2`), `and/xor eax, imm32` (`25`/`35`) und `jmp [r/m64]` (`FF /4`).

---

## 6. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_multi_dll_loader.py`](test_multi_dll_loader.py) prüft **4/4 Tests (`0.125s`)**:

- `test_pe_metadata_checksums_and_forwarder_ranges`: `PE32+`/`x86_64`, gültige `CheckSum`s (`0x24e1f`, `0x284c8`), Forwarder-RVAs strikt in `[0x9000, 0x90c2)`, echtes `Entry d` (`32` B, `toy_fwd_provider.dll!prov_hash_u32`).
- `test_forwarder_and_delay_load_live_emulation`: `0x200000000` (`27 DIR64`) + `0x210000000` (`24 DIR64`), Null-Page unmapped, bit-exakte Forwarder- & Cold/Warm-Wrapper-Ergebnisse, Slot-Patch-Beweis (`0x200001476 → 0x210001450`), `2 → 0` Resolver-Events, `143 → 18` Schritte, `callee_saved_ok == True`.
- `test_ordinal_forwarder_and_negative_cases`: Ordinal-Forwarder (`#1 → 0x210001450`), `cycle_detected`, `missing_dll`, `missing_export`.
- `test_saved_json_and_cli`: Gleichheit von [`traces/multi_dll_forward.json`](traces/multi_dll_forward.json) mit dem Live-Lauf plus CLI-Test `emu_multi_dll_loader.py --json`.

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
  -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  re_lab/toy_fwd_provider.c -o re_lab/toy_fwd_provider.dll

TMPD=$(mktemp -d) && (cd "$TMPD" && \
  printf "LIBRARY toy_fwd_provider.dll\nEXPORTS\n    prov_hash_u32\n    prov_mix_u64\n" > prov.def && \
  x86_64-w64-mingw32-dlltool -d prov.def --output-delaylib toy_fwd_provider_delay.a && \
  x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
    -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
    re_lab/toy_fwd_proxy.c re_lab/toy_fwd_proxy.def toy_fwd_provider_delay.a \
    -o re_lab/toy_fwd_proxy.dll) && rm -rf "$TMPD"

PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_multi_dll_loader.py \
  --write-json re_lab/traces/multi_dll_forward.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_multi_dll_loader.py -v
```
