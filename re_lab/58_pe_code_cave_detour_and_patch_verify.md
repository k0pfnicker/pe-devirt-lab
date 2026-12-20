# 58 – PE64-Code-Cave- und `.patch`-Section-Detour-Patching mit Live-Re-Emulation

Dieser Bericht dokumentiert **Wave 20 (`re-pe-cfg-patcher-and-repack`)** des RE-Labors: [`pe_detour_and_patcher.py`](pe_detour_and_patcher.py) patcht eine **Kopie** unserer eigenen harmlosen Quell-DLL ([`toy_fwd_provider.dll`](toy_fwd_provider.dll), Export `prov_hash_u32` — Quelldatei bleibt bit-identisch unverändert!) in zwei Modi (`cave` und `section`), installiert ein **5-Byte-`jmp rel32`-Prolog-Trampolin** auf einer geprüften Instruktionsgrenze, zählt Aufrufe in einem 8-Byte-Slot im `.data`-Slack (`RW`, kein `W+X`!), berechnet die PE-`CheckSum` neu, prüft die Strukturintegrität über [`pe_integrity_and_clone_cluster.py`](pe_integrity_and_clone_cluster.py) und verifiziert Original vs. Patch **live auf x86-64 sowohl bei `0x200000000` als auch reloziert bei `0x300000000`**.

> **Abgrenzung:** Rein eigene Quell-DLL (`SHA-256` unverändert). Kein VMProtect-Disassembly, keine Anti-Debug-/Bypass-Tricks, kein `pip`/`.venv`. Standard-Output geht ausschließlich in ein `TemporaryDirectory`.

---

## 1. Trampolin-Layout (25 Bytes, 100 % positionsunabhängig / RIP-relativ)

Der Prolog von `prov_hash_u32` (RVA `0x1450`) besteht aus exakt **5 Bytes** ohne RIP-relative Operanden (`89 c8` = `mov eax, ecx`; `c1 e8 10` = `shr eax, 0x10`; Fortsetzung bei `0x1455`). Er wird durch `e9 <rel32>` ersetzt und am Ende des Trampolins unverändert abgespielt:

```mermaid
flowchart LR
    E["prov_hash_u32 @ 0x1450<br/>jmp rel32 (5 B)"] --> T["Trampolin (25 B, RX)<br/>Cave 0x2490 / .patch 0x22000"]
    T --> C["pushfq; push rax<br/>lea rax, [rip+disp] -> .data 0x3070<br/>add qword [rax], 1<br/>pop rax; popfq"]
    C --> P["Replay: mov eax, ecx; shr eax, 16 (5 B)<br/>jmp rel32 -> 0x1455"]
    P --> R["Rest von prov_hash_u32 @ 0x1455..0x1471"]
```

| Offset im Trampolin | Bytes | Instruktion | Zweck |
|---:|---|---|---|
| `+0x00` | `9c` | `pushfq` | `RFLAGS` sichern |
| `+0x01` | `50` | `push rax` | Scratch-Register sichern |
| `+0x02` | `48 8d 05 <disp32>` | `lea rax, [rip + disp]` | RIP-relativer Zeiger auf Counter-Slot `0x3070` (`.data`, `RW`) |
| `+0x09` | `48 83 00 01` | `add qword ptr [rax], 1` | Aufrufzähler inkrementieren |
| `+0x0d` | `58` | `pop rax` | `RAX` restaurieren |
| `+0x0e` | `9d` | `popfq` | `RFLAGS` restaurieren |
| `+0x0f` | `89 c8 c1 e8 10` | `mov eax, ecx; shr eax, 16` | Verdrängten Prolog exakt abspielen |
| `+0x14` | `e9 <disp32>` | `jmp rel32` | Rücksprung auf Fortsetzung `0x1455` |

Da sowohl `lea rax, [rip+disp]` als auch `jmp rel32` rein **RIP-relativ** sind, werden **null neue `.reloc`-Einträge** benötigt — das gepatchte Binary funktioniert unverändert an jeder ASLR-Basis (`0x180000000`, `0x200000000`, `0x300000000`).

---

## 2. Vergleich: `cave`-Modus vs. `section`-Modus

Quelle: [`toy_fwd_provider.dll`](toy_fwd_provider.dll) (`103313` B, `SHA-256`: `f88fc3a4d50b8e975b459f35bfe1d1d1c9d1b923f5b28f713cfb7c1fda697987`, unverändert).

| Eigenschaft | `cave`-Modus | `section`-Modus |
|---|---|---|
| Ziel-Section | `.text` (Code-Cave hinter `VirtualSize=0x1490`, **`368` B frei**) | Neue Section **`.patch`** (`RX = 0x60000020`, **kein `W+X`**) |
| Trampolin-RVA (`len`) | **`0x2490`** (`25` B) | **`0x22000`** (`25` B) |
| Detour @ `0x1450` | `e93b100000` | `e9ab0b0200` |
| Trampolin-Hex | `9c50488d05d70b000048830001589d89c8c1e810e9acefffff` | `9c50488d056710feff48830001589d89c8c1e810e93cf4fdff` |
| Counter-Slot (`.data`, `RW`) | `0x3070` (aus `400` B Null-Slack) | `0x3070` (aus `400` B Null-Slack) |
| Header-Änderungen | `.text.VirtualSize`: `0x1490 → 0x14a9`, `.data.VirtualSize`: `0x70 → 0x78` | `NumberOfSections`: `20 → 21`, `SizeOfImage`: `0x22000 → 0x23000`, `RawOffset=0x19400` (`512` B, hinter COFF-Symbolen!) |
| Dateigröße | `103313` B (unverändert) | `103936` B (`+623` B inkl. 512-B-Alignment) |
| Neu berechnete `CheckSum` | **`0x2387f`** (`valid = true`) | **`0x23d0b`** (`valid = true`) |
| `pe_integrity_and_clone_cluster` | **`clean = true`**, `anomalies = []` | **`clean = true`**, `anomalies = []` |

> **COFF-Symbol-Erhalt:** Im `section`-Modus wird `.patch` erst nach dem 512-Byte-ausgerichteten Dateiende (`0x19400`) angehängt, sodass der angehängte MinGW-COFF-Symboltabellen-Tail (`0x12e00..0x19391`) vollständig intakt bleibt. Im PE-Header standen vor `SizeOfHeaders = 0x600` noch `344` Bytes (`8` freie 40-Byte-Slots) zur Verfügung.

---

## 3. Live-Re-Emulation (`0x200000000` und reloziert `0x300000000`)

Beide Modi liefern an beiden Ladeadressen exakt dieselben Werte (`null_page_mapped = false`, `callee_saved_ok = true`, `counter = [0, 1, 2, 3, 4]`, **`+8` x86-64-Schritte** durch das Trampolin):

| Eingabe (`rcx`) | Original | Gepatcht (`cave` & `section`) | Match | Schritte (Orig → Patch) | Counter nachher |
|---|---|---|---|---:|---:|
| `0x12345678` | `0xf5e71c96` | `0xf5e71c96` | `true` | `12 → 20` | `1` |
| `0xdeadbeef` | `0xe628c683` | `0xe628c683` | `true` | `12 → 20` | `2` |
| `0x00000001` | `0x688990c0` | `0x688990c0` | `true` | `12 → 20` | `3` |
| `0xcafebabe` | `0x8e52963d` | `0x8e52963d` | `true` | `12 → 20` | `4` |

### Negativ-Guards (fail-loudly)

- **`insufficient_code_cave`:** Lehnt `cave`-Patching sauber ab, sobald die geforderte Größe die freien Null-Bytes am Ende von `.text` übersteigt (Test mit `min_cave_bytes=4096 > 368`).
- **`rip_relative_in_prolog`:** Lehnt Prologe mit RIP-relativen Befehlen (`mod=0, rm=5`) im 5-Byte-Fenster ab, da verschobene RIP-Rel-Offsets beim Replay falsch aufgelöst würden.
- **`bad_instruction_boundary`:** Lehnt unbekannte oder abgeschnittene Prolog-Opcodes ab (z. B. `0F 05 ...`).

---

## 4. API, CLI & Verifikation

- **Python-API:** `patch_pe_detour(src_bytes, mode="cave"|"section", export_name="prov_hash_u32", min_cave_bytes=32)` sowie `run_detour_pipeline(src_dll, mode=..., export_name=..., out_path=None)`.
- **CLI-Optionen:** `--dll <path>`, `--func <name>`, `--mode cave|section`, `--out <path>` *(optional; Default: `TemporaryDirectory`)*, `--json`.
- **Verifikation:** [`test_pe_detour.py`](test_pe_detour.py) prüft **3/3 Tests (`0.198s`)** (`cave` + `section` @ `0x200000000` & `0x300000000`, `SHA-256`-Unversehrtheit der Quell-DLL, 3 Negativ-Guards, CLI `--mode section --out <tmp> --json`).
- **Ergänzte Opcodes** (read-only auf [`win_pe_emu_harness.py`](win_pe_emu_harness.py) & [`mini_x64_emu.py`](mini_x64_emu.py)): `0x9C` (`pushfq`), `0x9D` (`popfq`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_detour_and_patcher.py --mode cave
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_detour_and_patcher.py --mode section
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_detour.py -v
```
