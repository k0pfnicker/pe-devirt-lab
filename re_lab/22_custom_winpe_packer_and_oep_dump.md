# Eigener Windows-PE64-Packer & Emulations-Memory-Dumper (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht dokumentiert ein **100 % eigenes, harmloses Bildungsbeispiel** (`re_lab/toy_packed_demo.dll` + `re_lab/win_pe_packer_sim.py`). Es enthält **keinen** VMProtect-Code, **keine** Anti-Debug-, Anti-VM- oder AV-Evasion-Techniken, **keine** Drittpakete (`pip`) und **kein** `pickle`!

---

## 1. Aufbau von `toy_packed_demo.dll` & Pack-Format

`re_lab/toy_packed_demo.c` wird mit `x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000` zu `re_lab/toy_packed_demo.dll` (`104.016 B`) kompiliert.

### Eigene Payload-Section (`.payld`)
| Eigenschaft | Wert |
|---|---|
| Section-Name / Rechte | `.payld` / `RW-` (`IMAGE_SCN_MEM_READ \| IMAGE_SCN_MEM_WRITE`) |
| RVA / File-Offset | `0x4000` / `0x1e00` |
| Virtuelle Nutzgröße | `0x100` (`256 B`) |
| Inhalt (`DemoPayload`) | `char marker[32]` (`"HELLO_FROM_PACKED_SECTION_2026"`), `uint8_t key_table[64]`, `uint8_t padding[160]` (`0`-Bytes) |
| Exports | `toy_unpack_stub(buf, len, key)`, `toy_verify_checksum(buf, len)`, `toy_get_payload_ptr()`, `toy_get_payload_size()`, `DllMain` |

### Symmetrischer XOR-Keystream (`--pack`)
Pro Index `i` (`0..255`) wird ein deterministisches Keystream-Byte erzeugt (`x = key ^ (i * 0x9E3779B9 + 0x7F4A7C15); x ^= x >> 13; x *= 0x85EBCA6B; x ^= x >> 16; return x & 0xFF`) und per XOR über `.payld` angewandt; anschließend wird die PE32+-`CheckSum` im Optional Header neu berechnet (`0x00026e45`).

---

## 2. End-to-End-Ablauf: Packen → Emulieren → OEP-Dump → Verifizieren

```mermaid
flowchart LR
    ORIG["toy_packed_demo.dll (104.016 B, Entropie 3,16, Marker=1)"] --> PACK["win_pe_packer_sim.py --pack (XOR-Keystream, CheckSum 0x00026e45)"]
    PACK --> DISK["Gepackte DLL auf Platte (Entropie 7,26, Marker=0)"]
    DISK --> LDR["win_pe_emu_harness.py @ 0x200000000 (24 DIR64, Null-Page unmapped)"]
    LDR --> STUB["PackerStubEmulator: toy_unpack_stub (5.143 x64-Schritte)"]
    STUB --> DUMP["Aligned PE-Image-Dump (143.360 B) + dumped_payld.bin (256 B) + dump_manifest.json"]
    DUMP --> CHK["toy_verify_checksum (1.545 Schritte) + SHA-256-Paritaet = True"]
```

### Gemessene Roundtrip-Werte (`--key 0x5a17c0de`, `--base 0x200000000`)
| Phase / Metrik | Original (`toy_packed_demo.dll`) | Gepackt (Platte) | Nach Emulations-Unpack (`0x200004000`) |
|---|---:|---:|---:|
| Shannon-Entropie `.payld` | `3,1589 bits/B` | **`7,2556 bits/B`** (`+4,0967`) | **`3,1589 bits/B`** (identisch) |
| Marker `"HELLO_FROM_PACKED_SECTION_2026"` | `1` Treffer | **`0` Treffer** | **`1` Treffer** (in `.payld` & Image-Dump) |
| SHA-256 `.payld` | `9c9c5de37c3da390…0d28c5c` | `fe62063c52997837…bef5aa` | **`9c9c5de37c3da390…0d28c5c`** (`sha256_parity=True`) |
| FNV-1a-Prüfsumme | `0xbe4bcb10` | *(abweichend)* | **`0xbe4bcb10`** (`stub == verify == orig`) |
| `toy_get_payload_ptr` / `_size` | — | — | `2` / `2` Schritte (`0x200004000`, `256 B`, `RW-`) |
| `toy_unpack_stub` / `toy_verify_checksum` | — | — | `5.143` / `1.545` x64-Schritte (`callee_saved_ok=True`) |
| Section-Aligned PE-Image-Dump | — | — | `143.360 B` (`d9c7f97b8d9adad5…6cf7cbb4`) |

*(Für die Emulation von `toy_unpack_stub` wurde `ImpureWin32Emulator` in `PackerStubEmulator` lediglich um ein einziges fehlendes Encoding erweitert: `0x30` — `xor r/m8, r8`. Alle Altdateien blieben unverändert.)*

---

## 3. Gegenüberstellung zu `plisskien`s `dump_memory.py`-Konzept

| Kriterium | Roher Emulator-`pickle`-Dump (typischer Blog-Ansatz) | Unser `win_pe_packer_sim.py` (`re_lab`) |
|---|---|---|
| Speicher-Snapshot-Format | Python-`pickle` (unsicher bei fremden Dumps, toolabhängig) | **Section-aligned virtuelles PE-Image (`dumped_image.bin`, `143.360 B`) + Roh-`.payld` (`256 B`) + `dump_manifest.json`** |
| Relokation & Rechte | Häufig fixe `0x180000000`-Basis / `RWX`-Auto-Mapping | Echte `DIR64`-Relokation (`0x200000000`, `24 DIR64`), `.payld` strikt `RW-`, Null-Page unmapped |
| Integritätsnachweis | Visuelle Inspektion / Strings | Automatisierte **SHA-256-** & **FNV-1a-Parität** (im selben emulierten Speicherraum via `toy_verify_checksum`) |
| Anti-Debug / Evasion | Teils Umgehungs-Hooks | **Keine** — ausschließlich eigene, kooperative Demo-DLL |

---

## 4. Verifikation (`test_toy_packer.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_toy_packer.py -v` → **`Ran 3 tests in 0.902s — OK`**:
1. `test_pack_unpack_dump_roundtrip_two_keys`: Roundtrip mit `0x5a17c0de` und `0xdeadbeef` in `TemporaryDirectory` — prüft Entropie-Anstieg `> +3,5`, `0` Marker auf Platte, gültige PE-`CheckSum`, `0x200004000` (`RW-`), `sha256_parity`, `fnv1a_parity_with_orig`, Marker an Offset `0x4000` in `dumped_image.bin` und JSON-Manifest.
2. `test_wrong_key_fails_checksum_and_sha256`: Falscher Schlüssel `0x12345678` lässt Marker `0`, `sha256_parity=False` und `fnv1a_parity_with_orig=False` (beweist echte Entschlüsselung durch den Stub).
3. `test_cli_roundtrip_json`: End-to-End CLI `--roundtrip --json`.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/win_pe_packer_sim.py --roundtrip
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_toy_packer.py -v
```
