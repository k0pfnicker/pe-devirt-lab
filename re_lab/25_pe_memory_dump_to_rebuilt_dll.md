# Vom virtuellen Memory-Dump zurück zur validen PE64-DLL (`re_lab`)

> [!IMPORTANT]
> Dieser Bericht schließt die Lücke zwischen reinem Speicher-Dump (`22_custom_winpe_packer_and_oep_dump.md`) und einer **wieder ladbaren, disk-aligned Windows-PE32+-DLL** (`re_lab/win_pe_rebuilder.py`). Ausschließlich auf unserer eigenen, harmlosen Demo-DLL `re_lab/toy_packed_demo.dll` — kein VMProtect, kein `pip`, keine Anti-Debug-Bypasses, keine `__pycache__`-Reste.

---

## 1. Fünf-Stufen-Zyklus (`orig → packed → dump → rebuilt → re-emu`)

```mermaid
flowchart LR
    S1["1. Original-DLL (104.016 B, ImageBase 0x180000000, 21 Sections)"] --> S2["2. Gepackt (.payld Entropie 3,16 -> 7,26, Marker=0)"]
    S2 --> S3["3. Emulations-Dump @ 0x200000000 (143.360 B, 24 DIR64, OEP)"]
    S3 --> S4["4. Rebuild -> Disk-PE64 (14.848 B, 12 secs, ImageBase 0x180000000)"]
    S4 --> S5["5. Doppelbeweis: analyze_artifact + objdump + Re-Emu @ 0x180000000 & 0x300000000"]
```

---

## 2. Rebuild-Schritte im Detail (`rebuild_pe64_from_virtual_dump`)

| Schritt | Operation | Konkretes Messergebnis (`toy_packed_demo.dll`) |
|---|---|---|
| **1. Runtime-Sections filtern** | Entfernt ausschließlich verwerfbare DWARF-Sections (`IMAGE_SCN_MEM_DISCARDABLE` + `.debug_*`/COFF-`/digits`); behält **nicht-verwerfbare** `/digits`-Laufzeitsections (`.eh_frame` = `/4`, `0xc0000040`) unter sicherem 8-Byte-Kurznamen `.eh_frm`, löscht `PointerToSymbolTable`/`NumberOfSymbols` | `21` → **`12`** Laufzeit-Sections behalten, **`9`** `.debug_*` entfernt (`0` tote `/digits`-Verweise) |
| **2. VA → Raw-Unmapping** | Überträgt jede Laufzeit-Section aus dem virtuellen `VirtualAddress`-Dump auf `FileAlignment` (`0x200`) zurück (`.bss` bleibt `raw_ptr=0`/`raw_sz=0`), passt `SizeOfImage` auf `SectionAlignment` (`0x1000`) an | `SizeOfImage` `0x23000` → **`0xe000`** (`57.344 B`); Dateigröße **`14.848 B`** (`% 0x200 == 0`) |
| **3. IAT-Reparatur (ILT → IAT)** | Kopiert jede 8-Byte-Eintragsliste aus `OriginalFirstThunk` (ILT) nach `FirstThunk` (IAT), um synthetische Emulator-`IAT_TRAP`-Adressen (`0x7fff00000000+`) vollständig zu entfernen | **`27`** IAT-Slots wiederhergestellt; **`0`** Trap-Pointer auf Platte |
| **4. Reverse-`DIR64`-Rebasing** | Wendet `delta = 0x180000000 - 0x200000000 = -0x80000000` auf alle `IMAGE_REL_BASED_DIR64`-Einträge an und setzt `OptionalHeader.ImageBase = 0x180000000` | **`24`** `DIR64`-Relocations zurückgerechnet (`0` `ABSOLUTE`) |
| **5. PE-`CheckSum` & Directory-Checks** | Berechnet `OptionalHeader.CheckSum` neu und prüft, dass `Export`, `Import`, `Exception`, `BaseReloc`, `TLS` und `IAT` vollständig in gemappten Laufzeit-Sections liegen | `CheckSum = 0x0000f4b3`, **6/6** Directories `True` |

> [!NOTE]
> **Realer Detailfund beim Test:** Ein naiver Filter `name.startswith("/")` hätte auch `.eh_frame` (COFF-Kurzform `/4`, `chars=0xc0000040`, nicht discardable) verworfen. Die Prüfung auf `IMAGE_SCN_MEM_DISCARDABLE` (`0x02000000`) erhielt alle `12` Laufzeit-Sections (inkl. `.eh_frm`) sauber und warf exakt die `9` DWARF-Debug-Sections ab.

---

## 3. Doppelter Brauchbarkeitsbeweis

| Prüfung | Ergebnis |
|---|---|
| `analyze_artifact.analyze_file(rebuilt.dll)` | `PE32+`, `image_base=0x180000000`, `checksum=0xf4b3` (**`checksum_valid=True`**), `total_exports=4`, `import_dll_count=6`, `num_sections=12` |
| `x86_64-w64-mingw32-objdump -p -h rebuilt.dll` | `returncode=0`, liest `.payld`, Exports & Imports fehlerfrei (`objdump_ok=True`) |
| Klartext-Marker & `.payld`-SHA-256 auf Platte | `"HELLO_FROM_PACKED_SECTION_2026"` = **`1` Treffer**; SHA-256 **`9c9c5de37c3da390…0d28c5c`** (`payld_sha256_match=True`) |
| `trap_ptr_hits_on_disk` (IAT-Scan `0x7fff0000..0x7fff0002`) | **`0`** |
| **Re-Emulation @ `0x180000000`** (`delta=+0x0`) | `24 DIR64`, `payld=0x180004000`, `toy_verify_checksum` (`1.545` Schritte) → **`0xbe4bcb10`** (`ok=True`, `callee_saved_ok=True`) |
| **Re-Emulation @ `0x300000000`** (`delta=+0x180000000`) | `24 DIR64`, `payld=0x300004000`, `toy_verify_checksum` (`1.545` Schritte) → **`0xbe4bcb10`** (`ok=True`, `callee_saved_ok=True`) |

*(Dass die Re-Emulation auch bei einer dritten Basis `0x300000000` sofort funktioniert, beweist endgültig, dass sowohl das Reverse-Rebasing als auch die `.reloc`-Tabelle unbeschädigt sind.)*

---

## 4. Einordnung gegenüber `dump_memory.py` & Scylla

| Eigenschaft | Roher `dump_memory.py` (z. B. `pickle`) | Scylla (Windows-GUI/-API) | Unser `win_pe_rebuilder.py` (`re_lab`) |
|---|---|---|---|
| Ausgabe | Speicher-Blob (nicht direkt ladbar) | Disk-aligned PE + gefixte IAT | **Disk-aligned PE32+ (`14.848 B`, gültige `CheckSum`)** |
| Plattform / Abhängigkeiten | Python-Emulator | Windows-Runtime | **Plattformunabhängig (reine Python-3-Stdlib)** |
| IAT-Fix | meist nicht enthalten | Live-API-Scan im Prozess | **Deterministische ILT→IAT-Wiederherstellung (`27` Slots)** |
| Reverse-Relocation | nicht enthalten | optional | **Echtes `DIR64`-Reverse-Rebasing (`24` Einträge)** |
| Nachweis | manuell | Tool-Anzeige | **Statisch (`analyze_artifact` + `objdump`) + duale Re-Emulation** |

---

## 5. Verifikation (`test_pe_rebuilder.py`)

`PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_rebuilder.py -v` → **`Ran 3 tests in 0.741s — OK`**:
1. `test_full_5_stage_cycle_and_dual_base_reemulation`: Prüft alle 5 Stufen in `TemporaryDirectory` (`12` Runtime-Sections, `9` Debug gedroppt, `27` IAT-Slots, `24` `DIR64`, `0` Traps, `checksum_valid=True`, `objdump_ok=True`, `payld_sha256_match=True`, `0xbe4bcb10` @ `0x180000000` & `0x300000000`).
2. `test_truncated_dump_fails_loudly`: Abgeschnittene Dumps werfen laut `HarnessError`.
3. `test_cli_pack_dump_rebuild_json`: CLI `--pack-dump-rebuild --json`.

### Reproduktion
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/win_pe_rebuilder.py --pack-dump-rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe_rebuilder.py -v
```
