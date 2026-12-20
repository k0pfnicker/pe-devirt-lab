# 55 – PE64-`.rsrc`-Ressourcenbaum (`RT_VERSION`, `RT_MANIFEST`, `RT_RCDATA`) und Live-Win32-API-Emulation

Dieser Bericht dokumentiert **Wave 19 (`re-pe-rsrc-lab`)** des RE-Labors: eine eigene, harmlose Windows-PE32+-DLL ([`toy_rsrc_demo.rc`](toy_rsrc_demo.rc) / [`toy_rsrc_demo.c`](toy_rsrc_demo.c) / [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll)) mit echtem 3-stufigem `.rsrc`-Baum (`RT_VERSION`, `RT_MANIFEST`, `RT_RCDATA` per ID **und** per UTF-16LE-String-Name). [`pe_rsrc_parser_and_emu.py`](pe_rsrc_parser_and_emu.py) parst den binären Ressourcenbaum rein per Python-3-Stdlib (`struct`) und bedient `FindResourceA`, `SizeofResource`, `LoadResource` sowie `LockResource` **ausschließlich** aus dem geparsten Baum – ohne ein einziges hartkodiertes Payload-Byte ([`traces/rsrc_api_timeline.json`](traces/rsrc_api_timeline.json), `5983` Bytes).

> **Abgrenzung:** Rein eigene harmlose Demo-Ressourcen (XOR-`0x37`-Demo-String `"CFG|demo=1|ver=19|mode=lab|ok=true"`). Kein VMProtect-Disassembly, keine offensiven APIs, keine Anti-Debug-Tricks, keine Drittpakete (`pip`/`pacman`).

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | Wert |
|---|---|
| Quellen | [`toy_rsrc_demo.rc`](toy_rsrc_demo.rc), [`toy_rsrc_demo.c`](toy_rsrc_demo.c) |
| Binary | [`toy_rsrc_demo.dll`](toy_rsrc_demo.dll) (`106185` Bytes) |
| Format / Architektur | `PE32+` / `x86_64` |
| `ImageBase` / `SizeOfImage` | `0x180000000` / `0x23000` |
| Emulierte Basis | `0x200000000` (`relocs_applied = 24`, `null_page_mapped = false`, `g_hinst_va = 0x200008080`) |
| PE-`CheckSum` | `0x1c1d0` (`checksum_valid = true`) |
| `SHA-256` | `b006f484e40275c58f0424f7fada1f335a1cba2fac1fe435458509527fe8ebb9` |
| Exporte (2/2 benannt) | `rsrc_get_size` (`0x1460`), `rsrc_read_and_hash` (`0x1499`) |
| `.rsrc` (`DataDirectory[2]`) | RVA `0xc000`, Größe `0x578` (`1400` Bytes), `4` Blätter, `1` `NameIsString`-Eintrag |

---

## 2. 3-stufiger `.rsrc`-Baum (`IMAGE_RESOURCE_DIRECTORY`)

```mermaid
flowchart LR
    R["Root Dir @ .rsrc+0x0<br/>(0 named, 3 IDs)"] --> T10["Type 10 (RT_RCDATA)"]
    R --> T16["Type 16 (RT_VERSION)"]
    R --> T24["Type 24 (RT_MANIFEST)"]
    T10 --> N1["Name 'LABINFO'<br/>(NameIsString=0x80000000)"] --> L1["Lang 0x0409<br/>RVA 0xc128 (16 B)"]
    T10 --> N2["ID 101"] --> L2["Lang 0x0409<br/>RVA 0xc138 (34 B, XOR 0x37)"]
    T16 --> N3["ID 1"] --> L3["Lang 0x0409<br/>RVA 0xc160 (724 B)"]
    T24 --> N4["ID 2"] --> L4["Lang 0x0409<br/>RVA 0xc438 (315 B)"]
```

### Geparste Blätter (`DataIsDirectory`-Rekursion)

| Typ | Name / ID | `NameIsString` | Sprache | `DataRVA` | Größe | Entropie |
|---|---|---|---|---:|---:|---:|
| `RT_RCDATA` (`10`) | `'LABINFO'` | `true` | `0x0409` | `0xc128` | `16` B | `3.1556` |
| `RT_RCDATA` (`10`) | `101` | `false` | `0x0409` | `0xc138` | **`34` B** | `4.0064` |
| `RT_VERSION` (`16`) | `1` | `false` | `0x0409` | `0xc160` | `724` B | `3.3739` |
| `RT_MANIFEST` (`24`) | `2` | `false` | `0x0409` | `0xc438` | `315` B | `5.1111` |

### Dekodiertes `RT_VERSION` (`ID 1`)

- **`VS_FIXEDFILEINFO`:** `dwSignature = 0xfeef04bd`, `struct_version = 1.0`, `file_version = 1.9.0.0`, `product_version = 1.9.0.0`.
- **`StringFileInfo`:** `ProductName = "RE-Lab Resource Demo"`, `FileVersion = "1.9.0.0"`, `ProductVersion = "1.9.0.0"`, `CompanyName = "RE-Lab"`, `InternalName = "toy_rsrc_demo"`, `OriginalFilename = "toy_rsrc_demo.dll"`, `FileDescription = "Harmless PE64 .rsrc parser & API emulation fixture"`.

### Dekodiertes `RT_MANIFEST` (`ID 2`, `315` B)

- **`assemblyIdentity`:** `name="RELab.ToyRsrcDemo"`, `version="1.9.0.0"`, `processorArchitecture="amd64"`, `type="win32"`.
- **XML-Auszug:**

```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.9.0.0" processorArchitecture="amd64" name="RELab.ToyRsrcDemo" type="win32"/>
```

---

## 3. Live-Emulation von `FindResourceA` / `SizeofResource` / `LoadResource` / `LockResource`

`RsrcMockEnv` in [`pe_rsrc_parser_and_emu.py`](pe_rsrc_parser_and_emu.py) leitet **jede** Antwort ausschließlich aus dem zuvor geparsten `.rsrc`-Baum ab (`LoadResource` liefert direkt die reale gemappte VA `loaded_base + data_rva = 0x20000c138`; `LockResource` reicht diesen Zeiger wie im echten Win64-Loader durch):

| Export-Aufruf | Rückgabe | API-Sequenz | x64-Schritte | `callee_saved_ok` |
|---|---|---|---:|---|
| `rsrc_get_size(101)` | **`34`** (`0x00000022`) | `FindResourceA` → `SizeofResource` | `13` | `true` |
| `rsrc_read_and_hash(101)` | **`0xad1243b4`** (`FNV-1a-32` über XOR-`0x37`-Klartext) | `FindResourceA` → `SizeofResource` → `LoadResource` → `LockResource` | `310` | `true` |
| `rsrc_get_size(999)` | **`0`** (`0x00000000`) | `FindResourceA` (`→ 0x0`) | `11` | `true` |
| `rsrc_read_and_hash(999)` | **`0`** (`0x00000000`) | `FindResourceA` (`→ 0x0`) | `16` | `true` |

> **Verifikation ohne Hardcoding:** Ein Unit-Test stellt explizit sicher, dass weder `"CFG|demo=1"`, noch `"RE-Lab Resource Demo"`, `"RELab.ToyRsrcDemo"`, `"LABINFO"`, `"ad1243b4"` oder der Hex-Prefix `"7471704b"` in [`pe_rsrc_parser_and_emu.py`](pe_rsrc_parser_and_emu.py) vorkommen. Als einziger zusätzlicher x86-64-Opcode gegenüber [`mini_x64_emu.py`](mini_x64_emu.py) wurde `0F B7 /r` (`movzx r32/64, r/m16` für `MAKEINTRESOURCEA`) ergänzt.

---

## 4. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_rsrc_parser_emu.py`](test_rsrc_parser_emu.py) prüft **4/4 Tests (`0.140s`)**:

- `test_pe_metadata_and_rsrc_tree`: `PE32+`/`x86_64`, gültige `CheckSum` (`0x1c1d0`), 2/2 Exporte, `4` `.rsrc`-Blätter, `1` `NameIsString` (`LABINFO`), exakte `RT_VERSION`-/`RT_MANIFEST`-/`RT_RCDATA`-Dekodierung.
- `test_no_hardcoded_payload_in_parser`: Belegt, dass keine Fixture-Strings oder Ziel-Hashes im Parser/Emulator stehen.
- `test_live_rsrc_api_emulation_and_missing_id`: `rsrc_get_size(101) == 34`, `rsrc_read_and_hash(101) == 0xad1243b4` (bit-exakt zu `FNV-1a-32(b"CFG|demo=1|ver=19|mode=lab|ok=true")`), exakte API-Reihenfolge, `res_id=999` → `0`, `callee_saved_ok == True`.
- `test_saved_json_and_cli`: Gleichheit von [`traces/rsrc_api_timeline.json`](traces/rsrc_api_timeline.json) mit dem Live-Lauf plus CLI-Test `pe_rsrc_parser_and_emu.py --json`.

```bash
TMPD=$(mktemp -d) && \
  x86_64-w64-mingw32-windres -i re_lab/toy_rsrc_demo.rc -O coff -o "$TMPD/rsrc.o" && \
  x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
    -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
    re_lab/toy_rsrc_demo.c "$TMPD/rsrc.o" -o re_lab/toy_rsrc_demo.dll && \
  rm -rf "$TMPD"
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_rsrc_parser_and_emu.py \
  --write-json re_lab/traces/rsrc_api_timeline.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_rsrc_parser_emu.py -v
```
