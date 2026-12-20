# 88 — Verschlüsselte-Bytecode-VM & Black-Box Write-Epoch-Extraktor

Diese Einheit kombiniert das Rolling-Key-/Wipe-Konzept aus [79_unicorn_smc_and_multistage_decrypt.md](79_unicorn_smc_and_multistage_decrypt.md) mit dem Black-Box-VM-Bytecode-Dumping aus [69_auto_vm_bytecode_extraction.md](69_auto_vm_bytecode_extraction.md): Eine eigene, harmlose 4-Register-VM ([toy_enc_vm_demo.c](toy_enc_vm_demo.c) / [toy_enc_vm_demo.dll](toy_enc_vm_demo.dll)) hält ihren `64 B`-Bytecode **LCG-rolling-XOR-verschlüsselt** in `.rdata`, entschlüsselt ihn kurzzeitig nach `.bss`, führt `16` `4 B`-Instruktionen über einen `jmp rax`-Switch-Dispatcher aus und **wipet den `.bss`-Puffer sofort mit `0x00`**. Der Extraktor [unicorn_enc_vm_extractor.py](unicorn_enc_vm_extractor.py) (`.venv/` gemäß [requirements-re.txt](requirements-re.txt)) arbeitet **strikt black-box** ohne Quellcode-Zugriff oder hartcodierte Schlüssel, Bytecodes, RVAs oder Opcode-Tabellen.

> **Abgrenzung:** Rein eigene harmlose Demo-VM, kein Anti-Debug, keine Evasion, kein RWX-Shellcode, kein VMProtect-Disassembly und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_enc_vm_demo.c](toy_enc_vm_demo.c) | C-Quelle der 4-Register-VM (`9` Opcodes `0x00..0x08`, `16 × 4 B` Bytecode, LCG-Decrypt -> Execute -> `0x00`-Wipe) |
| [toy_enc_vm_demo.dll](toy_enc_vm_demo.dll) | Mit `x86_64-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x180000000` gebaute PE64-DLL (`106.440 B`, `CheckSum=0x00021bb6`, `clean=True`, `reloc_dir64=24`, `anomalies=[]`, `0` Klartext-Bytecode auf Disk) |
| [unicorn_enc_vm_extractor.py](unicorn_enc_vm_extractor.py) | Strikt black-box Unicorn-2.1.4 + Capstone-5.0.9 Epoch-, Hub-, Handler- & Disassembly-Extraktor, automatische `.venv/bin/python -B`-Delegation |
| [test_enc_vm_extractor.py](test_enc_vm_extractor.py) | Stdlib-`unittest`-Suite (`2` Tests: Black-Box-Dump + Wipe + `10`-Vektor-Parität gegen unabhängige Python-Referenz, PE-Integrität + AST-Audit + `--no-venv`) |
| `88_encrypted_bytecode_vm_devirt.md` | Dieser Bericht |

```bash
# Kompaktbericht inkl. Handler-Liste und Pseudo-Disassembly
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_enc_vm_extractor.py --dll re_lab/toy_enc_vm_demo.dll

# JSON-Bericht inkl. SHA-256, Entropien, Wipe-Check und 10 Testvektoren
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_enc_vm_extractor.py --dll re_lab/toy_enc_vm_demo.dll --json

# Direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/unicorn_enc_vm_extractor.py --dll re_lab/toy_enc_vm_demo.dll --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_enc_vm_extractor.py -v
```

## 2. Ablauf & Black-Box-Mechanik

```mermaid
flowchart LR
    RD[".rdata 0x40a0..0x40e0 (64 B, H=5.7264)"] -->|"LCG-XOR (WRITE: 64 Events)"| BSS[".bss 0x8080..0x80c0 (64 B, H=3.0369)"]
    BSS -->|"4 B-Fetch (READ: 64 Events)"| HUB["jmp rax @ 0x1559 (Capstone 5 entdeckt)"]
    HUB -->|"16 Dispatches"| HDL["9 Handler (0x1560..0x1688)"]
    BSS -->|"ZERO_WIPE: 64 Events"| ZP["Exit-RAM (64x 0x00, H=0.0000)"]
```

- **Dynamische Entdeckung ohne Hardcoding:** [capstone_cfg_builder.py](capstone_cfg_builder.py) (read-only) liefert die Funktionsgrenzen; `Capstone 5` (`detail=True`) findet den indirekten Switch-Hub `jmp rax @ 0x1559`. `UC_HOOK_MEM_WRITE`, `UC_HOOK_MEM_READ` und `UC_HOOK_CODE` (auf [win_pe_emu_harness.py](win_pe_emu_harness.py), `relocs_applied=24`, `null_page_mapped=False`, `callee_saved_ok=True`) erfassen automatisch die `.rdata`-Quelle (`0x40a0..0x40e0`), den `.bss`-Zielpuffer (`0x8080..0x80c0`), den Fetch-Stride (`4 B` aus den Dispatch-Batches) und frieren den Klartext-Bytecode vor dem `0x00`-Wipe ein.

## 3. Epochen-, Entropie- & Wipe-Ergebnisse

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_enc_vm_extractor.py --dll re_lab/toy_enc_vm_demo.dll --json` (`all_checks_ok=True`, `wall_ms=38.75 ms`):

| Phase | Bereich (RVA) | Größe | Events | Entropie `H` | SHA-256 / Status |
|---|---|---:|---:|---:|---|
| `.rdata` (verschlüsselt) | `0x40a0..0x40e0` | `64 B` | — | `5.7264` | `f6ff7dfd...976ec6a1` (`disk_full_hits=0` für Klartext) |
| `.bss` Peak (entschlüsselt, `FIRST_READ_AFTER_WRITE`) | `0x8080..0x80c0` | `64 B` | `64 W / 64 R` | `3.0369` (`Δ=-2.6895`) | `949f7ecf...edcd2b12` (exakt gleich Referenz-Bytecode) |
| `.bss` Exit (`ZERO_WIPE`) | `0x8080..0x80c0` | `64 B` | `64 Z` | `0.0000` | `bytecode_wiped_at_exit=True`, `ram_full_hits=0`, `ram_prefix16_hits=0` |

## 4. Beobachtete Handler & gelerntes Pseudo-Disassembly (`9` Handler, `16` Dispatches)

| Handler-RVA | Hits | Gelerntes Hint (Capstone 5) | Hinweis |
|---|---:|---|---|
| `0x1560` | `2` | `OP_XOR` | `xor reg/imm` |
| `0x15c0` | `2` | `OP_ADD` | `add imm` |
| `0x15d0` | `3` | `OP_ROL` | `rol` |
| `0x15e0` | `1` | `OP_SUB` | `sub` |
| `0x1600` | `2` | `OP_XOR` | `xor` |
| `0x1620` | `2` | `OP_ADD` | `add` |
| `0x1638` | `1` | `OP_MOV` | `mov` |
| `0x1650` | `1` | `OP_SUB` | Ehrlich: `OP_HALT` fällt in GCCs Wipe-Loop-Präambel `sub %r8, %rdx` |
| `0x1688` | `2` | `OP_MIX_MUL` | `imul` |

| PC | Offset | Raw (`4 B`) | Gelerntes Mnemonic | `op` | `args` | Handler-RVA |
|---:|---|---|---|---|---|---|
| `00` | `0x00` | `03000200` | `OP_XOR` | `0x03` | `[0, 2, 0]` | `0x1600` |
| `01` | `0x04` | `06000013` | `OP_ADD` | `0x06` | `[0, 0, 19]` | `0x15c0` |
| `02` | `0x08` | `05000007` | `OP_ROL` | `0x05` | `[0, 0, 7]` | `0x15d0` |
| `03` | `0x0c` | `02010000` | `OP_ADD` | `0x02` | `[1, 0, 0]` | `0x1620` |
| `04` | `0x10` | `0701005a` | `OP_XOR` | `0x07` | `[1, 0, 90]` | `0x1560` |
| `05` | `0x14` | `0803010d` | `OP_MIX_MUL` | `0x08` | `[3, 1, 13]` | `0x1688` |
| `06` | `0x18` | `04020300` | `OP_SUB` | `0x04` | `[2, 3, 0]` | `0x15e0` |
| `07` | `0x1c` | `0502000b` | `OP_ROL` | `0x05` | `[2, 0, 11]` | `0x15d0` |
| `08` | `0x20` | `03000300` | `OP_XOR` | `0x03` | `[0, 3, 0]` | `0x1600` |
| `09` | `0x24` | `01010200` | `OP_MOV` | `0x01` | `[1, 2, 0]` | `0x1638` |
| `10` | `0x28` | `02000100` | `OP_ADD` | `0x02` | `[0, 1, 0]` | `0x1620` |
| `11` | `0x2c` | `06030029` | `OP_ADD` | `0x06` | `[3, 0, 41]` | `0x15c0` |
| `12` | `0x30` | `0800021d` | `OP_MIX_MUL` | `0x08` | `[0, 2, 29]` | `0x1688` |
| `13` | `0x34` | `070000a5` | `OP_XOR` | `0x07` | `[0, 0, 165]` | `0x1560` |
| `14` | `0x38` | `05000005` | `OP_ROL` | `0x05` | `[0, 0, 5]` | `0x15d0` |
| `15` | `0x3c` | `00000000` | `OP_SUB` *(Halt-Präambel)* | `0x00` | `[0, 0, 0]` | `0x1650` |

## 5. Parität (`10` Vektoren) & Negativtest

- **10/10 Rückgabewert-Parität** (verifiziert in [test_enc_vm_extractor.py](test_enc_vm_extractor.py) gegen die unabhängige Python-C-Referenz; `mode=0` auch identisch zu `enc_vm_run`, `mode_sensitive=True`, `deterministic=True`, `callee_saved_ok=True`): z. B. `(0x12345678, 0x9abcdef0, 0) -> 0x0488366e`, `(0x12345678, 0x9abcdef0, 1) -> 0xb034be86`, `(0x00000000, 0x00000000, 0) -> 0xf3b1122c`, `(0xdeadbeef, 0xcafebabe, 1) -> 0xa3d73fc7`.
- **Negativtest (`wipe_check`):** `bytecode_wiped_at_exit=True`, `exit_ram_all_zero=True`, `ram_full_hits=0`, `ram_prefix16_hits=0`, `disk_full_hits=0`, `disk_prefix16_hits=0`.
- **PE-Integrität & Hygiene:** `clean=True`, `checksum_ok=True`, `anomalies=[]` via [pe_integrity_and_clone_cluster.py](pe_integrity_and_clone_cluster.py); AST-Prüfung bestätigt `0` hartcodierte Keys/RVAs/Quellcode-Referenzen im Extraktor.
- Übersicht: [README.md](README.md).
