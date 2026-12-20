# 100 — 32-Bit Windows x86 `FS:[0x00]`-SEH-Chain & `call $+5; pop` PIC-Emulation

**Meilenstein-Bericht #100** untersucht die beiden klassischen, **ausschließlich auf 32-Bit-x86 (`PE32` / i386)** existierenden Laufzeitmechanismen als direktes Gegenstück zu unserer x64-`.pdata`/`.xdata`-Unwind-Einheit ([52_pe_seh_and_unwind_handler_emu.md](52_pe_seh_and_unwind_handler_emu.md)):

1. **Dynamische Stack-verkettete `FS:[0x00]`-Ausnahmebehandlung (`EXCEPTION_REGISTRATION_RECORD`)** — ohne statische `.pdata`-Tabelle!
2. **`call $+5; pop reg` Delta-PIC-Adressierung** — positionsunabhängiger Tabellenzugriff und SEH-Handler-Registrierung mit **`0` `HIGHLOW`-Relokationen** trotz fehlender `[rip + disp32]`-Adressierung!

> **Abgrenzung:** Rein eigene harmlose Lehr-DLL ([toy_seh_pic_x86.c](toy_seh_pic_x86.c) / [toy_seh_pic_x86.dll](toy_seh_pic_x86.dll)), kein Anti-Debug, keine Evasion, kein VMProtect-Disassembly und keine `pip`-Installationen.

## 1. Artefakte & CLI

| Datei | Zweck |
|---|---|
| [toy_seh_pic_x86.c](toy_seh_pic_x86.c) | C-Quelle mit `x86_pic_lookup` (`call 1f; 1: pop %ecx`), `x86_seh_guarded` (`FS:[0x00]`-Prolog/Epilog + `__cdecl` `x86_seh_handler`) und `x86_seh_unhandled` |
| [toy_seh_pic_x86.dll](toy_seh_pic_x86.dll) | Mit `i686-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror -Wl,--image-base,0x10000000 -Wl,--kill-at` gebaute PE32-DLL (`95.933 B`, `Magic=0x010b`, `Machine=0x014c`, `CheckSum=0x0002061a`, `220` CRT-`HIGHLOW`-Relocs, **`0` Relocs** in `x86_pic_lookup` & `x86_seh_guarded`!) |
| [pe32_seh_pic_emulator.py](pe32_seh_pic_emulator.py) | GDT/TEB32-Emulator (`Pe32SehPicEmulator` auf Basis von [pe32_emu_harness.py](pe32_emu_harness.py)) + `CS_MODE_32`-Scanner (`scan_pe32_pic_and_seh`), automatische `.venv/bin/python -B`-Delegation |
| [test_pe32_seh_pic.py](test_pe32_seh_pic.py) | Stdlib-`unittest`-Suite (`2` Tests: GDT-Probe + statischer Scan + Dual-Base-SEH/PIC, PE32-Header + `--no-venv`) |
| `100_x86_32_fs0_seh_chain_and_pic_emu.md` | Dieser Bericht |

```bash
# Kompaktbericht inkl. GDT-Befund, CS_MODE_32-Scan und Dual-Base-SEH
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_seh_pic_emulator.py --dll re_lab/toy_seh_pic_x86.dll

# Vollständiger JSON-Bericht
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_seh_pic_emulator.py --dll re_lab/toy_seh_pic_x86.dll --json

# Direkt im Projekt-Venv ohne Re-Exec
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B re_lab/pe32_seh_pic_emulator.py --dll re_lab/toy_seh_pic_x86.dll --no-venv --json

# Unittests
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_pe32_seh_pic.py -v
```

## 2. Empirischer Unicorn-2.1.4-Befund: `FS_BASE` vs. GDT in `UC_MODE_32`

Im Gegensatz zu `UC_MODE_64` (wo `UC_X86_REG_GS_BASE` direkt das `IA32_GS_BASE`-MSR setzt, siehe [76_unicorn_pe_loader_tls_eh_rsrc_fwd.md](76_unicorn_pe_loader_tls_eh_rsrc_fwd.md)) existiert in 32-Bit Protected Mode **kein `IA32_FS_BASE`-MSR**. `probe_fs_base_vs_gdt()` belegt live in Unicorn 2.1.4 (`.venv/`, [requirements-re.txt](requirements-re.txt)):

1. **`UC_X86_REG_FS_BASE` allein schlägt fehl (`fs_base_msr_works_in_uc_mode_32 = False`):** Unicorn meldet eine Deprecation-Warnung bzw. `UC_ERR_ARG` / `UC_ERR_READ_UNMAPPED` auf `0x0`, weil `FS.base` unverändert `0x00000000` bleibt.
2. **Echte 32-Bit-GDT + `UC_X86_REG_GDTR` + `CPL=0`-Selektoren funktioniert nativ (`gdt_fs_selector_works_in_uc_mode_32 = True`):** Da eine frische `UC_MODE_32`-Instanz mit `CS=DS=SS=FS=0x0` auf **Privilege-Level `CPL=0`** startet, muss die GDT neben dem `FS`-Deskriptor (`0x18 -> TEB32_BASE = 0x7FFDF000`, `limit=0xFFF`, `access=0x93`, Byte-Granularität) auch flache `DPL=0`-Datenselektoren für **`DS = ES = SS = 0x10`** (`access=0x93`) bereitstellen — ein reiner `RPL=3`-Stackselektor oder `SS=0` nach `GDTR`-Reload würde beim ersten `call` einen Stack-Fault auslösen!

```mermaid
flowchart LR
    GDT["GDT @ 0x7D000000 (GDTR: DS/ES/SS=0x10, FS=0x18)"] --> TEB["NT_TIB32 @ 0x7FFDF000 (FS:[0x00] = ExceptionList)"]
    TEB --> FRM["Stack ExcRegFrame32 @ 0x7000fbbc {Next=0xffffffff, Handler, SafeEip, SafeEsp, SafeEbp}"]
    FRM -->|"AV 0xc0000005 / Div0 0xc0000094"| HDL["__cdecl x86_seh_handler(er, frame, ctx32, disp)"]
    HDL -->|"ctx->Eax, ctx->Eip = SafeEip"| PAD["Landing-Pad: pop ecx; mov fs:[0], ecx -> 0xffffffff"]
```

## 3. Vergleich: 32-Bit `FS:[0x00]`-SEH vs. 64-Bit `.pdata`/`.xdata` (`52_`)

| Merkmal | 32-Bit Windows x86 (`PE32`, diese Einheit) | 64-Bit Windows x64 (`PE32+`, [52_pe_seh_and_unwind_handler_emu.md](52_pe_seh_and_unwind_handler_emu.md)) |
|---|---|---|
| Metadaten-Ort | **Dynamisch zur Laufzeit auf dem Stack** (`FS:[0x00]`) | **Statisch im PE-Image** (`.pdata` / `.xdata`, `0` Laufzeitkosten im Normalpfad) |
| Prolog-/Epilog-Overhead | `push Handler; push fs:[0]; mov fs:[0], esp` + Unlink vor `ret` | `0` Instruktionen im Normalpfad (Table-based Zero-Cost) |
| Ketten-Ende | Sentinel `0xFFFFFFFF` in `NT_TIB32.ExceptionList` | `RtlLookupFunctionEntry` bis Frame-Ende |
| Handler-ABI | `__cdecl` (`4` Stack-Argumente), `Context32` (`Eax@+0xB0`, `Eip@+0xB8`, `Esp@+0xC4`) | MS x64 (`RCX/RDX/R8/R9`), `CONTEXT64` (`Rax@+0x78`, `Rip@+0xF8`) |
| Positionsunabhängigkeit | **`call $+5; pop reg`** Delta-PIC (da kein `[rip+disp32]`) | Natives `[rip + disp32]` in der ISA |

## 4. Statischer `CS_MODE_32`-Scan (`0` `objdump`, `0` `HIGHLOW`-Relocs in PIC/SEH)

- **`pic_call_pop_sites` (`2` Fundstellen):**
  - `x86_pic_lookup`: `call 0x14a0` @ `0x149b` → `pop ecx` @ `0x14a0` *(überspringt anschließend per `jmp` die Inline-16-Byte-Konstantentabelle; ein naiver linearer Disassembler wie `objdump -d` dekodiert diese 16 Datenbytes fälschlich als `fistps`/`push`/`sahf`/`jl`, während `scan_pe32_pic_and_seh` dem kurzen `jmp` folgt!)*.
  - `x86_seh_guarded`: `call 0x15b6` @ `0x15b1` → `pop ebx` @ `0x15b6` *(berechnet sowohl `Handler` als auch `SafeEip` rein relativ zu `EBX`!)*.
- **`fs0_seh_instructions` (`3` Fundstellen in `x86_seh_guarded`):**
  - `0x15cc` (`FS0_READ`): `mov ecx, dword ptr fs:[0]`
  - `0x15d4` (`FS0_WRITE`): `mov dword ptr fs:[0], esp`
  - `0x15ec` (`FS0_WRITE`): `mov dword ptr fs:[0], ecx`
- **Relokationsfreiheit:** `x86_pic_lookup_highlow_relocs = []` und `x86_seh_guarded_highlow_relocs = []` (`0` `HIGHLOW`-Einträge!).

## 5. Dual-Base Live-Ergebnisse (`@ 0x20000000` & `@ 0x30000000`)

Messlauf: `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe32_seh_pic_emulator.py --dll re_lab/toy_seh_pic_x86.dll --json` (`all_checks_ok=True`, `wall_ms=108.34 ms`, `relocs_applied=220` im CRT-Teil, `null_page_mapped=False`, `checksum_ok=True`):

| Testfall | `@ 0x20000000` == `@ 0x30000000` | `FS:[0]` bei Fault | Handler → Landing-Pad (`0x200M` / `0x300M`) | `FS:[0]` am Ende | Callee-Saved |
|---|---|---|---|---|---|
| `x86_pic_lookup(0..3, 0x12345678)` | `0x1b8f09b0`, `0x508836a1`, `0xa62e6bca`, `0x5d73d3d8` | — | — | `0xffffffff` | `True` (`4/4`) |
| `x86_seh_guarded(0, 0x42, 0x10)` *(Normal)* | `0x1357253c` (`RETURNED_NORMAL`) | — | — | **`0xffffffff`** | `True` |
| `x86_seh_guarded(1, 0x42, 0x10)` *(AV `0xc0000005` @ `+0x1510`)* | `0x5e400047` (`RECOVERED_BY_FS0_SEH`) | `0x7000fbbc` | `0x20001520->0x200015eb` / `0x30001520->0x300015eb` | **`0xffffffff`** | `True` |
| `x86_seh_guarded(2, 0x42, 0x10)` *(Div0 `0xc0000094` @ `+0x150b`)* | `0x5e4000d6` (`RECOVERED_BY_FS0_SEH`) | `0x7000fbbc` | `0x20001520->0x200015eb` / `0x30001520->0x300015eb` | **`0xffffffff`** | `True` |
| `x86_seh_unhandled(0x42)` *(Negativ)* | `UNHANDLED_EXCEPTION` (`0xc0000005` @ `+0x1510`) | **`0xffffffff`** (`CHAIN_END`) | — | `0xffffffff` | `False` *(unhandled)* |

## 6. Verifikation

- [test_pe32_seh_pic.py](test_pe32_seh_pic.py) prüft den GDT-vs-`FS_BASE`-Befund, den statischen `CS_MODE_32`-Scan (`2` PIC-Sites, `3` `fs:[0]`-Ops, `0` Relocs), alle Dual-Base-Fälle inkl. `fs0_after == 0xffffffff` und `UNHANDLED_EXCEPTION` sowie `--no-venv --json`.
- Übersicht: [README.md](README.md).
