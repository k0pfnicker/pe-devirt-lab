# 37 – Hybride Stack-VM mit `OP_CALL_API` und verzahntem VM+API-Tracing

Dieser Bericht dokumentiert **Wave 13 (`re-hybrid-vm`)** des RE-Labors: eine harmlose, selbst geschriebene hybride Stack-VM in [`toy_vm_with_api_demo.c`](toy_vm_with_api_demo.c) / [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll), deren Bytecode über einen dedizierten Opcode `OP_CALL_API (0x30)` direkt drei lesende Standard-Win32-System-Info-APIs aufruft. Der Tracer [`emu_hybrid_vm_api.py`](emu_hybrid_vm_api.py) emuliert die DLL live auf x86-64-Ebene bei relozierter Basis `0x200000000` (24 `DIR64`-Relocations, Null-Page unmapped) und führt **VM-Dispatch-Ereignisse** und **`IAT_TRAP`-Win32-API-Aufrufe** in einer einzigen chronologischen Timeline ([`traces/hybrid_vm_api.json`](traces/hybrid_vm_api.json), `10634` Bytes) zusammen.

> **Abgrenzung:** Keine Analyse oder Disassemblierung von VMProtect-Binaries, keine offensiven APIs, keine Anti-Debug-/Anti-VM-/Evasion-Techniken, keine Drittpakete (`pip`/`pacman`). Alle emulierten DLLs sind eigene harmlose Demo-Artefakte.

---

## 1. Artefakt- und PE32+-Übersicht

| Eigenschaft | Wert |
|---|---|
| Quellcode | [`toy_vm_with_api_demo.c`](toy_vm_with_api_demo.c) (217 Zeilen, C11) |
| Binary | [`toy_vm_with_api_demo.dll`](toy_vm_with_api_demo.dll) (`105616` Bytes) |
| Format / Architektur | `PE32+` / `x86_64` |
| `ImageBase` (auf Platte) | `0x180000000` (`SizeOfImage`: `0x22000`) |
| Emulierte Basis | `0x200000000` (`relocs_applied = 24`, `null_page_mapped = false`) |
| PE-`CheckSum` | `0x25ab5` (`checksum_valid = true`) |
| `SHA-256` | `865434ee0812c4aed223ab33160189e0807554e26c09c67ad13f9caef1aa3802` |
| EntryPoint-RVA | `0x11f0` |
| Exporte (3/3 benannt) | `vm_hybrid_exec` (`0x1460`), `vm_run_sys_digest` (`0x17b0`), `vm_hybrid_opcode_name` (`0x17e3`) |
| Importe | 6 DLLs, 30 Funktionen (u. a. `KERNEL32.dll` mit 16 Imports) |

Compiler-Flag-Set (reproduzierbar via MinGW-w64):

```bash
x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O1 -shared -static-libgcc \
  -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000 \
  re_lab/toy_vm_with_api_demo.c -o re_lab/toy_vm_with_api_demo.dll -ladvapi32
```

---

## 2. Bytecode-Design und `OP_CALL_API`-Semantik

Die Stack-VM verwendet sechs Opcodes: `OP_PUSH (0x01)`, `OP_ADD (0x10)`, `OP_XOR (0x12)`, `OP_ROTL32 (0x16)`, `OP_RET (0x23)` und **`OP_CALL_API (0x30)`**. `OP_CALL_API` liest ein 1-Byte-Argument `api_id`, ruft die zugehörige Win32-System-Info-API in `hvm_call_api()` auf und legt das deterministisch abgeleitete `uint32_t`-Ergebnis auf den VM-Stack.

| `api_id` | Konstante | Aufgerufene Win32-API | Rückgabe auf dem VM-Stack |
|---:|---|---|---|
| `1` | `HVM_API_COMPUTER_NAME_FNV` | `KERNEL32.dll!GetComputerNameA` | `FNV-1a-32(name, len)` |
| `2` | `HVM_API_SYSTEM_INFO_PACK` | `KERNEL32.dll!GetSystemInfo` | `(dwNumberOfProcessors << 16) ^ dwPageSize` |
| `3` | `HVM_API_VOLUME_SERIAL` | `KERNEL32.dll!GetVolumeInformationA("C:\\", ...)` | `serial` (`DWORD`) |

Das eingebettete Programm `k_sys_digest_bc[]` ist **33 Bytes** lang (`0x00..0x20`, **14 VM-Operationen**):

| Offset (`vip`) | Opcode | Operanden | Effekt auf den VM-Stack (`sp` vorher → nachher) |
|---|---|---|---|
| `0x0000` | `OP_PUSH` (`0x01`) | `0x811C9DC5` | `0 → 1` (FNV-Offset-Basis als Seed) |
| `0x0005` | `OP_CALL_API` (`0x30`) | `1` | `1 → 2` (`GetComputerNameA` → `fnv1a`) |
| `0x0007` | `OP_XOR` (`0x12`) | — | `2 → 1` (`seed ^ fnv1a`) |
| `0x0008` | `OP_PUSH` (`0x01`) | `7` | `1 → 2` (Rotationsbreite) |
| `0x000d` | `OP_ROTL32` (`0x16`) | — | `2 → 1` (`rotl32(x, 7)`) |
| `0x000e` | `OP_CALL_API` (`0x30`) | `2` | `1 → 2` (`GetSystemInfo` → `si_pack`) |
| `0x0010` | `OP_ADD` (`0x10`) | — | `2 → 1` (`x + si_pack`) |
| `0x0011` | `OP_PUSH` (`0x01`) | `13` | `1 → 2` (Rotationsbreite) |
| `0x0016` | `OP_ROTL32` (`0x16`) | — | `2 → 1` (`rotl32(x, 13)`) |
| `0x0017` | `OP_CALL_API` (`0x30`) | `3` | `1 → 2` (`GetVolumeInformationA` → `serial`) |
| `0x0019` | `OP_XOR` (`0x12`) | — | `2 → 1` (`x ^ serial`) |
| `0x001a` | `OP_PUSH` (`0x01`) | `0x9E3779B9` | `1 → 2` (Golden-Ratio-Konstante) |
| `0x001f` | `OP_ADD` (`0x10`) | — | `2 → 1` (`x + 0x9E3779B9`) |
| `0x0020` | `OP_RET` (`0x23`) | — | `1 → 0` (`*out_result = pop()`, Rückgabe `0`) |

### Dispatcher-Hook in `vm_hybrid_exec`

Im kompilierten `.text`-Abschnitt (`-O1`) hält der Dispatcher `vip` in `rbp`, `sp` in `ebx`/`rbx`, den aktuellen Opcode in `edx`/`rdx` und die ausgelagerte Jump-Table-Basis in `r14`:

```asm
180001589:  cmp    BYTE PTR [rsi+rbp*1],0x30
18000158d:  ja     180001792 <vm_hybrid_exec+0x332>
180001593:  movzx  edx,BYTE PTR [rsi+rbp*1]
180001597:  movsxd rdx,DWORD PTR [r14+rdx*4]   ; DISPATCH_FETCH_RVA = 0x1597
18000159b:  add    rdx,r14
18000159e:  jmp    rdx
```

[`emu_hybrid_vm_api.py`](emu_hybrid_vm_api.py) setzt genau an `pe.loaded_base + 0x1597` (`0x200001597`) einen nicht-invasiven Beobachtungspunkt und liest `(vip=rbp, sp=rbx, op=rdx & 0xFF)` aus. Parallel erbt `TimelineMockEnv` von `FullLoggingWin32MockEnv` ([`emu_all_10_win32.py`](emu_all_10_win32.py)) und hängt jeden echten `IAT_TRAP`-Dispatch unter Verwendung desselben `step_ref[0]`-Zählers unmittelbar in die gemeinsame `timeline`-Liste.

---

## 3. Verzahnter Ausführungsfluss (VM ↔ `IAT_TRAP`)

```mermaid
sequenceDiagram
    participant Emu as HybridVmApiEmulator
    participant VM as vm_hybrid_exec (0x200001597)
    participant API as hvm_call_api (x86-64)
    participant Trap as TimelineMockEnv (IAT_TRAP)
    participant Log as timeline[]

    Emu->>VM: Start vm_run_sys_digest() @ 0x2000017b0
    VM->>Log: [01] step=43 vm_dispatch vip=0x0000 OP_PUSH
    VM->>Log: [02] step=75 vm_dispatch vip=0x0005 OP_CALL_API
    VM->>API: hvm_call_api(id=1)
    API->>Trap: call [IAT] @ 0x20000168b GetComputerNameA
    Trap->>Log: [03] step=101 win32_api name='DEMO-WIN64', len=10
    API-->>VM: push fnv1a=0xd3f5cdaf
    VM->>Log: [04..07] OP_XOR, OP_PUSH(7), OP_ROTL32, OP_CALL_API
    VM->>API: hvm_call_api(id=2)
    API->>Trap: call [IAT] @ 0x2000016f2 GetSystemInfo
    Trap->>Log: [08] step=280 win32_api cpus=8, page=4096
    API-->>VM: push si_pack=0x00081000
    VM->>Log: [09..12] OP_ADD, OP_PUSH(13), OP_ROTL32, OP_CALL_API
    VM->>API: hvm_call_api(id=3)
    API->>Trap: call [IAT] @ 0x200001757 GetVolumeInformationA
    Trap->>Log: [13] step=396 win32_api serial=0xaabbccdd
    API-->>VM: push 0xaabbccdd
    VM->>Log: [14..17] OP_XOR, OP_PUSH(0x9E3779B9), OP_ADD, OP_RET
    VM-->>Emu: ret 0x40565c04 @ 0x7fff00010000
```

Der gesamte Emulationskern wird unverändert aus [`win_pe_emu_harness.py`](win_pe_emu_harness.py), [`emu_all_10_win32.py`](emu_all_10_win32.py) und [`emu_toy_vm_x64.py`](emu_toy_vm_x64.py) wiederverwendet; es waren **null neue x86-64-Opcodes** nötig.

---

## 4. Vollständige Timeline (`default`-Profil)

Auszug direkt aus `emu_hybrid_vm_api.py --all-profiles` (gespeichert in [`traces/hybrid_vm_api.json`](traces/hybrid_vm_api.json)):

```text
=== Hybrid VM+API [default] digest=0x40565c04 steps=516 vm_ops=14 apis=3 callee=OK ===
  [01] step=  43 VM_DISPATCH 0x200001597 vip=0x0000 sp=0 OP_PUSH (0x01)
  [02] step=  75 VM_DISPATCH 0x200001597 vip=0x0005 sp=1 OP_CALL_API (0x30)
  [03] step= 101 WIN32_API   0x20000168b -> KERNEL32.dll!GetComputerNameA => 0x1 | name='DEMO-WIN64', len=10
  [04] step= 188 VM_DISPATCH 0x200001597 vip=0x0007 sp=2 OP_XOR (0x12)
  [05] step= 211 VM_DISPATCH 0x200001597 vip=0x0008 sp=1 OP_PUSH (0x01)
  [06] step= 243 VM_DISPATCH 0x200001597 vip=0x000d sp=2 OP_ROTL32 (0x16)
  [07] step= 266 VM_DISPATCH 0x200001597 vip=0x000e sp=1 OP_CALL_API (0x30)
  [08] step= 280 WIN32_API   0x2000016f2 -> KERNEL32.dll!GetSystemInfo => 0x0 | dwNumberOfProcessors=8, dwPageSize=4096
  [09] step= 297 VM_DISPATCH 0x200001597 vip=0x0010 sp=2 OP_ADD (0x10)
  [10] step= 319 VM_DISPATCH 0x200001597 vip=0x0011 sp=1 OP_PUSH (0x01)
  [11] step= 351 VM_DISPATCH 0x200001597 vip=0x0016 sp=2 OP_ROTL32 (0x16)
  [12] step= 374 VM_DISPATCH 0x200001597 vip=0x0017 sp=1 OP_CALL_API (0x30)
  [13] step= 396 WIN32_API   0x200001757 -> KERNEL32.dll!GetVolumeInformationA => 0x1 | serial=0xaabbccdd
  [14] step= 414 VM_DISPATCH 0x200001597 vip=0x0019 sp=2 OP_XOR (0x12)
  [15] step= 437 VM_DISPATCH 0x200001597 vip=0x001a sp=1 OP_PUSH (0x01)
  [16] step= 469 VM_DISPATCH 0x200001597 vip=0x001f sp=2 OP_ADD (0x10)
  [17] step= 491 VM_DISPATCH 0x200001597 vip=0x0020 sp=1 OP_RET (0x23)
```

---

## 5. Profilvergleich: `default` vs. `alt-host`

| Kennzahl | `default` | `alt-host` |
|---|---|---|
| `computer_name` (Länge) | `'DEMO-WIN64'` (`10`) | `'LAB-NODE-99'` (`11`) |
| `FNV-1a-32(name)` | `0xd3f5cdaf` | `0x668ccad8` |
| `cpu_count` / `page_size` | `8` / `4096` | `16` / `4096` |
| `si_pack` | `0x00081000` | `0x00101000` |
| `volume_serial` | `0xaabbccdd` | `0x1234ef56` |
| `digest_hex` (`digest_u32`) | **`0x40565c04`** (`1079401476`) | **`0x0022100a`** (`2232330`) |
| `x64_steps` | `516` | `522` (**+6 Schritte**) |
| `vm_ops` / `api_calls` / `timeline_len` | `14` / `3` / `17` | `14` / `3` / `17` |
| `relocs_applied` / `null_page_mapped` | `24` / `false` | `24` / `false` |
| `callee_saved_ok` | `true` | `true` |

**Schönes Detail in der Schrittzahl:** Zwischen `[03] GetComputerNameA` (`step=101`) und `[04] OP_XOR` liegen bei `default` **87** x86-64-Schritte (`188 - 101`) und bei `alt-host` **93** x86-64-Schritte (`194 - 101`). Die Differenz von exakt **+6 Instruktionen** stammt aus genau einer zusätzlichen Schleifeniteration von `hvm_fnv1a()` (11 statt 10 Bytes in `'LAB-NODE-99'`).

---

## 6. Warum verzahntes VM+API-Tracing bei *unreinem* virtualisiertem Code entscheidend ist

Bei **reinen** (pure) Funktionen wie `fn04` ([`08_x64_winpe_emulation_trace.md`](08_x64_winpe_emulation_trace.md)) oder den `pure_mix`-Programmen der Toy-VMs ([`18_emulating_toy_vm_x64_dll.md`](18_emulating_toy_vm_x64_dll.md), [`33_emulating_toy_reg_vm_x64_dll.md`](33_emulating_toy_reg_vm_x64_dll.md)) genügt ein Eingabe→Ausgabe-Paar bzw. ein reiner VM-Opcode-Trace, um die Datenflusssemantik vollständig zu liften.

Sobald virtualisierter Code jedoch **OS-Seiteneffekte** auslöst (System-Info, Registry, Datei-/Netzwerk-I/O – wie in [`16_full_10_function_winpe_emulation.md`](16_full_10_function_winpe_emulation.md)), reichen getrennte Logs nicht mehr aus:

1. **Ein reiner API-Trace** zeigt nur `GetComputerNameA`, `GetSystemInfo`, `GetVolumeInformationA` – aber nicht, ob und wie die Rückgabewerte kombiniert, rotiert, verworfen oder verzweigt werden.
2. **Ein reiner VM-Dispatch-Trace** zeigt 14 Opcodes mit dreimal `OP_CALL_API` – aber nicht, welche konkrete Win32-API hinter `api_id` steckt und welche Pufferinhalte (`name`, `dwNumberOfProcessors`, `serial`) tatsächlich zurückflossen.
3. **Die chronologisch verzahnte Timeline** koppelt beide Ebenen über einen monotonen x86-64-Schrittzähler (`step`): Jeder `win32_api`-Eintrag liegt exakt zwischen dem auslösenden `OP_CALL_API`-Dispatch (`vip`, `sp`) und dem nachfolgenden Verbraucher-Opcode (`OP_XOR`, `OP_ADD`). So werden OS-Abhängigkeiten unmittelbar als symbolische Quellen (`arg`/`api_result`) für nachgelagertes Lifting oder Profil-Diffing sichtbar.

---

## 7. Verifikation & Reproduktion

Die Unit-Test-Suite [`test_hybrid_vm_api.py`](test_hybrid_vm_api.py) prüft in **4/4 Tests (`0.373s`)**:

- `test_pe_metadata_and_exports`: `PE32+`, `x86_64`, `ImageBase=0x180000000`, gültige `CheckSum`, 3/3 benannte Exporte (`vm_hybrid_exec`, `vm_hybrid_opcode_name`, `vm_run_sys_digest`).
- `test_emulated_profiles_match_reference_and_abi`: Bit-exakte Übereinstimmung beider Profile mit der Python-Referenzformel (`default != alt-host`), `relocs_applied == 24`, `null_page_mapped == False`, `callee_saved_ok == True`, Exit an `0x7fff00010000`.
- `test_chronological_interleaving_and_opcodes`: Streng sequenzielle `seq` (`1..17`), monotone `step`-Reihenfolge, exakte `vip`-Offsets/`sp`-Tiefen/Opcodes und exakte Klammerung jedes `KERNEL32.dll`-Aufrufs durch `OP_CALL_API` → `win32_api` → nächster `vm_dispatch`.
- `test_saved_json_trace_and_cli_alt_host`: Vollständige Gleichheit von [`traces/hybrid_vm_api.json`](traces/hybrid_vm_api.json) mit den Live-Läufen sowie CLI-Test `emu_hybrid_vm_api.py --profile alt-host --json`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/emu_hybrid_vm_api.py \
  --all-profiles --write-json re_lab/traces/hybrid_vm_api.json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_hybrid_vm_api.py -v
```
