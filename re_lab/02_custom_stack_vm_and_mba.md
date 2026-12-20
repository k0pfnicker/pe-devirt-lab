# Eigenes Windows-PE-Stack-VM- & MBA-Forschungstarget (`re_lab`)

Dieses Dokument beschreibt unsere eigene, vollständig legale Register-/Stack-VM (`toy_stack_vm.c/.h`), ihre MBA-Obfuskationen (Mixed Boolean-Arithmetic), das erzeugte Windows-x64-PE-Artefakt (`toy_stack_vm.dll`) inklusive Disassembly sowie die deterministischen Traces in `re_lab/traces/` als Eingabe für Welle 9 (Trace → Symbolischer AST → MBA-Simplifier → CFG-Merge → SSA LLVM IR).

> **Abgrenzung:** Es wird ausschließlich eigener C11-Quellcode kompiliert, ausgeführt und disassembliert. Es wird kein VMProtect-Code, keine kommerzielle VM-Runtime und kein geschütztes Artefakt disassembliert oder ausgeführt.

## 1. Artefakte & Build-Konfiguration

| Datei | Zweck | Build / Erstellung |
| :--- | :--- | :--- |
| [toy_stack_vm.h](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/toy_stack_vm.h) | Opcode-Enum, `VmStatus`, `VmTraceEvent`-Struktur und exportierte C11-API | Quelltext |
| [toy_stack_vm.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/toy_stack_vm.c) | Register-/Stack-Interpreter (`vm_exec`), MBA-Bytecodes, `DllMain`, Trace-Hook | Quelltext |
| [toy_vm_trace.c](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/toy_vm_trace.c) | Host-Trace-Generator, Bytecode-Sprungziel-Prüfer und Semantik-Test (Eckwerte + 1024 Xorshift32-Fälle) | Quelltext |
| [Makefile](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/Makefile) | Targets `all`, `dll`, `tracer`, `traces`, `clean` | `-std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer` |
| [toy_stack_vm.dll](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/toy_stack_vm.dll) | Windows-x64-PE-DLL (`118.502` B, `ImageBase = 0x180000000`) | `x86_64-w64-mingw32-gcc ... -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000` |
| [toy_vm_trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/toy_vm_trace) | Linux-Host-Binary zum Ausführen *unserer eigenen* C-VM | `gcc -std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer` |
| `re_lab/traces/*.trace` | 4 deterministische `r:`/`i:`-Traces mit `# META_JSON:`-Kopf | `./toy_vm_trace traces` |

Build und Verifikation liefen fehler- und warnungsfrei (`0` Compiler-Warnungen unter `-Wall -Wextra -Werror`).

## 2. VM-Architektur & Bytecode-Format

### 2.1 Maschinenzustand

Die VM ist eine kompakte **32-Bit-Register-/Stack-VM** (alle arithmetischen Operationen modulo $2^{32}$, Little-Endian-Bytecode):

- **Operanden-Stack:** `stack[64]` (`uint32_t`), `sp` (`0` = leer, wächst nach oben). Bei Binäroperatoren wird zuerst `rhs` (TOS), dann `lhs` gepoppt; Ergebnis wird `lhs <op> rhs` gepusht.
- **Virtuelle Register:** `r0..r7` (`uint32_t`), initial `0`. Convention in beiden Bytecodes: `r0..r2` = Funktionsargumente, `r3` = Ergebnisregister, `r6`/`r7` = reine Dead-Store-Senken (nie gelesen).
- **Flags & Kontrollfluss:** `zf` (`1`, falls bei `OP_CMP` `lhs == rhs`), `vip` (Byte-Offset im Bytecode-Array), Schrittlimit `TOY_VM_MAX_STEPS = 4096`.
- **Fehlercodes (`VmStatus`):** `VM_OK (0)`, `VM_ERR_NULL (-1)`, `VM_ERR_OOB_VIP (-2)`, `VM_ERR_BAD_OPCODE (-3)`, `VM_ERR_STACK_OVF (-4)`, `VM_ERR_STACK_UNDF (-5)`, `VM_ERR_BAD_INDEX (-6)`, `VM_ERR_STEP_LIMIT (-7)`.
- **Trace-Hook (`VmTraceEvent`):** Optional über `vm_set_trace_hook(cb, ctx)` oder direkt an `vm_exec(...)` übergebbar (Default `NULL`). Pflichtfelder: `vip`, `opcode`, `sp`, `tos`, `is_branch` (`1` bei `OP_CMP`, `OP_JZ`, `OP_JMP`). Zusatzfelder für Welle 9: `step`, `regs_before[8]`, `sp_before`, `tos_before`, `zf_before`, `zf_after`, `imm`, `insn_bytes[5]`, `lhs`, `rhs`, `result`, `taken`, `has_vbraddr`, `vbraddr` (bei `OP_JZ`/`OP_JMP` das Sprungziel; bei `OP_CMP` das Sprungziel eines direkt folgenden `OP_JZ`), `fallthrough`, `next_vip`, `halted`.

### 2.2 Opcode-Tabelle (19 Opcodes, alle 14 geforderten abgedeckt)

| Opcode | Code | Länge (B) | Operand | Semantik | `is_branch` |
| :--- | :---: | :---: | :--- | :--- | :---: |
| `OP_PUSH` | `0x01` | 5 | `imm32` (LE) | `push(imm32)` | `0` |
| `OP_LOAD_ARG` | `0x02` | 2 | `idx8` (`0..3`) | `push(args[idx8])` | `0` |
| `OP_LOAD_REG` | `0x03` | 2 | `reg8` (`0..7`) | `push(regs[reg8])` | `0` |
| `OP_STORE_REG` | `0x04` | 2 | `reg8` (`0..7`) | `regs[reg8] = pop()` | `0` |
| `OP_DUP` | `0x05` | 1 | — | `push(tos)` | `0` |
| `OP_POP` | `0x06` | 1 | — | `pop()` (verwerfen) | `0` |
| `OP_NOP` | `0x07` | 1 | — | Keine Operation | `0` |
| `OP_ADD` | `0x10` | 1 | — | `push(lhs + rhs)` | `0` |
| `OP_SUB` | `0x11` | 1 | — | `push(lhs - rhs)` | `0` |
| `OP_XOR` | `0x12` | 1 | — | `push(lhs ^ rhs)` | `0` |
| `OP_AND` | `0x13` | 1 | — | `push(lhs & rhs)` | `0` |
| `OP_OR` | `0x14` | 1 | — | `push(lhs | rhs)` | `0` |
| `OP_NOT` | `0x15` | 1 | — | `push(~val)` | `0` |
| `OP_ROTL32` | `0x16` | 1 | — | `push(rotl32(lhs, rhs & 31))` | `0` |
| `OP_MUL` | `0x17` | 1 | — | `push(lhs * rhs)` | `0` |
| `OP_CMP` | `0x20` | 1 | — | `zf = (lhs == rhs)` (ohne Push) | `1` |
| `OP_JZ` | `0x21` | 5 | `vip32` (LE) | `if (zf) vip = vip32` | `1` |
| `OP_JMP` | `0x22` | 5 | `vip32` (LE) | `vip = vip32` | `1` |
| `OP_RET` | `0x23` | 1 | — | `*out_result = pop(); halt` | `0` |

## 3. Ziel-Funktionen & eingesetzte MBA-Identitäten

Alle eingesetzten Identitäten wurden über sämtliche $8 \times 8 = 64$ Eckwert-Kombinationen (`0x00000000`, `0x00000001`, `0x00000002`, `0x7FFFFFFF`, `0x80000000`, `0xAAAAAAAA`, `0x55555555`, `0xFFFFFFFF`) sowie `10.000` deterministische Zufallspaare modulo $2^{32}$ geprüft (`10.064 / 10.064 OK`). Zusätzlich prüft `toy_vm_trace` `vm_pure_mix` und `vm_bitwise_func` gegen die C-Referenzen auf `1.024` Xorshift32-Stresstests und allen Randwerten.

| Funktion / Zweig | Ursprungs-Semantik | Eingesetzte MBA- / Opaque-Identität (mod $2^{32}$) | Dead-Store / Junk-Rauschen |
| :--- | :--- | :--- | :--- |
| `vm_pure_mix` (`0x0021`) | `t = x ^ C1` (`C1 = 0xA3C59AC3`) | $(x + C_1) - 2 \cdot (x \land C_1)$ (kein `OP_XOR` im Kern) | `r6 = ((x ^ 0x5A5A5A5A) * 3) + 1`, `OP_NOP`, `PUSH 0xDEADBEEF; POP` |
| `vm_pure_mix` (`0x003A`) | `u = rotl32(t, 7)` | Opaque Zero $z = (t + \sim t) + 1 \equiv 0$, Shift $= z + 7$ | — |
| `vm_pure_mix` (`0x0051`) | `res = u + C2` (`C2 = 0x9E3779B9`) | $2 \cdot (u \lor C_2) - (u \oplus C_2)$ (kein `OP_ADD` im Kern) | `r7 = res * 0x1337`, `PUSH 0xCAFEBABE; POP`, `OP_NOP` |
| `vm_bitwise_func` Prolog (`0x000C`) | — | — | `r7 = (a + b) ^ 0x12345678` |
| `flag == 0` (`L_AND = 0x0061`) | `a & b` | $(\sim a \lor b) - (\sim a)$ (kein `OP_AND` im Kern) | `r6 = ~(~a | ~b) * 3` (De Morgan), `PUSH 0x11223344; POP` |
| `flag == 1` (`L_OR = 0x0088`) | `a | b` | $((a \land \sim b) + b) + (a \land \sim a)$ (kein `OP_OR` im Kern + Opaque Zero) | `r6 = ~(~a & ~b)` (De Morgan), `OP_NOP` |
| `else` (`L_XOR = 0x0039`) | `a ^ b` | $(a \lor b) - \sim(\sim a \lor \sim b)$ (De Morgan für `a & b`, kein `OP_XOR` im Kern) | `r6 = (a + b) * 0x1337`, `PUSH 0x0BADF00D; POP` |

### 3.1 Bytecode-Layout (`vm_pure_mix`: `126` B, `vm_bitwise_func`: `175` B)

- **`k_bytecode_pure_mix` (`0x007E` = `126` B, `.rdata` VA `0x180004320`):**
  - `0x0000`: Argument laden → `r0`
  - `0x0004`: Dead-Store `r6`
  - `0x001A`: `OP_NOP`, `PUSH 0xDEADBEEF`, `POP`
  - `0x0021`: MBA-XOR → `r1`
  - `0x003A`: Opaque Zero + `OP_ROTL32` → `r2`
  - `0x0051`: MBA-ADD → `r3`
  - `0x006A`: Dead-Store `r7`, `PUSH 0xCAFEBABE`, `POP`
  - `0x007A`: `LOAD_REG r3`, `OP_NOP`, `OP_RET` (`0x007D`)
- **`k_bytecode_bitwise` (`0x00AF` = `175` B, `.rdata` VA `0x180004260`):**
  - `0x0000`: Argumente `a`, `b`, `flag` → `r0`, `r1`, `r2`
  - `0x000C`: Dead-Store `r7`
  - `0x0019`: `CMP r2, 0` (`0x0020`) → `JZ 0x0061` (`0x0021`, `L_AND`)
  - `0x0026`: `CMP r2, 1` (`0x002D`) → `JZ 0x0088` (`0x002E`, `L_OR`)
  - `0x0033`: `OP_NOP`, `JMP 0x0039` (`0x0034`, `L_XOR`)
  - `0x0039`: `L_XOR` → MBA-XOR in `r3`, Dead-Store `r6`, `JMP 0x00AA` (`0x005C`)
  - `0x0061`: `L_AND` → MBA-AND in `r3`, Dead-Store `r6`, `JMP 0x00AA` (`0x0083`)
  - `0x0088`: `L_OR` → MBA-OR in `r3`, Dead-Store `r6`, `JMP 0x00AA` (`0x00A5`)
  - `0x00AA`: `L_END` → `LOAD_REG r3`, `OP_DUP`, `OP_POP`, `OP_RET` (`0x00AE`)

Alle `OP_JZ`/`OP_JMP`-Ziele werden von `verify_bytecode_targets()` in `toy_vm_trace.c` statisch auf gültige Instruktionsgrenzen geprüft; die Array-Größen sind per `_Static_assert` abgesichert.

## 4. Windows-DLL-Aufbau & Disassembly (`toy_stack_vm.dll`)

Statische Inspektion ausschließlich unserer eigenen DLL per `x86_64-w64-mingw32-objdump -f -h -p -t -d` und Python-PE-Header-Parser:

- **Format:** `pei-x86-64`, `ImageBase = 0x180000000`, `EntryPoint RVA = 0x11F0` (`VA = 0x1800011F0`, `DllMainCRTStartup`), Dateigröße `118.502` B.
- **Relevante Sections:** `.text` (`VMA 0x180001000`, Größe `0x1E90`), `.data` (`0x180003000`, `0x70`), `.rdata` (`0x180004000`, `0x958`), `.pdata` (`0x180006000`, `0x21C`), `.xdata` (`0x180007000`, `0x174`), `.bss` (`0x180008000`, `0x170`), `.edata` (`0x180009000`, `0x10D`), `.idata` (`0x18000A000`, `0x590`), `.reloc` (`0x18000C000`, `0x40`, 24 `DIR64`-Fixups) sowie DWARF-Debug-Sections (`.debug_*`).

### 4.1 Export-Tabelle (`.edata`, RVA `0x9000`, 8/8 benannte Exports)

| Ordinal | Export-Name | RVA | VA | Instruktionen (`objdump -d`) | `calls` / `jcc` / `jmp` |
| :---: | :--- | :---: | :---: | :---: | :---: |
| 1 | `vm_bitwise_func` | `0x001E66` | `0x180001E66` | 24 | `1` / `0` / `0` |
| 2 | `vm_exec` | `0x0015CA` | `0x1800015CA` | 521 | `6` / `58` / `48` |
| 3 | `vm_get_bitwise_bytecode` | `0x0015B6` | `0x1800015B6` | 5 | `0` / `1` / `0` |
| 4 | `vm_get_pure_mix_bytecode` | `0x0015A2` | `0x1800015A2` | 5 | `0` / `1` / `0` |
| 5 | `vm_opcode_len` | `0x00154D` | `0x18000154D` | 19 | `0` / `3` / `1` |
| 6 | `vm_opcode_name` | `0x00146F` | `0x18000146F` | 47 | `0` / `1` / `20` |
| 7 | `vm_pure_mix` | `0x001E07` | `0x180001E07` | 22 | `1` / `0` / `0` |
| 8 | `vm_set_trace_hook` | `0x001593` | `0x180001593` | 3 | `0` / `0` / `0` |

Zusätzlich: `DllMain` (`0x180001ECC`, `16` Instruktionen, kein Export). Die beiden globalen Hook-Zeiger liegen in `.bss` (`g_trace_ctx = 0x180008080`, `g_trace_cb = 0x180008088`).

### 4.2 Dispatch-Muster in `vm_exec` (`0x1800015CA`)

Obwohl `vm_pure_mix` und `vm_bitwise_func` nur dünne Wrapper um `vm_exec` sind (`22` bzw. `24` Instruktionen, jeweils Übergabe von Bytecode-Zeiger, Länge, Argument-Array und `g_trace_cb`/`g_trace_ctx`), erzeugt GCC für die beiden `switch (op)`-Blöcke in `vm_exec` klassische **RIP-relative Jump-Tables** in `.rdata`:

```asm
; Fetch/Decode (ohne Trace-Hook, 0x180001a52..0x180001ab3): 22 Instruktionen inkl. call vm_opcode_len
; Äußerer Opcode-Dispatch (0x180001b64..0x180001b80): 7 Instruktionen
180001b64:  cmp    $0x23,%dil
180001b68:  ja     1800016b0 <vm_exec+0xe6>
180001b6e:  movzbl %dil,%eax
180001b72:  lea    0x263b(%rip),%rdx        # 1800041b4 <.rdata+0x154>
180001b79:  movslq (%rdx,%rax,4),%rax
180001b7d:  add    %rdx,%rax
180001b80:  jmp    *%rax
```

Ein zweiter indirekter Dispatch (`0x1800019d8..0x1800019e6`, Tabelle bei `0x180004194`) trennt die ALU-Binäroperationen (`OP_ADD`..`OP_MUL`). **Ohne Trace-Hook** kostet allein der Fetch-/Decode-/Dispatch-Rahmen pro VM-Instruktion `29` native x86-64-Instruktionen (zzgl. `vm_opcode_len`-Rumpf und Handler-Körper) — eine sehr reale Miniaturform des `T' = T + VM(T)`-Overheads.

## 5. Trace-Format & Statistiken (`T'` vs. `T`)

### 5.1 Dateiformat (`re_lab/traces/*.trace`)

Jede `.trace`-Datei beginnt mit einem Kommentar und einer einzeiligen JSON-Kopfzeile (`# META_JSON: {...}`, Schema `re_lab.toy_vm_trace.v1`), gefolgt von genau `T'_vm` Paaren aus `r:` (VM-Register-/Stack-Snapshot *vor* der Instruktion) und `i:` (ausgeführter Opcode, Rohbytes, Operanden/Ergebnis, `vbraddr`, `fallthrough`, `taken`, `is_branch`, `next_vip`):

```text
# re_lab toy_stack_vm trace (hackyboiz r:/i:-style + vbraddr)
# META_JSON: {"schema":"re_lab.toy_vm_trace.v1","function":"vm_bitwise_func",...,"expected":15728640,"expected_hex":"0x00f00000","ret_value":15728640,"ret_value_hex":"0x00f00000","match":true,...,"vbraddr":"0x0061","vbraddrs":[...],"bytecode_hex":"..."}
r: step=0;vip=0x0000;sp=0;tos=0x00000000;zf=0;r0=0x00000000;...;r7=0x00000000
i: vip=0x0000;op=OP_LOAD_ARG;code=0x02;bytes=02 00;imm=0x00000000;val=0xf0f0aa55;sp_after=1;tos_after=0xf0f0aa55;is_branch=0;next_vip=0x0002
```

Das komplette `bytecode_hex` im Header erlaubt einem Wave-9-Lifter zusätzlich das statische Nachverfolgen nicht ausgeführter Zweige (analog zum Flippen von `vbraddr`-Bedingungen).

### 5.2 Gemessene Trace-Statistiken

Alle 4 Traces wurden über Python gegen die JSON-Metadaten, Zeilenzahlen (`len(r:) == len(i:) == T'_vm`) und erwarteten Ausgaben validiert (`match: true`):

| Trace-Datei | Aufruf | `expected` / `ret_value` | Bytecode (B) | `T'_vm` (VM-Ops) | `T` (min. sem. Ops) | Faktor `T'_vm / T` | `branch_events` | `vbraddr`-VIPs (mit `OP_CMP`/`OP_JZ`/`OP_JMP`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| [pure_mix.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/pure_mix.trace) | `vm_pure_mix(0x12345678)` | `0x971dd791` | 126 | **53** | 3 (`xor`, `rotl32`, `add`) | **17,67x** | 0 | `null` (geradlinig) |
| [bitwise_f0.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/bitwise_f0.trace) | `vm_bitwise_func(0xF0F0AA55, 0x0FF055AA, 0)` | `0x00f00000` | 175 | **40** | 2 (`cmp 0`, `and`) | **20,00x** | 3 | `0x0020/0x0021 -> 0x0061` (taken=1), `0x0083 -> 0x00aa` |
| [bitwise_f1.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/bitwise_f1.trace) | `vm_bitwise_func(0xF0F0AA55, 0x0FF055AA, 1)` | `0xfff0ffff` | 175 | **45** | 3 (`cmp 0`, `cmp 1`, `or`) | **15,00x** | 5 | `0x0020/0x0021 -> 0x0061` (0), `0x002d/0x002e -> 0x0088` (1), `0x00a5 -> 0x00aa` |
| [bitwise_f2.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/bitwise_f2.trace) | `vm_bitwise_func(0xF0F0AA55, 0x0FF055AA, 2)` | `0xff00ffff` | 175 | **46** | 3 (`cmp 0`, `cmp 1`, `xor`) | **15,33x** | 6 | `0x0020/0x0021 -> 0x0061` (0), `0x002d/0x002e -> 0x0088` (0), `0x0034 -> 0x0039`, `0x005c -> 0x00aa` |

*Hinweis zur Metrik `T`:* `T` zählt die minimalen semantischen Kernoperationen ohne `RET`; zählt man `RET` mit, ergeben sich `T = 4/3/4/4` (Faktoren `13,25x`, `13,33x`, `11,25x`, `11,50x`). Über alle 4 Traces zusammen werden **alle 19/19 Opcodes** mindestens einmal ausgeführt (`OP_LOAD_REG: 42`, `OP_PUSH: 26`, `OP_STORE_REG: 24`, `OP_NOT: 14`, `OP_ADD: 11`, `OP_LOAD_ARG: 10`, `OP_POP: 7`, `OP_MUL: 6`, `OP_XOR/CMP/JZ/OR: je 5`, `OP_SUB/JMP/RET/AND/NOP: je 4`, `OP_DUP: 3`, `OP_ROTL32: 1`).

## 6. Nächster Schritt (Welle 9)

Die 4 Traces sind unmittelbar für eine rein statisch-symbolische Devirtualisierungs-Pipeline vorbereitet:
1. **Parser & Symbolische Ausführung:** `r:`/`i:` einlesen, Stack & `r0..r7` symbolisch (`arg0`, `arg1`, `arg2`) fortschreiben; Dead-Stores (`r6`, `r7`) und `PUSH`/`POP`-Paare verschwinden automatisch durch Dead-Code-Elimination am `OP_RET`-Slice.
2. **MBA-Simplifikation:** Erkennen/Beweisen (z. B. per Z3 oder Rewrite-Regeln) der sechs Identitäten aus Abschnitt 3 → Reduktion auf `xor`/`rotl32`/`add` bzw. `and`/`or`/`xor`.
3. **CFG-Merge & SSA LLVM IR (`.ll`):** Vereinigung von `bitwise_f0/f1/f2.trace` über die `vip`/`vbraddr`-Kanten (`0x0021 -> 0x0061`, `0x002e -> 0x0088`, `0x0034 -> 0x0039`, Join `0x00aa`) in einen 3-Wege-Phi-Knoten und Verifikation gegen `expected_hex`.
