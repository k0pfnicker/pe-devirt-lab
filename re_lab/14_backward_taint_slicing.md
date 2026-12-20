# Dynamisches Backward-Taint- & Def-Use-Slicing (`re_lab`)

Dieses Dokument beschreibt den Trace-basierten Backward-Taint-Slicer [win_pe_taint_slicer.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/win_pe_taint_slicer.py) und die zugehörige Testsuite [test_taint_slicer.py](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/test_taint_slicer.py). Er verarbeitet direkt unsere eigenen `hackyboiz`-kompatiblen `r:`/`i:`-Traces in `re_lab/traces/` ohne Drittpakete, ohne DLL-Zugriff und ohne VMProtect-Disassembly.

## 1. Funktionsweise & CLI

```bash
./re_lab/win_pe_taint_slicer.py --trace re_lab/traces/obf_cff_bitwise_f0.trace [--target-reg rax] [--include-frame-regs] [--show-slice] [--json]
```

**Algorithmus (rückwärts ab dem finalen `ret`):**
1. **Parse & Snapshot-Kopplung:** Verknüpft jede ausgeführte `i:`-Zeile mit ihrem konkreten Vor-Snapshot (`r[k]`) und Nach-Snapshot (`r[k+1]`).
2. **Bytegenaues Speicher-Tainting (`live_mem`):** Berechnet effektive Speicheradressen (`[rsp+disp]`, `[rcx+...]`, `[rip+disp]`) direkt aus `r[k]` und pflegt `live_mem` als Menge exakter **Byte-Adressen** (`range(addr, addr + width)`), sodass auch Teilzugriffe (1/4/8 B) exakt aliasiert werden.
3. **Register- & Flag-Tracking (`live_regs`):** Normalisiert Subregister (`eax`/`ax`/`al`/`ah` → `rax`, `r8d` → `r8`), berücksichtigt 32-Bit-Zero-Extension (vollständige Definition von `r*`), bewahrt Teilwrites (8/16 B), erkennt Nullungs-Idiome (`xor r, r` / `sub r, r`) und `sbb r, r`, und verfolgt `EFLAGS` (`__eflags__`) exakt für `cmov*`, `set*`, `sbb` und `adc` (bei `cmovb` mit `cond=0` wird keine unechte Definition erzeugt).
4. **Datenfluss-Fokus auf `rsp`/`rbp`:** Standardmäßig werden `rsp`/`rbp` bei `[rsp+disp]` als feste Frame-Basis behandelt, damit tote `call mba_xor32`-/Prolog-Frame-Anpassungen nicht über `rsp` in den Slice hineingezogen werden. Mit `--include-frame-regs` lässt sich auch die konservative Frame-Variante messen (`obf_cff_bitwise_f0.trace`: `713 → 64`, `−91,02 %`).
5. **Kategorie-Aufschlüsselung:** `Arithmetic/Logic`, `Control/Branch`, `Stack/Mem-Move` und `Dead` (alle entfernten Befehle, jeweils mit Soundness-Gegenprobe `def ∩ live_after == ∅`).

## 2. Messergebnisse über alle 7 Traces (`target=rax`)

| Trace | Funktion | `RAX` (Ende) | `Total` | `Sliced` | `Removed` | Reduktion | `Arith/Logic` (kept/tot) | `Control/Branch` (kept/tot) | `Stack/Mem` (kept/tot) | Eingangs-Taint (`regs`, `mem`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| [win_fn04_x64.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/win_fn04_x64.trace) | `fn04_mix_disk_params` | `0xb45b88f5` | 42 | **38** | 4 | **−9,52 %** | `25/25` | `0/2` | `13/15` | `['r8','rcx','rdx']`, `0 B` |
| [win_fn02_x64.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/win_fn02_x64.trace) | `fn02_hash_hwid_param` | `0x45e11f44aba47ae8` | 229 | **186** | 43 | **−18,78 %** | `120/121` | `0/34` | `66/74` | `['rcx','rdx']`, **`14 B`** |
| [obf_clean_bitwise_f0.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_clean_bitwise_f0.trace) | `clean_bitwise` | `0xf00000` | 5 | **2** | 3 | **−60,00 %** | `1/1` | `0/3` | `1/1` | `['rcx','rdx']`, `0 B` |
| [obf_mba_bitwise_f0.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_mba_bitwise_f0.trace) | `mba_bitwise` | `0xf00000` | 34 | **28** | 6 | **−17,65 %** | `11/13` | `0/4` | `17/17` | `['rcx','rdx']`, `0 B` |
| [obf_cff_bitwise_f0.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_cff_bitwise_f0.trace) | `cff_bitwise` | `0xf00000` | **713** | **36** | **677** | **−94,95 %** | **`11/227`** | **`0/36`** | **`25/450`** | `['rcx','rdx']`, `0 B` |
| [obf_clean_mix.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_clean_mix.trace) | `clean_mix` | `0xb45b88f5` | 42 | **38** | 4 | **−9,52 %** | `25/25` | `0/2` | `13/15` | `['r8','rcx','rdx']`, `0 B` |
| [obf_mba_mix.trace](file:///home/sule/.gemini/antigravity/scratch/vmp_c_demo/re_lab/traces/obf_mba_mix.trace) | `mba_mix` | `0xb45b88f5` | 676 | **643** | 33 | **−4,88 %** | `221/233` | `0/14` | `422/429` | `['r8','rcx','rdx']`, `0 B` |

*Hinweis zu `soundness_violations`:* Über alle **7/7 Traces** beträgt `soundness_violations = 0`.
- Bei **`win_fn02_x64.trace`** findet das rückwärtige Speicher-Tainting exakt alle **`14 B`** des Eingangs-HWID-Puffers (`"TEST-HWID-1234"`) sowie `rdx` (`len=14`, über `imul rsi, rdx` für den Hash-Seed genutzt).
- Bei **`obf_clean_bitwise_f0.trace`** bleibt die vollständige Nutzlast erhalten (`[0] mov eax, ecx`, `[1] and eax, edx`); entfernt werden ausschließlich `test r8d, r8d`, `je` und `ret`.
- Bei **`obf_mba_mix.trace`** schrumpft ein reiner Datenfluss-Slice kaum (`−4,88 %`), weil die MBA-Zwischenschritte tatsächlich im Datenpfad von `RAX` liegen — genau dort greift anschließend ein algebraischer MBA-Simplifier (wie in Welle 2/5).

## 3. Vorher-/Nachher-Slice-Auszug: `obf_cff_bitwise_f0.trace` (`713 → 36`)

Der Slicer entfernt **677 von 713 Instruktionen (−94,95 %)**: sämtliche CFF-Dispatcher-Iterationen, `mba_xor32`-State-Encodings/Decodings, opaken Prädikate, Jump-Table-Indirektionen und `r8` (`flag`) verschwinden rückstandslos. Übrig bleiben ausschließlich die Argument-Speicherung (`[4..5, 112..113]`), der `mba_and32(a, b)`-Kern in `ST_AND` (`[455..485]`) und das finale Laden von `result` (`[707]`):

```text
# Auszug: 36 beibehaltene Instruktionen aus 713 (677 Dead/CFF/OPQ entfernt)
[  4] 0x200001b15  mov edi, ecx                           # def_hit(regs=['rdi'])
[  5] 0x200001b17  mov esi, edx                           # def_hit(regs=['rsi'])
[112] 0x200001b48  mov dword ptr [rsp+0xc0], edi          # def_hit(regs=[],mem=4B)
[113] 0x200001b4f  mov dword ptr [rsp+0xbc], esi          # def_hit(regs=[],mem=4B)
[455] 0x200001c8f  mov eax, dword ptr [rsp+0xbc]          # def_hit(regs=['rax'])
[456] 0x200001c96  mov edx, dword ptr [rsp+0xc0]          # def_hit(regs=['rdx'])
...   (0x200001c9d..0x200001cfe: exakt mba_and32(a, b) = (~a|b)-~a + 0-MBA)
[484] 0x200001cfe  sub eax, edx                           # def_hit(regs=['rax'])
[485] 0x200001d00  mov dword ptr [rsp+0xc8], eax          # def_hit(regs=[],mem=4B)
[707] 0x200001fa6  mov eax, dword ptr [rsp+0xc8]          # def_hit(regs=['rax'])
```

Ein anschließender MBA-Simplifier reduziert diese `36` Befehle unmittelbar weiter auf das einzelne `and eax, edx`.

## 4. Verifikation & Grenzen

- **Testsuite:** `PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_taint_slicer.py -v` → **`Ran 3 tests in 0.193s — OK`** (alle 7 Traces, unabhängige Backward-Soundness-Gegenprobe gegen `live_regs`/`live_mem`, `--include-frame-regs` und CLI `--json --show-slice`).
- **Grenzen (Single-Trace-Dataflow-Slice vs. Pfadbedingungen):**
  1. **Nur ein konkreter Ausführungspfad:** Die entfernten Kontrollfluss-Befehle (`test r8d, r8d; je ...` in `clean_bitwise_f0`) tragen zwar nicht zum Datenwert von `RAX` *auf diesem Pfad* bei, kodieren aber die **Pfadbedingung** (`flag == 0`). Für vollständige Funktions-Wiederherstellung müssen mehrere Traces bzw. Branch-Conditions (z. B. `vbraddr` / `deobf_cfg_analyzer.py`) kombiniert werden.
  2. **Keine algebraische Vereinfachung:** Opaque-Zero-Terme (`(x + ~x) + 1`) liegen syntaktisch im Datenfluss von `RAX` und bleiben im Slice (`obf_cff_bitwise_f0`: `36` statt `2`) — ihre Eliminierung ist Aufgabe der nachgelagerten MBA-Simplifikation.
  3. **Heap-/Stack-Aliasing über Pointer-Konflikte:** Auf einem konkreten Trace sind alle Adressen bekannt; ein statischer Slicer müsste zusätzlich May-Alias-Analyse betreiben.
