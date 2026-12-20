# 67 – `objdump`-freier PE64-CFG-, Loop-, Jump-Table- & RIP-XRef-Builder (`Capstone 5`)

Dieser Bericht dokumentiert **Wave 23 (`re-pe-capstone-cfg-upgrade`)** des RE-Labors: [`capstone_cfg_builder.py`](capstone_cfg_builder.py) ersetzt den externen `objdump`-Subprozess aus [`pe_disasm_cfg.py`](pe_disasm_cfg.py) durch einen reinen **In-Process-Builder** auf Basis von **`Capstone 5.0.9` (Engine `5.0.7`, `cs.detail = True`)** und einem reinen Python-`struct`-PE32+-Parser (Exports, `.pdata` `RUNTIME_FUNCTION` und optionale COFF-Symbole). Im Builder selbst gibt es **null `objdump`- oder `subprocess`-Aufrufe**; er arbeitet direkt auf rohen **In-Memory-`bytes`** – auch bei vollständig mit `strip --strip-all` gestrippten DLLs.

> **Abgrenzung:** Rein eigene DLLs (`.venv/` & Altmodule nur lesend). Kein VMProtect-Disassembly, kein `pip install`, keine `__pycache__`/`*.pyc` außerhalb `.venv/`.

---

## 1. Kreuzvalidierung & Speedup vs. `pe_disasm_cfg.py` (`--bench`)

- **Kern-Parität (`insns`, `blocks`, `edges`, `cc`, `loops`, `jt`):** **`10 / 10 EXACT`**
- **Gesamtzeit (10 Funktionen):** **`67.42 ms`** (Capstone In-Process) vs. **`304.13 ms`** (`objdump`-Subprozess) → **`4.5×` Gesamt-Speedup** (bis zu **`13.3×`** bei kleineren Funktionen!)

| Funktion | Status | `ins` | `blk` | `edg` | `CC` | `lp` | `jt` | `xref` | Capstone (ms) | `objdump` (ms) | Speedup | Hoisted-JT (`--hoisted`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `fn02_hash_hwid_param` | `EXACT` | `49/49` | `7/7` | `9/9` | `4/4` | `1/1` | `0/0` | `0` | `2.91` | `29.4` | `10.1×` | — |
| `fn04_mix_disk_params` | `EXACT` | `42/42` | `1/1` | `0/0` | `1/1` | `0/0` | `0/0` | `0` | `2.37` | `31.0` | `13.1×` | — |
| `fn07_fold_hwid_and_disk` | `EXACT` | `87/87` | `17/17` | `23/23` | `8/8` | `4/4` | `0/0` | `3` | `3.56` | `29.3` | `8.2×` | — |
| `clean_mix` | `EXACT` | `42/42` | `1/1` | `0/0` | `1/1` | `0/0` | `0/0` | `0` | `2.11` | `28.1` | **`13.3×`** | — |
| `cff_bitwise` | `EXACT` | `245/245` | `31/31` | `34/34` | `5/5` | `1/1` | `0/0` | `1` | `7.30` | `28.0` | `3.8×` | **`jt=1, edg=41, lp=1`** |
| `cff_mix` | `EXACT` | `361/361` | `35/35` | `37/37` | `4/4` | `1/1` | `0/0` | `1` | `10.10` | `35.8` | `3.5×` | **`jt=1, edg=46, lp=1`** |
| `vm_exec` | `EXACT` | `521/521` | `123/123` | `200/200` | `79/79` | `3/3` | `2/2` | `2` | `19.23` | `37.0` | `1.9×` | (lokal `jt=2`) |
| `reg_vm_exec` | `EXACT` | `289/289` | `57/57` | `83/83` | `28/28` | `1/1` | `0/0` | `1` | `8.91` | `28.6` | `3.2×` | **`jt=1, edg=98, lp=2`** |
| `outer_reg_vm_exec` | `EXACT` | `158/158` | `35/35` | `49/49` | `16/16` | `0/0` | `0/0` | `2` | `5.41` | `28.4` | `5.2×` | **`jt=1, edg=57, lp=1`** |
| `inner_stack_vm_exec` | `EXACT` | `151/151` | `35/35` | `51/51` | `18/18` | `0/0` | `0/0` | `1` | `5.52` | `28.7` | `5.2×` | **`jt=1, edg=60, lp=1`** |

---

## 2. Funktionale Upgrades & ehrliche Konstruktionsdetails

1. **Automatische Hoisted-Jump-Table-Recovery (`--hoisted`):** Während [`pe_disasm_cfg.py`](pe_disasm_cfg.py) ausgelagerte `lea reg, [rip+disp]`-Jump-Tables in allen fünf Dispatchern (`cff_bitwise`, `cff_mix`, `reg_vm_exec`, `outer_reg_vm_exec`, `inner_stack_vm_exec`) als `jt=0` stehen lässt, rekonstruiert `capstone_cfg_builder.py --hoisted` über `Capstone`-Operanden (`X86_OP_MEM`, `X86_REG_RIP`, `movsxd`) **alle `5/5`** Tabellen inklusive zusätzlicher Dispatcher-Kanten und Loop-Back-Edges (z. B. `reg_vm_exec`: `edg 83 → 98`, `lp 1 → 2`; `outer_reg_vm_exec`: `edg 49 → 57`, `lp 0 → 1`).
2. **RIP-relative XRefs über `detail=True`:** Statt Regex-Textparsing wertet der Builder `op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP` direkt aus und ordnet jede Ziel-RVA der zuständigen PE-Section (`.rdata`/`.data`/`.bss`/`.idata`) zu.
3. **Zwei wichtige CFG-Invarianten (sauber gelöst):**
   - **Block-Trennung nach `call`:** Wie [`pe_disasm_cfg.py`](pe_disasm_cfg.py) startet jede Instruktion unmittelbar hinter einem `call` einen neuen Basic Block (sonst fehlen z. B. bei `cff_bitwise` `13` und bei `cff_mix` `17` Blöcke).
   - **BFS-Erreichbarkeit vor Dominatoren:** Bei noch unaufgelösten indirekten Sprüngen liegen Handler-Blöcke ohne Vorgänger. Ein naiver Dominator-Fixpunkt behält für unerreichbare Blöcke `dom[n] = V` und meldet falsche Back-Edges; der BFS-Filter beschränkt Dominatoren strikt auf vom `entry` erreichbare Blöcke.
4. **Stripped-In-Memory-Kompatibilität:** Im Test werden [`vmp_c_demo_sdk.dll`](../vmp_c_demo_sdk.dll) und [`toy_nested_vm_demo.dll`](toy_nested_vm_demo.dll) in einem `TemporaryDirectory` mit `x86_64-w64-mingw32-strip --strip-all` gestrippt (`coff_syms == {}`). Der Aufruf direkt auf den rohen `bytes` (per Exportname `fn07_fold_hwid_and_disk` bzw. RVA `0x1661` für `outer_reg_vm_exec`) liefert **identische CFG-Kennzahlen**.

---

## 3. CLI, Tests & Reproduktion

[`capstone_cfg_builder.py`](capstone_cfg_builder.py) delegiert beim Aufruf unter System-`python3` automatisch an `.venv/bin/python -B`. Die Unit-Test-Suite [`test_capstone_cfg.py`](test_capstone_cfg.py) prüft **3/3 Tests (`0.798s`)** (`10/10 exact` + Speedup + Hoisted-JTs, gestrippte In-Memory-`bytes` identisch, AST-Nachweis `0` `objdump`/`subprocess`-Aufrufe in den Builder-Funktionen).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_cfg_builder.py --bench
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/capstone_cfg_builder.py --dll re_lab/toy_reg_vm.dll --func reg_vm_exec --hoisted --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_capstone_cfg.py -v
```
