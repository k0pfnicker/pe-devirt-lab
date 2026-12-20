# 90 – Encrypted-Bytecode-VM Full-Devirtualisierung: Wipe-Epoch → Z3-Handler → SSA-IR → C11 (`enc_vm_devirt_lifter.py`)

Dieses Dokument beschreibt **RE-Lab Welle 31 (`re-enc-vm-full-devirt`)**: Die strikt black-box Full-Devirtualisierung der verschlüsselten und nach Ausführung gewipeten Bytecode-VM [`toy_enc_vm_demo.dll`](toy_enc_vm_demo.dll) (**`88_ → 90_`**) durch [`enc_vm_devirt_lifter.py`](enc_vm_devirt_lifter.py) samt Testsuite [`test_enc_vm_devirt_lifter.py`](test_enc_vm_devirt_lifter.py). Trotz **`0` Klartext auf Disk** und **`0x00`-Wipe am Exit** werden alle **`9/9` Handler** (inklusive korrekter verhaltensbasierter Auflösung von `0x1650` als **`HALT_WIPE`**!) gelernt, der Peak-Epoch-Bytecode in **SSA-LLVM-IR** und **`gcc -Wpedantic`-sauberes C11** gehoben und über **`3/3` Z3-`QF_BV`-`unsat`-Beweise** sowie **`64/64` Live-Unicorn-2-DLL-Checks** verifiziert.

---

## 1. End-to-End-Pipeline (`88_ → 90_`)

```mermaid
flowchart LR
    DLL["toy_enc_vm_demo.dll (0 Klartext auf Disk)"] --> EXT["88_: Peak-Epoch-Extractor (H: 5.73 -> 3.04 -> 0.00)"]
    EXT --> SEM["Unicorn-2 Slices + Z3 QF_BV (8x unsat + HALT_WIPE)"]
    SEM --> PRO["Dynamischer Prolog-Probe (r2: mode&1, r3: xor mul)"]
    PRO --> IR["SSA-LLVM-IR -> DCE (pc=11 entfernt!) -> C11 (-Wpedantic)"]
    IR --> VER["3/3 Z3 unsat + 64/64 Live-Unicorn-2-DLL-Checks"]
```

---

## 2. Gelernte Handler-Semantik-Tabelle (`hub = 0x1559`, `9/9` klassifiziert, `0` `UNKNOWN_COMPLEX`)

| Handler-RVA | Hits | Gelerntes Mnemonic | Nachweis | Exakte Semantik (rein aus dem Binary gelernt) |
|---|---:|---|---|---|
| `0x1560` | `2` | **`XOR_IMM`** | **`Z3:unsat`** | `r[rd] ^= imm` |
| `0x15c0` | `2` | **`ADD_IMM`** | **`Z3:unsat`** | `r[rd] += imm` |
| `0x15d0` | `3` | **`ROL_IMM`** | **`Z3:unsat`** | `r[rd] = rol32(r[rd], imm & 31)` |
| `0x15e0` | `1` | **`SUB_REG`** | **`Z3:unsat`** | `r[rd] -= r[rs]` |
| `0x1600` | `2` | **`XOR_REG`** | **`Z3:unsat`** | `r[rd] ^= r[rs]` |
| `0x1620` | `2` | **`ADD_REG`** | **`Z3:unsat`** | `r[rd] += r[rs]` |
| `0x1638` | `1` | **`MOV_REG`** | **`Z3:unsat`** | `r[rd] = r[rs]` |
| **`0x1650`** | `1` | **`HALT_WIPE`** *(löst [`88_`](88_encrypted_bytecode_vm_devirt.md) `OP_SUB`!)* | **`behavioral_wipe_exit`** | `ret r[rd]; wipe 64B -> 0x00` (`exits_via_ret=True`, `zero_writes=64`) |
| **`0x1688`** | `2` | **`MIX_MUL_IMM`** | **`Z3:unsat`** | `r[rd] = (r[rd] ^ (r[rs] + imm)) * 0x9e3779b1` *(Konstante dynamisch extrahiert!)* |

### Dynamisch gelernte Prolog-Initialisierung (`vreg[0..3]`, ohne hartcodierte Konstanten)

Durch kontrollierte Unicorn-2-Proben bei `mode ∈ {0, 1, 2, 7}` am ersten `hub = 0x1559`-Treffer lernt der Lifter exakt:
- `vreg[0] = arg0`, `vreg[1] = arg1`
- `vreg[2] = (arg2 & 1) ? 0x5a5a3c3c : 0x13579bdf` (`predicate = 'and_1'`)
- `vreg[3] = 0x2468ace0 ^ (arg2 * 0x01010101)` (`r3_is_xor_mul = True`)

---

## 3. Lifting-, DCE-, Z3- & Live-Paritäts-Ergebnisse (`431,6 ms`, `Z3 5.5.0`, `all_ok = True`)

| Funktion | Export | `IR` (`roh → DCE`) | `dce_removed` | `C11`-Zeilen | **Z3 `raw == opt`** (`ms`) | GCC `-Wpedantic` | Live-Unicorn-DLL | `callee_saved_ok` |
|---|---|---|---:|---:|---|---|---:|---|
| **`enc_vm_run_lifted`** | `enc_vm_run` | **`25 → 24`** | `1` *(tote `pc=11: +41`!)* | **`7 L`** | **`unsat` (`0,182`)** | `True` | **`32/32`** (`True`) | `True` |
| **`enc_vm_mode_run_lifted`** | `enc_vm_mode_run` | **`55 → 53`** | `2` | **`18 L`** | **`unsat` (`0,281`)** | `True` | **`32/32`** (`True`) | `True` |

- **Zusätzlicher Z3-Beweis:** `enc_vm_run_lifted(a, b) == enc_vm_mode_run_lifted(a, b, 0)` → **`unsat` (`0,708 ms`)**.
- **Peak-Epoch-Bytecode-SHA-256:** `949f7ecf8b4bdfd0ea45ee5c3012edb437b2f033ea05873aa0047774edcd2b12` (`bytecode_wiped_at_exit = True`).

### Rekonstruierter C11-Kern (`enc_vm_run_lifted`, nach DCE der toten Bytecode-Instruktion `pc=11`)

```c
uint32_t enc_vm_run_lifted(uint32_t arg0, uint32_t arg1) {
    uint32_t t1 = (arg0 ^ 0x13579bdfu) + 19u;
    uint32_t t4 = (t1 << 7u) | (t1 >> 25u);
    uint32_t t9 = (0x2468ace0u ^ (((arg1 + t4) ^ 0x5au) + 13u)) * 0x9e3779b1u;
    uint32_t t10 = 0x13579bdfu - t9;
    uint32_t t13 = (t10 << 11u) | (t10 >> 21u);
    uint32_t t20 = (((t4 ^ t9) + t13) ^ (t13 + 29u)) * 0x9e3779b1u ^ 0xa5u;
    return (t20 << 5u) | (t20 >> 27u);
}
```

---

## 4. Negativtest & CLI

- **`UNKNOWN_COMPLEX`:** Ein unbekannter Handler-Eintrag @ `0x9999` bricht sauber mit `ValueError` ab (`raised_value_error = True`, `passed = True`).

```bash
# Vollstaendige black-box Encrypted-VM-Devirtualisierung (`88_ -> 90_`)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/enc_vm_devirt_lifter.py

# JSON-Export oder Ablage der erzeugten .ll/.c-Artefakte im Temp-Verzeichnis
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/enc_vm_devirt_lifter.py --out-dir /tmp/enc_vm_out --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/enc_vm_devirt_lifter.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_enc_vm_devirt_lifter.py -v
```
