# 66 – Unicorn-2 `UC_HOOK_MEM_READ`/`WRITE`-Profiler & Byte-Level-Taint-Tracking (`unicorn_mem_taint_tracker.py`)

Dieses Dokument beschreibt **RE-Lab Welle 23 (`re-unicorn-mem-tracer`)**: Den dynamischen Speicherzugriffs-Profiler und Byte-Level-Taint-Tracker [`unicorn_mem_taint_tracker.py`](unicorn_mem_taint_tracker.py) samt Testsuite [`test_unicorn_mem_taint.py`](test_unicorn_mem_taint.py). Durch die Kombination von `unicorn==2.1.4` (`UC_HOOK_MEM_READ` / `UC_HOOK_MEM_WRITE` + `UC_HOOK_CODE`) und `capstone==5.0.9` (`detail=True`, `regs_access()` / `operands`) werden sämtliche Speicherzugriffe klassifiziert, VM-Bytecode-Bereiche automatisch erkannt und sowohl **Forward-Taint** als auch **Backward-Slices** direkt auf unseren eigenen PE64-DLLs @ `0x200000000` (Null-Page unmapped) berechnet — ohne eine Quelldatei oder `.venv/` zu verändern.

---

## 1. Speicherzugriffs-Heatmap (`UC_HOOK_MEM_READ` / `UC_HOOK_MEM_WRITE`)

| Ziel (`DLL:Export`) | Schritte | `ALU` / `Mem` / `Ctrl` | `stack` (R / W) | `bytecode_or_rdata` (R) | `input_buffer` (R) | `data_bss` (R) | Unique `stack` (R / W) | `RAX` |
|---|---:|---|---:|---:|---:|---:|---:|---|
| **`fn02`** (`vmp_c_demo_sdk.dll:fn02_hash_hwid_param`) | `229` | `121 / 74 / 34` | `4 / 3` (`7`) | `0` | **`14`** | `0` | `4 / 3` | `0x45e11f44aba47ae8` |
| **`cff`** (`obf_bench.dll:cff_bitwise`, `f0`) | `713` | `227 / 450 / 36` | `335 / 228` (`563`) | `2` | `0` | `0` | `55 / 54` | `0x00f00000` |
| **`stack-vm`** (`toy_stack_vm.dll:vm_pure_mix`) | **`3.436`** | `442 / 1.505 / 1.489` | **`450 / 227` (`677`)** | **`195`** | `0` | `2` | `30 / 64` | `0x971dd791` |
| **`reg-vm`** (`toy_reg_vm.dll:reg_vm_pure_mix`) | `758` | `139 / 364 / 255` | **`42 / 39` (`81`)** | **`43`** | `0` | `0` | `23 / 23` | `0x971dd791` |

### Befund: `toy_stack_vm` vs. `toy_reg_vm`

Bei bit-identischem Ergebnis (`0x971dd791` für `0x12345678`) erzeugt die **Stack-VM `8,36×` mehr `stack`-R/W-Aktivität (`677` vs. `81`)** als die Register-VM (`10,71×` mehr Reads, `5,82×` mehr Writes) — ein klares dynamisches Architektursignal zwischen virtuellem Operanden-Stack und kompaktem Registerfile.

### Automatische `.rdata`-Cluster-Trennung (Bytecode vs. Jump-Table)

Ohne hartcodierte Offsets trennt [`unicorn_mem_taint_tracker.py`](unicorn_mem_taint_tracker.py) `.rdata`-Lesezugriffe dynamisch nach Zugriffsbreite und Adresslücke (`> 16 B`):

| Ziel | Breite | Reads / Unique | Zusammenhängende `.rdata`-Spans | Automatische Klassifikation |
|---|---:|---:|---|---|
| **`cff`** | `4 B` | `2 / 2` | `0x50..0x58` (`2` r) | `jump_table_or_const` |
| **`stack-vm`** | **`1 B`** | **`126 / 126`** | **`0x320..0x39d` (`126` r)** | **`bytecode_stream`** (exakter 126-B-Stream!) |
| **`stack-vm`** | `4 B` | `69 / 22` | `0x194..0x1d0` (`51` r), `0x1f4..0x210` (`17` r), `0x240` (`1` r) | `jump_table_or_const` (Switch-Dispatch) |
| **`reg-vm`** | **`4 B`** | `43 / 34` | **`0x2a0..0x2fc` (`24` r)** | **`bytecode_words`** (32-Bit-Instruktionswörter) |
| **`reg-vm`** | `4 B` | *(in `43 / 34`)* | `0x64` (`5` r), `0xa0..0xbc` (`13` r), `0xec` (`1` r) | `jump_table_or_const` (Handler-Dispatch) |

---

## 2. Dynamic-Taint-Propagation & Backward-Slice-Vergleich vs. [`14_`](14_backward_taint_slicing.md)

| Ziel | `rax_taint_sources` (Forward) | `tainted_steps` / `total` (`taint_ratio`) | `tainted_mem_writes` (B) | Backward-Slice (`kept/total`, Reduktion) | Referenz [`14_`](14_backward_taint_slicing.md) ([`win_pe_taint_slicer.py`](win_pe_taint_slicer.py)) | `Δ` |
|---|---|---:|---:|---|---|---:|
| **`fn02`** | `input_buf[0..13]`, `rdx` (**`14 B`**) | `142 / 229` (**`0,6201`**) | `0` | **`186 / 229` (`-18,78 %`)**, `['rcx','rdx']`, `14 B` | `186 / 229` (`-18,78 %`), `['rcx','rdx']`, `14 B` | **`0`** |
| **`cff`** (`f0`) | `rcx`, `rdx` *(ohne `r8`!)* | `423 / 713` (**`0,5933`**) | `532` | **`36 / 713` (`-94,95 %`)**, `['rcx','rdx']`, `0 B` | `36 / 713` (`-94,95 %`), `['rcx','rdx']`, `0 B` | **`0`** |
| **`stack-vm`** | `rcx` | **`97 / 3.436` (`0,0282`)** | `144` | `889 / 3.436` (`-74,13 %`), `['rcx']`, `61 B` | *(neu in Welle 23)* | — |
| **`reg-vm`** | `rcx` | **`44 / 758` (`0,0580`)** | `64` | `283 / 758` (`-62,66 %`), `['rcx']`, `96 B` | *(neu in Welle 23)* | — |

**Interpretation:**
- Auf **`fn02`** und **`cff`** stimmt der über reale `UC_HOOK_MEM_READ`/`WRITE`-Adressen und Capstone-5-Metadaten gebildete Backward-Slice **auf den einzelnen Befehl genau (`Δ = 0`)** mit dem Trace-Parser aus [`14_backward_taint_slicing.md`](14_backward_taint_slicing.md) überein.
- Bei den VMs liegt die **Forward-`taint_ratio` nur bei `2,82 %` (`stack-vm`) bzw. `5,80 %` (`reg-vm`)**: über `94–97 %` aller ausgeführten x86-64-Befehle gehören ausschließlich zur VM-Mechanik (Fetch, Dispatch, `PC`/`SP`-Fortschreibung, Konstanten). Der Backward-Slice behält entsprechend mehr Schritte (`889` bzw. `283`), weil er zusätzlich die Adressierungs- und Bytecode-Lesevorgänge einschließt, die bestimmen, *welcher* Slot bewegt wird.

---

## 3. Negativtest: Ungetaintete Konstanten-Hilfsberechnung

Im isolierten In-Memory-Snippet (`0x200001000`, Null-Page unmapped) läuft vor `mov eax, ecx; xor eax, edx; ret` eine 4-Befehls-Konstantenberechnung (`r10d = 0x12345678; r10d *= 0x1f; r10d ^= 0x0badf00d; [rsp+0x20] = r10d`):

- `const_taint_sources`: **`[]`** (leer — null Eingangsabhängigkeit!)
- `const_steps_in_slice`: **`[]`** (alle `4` Hilfsbefehle vollständig aus dem Slice entfernt!)
- `sliced_steps`: **`2 / 7`** (`5` entfernt), `rax_taint_sources = ['rcx', 'rdx']`, `passed = True`.

---

## 4. CLI & Tests

```bash
# Vollstaendiges Memory-Profiling + Taint-Tracking + Negativtest
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_mem_taint_tracker.py --target all

# JSON-Export oder einzelnes Ziel (fn02|cff|stack-vm|reg-vm)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_mem_taint_tracker.py --target stack-vm --json
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/unicorn_mem_taint_tracker.py --no-venv --json

# Unit-Tests (System-python3 kompatibel)
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_unicorn_mem_taint.py -v
```
