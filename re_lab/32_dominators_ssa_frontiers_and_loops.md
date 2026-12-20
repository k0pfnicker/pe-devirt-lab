# 32 — Dominatoren (CHK), Post-Dominatoren, Dominance Frontiers & Natural Loops

Dieses Dokument beschreibt [pe_cfg_dominator_and_loops.py](pe_cfg_dominator_and_loops.py) und die zugehörige Testsuite [test_cfg_loops.py](test_cfg_loops.py). Beide arbeiten ausschließlich mit Python-3-Stdlib auf unseren **eigenen, ungeschützten Windows-x64-DLLs** (`vmp_c_demo_sdk.dll`, `re_lab/obf_bench.dll`, `re_lab/toy_stack_vm.dll`) und bauen direkt auf dem statischen PE64-CFG-Parser [pe_disasm_cfg.py](pe_disasm_cfg.py) auf — ohne VMProtect-Disassembly, ohne Anti-Debug-Bypasses und ohne Drittpakete.

## 1. Implementierte Algorithmen

| Baustein | Verfahren | Bedeutung für Deobfuskation / SSA |
|---|---|---|
| Hoisted-JT-Recovery | Rückwärts-Pattern-Scan über `lea` + `movslq` + `add` + `jmp *%reg` (wie in `cff_*`) | Ergänzt loop-invariant gehoistete RIP-relative Jump-Table-Kanten, damit alle Switch-Case-Blöcke erreichbar bleiben |
| Dominator-Baum | Iterativer **Cooper–Harvey–Kennedy (CHK)**-Fixpunktalgorithmus über Reverse Postorder (iteratives DFS) | Liefert `idom`, `dom_depth` und `dom_tree_children` ohne Rekursionslimit |
| Post-Dominatoren | CHK auf dem invertierten CFG mit virtuellem Exit-Knoten `VIRTUAL_EXIT = -1` | Einheitlicher Fixpunkt auch bei Multi-Return-Funktionen oder Tail-Calls ohne Nachfolger |
| Dominance Frontiers | **Cytron et al.** (`len(preds) >= 2`, Runner-Walk bis `idom[b]`) | Exakte Berechnung von `DF[b]`; die Vereinigung `phi_placement_nodes` markiert die SSA-`phi`-Kandidatenblöcke |
| Reduzibilität | Abgleich aller DFS-Back-Edges gegen Dominator-Back-Edges (`h dom u`) | Jede nicht-dominierte DFS-Back-Edge (`non_dom_back_edges`) signalisiert eine irreduzible Schleife |
| Natural Loops & Nesting | Rückwärtssuche von Back-Edge-Tails bis zum Header; Subset-Check über `body_blocks` | Liefert `body_blocks`, `exit_edges`, `nesting_depth` und unmittelbar umschließenden `parent_header` |

Formale Invariante für die Cytron-Dominance-Frontiers:

$$y \in DF[x] \iff \bigl(\exists p \in \operatorname{pred}(y): x \operatorname{dom} p\bigr) \land \neg(x \operatorname{sdom} y)$$

Diese Äquivalenz wird in [test_cfg_loops.py](test_cfg_loops.py) erschöpfend über **alle** Knotenpaare $(x, y)$ jeder der 8 Zielfunktionen geprüft.

## 2. Messergebnisse auf 8 realen PE64-Funktionen

Erzeugt mit:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/pe_cfg_dominator_and_loops.py --dll <DLL> --func <FUNC> --json
```

| DLL | Funktion | Bereich (VA) | Blöcke (err./ges.) | Hoisted JT | Kanten | CC | Max `dom`/`pdom`-Tiefe | `VIRTUAL_EXIT`-Preds | Reduzibel | Loops | Max Nesting | SSA-`phi`-Orte |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| `vmp_c_demo_sdk.dll` | `fn02_hash_hwid_param` | `0x180001972..0x180001a36` | `7/7` | `0` | `9` | `4` | `4 / 4` | `[B5]` | `True` | `1` | `1` | `3`: `[B3, B5, B6]` |
| `vmp_c_demo_sdk.dll` | `fn04_mix_disk_params` | `0x180001b4c..0x180001be2` | `1/1` | `0` | `0` | `1` | `0 / 1` | `[B0]` | `True` | `0` | `0` | `0`: `[]` |
| `vmp_c_demo_sdk.dll` | `fn07_fold_hwid_and_disk` | `0x180001e01..0x180001f35` | `17/17` | `0` | `23` | `8` | `9 / 11` | `[B14]` | `True` | `4` | `2` | `7`: `[B5, B6, B8, B9, B10, B14, B16]` |
| `vmp_c_demo_sdk.dll` | `fn10_update_session_state` | `0x180002235..0x1800023ff` | `14/15` | `0` | `19` | `7` | `7 / 6` | `[B10]` | `True` | `2` | `1` | `5`: `[B2, B5, B7, B9, B10]` |
| `obf_bench.dll` | `clean_bitwise` | `0x1800015e4..0x1800015fa` | `3/3` | `0` | `3` | `2` | `1 / 2` | `[B2]` | `True` | `0` | `0` | `1`: `[B2]` |
| `obf_bench.dll` | `cff_bitwise` | `0x180001b0b..0x180001fb7` | `31/31` | `7` | `41` | `12` | `8 / 5` | `[B30]` | `True` | `1` | `1` | `3`: `[B15, B16, B30]` |
| `obf_bench.dll` | `cff_mix` | `0x180001fb8..0x180002775` | `35/35` | `9` | `46` | `13` | `9 / 6` | `[B34]` | `True` | `1` | `1` | `4`: `[B4, B6, B7, B34]` |
| `toy_stack_vm.dll` | `vm_exec` | `0x1800015ca..0x180001e02` | `123/123` | `0` | `200` | `79` | `20 / 6` | `[B10]` | `True` | `3` | `2` | `22` (s. Abschnitt 3) |

> [!NOTE]
> **`fn10_update_session_state` (`14/15` Blöcke):** Der nicht erreichbare Block `B14` (`0x1800023d8..0x1800023ff`, 40 Instruktionen) ist reines GCC-`nop`-Alignment-Padding nach dem unbedingten Sprung in `B13` (`0x1800023d1..0x1800023d6`). Durch die Beschränkung auf den erreichbaren CFG ergibt sich `CC = 19 - 14 + 2 = 7`.

## 3. Natural Loops, Nesting & SSA-`phi`-Analyse

| Funktion | Header | Adresse | Tiefe | Parent | Back-Edge-Tails | Body-Größe | Exit-Kanten |
|---|---|---|---:|---|---|---:|---:|
| `fn02_hash_hwid_param` | `B3` | `0x1800019c0` | `1` | `None` | `[B3]` | `1` (`[B3]`) | `1` (`B3 -> B4`) |
| `fn07_fold_hwid_and_disk` | `B5` | `0x180001e5d` | `1` | `None` | `[B7]` | `3` (`[B5, B6, B7]`) | `1` (`B7 -> B8`) |
| `fn07_fold_hwid_and_disk` | `B6` | `0x180001e80` | `2` | `B5` | `[B6]` | `1` (`[B6]`) | `1` (`B6 -> B7`) |
| `fn07_fold_hwid_and_disk` | `B9` | `0x180001eab` | `1` | `None` | `[B11]` | `3` (`[B9, B10, B11]`) | `1` (`B11 -> B12`) |
| `fn07_fold_hwid_and_disk` | `B10` | `0x180001ec0` | `2` | `B9` | `[B10]` | `1` (`[B10]`) | `1` (`B10 -> B11`) |
| `fn10_update_session_state` | `B2` | `0x1800022b8` | `1` | `None` | `[B2]` | `1` | `1` |
| `fn10_update_session_state` | `B9` | `0x1800023b0` | `1` | `None` | `[B9]` | `1` | `1` |
| `cff_bitwise` | `B16` | `0x180001d48` | `1` | `None` | `[B15]` | `27` | `1` (`B15 -> B30`) |
| `cff_mix` | `B7` | `0x1800020cb` | `1` | `None` | `[B6]` | `31` | `1` (`B6 -> B34`) |
| `vm_exec` | `B6` | `0x180001642` | `1` | `None` | `[B6]` | `1` (`[B6]`) | `1` (`B6 -> B7`) |
| `vm_exec` | `B18` | `0x1800017a2` | `2` | `B61` | `[B18]` | `1` (`[B18]`) | `1` (`B18 -> B19`) |
| `vm_exec` | `B61` | `0x180001a63` | `1` | `None` | `[B60]` | `107` | `24` (7 Zielblöcke) |

Wichtige Beobachtungen:

- **Control-Flow Flattening im Dominator-Profil:** Ohne Hoisted-JT-Recovery bleiben die Switch-Case-Blöcke von `cff_bitwise` und `cff_mix` nicht erreichbar. Mit `+7` bzw. `+9` wiederhergestellten Kanten werden `31/31` bzw. `35/35` Blöcke sichtbar. Charakteristisch ist die **einzige flache Dispatcher-Schleife** (`B16 <- B15`, `27` Blöcke bzw. `B7 <- B6`, `31` Blöcke) mit nur einem Exit in den Epilog und wenigen `phi`-Knoten (`B15` Latch-Merge aller Cases, `B16` Dispatcher-Header, `B30` Epilog bei `cff_bitwise`; `[B4, B6, B7, B34]` bei `cff_mix`).
- **Zwei geschachtelte Schleifenpaare in `fn07_fold_hwid_and_disk`:** `B5` (`d=1`, `[B5, B6, B7]`) umschließt `B6` (`d=2`, `parent=B5`), analog umschließt `B9` (`d=1`, `[B9, B10, B11]`) `B10` (`d=2`, `parent=B9`). In den Dominance Frontiers erscheinen die Schleifen-Header selbst (`DF[B5]=[5,8]`, `DF[B6]=[5,6,8]`, `DF[B9]=[9,14]`, `DF[B10]=[9,10,14]`), was exakt die benötigten Induktions-/Akkumulator-`phi`-Knoten liefert.
- **VM-Interpreter `vm_exec`:** Der Haupt-Dispatch-Loop `B61 <- B60` umfasst `107` von `123` Blöcken und verlässt die Schleife über `24` Exit-Kanten zu den `7` Zielblöcken `[B8, B9, B26, B31, B40, B111, B122]`, die sämtlich in `B10` (`ret`, `ipdom[B61] = B10`, `ipdom[B10] = VIRTUAL_EXIT`) münden. Die innere Self-Loop `B18` (`d=2`) liegt vollständig im Körper von `B61`. Die `22` SSA-`phi`-Orte sind `[B4, B6, B8, B9, B10, B18, B24, B26, B31, B40, B53, B55, B56, B58, B60, B61, B68, B75, B76, B84, B107, B111]`.

## 4. Visualisierung (Mermaid)

### 4.1 Dominator-Baum & Back-Edges von `fn07_fold_hwid_and_disk` (`--mermaid`)

```mermaid
flowchart TD
    B0["B0 [ENTRY]"]
    B1["B1"]
    B2["B2"]
    B3["B3"]
    B4["B4"]
    B5["B5 [HDR d=1 sz=3, PHI]"]
    B6["B6 [HDR d=2 sz=1, PHI]"]
    B7["B7"]
    B8["B8 [PHI]"]
    B9["B9 [HDR d=1 sz=3, PHI]"]
    B10["B10 [HDR d=2 sz=1, PHI]"]
    B11["B11"]
    B12["B12"]
    B13["B13"]
    B14["B14 [PHI]"]
    B15["B15"]
    B16["B16 [PHI]"]
    B0 --> B1
    B1 --> B2
    B2 --> B3
    B3 --> B4
    B4 --> B5
    B5 --> B6
    B6 --> B7
    B3 --> B8
    B8 --> B9
    B9 --> B10
    B10 --> B11
    B11 --> B12
    B12 --> B13
    B0 --> B14
    B3 --> B15
    B0 --> B16
    B6 -.->|back| B6
    B7 -.->|back| B5
    B10 -.->|back| B10
    B11 -.->|back| B9
```

### 4.2 Loop-Nesting-Hierarchie (`fn07_fold_hwid_and_disk` & `vm_exec`)

```mermaid
flowchart LR
    subgraph FN07["vmp_c_demo_sdk.dll :: fn07_fold_hwid_and_disk"]
        subgraph L5["Loop B5 (d=1, body=[B5,B6,B7])"]
            L6["Loop B6 (d=2, body=[B6])"]
        end
        subgraph L9["Loop B9 (d=1, body=[B9,B10,B11])"]
            L10["Loop B10 (d=2, body=[B10])"]
        end
    end
    subgraph VM["toy_stack_vm.dll :: vm_exec"]
        V6["Loop B6 (d=1, body=[B6])"]
        subgraph V61["Loop B61 (d=1, body=107, exits=24)"]
            V18["Loop B18 (d=2, body=[B18])"]
        end
    end
```

## 5. Verifikation & Grenzen

Testlauf:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/test_cfg_loops.py -v
```

Ergebnis: **`Ran 5 tests in 1.708s — OK`**. Abgedeckt sind:

- Mathematische Invarianten auf allen 8 realen Zielfunktionen (Entry-Dominanz, exakte `dom_depth`/`pdom_depth`, `dom_tree_children`-Konsistenz, `VIRTUAL_EXIT`-Post-Dominatorketten, erschöpfender Paar-Check der formalen Cytron-DF-Definition, `phi_placement_nodes`-Vereinigung, Back-Edge- und Exit-Kanten-Konsistenz).
- Exakte Zielwert-Checks für `fn02`, `fn04`, `fn07`, `fn10`, `clean_bitwise`, `cff_bitwise`, `cff_mix` und `vm_exec`.
- Synthetische Tests für einen **Multi-Return-CFG** (`0 -> {1, 2}`, beide terminierend -> `ipdom[*] = VIRTUAL_EXIT`) sowie eine **irreduzible Doppelschleife** (`0 -> {1, 2}, 1 <-> 2` -> `non_dom_back = [(2, 1)]`).
- CLI-Smoke-Tests für `--json`, `--mermaid` und Textausgabe.

**Grenzen:**

- Indirekte Sprünge ohne auflösbare RIP-relative Jump-Table (z. B. virtuelle Calls oder berechnete Dispatch-Zeiger) können statisch nicht zu Kanten aufgelöst werden.
- In den 8 realen Ziel-DLLs tritt kein Multi-Return-CFG mit mehr als einem `ret`-Block auf; dieser Pfad wird daher zusätzlich synthetisch getestet.
- Irreduzible Schleifen werden korrekt erkannt und über `non_dom_back_edges` markiert, aber nicht automatisch durch Node-Splitting reduziert.
