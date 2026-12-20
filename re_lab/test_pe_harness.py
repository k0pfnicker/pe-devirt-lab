#!/usr/bin/env python3
"""Static stdlib unit tests for re_lab/win_pe_emu_harness.py."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SDK_DLL = ROOT / "vmp_c_demo_sdk.dll"
TOY_DLL = HERE / "toy_stack_vm.dll"
HARNESS = HERE / "win_pe_emu_harness.py"

sys.path.insert(0, str(HERE))
import win_pe_emu_harness as h  # noqa: E402


class TestVirtualMemoryMap(unittest.TestCase):
    def test_refuses_null_and_low_pages(self) -> None:
        vm = h.VirtualMemoryMap()
        with self.assertRaises(h.HarnessError):
            vm.map_region(0x0, 0x1000, h.PROT_R | h.PROT_W | h.PROT_X, "BAD_NULL")
        with self.assertRaises(h.HarnessError):
            vm.map_region(0x1000, 0x1000, h.PROT_R, "BAD_LOW")
        self.assertIsNone(vm.find_region(0x0, 1))

    def test_enforces_rwx_and_overlap(self) -> None:
        vm = h.VirtualMemoryMap()
        vm.map_region(0x100000, 0x1000, h.PROT_R, "RO", b"ABCD")
        vm.map_region(0x101000, 0x1000, h.PROT_X, "XO", b"\xCC" * 16)
        vm.map_region(0x102000, 0x1000, h.PROT_R | h.PROT_W, "RW")

        self.assertEqual(vm.read(0x100000, 4), b"ABCD")
        with self.assertRaises(h.MemoryAccessViolation):
            vm.write(0x100000, b"X")
        with self.assertRaises(h.MemoryAccessViolation):
            vm.fetch(0x100000, 4)
        with self.assertRaises(h.MemoryAccessViolation):
            vm.read(0x101000, 4)
        self.assertEqual(vm.fetch(0x101000, 4), b"\xCC\xCC\xCC\xCC")
        with self.assertRaises(h.MemoryAccessViolation):
            vm.fetch(0x102000, 4)
        with self.assertRaises(h.MemoryAccessViolation):
            vm.read(0x999000, 4)
        with self.assertRaises(h.HarnessError):
            vm.map_region(0x100800, 0x1000, h.PROT_R, "OVERLAP")


class TestPE64Loader(unittest.TestCase):
    def test_sdk_dll_rebase_relocs_exports_iat_tls(self) -> None:
        base_img = h.load_pe64_image(SDK_DLL)
        rebased = h.load_pe64_image(SDK_DLL, target_base=0x200000000)

        self.assertEqual(base_img.original_base, 0x180000000)
        self.assertEqual(rebased.loaded_base, 0x200000000)
        self.assertEqual(rebased.reloc_delta, 0x80000000)
        self.assertIsNone(rebased.mem.find_region(0x0, 1))
        self.assertEqual(rebased.relocs_applied, 24)
        self.assertGreater(rebased.relocs_applied, 0)

        # Verify actual DIR64 patched word in relocated memory matches base + delta
        sample = rebased.reloc_samples[0]
        rva = int(sample["rva"], 16)
        old_val = int(sample["old_va"], 16)
        new_val = int(sample["new_va"], 16)
        self.assertEqual(new_val - old_val, 0x80000000)
        actual_mem = struct.unpack("<Q", rebased.mem.read_raw(0x200000000 + rva, 8))[0]
        self.assertEqual(actual_mem, new_val)

        # Section permissions and no .debug_* mapped
        by_name = {r.name: h.perm_str(r.perms) for r in rebased.mem.regions}
        self.assertEqual(by_name[".text"], "R-X")
        self.assertEqual(by_name[".rdata"], "R--")
        self.assertEqual(by_name[".edata"], "R--")
        self.assertEqual(by_name[".idata"], "R--")
        self.assertEqual(by_name[".pdata"], "R--")
        self.assertEqual(by_name[".reloc"], "R--")
        self.assertEqual(by_name[".data"], "RW-")
        self.assertEqual(by_name[".bss"], "RW-")
        self.assertEqual(by_name["IAT_TRAP"], "--X")
        self.assertEqual(by_name["STACK"], "RW-")
        self.assertEqual(by_name["RET_SENTINEL"], "--X")
        self.assertFalse(any(n.startswith(".debug_") for n in by_name))

        # All 10 fn01..fn10 exports present and shifted by +0x80000000
        self.assertEqual(len(rebased.exports), 10)
        for prefix in [f"fn{i:02d}_" for i in range(1, 11)]:
            matches = [k for k in rebased.exports if k.startswith(prefix)]
            self.assertEqual(len(matches), 1)
            nm = matches[0]
            self.assertEqual(rebased.exports[nm] - base_img.exports[nm], 0x80000000)

        # All 41 IAT slots patched with unique trap VAs in IAT_TRAP
        self.assertEqual(len(rebased.imports), 41)
        seen_traps = set()
        for th in rebased.imports:
            self.assertGreaterEqual(th.thunk_va, rebased.iat_trap_base)
            self.assertLess(th.thunk_va, rebased.iat_trap_base + rebased.iat_trap_size)
            slot_val = struct.unpack("<Q", rebased.mem.read_raw(th.iat_slot_va, 8))[0]
            self.assertEqual(slot_val, th.thunk_va)
            seen_traps.add(th.thunk_va)
        self.assertEqual(len(seen_traps), 41)

        # TLS directory relocated cleanly
        self.assertIsNotNone(rebased.tls)
        self.assertTrue(int(rebased.tls["address_of_callbacks_va"], 16) >= 0x200000000)
        for cb in rebased.tls["callbacks"]:
            self.assertTrue(int(cb["va"], 16) >= 0x200000000)
            self.assertEqual(cb["section"], ".text")

        # Initial RSP is 8 mod 16 (simulated `call` pushed 8 B return sentinel)
        self.assertEqual((rebased.initial_rsp + 8) % 16, 0)
        self.assertEqual(rebased.mem.read_u64(rebased.initial_rsp), rebased.ret_sentinel)

    def test_toy_stack_vm_dll_rebase_and_exports(self) -> None:
        base_img = h.load_pe64_image(TOY_DLL)
        rebased = h.load_pe64_image(TOY_DLL, target_base=0x200000000)

        self.assertIsNone(rebased.mem.find_region(0x0, 1))
        self.assertEqual(rebased.relocs_applied, 24)
        self.assertEqual(len(rebased.exports), 8)
        for sym in ("vm_pure_mix", "vm_bitwise_func", "vm_exec"):
            self.assertIn(sym, rebased.exports)
            self.assertEqual(rebased.exports[sym] - base_img.exports[sym], 0x80000000)
        self.assertEqual(len(rebased.imports), 27)
        for th in rebased.imports:
            self.assertEqual(struct.unpack("<Q", rebased.mem.read_raw(th.iat_slot_va, 8))[0], th.thunk_va)


class TestWin32Mocks(unittest.TestCase):
    def _call(self, env: h.Win32MockEnv, mem: h.VirtualMemoryMap, dll: str, sym: str, args: list) -> int:
        ret_box = [0]
        ctx = h.MockCallContext(
            mem=mem,
            get_arg=lambda i: args[i],
            set_ret=lambda v: ret_box.__setitem__(0, v),
            env=env,
        )
        env.dispatch(dll, sym, ctx)
        return ret_box[0]

    def test_registry_and_win32_mocks_and_unimplemented_error(self) -> None:
        vm = h.VirtualMemoryMap()
        buf_va = 0x500000
        vm.map_region(buf_va, 0x1000, h.PROT_R | h.PROT_W, "TEST_BUF")
        env = h.Win32MockEnv()

        # Write subkey + value name
        subkey_va = buf_va
        valname_va = buf_va + 0x100
        phk_va = buf_va + 0x200
        type_va = buf_va + 0x210
        out_va = buf_va + 0x220
        size_va = buf_va + 0x280
        vm.write(subkey_va, b"SOFTWARE\\Microsoft\\Cryptography\x00")
        vm.write(valname_va, b"MachineGuid\x00")

        rc = self._call(env, vm, "ADVAPI32.dll", "RegOpenKeyExA", [h.HKEY_LOCAL_MACHINE, subkey_va, 0, 0x20019, phk_va])
        self.assertEqual(rc, h.ERROR_SUCCESS)
        hkey = vm.read_u64(phk_va)

        # Short buffer -> ERROR_MORE_DATA
        vm.write_u32(size_va, 8)
        rc = self._call(env, vm, "ADVAPI32.dll", "RegQueryValueExA", [hkey, valname_va, 0, type_va, out_va, size_va])
        self.assertEqual(rc, h.ERROR_MORE_DATA)

        # Full buffer -> ERROR_SUCCESS + null-terminated GUID
        vm.write_u32(size_va, 64)
        rc = self._call(env, vm, "ADVAPI32.dll", "RegQueryValueExA", [hkey, valname_va, 0, type_va, out_va, size_va])
        self.assertEqual(rc, h.ERROR_SUCCESS)
        self.assertEqual(vm.read_cstr(out_va), "11111111-2222-3333-4444-555555555555")
        self.assertEqual(self._call(env, vm, "ADVAPI32.dll", "RegCloseKey", [hkey]), h.ERROR_SUCCESS)

        # GetComputerNameA + GetDiskFreeSpaceExA + GetVolumeInformationA
        vm.write_u32(size_va, 32)
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GetComputerNameA", [out_va, size_va]), 1)
        self.assertEqual(vm.read_cstr(out_va), env.computer_name)
        vm.write_u32(size_va, 4)
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GetComputerNameA", [out_va, size_va]), 0)
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GetLastError", []), h.ERROR_INSUFFICIENT_BUFFER)

        avail_va, total_va, tfree_va, ser_va = buf_va + 0x300, buf_va + 0x310, buf_va + 0x320, buf_va + 0x330
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GetDiskFreeSpaceExA", [0, avail_va, total_va, tfree_va]), 1)
        self.assertEqual(vm.read_u64(total_va), env.disk_total)
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GetVolumeInformationA", [0, 0, 0, ser_va, 0, 0, 0, 0]), 1)
        self.assertEqual(struct.unpack("<I", vm.read(ser_va, 4))[0], env.volume_serial)

        # GlobalMemoryStatusEx checks dwLength >= 64
        ms_va = buf_va + 0x400
        vm.write_u32(ms_va, 16)
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GlobalMemoryStatusEx", [ms_va]), 0)
        vm.write_u32(ms_va, 64)
        self.assertEqual(self._call(env, vm, "KERNEL32.dll", "GlobalMemoryStatusEx", [ms_va]), 1)
        self.assertEqual(vm.read_u64(ms_va + 8), env.ram_total)

        # GetSystemInfo
        si_va = buf_va + 0x500
        self._call(env, vm, "KERNEL32.dll", "GetSystemInfo", [si_va])
        self.assertEqual(struct.unpack("<I", vm.read(si_va + 32, 4))[0], env.cpu_count)

        # SDK marker stub event logging
        m_va = buf_va + 0x600
        vm.write(m_va, b"fn07_test\x00")
        self._call(env, vm, "VMProtectSDK64.dll", "VMProtectBeginVirtualization", [m_va])
        self._call(env, vm, "VMProtectSDK64.dll", "VMProtectEnd", [])
        self.assertEqual(env.marker_events, ["BEGIN:fn07_test", "END"])

        # Unknown API MUST fail loudly!
        with self.assertRaises(h.UnimplementedApiError):
            self._call(env, vm, "KERNEL32.dll", "DefinitelyNotMockedApi", [])


class TestCLI(unittest.TestCase):
    def test_dry_run_json_and_error_cases(self) -> None:
        p = subprocess.run(
            [sys.executable, "-B", str(HARNESS), "--dll", str(SDK_DLL), "--dry-run", "--json", "--base", "0x200000000", "--func", "fn07_fold_hwid_and_disk"],
            capture_output=True, text=True, check=True,
        )
        obj = json.loads(p.stdout)
        self.assertFalse(obj["null_page_mapped"])
        self.assertEqual(obj["relocs_applied"], 24)
        self.assertTrue(obj["focus_func"]["found"])
        self.assertTrue(obj["focus_func"]["va"].startswith("0x20000"))

        p_bad = subprocess.run(
            [sys.executable, "-B", str(HARNESS), "--dll", str(ROOT / "README.md"), "--dry-run"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(p_bad.returncode, 0)
        self.assertIn("MZ/PE", p_bad.stderr)

        # --run exits cleanly with != 0 (2) when unicorn is absent
        p_run = subprocess.run(
            [sys.executable, "-B", str(HARNESS), "--dll", str(SDK_DLL), "--run", "--func", "fn04_mix_disk_params"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(p_run.returncode, 0)


if __name__ == "__main__":
    unittest.main()
