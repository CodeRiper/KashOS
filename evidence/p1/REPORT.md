# Phase P1 Report — Unprivileged Drivers, Capability Manifest & Least-Privilege Root Task

- **Date:** 2026-11-12
- **Kernel:** `seL4 17.0.0 + local patches` (debug build, `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, NOT upstream verified)
- **Status:** PASS

## 1. What Changed
1. **Removed driver code & crypto/FS deps from `kash-rootserver`:** Deleted `pd/rootserver/src/storage.rs` and `pd/rootserver/src/network.rs`; removed `kashfs`, `kash-wg`, and `zeroize` dependencies from `pd/rootserver/Cargo.toml`.
2. **Manifest-driven spawning (`system/kash.toml` + `pd/rootserver/src/manifest.rs`):** Embedded and parsed `[system]` and 9 `[pd.<name>]` entries dynamically at boot.
3. **Unprivileged storage stack (`pd/storage_pd` + `pd/installer_pd`):**
   - `storage-pd` holds ONLY IOPort caps `0x1F0..=0x1F7`, `0x3F6`, `EP_BLOCK` (`Recv`), and shared 4 KiB IPC frame (`0x3400_0000`). Enforces kernel badge policy (`BADGE_STORAGE_INSTALLER`, `BADGE_STORAGE_KASHFS` partition-2 LBA check, denies raw write from `cell-pd` badge=3).
   - `installer-pd` holds ZERO ATA ports; executes GPT/FAT32 ESP/Argon2id KashFS install & reboot unlock solely over `EP_BLOCK` IPC.
4. **Unprivileged network stack (`pd/net_pd` + `pd/gateway_pd`):**
   - `net-pd` holds ONLY moved e1000 BAR0 MMIO frames (`CacheDisabled` at `0x3000_0000`), 64x4 KiB moved DMA frames (`0x3800_0000`, physical addresses queried via `seL4_X86_Page_GetAddress`), PCI config `0xCF8..=0xCFF`, shared 4 KiB IPC frame (`0x3400_0000`), and `EP_FRAME_TX` (`Recv`).
   - `gateway-pd` holds ZERO PCI/MMIO/DMA caps; executes randomized MAC, DHCP (without Opt 12/61), ARP, `kash-wg` `Noise_IKpsk2` + Type 4 ping/pong, and `TPT=0` killswitch over `EP_FRAME_TX`.
5. **Rootserver zero-device-cap CNode move & audit (`pd/rootserver/src/elf_spawn.rs` + `supervisor.rs`):** Moved device MMIO/FB frames via `seL4_CNode_Move` into child CNodes and deleted the temporary PCI BAR0 probe IOPort cap immediately after probing; added boundary kernel verification via `seL4_X86_Page_GetAddress` and IOPort probes.
6. **Tooling & safety ledger:** Added `tools/verify_evidence.py`, `evidence/MANIFEST.sha256`, `UNSAFE.md`, and `tests/p1_privilege_test.py`.

## 2. Exact Verification Commands & Raw Outputs
- `python tools/no_fake_check.py` -> PASS (`Scanned 112 source/test files (28193 lines)`)
- `python tools/build_rust_rootserver.py` -> PASS (`590336` bytes)
- `python tests/p1_privilege_test.py` -> PASS (`evidence/p1/qemu_serial.log`, `evidence/p1/qemu_debug.log`)
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline` -> PASS
- `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline` -> PASS
- `python tests/verify_evidence.py` -> PASS (`evidence/MANIFEST.sha256`)

## 3. PASS / FAIL Summary & Regression Table

| Suite | Result | Raw Proof Path |
|---|---|---|
| `no_fake_check.py` | PASS | — |
| `kash-os` host tests | PASS | — |
| `kash-ui` host tests | PASS | — |
| `tests/p1_privilege_test.py` | PASS (12/12 assertions) | `evidence/p1/qemu_serial.log` |
| `tests/boot_smoke.py` | PASS | `evidence/phase-1/qemu_serial.log` |
| `tests/boot_bios_smoke.py` | PASS | `evidence/m4/qemu_bios_serial.log` |
| `tests/install_boot_test.py` | PASS (no-disk + install + reboot) | `evidence/m5/qemu_serial.log`, `evidence/m5/reboot_serial.log` |
| `tests/m6_ui_input_test.py` | PASS | `evidence/m6/qemu_serial.log` |
| `tests/m7_network_test.py` | PASS (pcap + `wg_peer.py` + no-NIC) | `evidence/m7/qemu_serial.log`, `evidence/m7/egress.pcap` |
| `tests/mac_change.py` | PASS (`6a:58:29:e4:0a:c7 != da:c7:22:6b:fb:0e`) | `evidence/m7/boot1_serial.log`, `evidence/m7/boot2_serial.log` |
| `tests/killswitch.py` | PASS (`e1000 TPT=0`) | `evidence/m7/killswitch_serial.log`, `evidence/m7/killswitch_egress.pcap` |
| `tests/driver_crash_recovery.py` | PASS | `evidence/m9/qemu_serial.log` |

## 4. Known Gaps (Scoped to Subsequent Phases P2–P12)
- `ui-pd` keypad prompt is not yet wired to feed `installer-pd`/`kashfs-pd` unlock (P2), Argon2id cost is still M5 test cost `4 MiB / 2 iters` (P2), and missing target disk still logs M5 `FAIL` until unified P2 boot flow replaces it cleanly.
- `kash-ui` desktop workspace is not yet running on seL4 GOP framebuffer (P3); only `e1000` + ATA PIO drivers exist (`AHCI`/`NVMe`/`xHCI` are P6).
- Debug kernel without VT-d IOMMU active; release+IOMMU build is P10.
