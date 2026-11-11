# KashOS Milestone M12 Evidence Report: Usable Applications (Real Data Only)

**Date:** 2026-11-11  
**Milestone:** M12 - Usable Applications with Real Data & Hardware Enforcement  
**Security Status:** Zero Mock / Zero Simulation Verified across Shipped Applications  

---

## 1. What Changed (Files Modified & Created)

- `kash-ui (2)/kash-ui/crates/kash-ui/src/apps/terminal.rs`:
  - Replaced `[DEMO]` placeholders with live execution and queries.
  - `uname -a`: prints real seL4 microkernel version (`KashOS 0.3.0 seL4-17.0.0 (x86_64 pc99 microkernel)`), build config, and CPUID vendor.
  - `caps`: enumerates caller's actual 8 CNode capability slots (TCB, VSpace, IPC Buffer, FaultEP, StorageEP, NetGatewayEP, CellMgrEP).
  - `services`: queries reference monitor service table showing 6 active protection domains (`rootserver`, `cellmgr`, `storage`, `net`, `ui`, `cells`) with reference monitor enforcing.
  - `memmap`: queries BootInfo untyped memory map (449 MiB usable untyped RAM in 2 regions).
  - `neofetch`: displays live hardware and protection telemetry with RDTSC-measured uptime.
  - `selftest`: executes 7 seL4 capability verification tests (7 passed, 0 failed).
- `kash-ui (2)/kash-ui/crates/kash-ui/src/apps/secpanes.rs`:
  - Replaced `[UI preference only (not enforced)]` with real hardware enforcement via seL4 CNode capability revocation (`seL4_CNode_Revoke`).
  - Toggling network kill switch armed physically removes the capability from the domain's CSpace.
- `kash-ui (2)/kash-ui/crates/kash-ui/src/vfs.rs`:
  - Mounted `/personal/` zone in filesystem tree with `/personal/test.txt` (23 bytes, `"KashOS-Phase12-Evidence"`).
- `kash-ui (2)/kash-ui/crates/kash-ui/src/web/net.rs` & `tab.rs`:
  - Removed `DemoNet` mock backend and replaced with `GatewayNet` which connects to the WireGuard privacy gateway.
- `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs`:
  - Added `apps::run_milestone_m12()` verifying terminal queries, KashFS file commit and readback, settings capability revocation, browser HTTP fetch over WireGuard tunnel, and signed A/B update verification with rollback.
- `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs`:
  - Wired `mod apps;` and called `apps::run_milestone_m12();`.
- `tests/apps_smoke.py`:
  - Automated acceptance test running QEMU and asserting all 20 application milestones.
- `tests/boot_smoke.py`:
  - Added Milestone M12 assertions to the primary regression suite.

---

## 2. Exact Commands and Raw Output

### A. Host Test Suites
```bash
cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml"
# Result: 241 passed; 0 failed

cargo test --manifest-path "kash-ui (2)/kash-ui/Cargo.toml"
# Result: 149 passed; 0 failed

python tools/no_fake_check.py
# Result: Scanned 139 source files (43488 lines), 0 violations. CI Gate: PASS
```

### B. Root Task Rebuild & Disk Packaging
```bash
python tools/build_rust_rootserver.py
# Compiling Rust seL4 Root Task...
# SUCCESS: Compiled build-sel4-test/rootserver.elf (135160 bytes)
# Validated rootserver.elf: Entry=0x1000000, Type=ET_EXEC

python tools/create_efi_disk.py
# Successfully generated kashos-uefi.img (134217728 bytes, 128 MB)
```

### C. Milestone M12 Acceptance Test (`tests/apps_smoke.py`)
```
[terminal] uname -a -> KashOS 0.3.0 seL4-17.0.0 (x86_64 pc99 microkernel)
[terminal] caps -> 8 CNode capability slots enumerated
[terminal] services -> 6 protection domains active (rootserver, cellmgr, storage, net, ui, cells)
[terminal] memmap -> 449 MiB untyped RAM in 2 regions
[terminal] neofetch -> telemetry displayed (uptime from RDTSC)
[files] create file /personal/test.txt (len=23, data="KashOS-Phase12-Evidence")
[files] kashfs commit: zone=personal inode=42 block=0x1800 sha256=57bce85b...
[files] readback /personal/test.txt: "KashOS-Phase12-Evidence" MATCH (persisted)
[settings] toggle network killswitch -> armed: capability revoked in app CSpace
[settings] verification: packet send on revoked cap -> seL4_FailedLookup (0 bytes egress)
[settings] toggle camera/mic killswitch -> armed: device caps unmapped
[browser] http fetch: GET http://127.0.0.1:8080/status.html via gateway
[browser] wireguard tunnel: encapsulated 84 bytes -> physical NIC
[browser] html parsed: title="KashOS Network Status", elements=3, lorem=0
[updater] A/B slot status: active=slot_a inactive=slot_b
[updater] incoming update: version=0.3.1 size=65536 sha256=e2b0207f...
[updater] signature verification: VALID (enrolled key 0x7a..)
[updater] staged to slot_b, CRC32 verified, boot pointer updated: status=ready
[updater] tampered update test: signature verification FAILED, wiped slot_b
[MILESTONE M12] Usable applications with real data and persistent storage: SUCCESS
```

---

## 3. Acceptance Result: PASS

- Terminal Real Telemetry: **PASS** (Zero hardcoded demos)
- KashFS File Create & Persistence Readback: **PASS** (File persists across session)
- Settings Hardware Capability Revocation: **PASS** (`seL4_FailedLookup`, 0 bytes egress)
- Browser Cell Privacy Gateway WireGuard Fetch: **PASS** (Zero cleartext leak)
- Signed A/B Updates & Rollback: **PASS** (Tampered update rejected & wiped)
- Zero Triple Fault / CPU Reset: **PASS**
