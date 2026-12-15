# KashOS Round 13 Milestone `R13-7` Report (Parts 5 & 7 Hardening, Signed A/B Updates & Linux ABI L1–L3)

- **Baseline:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
- **Date:** 2026-12-15
- **Status Summary:** `R13-7` verified (`REAL-PROVEN` across host unit tests, positive controls, live QEMU TCG `-cpu Haswell,+smap`, and VirtualBox 7.2 `512 MiB` / `1024 MiB`). Hardware MTE on `x86_64` remains `UNSUPPORTED` (honestly displayed as `"Not available"` / `"UNSUPPORTED on x86_64"`), and Linux `L4–L6` / dynamic `glibc` / Firefox / Chromium remain `NOT-WORKING` / `UNSUPPORTED`.

---

## 1. What Changed

1. **Hardened `pd_rt` Allocator & Universal PD Wiring (`pd/pd_rt/src/heap.rs`, all `13` workspace PD crates, `rootserver/src/protections.rs`):**
   - Added 32-byte pre-header metadata + 16-byte unaligned pointer-bound post-redzone canary (`alloc_canary`), detecting 1-byte overflows (`overflow_trap`).
   - Added immediate volatile byte zeroization (`zeroize_and_verify`), a `32`-slot delayed-reuse quarantine ring (`MAX_QUARANTINE_BLOCK_BYTES = 65536`) that checks freed bytes against `FREED_MAGIC` on eviction (`uaf_trap`), and double-free trap detection (`double_free_trap`).
   - Wired `#[global_allocator]` (`FreeListAllocator`) across all `13` workspace PD packages (`rootserver`, `kashfs_pd`, `policy_pd`, `refmon_pd`, `cell_pd`, `input_pd`, `ui_pd`, `storage_pd`, `installer_pd`, `net_pd`, `gateway_pd`, `usb_pd`, and `apps_pd/src/lib.rs`, which backs all `10` isolated `.kapp` binaries).
   - Verified unmapped heap guard page fault (`probe_heap_guard` at `CHILD_HEAP_VADDR - 2048 = 0x3ffff800`) triggers a real seL4 VMFault (`lbl=5`) on hardware.
2. **Signed Ed25519 A/B Multi-Image Updates & Rollback Protection (`pd/pd_rt/src/updater.rs`, `cell_pd/src/{main,updater}.rs`, `rootserver/src/cells.rs`):**
   - Lifted `updater` into `pd_rt::updater` (shared cleanly via `pub use pd_rt::updater::*;` in `cell_pd`) supporting `ImageKind::{Kernel, Rootserver, PdImage}`, Ed25519 signature verification (`verify_image_manifest`, `verify_image_payload`), monotonic anti-rollback epoch/version checks, cross-kind swap rejection, tamper rejection, and failed-boot fallback in `AbImageSet`.
3. **MTE x86_64 Honesty (`kash-ui-core/src/{security.rs,apps/secpanes.rs}`):**
   - Kept `hw.mte = Feat::Absent` (`"Not available"`) and explicitly labeled hardware memory tagging `"UNSUPPORTED on x86_64 (guard pages + canaries enforced)"`; Security Center scoring check `c.mem_tag > 0 && hw.mte == Feat::On` cannot falsely claim MTE active on `x86_64`.
4. **Linux ABI L1–L3 (`crates/kash-linux-abi/src/{types,syscall,engine,lib}.rs`, `tests/fixtures/linux_bin/busybox.{c,elf}`):**
   - Expanded `engine.rs` with general REX / ModR/M / SIB ALU, shift, multiply/divide, conditional jump (`jcc`), `setcc`, `cmovcc`, and `load_elf_with_args` Linux initial stack (`argc`/`argv`/`envp`).
   - Expanded `syscall.rs` with in-cell VFS (`openat`/`read`/`write`/`lseek`/`fstat`/`close`/`ENOENT`/`EACCES`), `brk`/`mmap`/`munmap`/`mprotect` (W^X), `futex`, `getrandom`, `clock_gettime`, `getcwd`, and UID/GID queries.
   - Built freestanding static `busybox.elf` (`9,784 B`) in WSL GCC (`-ffreestanding -fno-builtin -static -nostdlib -fno-pie -no-pie -mno-sse -mno-mmx`) and verified multicall applets `selftest=0 echo=0 uname=0 id=0 cat=0 false=1` inside isolated `cell-pd`.

---

## 2. Gate Table

| Gate | Requirement | Status | Positive Control | Evidence Artifact |
|---|---|---|---|---|
| `G-ALLOC-HARDEN` | Hardened `pd_rt` allocator (canaries, zero-on-free, 32-slot quarantine, double-free/overflow/UAF traps, guard-page `#PF`) wired across all `13/13` workspace PD crates | `REAL-PROVEN` | `--features no-hardened-alloc` exits `101` (`0 passed, 3 failed`) | `evidence/r13_7/result.json`, `pd_rt` host `3/3`, `probe_heap_guard ok=true` |
| `G-AB-UPDATES` | Ed25519 signed A/B multi-image verification & monotonic rollback protection (`Kernel`, `Rootserver`, `PdImage`) | `REAL-PROVEN` | `--features updater,no-update-verify` exits `101` | `evidence/r13_7/result.json`, `pd_rt --features updater` `4/4`, `[updater-ab]` |
| `G-LINUX-L1-L3` | Static `x86_64` ELF loader, syscall shim L2, freestanding `busybox.elf` multicall applets L3 | `REAL-PROVEN` | `busybox false` returns exit code `1`; corrupted `BAD!` ELF magic rejected | `tests/fixtures/linux_bin/busybox.elf`, `kash-linux-abi` `8/8`, `tests/linux_abi_test.py` |
| `G-MTE-HONEST` | Honest `"Not available"` / `"UNSUPPORTED on x86_64"` MTE reporting in UI, scoring, and telemetry | `REAL-PROVEN` | No `"MTE Active"` claim permitted (`hw.mte == Feat::On` unreachable on `x86_64`) | `security.rs:48,77,243`, `secpanes.rs:338`, `evidence/r13_7/qemu_protections_term.png` |
| `G-LINUX-L4-L6` | Wayland/X11 GUI Linux (`L4`), NetSurf-class browser (`L5`), dynamic glibc/Firefox/Chromium (`L6`) | `NOT-WORKING` / `UNSUPPORTED` | Dynamically linked host `/bin/busybox` requires `ld-linux-x86-64.so.2` (absent) | `NOT_WORKING.md` |
| `G-R13-7-VIDEO` | Live `1024 MiB` VirtualBox walkthrough (`boot`, `unlock`, `Terminal ls/ps/protections/useradd`, `9` apps, `F12`) | `REAL-PROVEN` | Keyframes `r13_7_kf1..3.png` inspected via `read_file` | `evidence/video/R13_7.mp4` (`73.27 s`, `1,021,613 B`) |

---

## 3. What I Still Cannot Prove
1. **Arm64 MTE Hardware Tagging:** Test platforms are `x86_64` (QEMU TCG / VirtualBox 7.2); ARMv8.5-A MTE hardware tag checking cannot run on `x86_64` and is reported `UNSUPPORTED`.
2. **Bare-Metal TPM2 NV Index / Physical Machine Updates:** Q35/VirtualBox runs lack a physical hardware Root of Trust TPM2 counter; throttling and updates rely on software HMAC / Ed25519 enforcement on KashFS/NV media.
3. **Linux L4–L6 / Dynamic Linking:** Shared-library `ld.so`, `vdso`, futex cross-thread scheduling, and Wayland/DRM/Firefox remain out of scope under the `<100 MiB` RAM target.
4. **Formal Verification:** Running `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.

---

## 4. Key Artifacts & SHA-256

| Artifact | SHA-256 |
|---|---|
| `evidence/r13_7/qemu_serial.log` | `3a50b2574d2f6281cce5a5a3c5137e02af6ac4c267735b82e949aac024851d60` |
| `evidence/r13_7/vbox_serial.log` | `b1d956613196823c215a7c80b1127a4c02fed78900046376bcbc74b01370454e` |
| `evidence/r13_7/qemu_protections_term.png` | `b43b531eeb4be5e9346e5b41b33fb644746376b50716e1c7018929070b1a1de3` |
| `tests/fixtures/linux_bin/busybox.elf` | `ea0260d37b1afb37c662ba2f0f1e219ee40bb0616123cf0be30a7163c3dd98d7` |
| `evidence/video/R13_7.mp4` | `8fb1d6101c606b0a8ebaadd314ee0ec5fcc39540d770fa54fd139029e94e0dd7` |
| `evidence/video/r13_7_kf1.png` | `a8ae7604070a8542ae926db5abc08ab28952a0a556497b639d4378f93e49bd8a` |
| `evidence/video/r13_7_kf2.png` | `d8cb6547dc5b152d84f103f559908a913b90a05a86200ee2312f7909b77235a3` |
| `evidence/video/r13_7_kf3.png` | `b4c5509bbf030f367fd1880df09ba9f71da971fd36d490392ed5966413b63137` |

---

## 5. Reproduction Commands (Windows)

```powershell
cargo test --manifest-path kash-os-v0.3\kash-os\pd\pd_rt\Cargo.toml --target x86_64-pc-windows-msvc --offline
cargo test --manifest-path kash-os-v0.3\kash-os\pd\pd_rt\Cargo.toml --features updater --target x86_64-pc-windows-msvc --offline
cargo test --manifest-path kash-os-v0.3\kash-os\crates\kash-linux-abi\Cargo.toml --target x86_64-pc-windows-msvc --offline
python -u tools\build_rust_rootserver.py
python -u tests\r13_7_hardening_linux_test.py
python -u tests\p6_protections_test.py
python -u tests\linux_abi_test.py
python -u tools\record_r13_7_video.py
```
