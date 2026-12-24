# KashOS Autopilot Handoff (`STATE/HANDOFF.md`)

Kernel notice: `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`.

## Verified Commits Completed This Session
- `ccfd4d7` — **Q5b (`REAL-PROVEN`)**: seL4 patch `0005` (`seL4_TCBFlag_linuxPersonality = 0x2`) traps unmodified x86_64 Linux `syscall` at CPL3 (`rdx=-1` zero collision, `RSP`/`RCX`/`R11` preserved via `iretq`, `%fs:` TLS via `TCB_SetTLSBase`), with unpatched `0001..0004` positive control (`lbl=4096`, `rdx_neg1_trapped=false`).
- `ca2bf01` — **Q2 (`REAL-PROVEN`)**: `G-NO-FREEZE-PRE-FIX-CTRL` (`bf331ac` `6 sel4_call`/`28 sel4_send` froze at `0.0%`), `G-NO-FREEZE-SUSPEND` (`kashfs_pd` `p95=34.91 ms` Files+Settings launched, `refmon_pd` `p95=35.02 ms` Terminal+Browser launched, QMP stop `1541.2 ms`), `G-IDLE-CPU` **`2.08%`** (`< 3.0%` via 64 Hz RTC, `pc_busy=98.45%`), `72 MiB` `ui-pd` heap fix for multi-window OOM, `F12` scancode `0x58` selftest fix, `G-UI-FREEZE 0.0000%`.
- `8f468c0` — **Q3 (`REAL-PROVEN`)**: `G-LAZY-KAPP` (`KAPPPAK1` at LBA `200,000` via `storage-pd`, `-3,198,976 B` / `-37.6%` `rootserver.elf` `8,509,672 -> 5,310,696 B`, all `9/9` Dock badges loaded from disk, tampered-disk control at LBA `200001+1000` caught & refused). Default desktop boots `64 MiB` (`fatal=False`, `1/8 m6_ui`) and `80 MiB` (`57 MiB` usable, `25.8 MiB` free, `2/8 m1+m6`); `512M`/`1024M` `8/8`.
- `c892043` — **Q7 (`REAL-PROVEN`)**: `G-DEB-UI-FLOW` (`kash-ui-core` Files `"Install to Applications…"` / `"Uninstall & Wipe Zone…"`, Privacy & Security 13 default-DENY perms + Uninstall & Crypto-Erase row, system app overwrite/uninstall refused, `kash-deb 4/4`, `G-UI-FREEZE 0.0000%`).
- `931a4e7` — **Q14 (`G-Q14-LIVE-IO REAL-PROVEN` on `e1000e`)**: Intel `e1000e` (`8086:10d3`) bound to `net-pd`, DMA TX/RX + WireGuard/DHCP, `14,393 B` PCAP. NVMe (`1b36:0010`) BAR0 detected; live NVMe Admin/IO queue driver still pending.
- `2cdb0be` — **Q10 (`REAL-PROVEN`)**: WSL `clang 21.1.8`/CMake/Ninja built all 3 seL4 17.0.0 variants from `0001..0005` in 47s: `debug` (`2,832,376 B`, dispatch `28.99s`, `83,223 B`), silent `release` (`2,157,960 B`, **`0` KashOS serial bytes**), `iommu` (`2,877,536 B`, DMAR 1 IOMMU, VT-d ctx tables `0x0..0x7`, dispatch `22.98s`).
- Fresh Q15 & Q17 artifacts: `evidence/q15/result.json` (`G-Q15-INSTALL-REBOOT REAL-PROVEN` on second virtual disk `target_install.img` + reboot alone, `7.9569 bpb`, `0` plaintext hits), `evidence/p11/SBOM.json` (`193` components), `evidence/p11/TCB_REPORT.md` (`61,272` SLOC, `881` unsafe).

## Exact Next Commands (Resume Non-Stop)
1. **Q6 (now UNBLOCKED by Q5b patch `0005`!):** Build a real `linux_pd` user-space ELF loader + syscall server using `seL4_TCBFlag_linuxPersonality = 0x2` + `TCB_SetTLSBase`: first run unmodified static x86_64 `-nostdlib` / musl hello ELF, then `ld-linux-x86-64.so.2` + dynamic `/bin/true`.
2. **Q1 leftovers:** VirtualBox `ps2` & `usb` keyboard-fallback scroll (`tools/vbox_scroll_matrix.py`) + `ActivityMonitor` overflow fixture.
3. **Q13 / Q9:** Wire `kash-archive`/`kash-editor`/`kash-pdf` as real `.kapp` GUI apps and `kash-tls` into `gateway_pd` socket path.
4. **Q14 NVMe:** Wire live NVMe Admin/IO queue LBA 0 read in `storage_pd` (QEMU `-device nvme`).
5. **Q15:** Add recovery boot menu entry and test it on `target_install.img`.
6. **Q16:** Run long tests (`py tests/h12_qemu_powercut_200.py`, `py tests/soak_test.py`, fuzzers).
7. **Q17:** Fresh `py tools/verify_reproducible_build.py`, generate `FINAL_REPORT.md` + `CODE_CHANGES.md` + ONE `source_full.zip` + ONE `evidence.zip`, verify extracted zips with `tools/verify_evidence.py`.
