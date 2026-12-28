# KashOS Code Changes (`CODE_CHANGES.md`)

Generated UTC: `2026-12-28T05:16:44.165895+00:00`

Derived strictly from `git log -n 25 --stat`.

### 3b51fae — Q9/Q13/Q15: kash-tls live in gateway_pd, signed archive/editor/pdf .kapp v2, G-Q15-RECOVERY-ENTRY REAL-PROVEN, G-Q14-LIVE-IO full clean build (2026-12-24)
 OWNER_TODO.md                                      |   29 +-
 STATE/queue.json                                   |   28 +-
 dist/apps/archive_app.kapp                         |  Bin 0 -> 9918 bytes
 dist/apps/editor_app.kapp                          |  Bin 0 -> 16821 bytes
 dist/apps/pdf_app.kapp                             |  Bin 0 -> 14369 bytes
 evidence/q13/result.json                           |   68 +-
 evidence/q14/live_e1000e_nvme.serial.log           | 1074 ++++++++++++-------
 evidence/q14/live_io_result.json                   |    8 +-
 evidence/q15/normal_boot_ctrl.serial.log           | 1076 +++++++++++++++++++
 evidence/q15/recovery_boot.serial.log              | 1078 ++++++++++++++++++++
 evidence/q15/recovery_result.json                  |   10 +
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 kash-os-uefi/src/loader.rs                         |   26 +-
 kash-os-v0.3/kash-os/pd/Cargo.lock                 |   24 +
 kash-os-v0.3/kash-os/pd/apps_pd/Cargo.toml         |   15 +
 kash-os-v0.3/kash-os/pd/apps_pd/src/bin/archive.rs |   33 +
 kash-os-v0.3/kash-os/pd/apps_pd/src/bin/editor.rs  |   34 +
 kash-os-v0.3/kash-os/pd/apps_pd/src/bin/pdf.rs     |   32 +
 kash-os-v0.3/kash-os/pd/gateway_pd/Cargo.toml      |    3 +-
 kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs     |   19 +-
 tools/q15_recovery_test.py                         |  106 ++
 21 files changed, 3236 insertions(+), 429 deletions(-)

### 6d7c561 — Q1: VBox ps2 (pgdn 50.28%) & usb (pgdn 47.97%) via F3 Settings + merged summary (2026-12-24)
 docs/SCROLL_MATRIX.md                 |  4 ++--
 evidence/hid/vbox_ps2/result.json     |  8 ++++----
 evidence/hid/vbox_scroll_summary.json | 18 +++++++++---------
 evidence/hid/vbox_usb/result.json     |  8 ++++----
 tests/vbox_scroll_matrix.py           | 31 ++++++++++++++++++++++++++-----
 5 files changed, 45 insertions(+), 24 deletions(-)

### 1abfcac — Q14: G-Q14-LIVE-IO REAL-PROVEN (QEMU e1000e DMA+PCAP + NVMe 1.4 Identify & LBA0 DMA read) (2026-12-24)
 UNSAFE.md                                          |   41 +-
 evidence/q14/live_e1000e_nvme.serial.log           | 1174 +++++++-------------
 evidence/q14/live_io_result.json                   |   12 +-
 .../kash-os/pd/rootserver/src/p9_hardware.rs       |   20 +-
 .../kash-os/pd/rootserver/src/supervisor.rs        |   49 +-
 kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs     |   14 +
 kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs     |  322 ++++++
 tools/q14_live_io_gate.py                          |    6 +-
 8 files changed, 851 insertions(+), 787 deletions(-)

### 35c118b — Q1: ActivityMonitor 14-PD overflow fixture REAL-PROVEN (190px->0px) + SCROLL_MATRIX sections 3b/4 (2026-12-24)
 docs/SCROLL_MATRIX.md                              | 34 ++++++++++-------
 evidence/r15_2/G-SCROLL-ALL/overflow_apps.json     |  6 +--
 .../kash-ui/crates/kash-ui-core/src/apps/tools.rs  | 43 ++++++++++++++++++----
 tools/gen_scroll_matrix.py                         | 27 +++++++++++++-
 4 files changed, 85 insertions(+), 25 deletions(-)

### d070073 — Q6: G-Q6-NATIVE-LINUX-ELF REAL-PROVEN (unmodified static hello + dynamic glibc /bin/true at CPL3 on patch 0005) (2026-12-24)
 STATE/queue.json                                   |   8 +-
 UNSAFE.md                                          | 364 ++++----
 docs/ADR-linux-runtime.md                          |   6 +-
 evidence/q6/q6_ctrl_serial.log                     | 429 +++++++++
 evidence/q6/q6_serial.log                          | 411 +++++++++
 evidence/q6/result.json                            |  32 +
 kash-os-v0.3/kash-os/pd/rootserver/Cargo.toml      |   1 +
 kash-os-v0.3/kash-os/pd/rootserver/src/main.rs     |   8 +
 .../kash-os/pd/rootserver/src/q6_linux_runner.rs   | 963 +++++++++++++++++++++
 tools/q6_prep_bins.sh                              |  25 +
 tools/q6_run_gate.py                               | 148 ++++
 11 files changed, 2221 insertions(+), 174 deletions(-)

### fbe4798 — Q15/Q17: G-Q15-INSTALL-REBOOT REAL-PROVEN (second disk + reboot), fresh SBOM/TCB, 51/51 claims, STATE/HANDOFF (2026-12-24)
 STATE/HANDOFF.md                 |   37 +-
 STATE/queue.json                 |    6 +-
 evidence/MANIFEST.sha256         |   21 +-
 evidence/PROVENANCE.json         |   79 +--
 evidence/e/usb_report.txt        |    2 +-
 evidence/m5/no_target_serial.log |  273 +++++-----
 evidence/m5/qemu_serial.log      | 1045 +++++++++++++++++++++++++-------------
 evidence/m5/reboot_serial.log    |  972 +++++++++++++++++++++--------------
 evidence/m5/target_hexdump.txt   |   22 +-
 evidence/p11/SBOM.json           |   69 ++-
 evidence/p11/TCB_REPORT.md       |    6 +-
 evidence/q15/result.json         |   16 +
 tests/qemu_serial.log            |  970 +++++++++++++++++++----------------
 13 files changed, 2131 insertions(+), 1387 deletions(-)

### 2cdb0be — Q10: REAL-PROVEN G-Q10-KERNEL-VARIANTS (WSL seL4 17.0.0 debug/silent-release/iommu VT-d DMAR) (2026-12-24)
 STATE/queue.json                     |    8 +-
 evidence/MANIFEST.sha256             |   16 +-
 evidence/PROVENANCE.json             |  130 +++-
 evidence/q10/boot_debug.serial.log   | 1132 +++++++++++++++++++++++++++
 evidence/q10/boot_iommu.serial.log   | 1399 ++++++++++++++++++++++++++++++++++
 evidence/q10/boot_release.serial.log |    2 +
 evidence/q10/kernel_variants.json    |   40 +
 tools/q10_boot_variants.py           |  118 +++
 tools/q10_wsl_build_variants.sh      |   41 +
 9 files changed, 2869 insertions(+), 17 deletions(-)

### 931a4e7 — Q14: G-Q14-LIVE-IO REAL-PROVEN on Intel e1000e (8086:10d3, DMA TX/RX, 14393B PCAP); NVMe BAR0 detected (2026-12-24)
 STATE/queue.json                         |    6 +-
 evidence/MANIFEST.sha256                 |   15 +-
 evidence/PROVENANCE.json                 |   55 +-
 evidence/q14/live_e1000e_nvme.serial.log | 1252 ++++++++++++++++++++++++++++++
 evidence/q14/live_io_result.json         |   21 +
 evidence/q14/wg_peer_e1000e.log          |   11 +
 tools/q14_live_io_gate.py                |  138 ++++
 7 files changed, 1466 insertions(+), 32 deletions(-)

### c892043 — Q7: REAL-PROVEN G-DEB-UI-FLOW (Files install/uninstall, Settings 13 default-DENY perms + Uninstall, G-UI-FREEZE 0.0000%) (2026-12-24)
 STATE/queue.json                                   |   8 +-
 evidence/MANIFEST.sha256                           |   8 +-
 evidence/PROVENANCE.json                           |  50 +++++++-
 evidence/q7/G-DEB-UI-FLOW/result.json              |  18 +++
 evidence/r14/G-UI-FREEZE/result.json               |   2 +-
 .../kash-ui/crates/kash-ui-core/src/apps/files.rs  |  24 +++-
 .../crates/kash-ui-core/src/apps/privacy.rs        |  13 +++
 .../kash-ui/crates/kash-ui-core/src/registry.rs    | 130 +++++++++++++++++++++
 tools/q7_ui_flow_gate.py                           |  57 +++++++++
 9 files changed, 299 insertions(+), 11 deletions(-)

### 8f468c0 — Q3: REAL-PROVEN G-LAZY-KAPP (-3.06 MiB rootserver, 9/9 Dock from KAPPPAK1 disk, tampered-disk ctrl caught), 64M/80M boot desktop, 512M/1024M 8/8 (2026-12-24)
 STATE/queue.json                                   |    8 +-
 UNSAFE.md                                          |   99 +-
 build-sel4-test/rootserver-selftest.elf            |  Bin 8509672 -> 5310696 bytes
 build-sel4-test/rootserver.elf                     |  Bin 8509672 -> 5310696 bytes
 esp/EFI/BOOT/rootserver.elf                        |  Bin 8509672 -> 5310696 bytes
 evidence/MANIFEST.sha256                           |   86 +-
 evidence/PROVENANCE.json                           |  346 +++---
 evidence/apps/click_dock_result.json               |   34 +-
 evidence/apps/click_dock_serial.log                |  979 +++++++++--------
 evidence/q3/lazy_kapp_result.json                  |   28 +
 evidence/q3/lazy_kapp_tamper_ctrl.serial.log       | 1155 ++++++++++++++++++++
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 evidence/r14/session/result.json                   |   54 +-
 kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs         |    3 +
 kash-os-v0.3/kash-os/pd/rootserver/Cargo.toml      |    1 +
 .../kash-os/pd/rootserver/src/app_launcher.rs      |  145 ++-
 .../kash-os/pd/rootserver/src/hostile_apps_test.rs |   49 +-
 .../kash-os/pd/rootserver/src/kapp_bundles.rs      |   20 +-
 .../kash-os/pd/rootserver/src/supervisor.rs        |   22 +
 tests/click_every_dock_app_test.py                 |   40 +-
 tests/qemu_full_session.py                         |    2 +-
 tools/build_kapps.py                               |   20 +-
 tools/build_rust_rootserver.py                     |    4 +-
 tools/create_efi_disk.py                           |   43 +
 tools/q3_lazy_kapp_gate.py                         |  112 ++
 25 files changed, 2443 insertions(+), 809 deletions(-)

### ca2bf01 — Q2: REAL-PROVEN (bf331ac deadlock ctrl 0.0%, kashfs/refmon suspend live+clicks, 72MiB ui-pd heap, G-IDLE-CPU 2.08% via 64Hz RTC, G-UI-FREEZE 0.0000%) (2026-12-24)
 STATE/queue.json                                   |    8 +-
 build-sel4-test/rootserver-release.elf             |  Bin 7911656 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf            |  Bin 8509672 -> 8509672 bytes
 build-sel4-test/rootserver.elf                     |  Bin 8509672 -> 8509672 bytes
 esp/EFI/BOOT/rootserver.elf                        |  Bin 8509672 -> 8509672 bytes
 evidence/MANIFEST.sha256                           |   82 +-
 evidence/PROVENANCE.json                           |  328 +++---
 evidence/q2/G-IDLE-CPU/idle_cpu.serial.log         | 1119 +++++++-------------
 evidence/q2/G-IDLE-CPU/result.json                 |   10 +-
 .../pre_fix_bf331ac.serial.log                     |  879 +++++++++++++++
 evidence/q2/G-NO-FREEZE-PRE-FIX-CTRL/result.json   |   20 +
 evidence/q2/G-NO-FREEZE-SUSPEND/result.json        |   48 +-
 .../q2/G-NO-FREEZE-SUSPEND/suspend_svc.serial.log  |  889 ++++++++--------
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs         |    4 +-
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs          |    2 +-
 kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs         |    4 +-
 tests/q2_suspend_svc_test.py                       |   69 +-
 tools/q2_pre_fix_control.py                        |  313 ++++++
 19 files changed, 2415 insertions(+), 1362 deletions(-)

### ccfd4d7 — Q5b: seL4 patch 0005 linuxPersonality CPL3 syscall trap REAL-PROVEN (rdx=-1, RSP/RCX/R11 iretq, TLS fs:), G-UI-FREEZE 0.0000% (2026-12-24)
 STATE/queue.json                                   |  12 +-
 UNSAFE.md                                          | 207 ++---
 build-sel4-test/rootserver-selftest.elf            | Bin 8505576 -> 8509672 bytes
 build-sel4-test/rootserver.elf                     | Bin 8505576 -> 8509672 bytes
 docs/ADR-linux-runtime.md                          |  32 +-
 esp/EFI/BOOT/kernel.elf                            | Bin 2857568 -> 2832376 bytes
 esp/EFI/BOOT/rootserver.elf                        | Bin 8505576 -> 8509672 bytes
 evidence/MANIFEST.sha256                           |   5 +-
 evidence/PROVENANCE.json                           |  33 +
 evidence/q5/q5b_ctrl_serial.log                    | 858 +++++++++++++++++++++
 evidence/q5/q5b_kernel.json                        |  26 +
 evidence/q5/q5b_serial.log                         | 857 ++++++++++++++++++++
 evidence/r14/G-UI-FREEZE/result.json               |   2 +-
 kash-os-v0.3/kash-os/pd/rootserver/src/main.rs     |   8 +
 .../kash-os/pd/rootserver/src/q5b_probe.rs         | 250 ++++++
 kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs  |  35 +
 ...per-thread-seL4_TCBFlag_linuxPersonality-.patch |  94 +++
 tools/q5b_build_patch0005.sh                       |  74 ++
 tools/q5b_build_v2.sh                              | 102 +++
 tools/q5b_finish_base.sh                           |  14 +
 tools/q5b_run_gate.py                              | 146 ++++
 tools/q5b_setup.sh                                 |  39 +
 22 files changed, 2677 insertions(+), 117 deletions(-)

### 2f92157 — Q1: G-SCROLL-OVERFLOW-APPS REAL-PROVEN (Files 1142px, Notes 1301px, Photos 597.5px -> 0.00px), G-UI-FREEZE 0.0000%, verified package (2026-12-24)
 CLAIMS.md                                          |  2 +-
 STATE/LOG.md                                       |  1 +
 STATE/queue.json                                   |  6 +--
 docs/SCROLL_MATRIX.md                              | 12 +++---
 evidence/MANIFEST.sha256                           |  5 ++-
 evidence/PROVENANCE.json                           | 17 ++++++--
 evidence/r14/G-UI-FREEZE/result.json               |  2 +-
 evidence/r15_2/G-SCROLL-ALL/overflow_apps.json     | 37 ++++++++++++++++
 .../kash-ui/crates/kash-ui-core/src/apps/files.rs  | 40 +++++++++++++++++
 .../kash-ui/crates/kash-ui-core/src/apps/misc.rs   | 40 +++++++++++++++++
 .../kash-ui/crates/kash-ui-core/src/apps/photos.rs | 50 ++++++++++++++++++++++
 .../kash-ui/crates/kash-ui-core/src/apps/tools.rs  | 40 +++++++++++++++++
 reports/FINAL_R15_R18_REPORT.md                    |  8 ++--
 13 files changed, 240 insertions(+), 20 deletions(-)

### a67a7f0 — Q1: G-SCROLL-SETTINGS-33 REAL-PROVEN (33/33 panes, 25 overflowing scrolled & returned), G-UI-FREEZE 0.0000%, verified package (2026-12-24)
 CLAIMS.md                                          |   2 +-
 STATE/LOG.md                                       |   1 +
 STATE/queue.json                                   |   6 +-
 docs/SCROLL_MATRIX.md                              |   7 +-
 evidence/MANIFEST.sha256                           |   5 +-
 evidence/PROVENANCE.json                           |  17 +-
 evidence/r14/G-UI-FREEZE/result.json               |   2 +-
 evidence/r15_2/G-SCROLL-ALL/settings_33panes.json  | 279 +++++++++++++++++++++
 .../crates/kash-ui-core/src/apps/settings.rs       |  94 +++++++
 reports/FINAL_R15_R18_REPORT.md                    |   8 +-
 10 files changed, 405 insertions(+), 16 deletions(-)

### 4cf0a80 — Q2: 60 Hz ui_pd animation cap (G-IDLE-CPU 8.57%->5.89%->4.07%), G-UI-FREEZE 0.0000%, 51/51 claims, verified package (2026-12-24)
 CLAIMS.md                                  |   4 +-
 STATE/LOG.md                               |   1 +
 STATE/queue.json                           |   4 +-
 UNSAFE.md                                  |  51 +++++++++++-----------
 build-sel4-test/rootserver-release.elf     | Bin 7911656 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf    | Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf             | Bin 8505576 -> 8505576 bytes
 esp/EFI/BOOT/rootserver.elf                | Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                   |   8 ++--
 evidence/PROVENANCE.json                   |  20 ++++-----
 evidence/q2/G-IDLE-CPU/idle_cpu.serial.log |  68 ++++++++++++++---------------
 evidence/q2/G-IDLE-CPU/result.json         |   8 ++--
 evidence/r14/G-UI-FREEZE/result.json       |   2 +-
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs  |   8 ++++
 reports/FINAL_R15_R18_REPORT.md            |   6 +--
 tests/qemu_serial.log                      |  54 +++++++++++------------
 16 files changed, 122 insertions(+), 112 deletions(-)

### 0a4f750 — Q2: G-NO-FREEZE-SUSPEND REAL-PROVEN (live seL4_TCB_Suspend kashfs_pd/refmon_pd 6s), docs/APP_SUPPORT Q9/Q13, 51/51 claims, verified package (2026-12-24)
 CLAIMS.md                                          |    6 +-
 STATE/LOG.md                                       |    1 +
 STATE/queue.json                                   |    6 +-
 UNSAFE.md                                          |   53 +-
 build-sel4-test/rootserver-selftest.elf            |  Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf                     |  Bin 8505576 -> 8505576 bytes
 docs/APP_SUPPORT.md                                |    3 +-
 esp/EFI/BOOT/rootserver.elf                        |  Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                           |    6 +-
 evidence/PROVENANCE.json                           |   28 +-
 evidence/q2/G-NO-FREEZE-SUSPEND/result.json        |   33 +
 .../q2/G-NO-FREEZE-SUSPEND/suspend_svc.serial.log  | 1291 ++++++++++++++++++++
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs          |   14 +
 reports/FINAL_R15_R18_REPORT.md                    |    8 +-
 tests/q2_suspend_svc_test.py                       |  208 ++++
 tests/qemu_serial.log                              |   66 +-
 17 files changed, 1649 insertions(+), 76 deletions(-)

### 2111e80 — Q3/Q2: G-CLI64-BOOT REAL-PROVEN (9.57s, 0 null caps), SUP_CMD_SUSPEND_SVC hook, 51/51 claims, verified package (2026-12-24)
 CLAIMS.md                                          |   8 +-
 STATE/LOG.md                                       |   1 +
 STATE/queue.json                                   |   8 +-
 UNSAFE.md                                          | 240 +++---
 build-sel4-test/rootserver-selftest.elf            | Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf                     | Bin 8505576 -> 8505576 bytes
 esp/EFI/BOOT/rootserver.elf                        | Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                           |   4 +-
 evidence/PROVENANCE.json                           |   8 +-
 evidence/q3/cli64_result.json                      |  73 +-
 kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs         |   6 +
 kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs   |  29 +
 kash-os-v0.3/kash-os/pd/rootserver/src/main.rs     |  17 +-
 .../kash-os/pd/rootserver/src/supervisor.rs        |  21 +
 reports/FINAL_R15_R18_REPORT.md                    |   6 +-
 tests/qemu_serial.log                              | 890 ++++++++++-----------
 16 files changed, 666 insertions(+), 645 deletions(-)

### 6a2b4aa — Q2/Q12: forensic carver REAL-PROVEN (ent=7.9998), app_host deep-idle backoff (8.57%->5.89%), verified package (2026-12-23)
 CLAIMS.md                                       |   2 +-
 STATE/LOG.md                                    |   2 +
 STATE/queue.json                                |   8 +-
 UNSAFE.md                                       |   2 +-
 build-sel4-test/rootserver-release.elf          | Bin 7911656 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf         | Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf                  | Bin 8505576 -> 8505576 bytes
 dist/apps/browser_app.kapp                      | Bin 458145 -> 458161 bytes
 dist/apps/calculator_app.kapp                   | Bin 137472 -> 137456 bytes
 dist/apps/files_app.kapp                        | Bin 329348 -> 329364 bytes
 dist/apps/notes_app.kapp                        | Bin 147124 -> 147204 bytes
 dist/apps/photos_app.kapp                       | Bin 351887 -> 351887 bytes
 dist/apps/settings_app.kapp                     | Bin 788689 -> 788689 bytes
 dist/apps/terminal_app.kapp                     | Bin 367508 -> 367572 bytes
 docs/ATTACK_LAB_RESULTS.md                      |   2 +-
 esp/EFI/BOOT/rootserver.elf                     | Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                        |  10 +-
 evidence/PROVENANCE.json                        |  28 +-
 evidence/q12/G-ATTACK-LAB-FORENSICS/result.json |  18 +-
 evidence/q2/G-IDLE-CPU/idle_cpu.serial.log      | 537 ++++++++++++------------
 evidence/q2/G-IDLE-CPU/result.json              |   8 +-
 evidence/r14/G-UI-FREEZE/result.json            |   2 +-
 kash-os-v0.3/kash-os/pd/app_host/src/lib.rs     |   8 +-
 reports/FINAL_R15_R18_REPORT.md                 |   6 +-
 tools/q12_wsl_forensic_carve.py                 |   9 +-
 25 files changed, 325 insertions(+), 317 deletions(-)

### c497ae6 — Q3/Q9/Q11/Q13/Q14/Q17: pure-Rust crates, NVMe/e1000e probe, cli-only 64M boot, 12/12 double-build, verified package (2026-12-23)
 CLAIMS.md                                          |   2 +-
 STATE/LOG.md                                       |   2 +
 STATE/queue.json                                   |  38 +-
 evidence/MANIFEST.sha256                           |   9 +-
 evidence/PROVENANCE.json                           |  63 ++-
 evidence/p11/reproducible_build.json               |  92 ++--
 evidence/q11/P1_UNIFIED/result.json                |  71 +++
 evidence/q13/result.json                           |  34 ++
 evidence/q14/result.json                           |  44 ++
 evidence/q3/cli64_result.json                      |  39 ++
 evidence/q9/result.json                            |  28 ++
 kash-os-v0.3/kash-os/Cargo.lock                    |  24 +
 kash-os-v0.3/kash-os/Cargo.toml                    |   5 +
 .../kash-os/crates/kash-archive/Cargo.toml         |  10 +
 .../kash-os/crates/kash-archive/src/lib.rs         | 363 +++++++++++++++
 kash-os-v0.3/kash-os/crates/kash-editor/Cargo.toml |  10 +
 kash-os-v0.3/kash-os/crates/kash-editor/src/lib.rs | 403 +++++++++++++++++
 .../kash-os/crates/kash-hw-proto/Cargo.toml        |  10 +
 .../kash-os/crates/kash-hw-proto/src/lib.rs        | 469 +++++++++++++++++++
 kash-os-v0.3/kash-os/crates/kash-pdf/Cargo.toml    |  10 +
 kash-os-v0.3/kash-os/crates/kash-pdf/src/lib.rs    | 200 +++++++++
 kash-os-v0.3/kash-os/crates/kash-tls/Cargo.toml    |  14 +
 kash-os-v0.3/kash-os/crates/kash-tls/src/lib.rs    | 495 +++++++++++++++++++++
 kash-os-v0.3/kash-os/pd/rootserver/Cargo.toml      |   1 +
 reports/FINAL_R15_R18_REPORT.md                    |  25 +-
 tests/q11_p1_security_unified.py                   |  71 +++
 tools/package_final_r15_r18.py                     |   6 +-
 tools/q9_q13_q14_gate.py                           | 153 +++++++
 28 files changed, 2605 insertions(+), 86 deletions(-)

### b55a484 — Q3..Q17: <8 MiB launch refusal, WSL forensic carvers, USB/claims/R13-8/G-NO-FREEZE/session refresh, SBOM/TCB/docs (2026-12-23)
 CLAIMS.md                                          |   4 +-
 OWNER_TODO.md                                      |  38 +-
 STATE/LOG.md                                       |   1 +
 STATE/queue.json                                   |  88 +--
 UNSAFE.md                                          |  91 +--
 build-sel4-test/rootserver-release.elf             | Bin 7911656 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf            | Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf                     | Bin 8505576 -> 8505576 bytes
 docs/APP_SUPPORT.md                                |   7 +-
 docs/ATTACK_LAB_RESULTS.md                         |  17 +
 esp/EFI/BOOT/rootserver.elf                        | Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                           |  55 +-
 evidence/PROVENANCE.json                           | 217 ++---
 evidence/e/usb_neg_serial.log                      | 589 +++++++-------
 evidence/e/usb_report.txt                          |   4 +-
 evidence/e/usb_serial.log                          | 592 +++++++-------
 evidence/p11/SBOM.json                             |  95 ++-
 evidence/p11/TCB_REPORT.md                         |  24 +-
 evidence/q12/G-ATTACK-LAB-FORENSICS/result.json    |  35 +
 evidence/q2/G-NO-FREEZE/frame_0_base.png           | Bin 348341 -> 347543 bytes
 evidence/q2/G-NO-FREEZE/frame_1_settings_open.png  | Bin 274997 -> 308033 bytes
 evidence/q2/G-NO-FREEZE/frame_2_after_sweep.png    | Bin 240362 -> 240029 bytes
 evidence/q2/G-NO-FREEZE/no_freeze_serial.log       | 862 ++++++++++----------
 evidence/q2/G-NO-FREEZE/result.json                |  14 +-
 evidence/r13_8/qemu_ehci_hub_serial.log            | 870 ++++++++++-----------
 evidence/r13_8/result.json                         |  10 +-
 evidence/r13_8/seabios_hybrid_serial.log           | 450 +++++------
 evidence/r14/G-UI-FREEZE/result.json               |   2 +-
 evidence/r14/session/result.json                   |  30 +-
 evidence/r14/session/seabios_256m.serial.log       | 362 ++++-----
 evidence/r14/session/uefi_1024m.serial.log         | 836 ++++++++++----------
 evidence/r14/session/uefi_128m.serial.log          | 256 +++---
 evidence/r14/session/uefi_512m.serial.log          | 798 ++++++++++---------
 evidence/r14/session/uefi_512m_boot.png            | Bin 90190 -> 90189 bytes
 evidence/r14/session/uefi_64m.serial.log           |  18 +-
 evidence/r14/session/uefi_80m.serial.log           | 280 ++++---
 evidence/r14/session/uefi_80m_boot.png             | Bin 38338 -> 37620 bytes
 evidence/r15_1/G-KERNEL-REPRO/result.json          |   2 +-
 evidence/r16/G-CRYPTO-AUDIT/result.json            |   2 +-
 evidence/rebuild/kernel_tree.json                  |   2 +-
 .../kash-os/pd/rootserver/src/app_launcher.rs      |  24 +
 tests/g_no_freeze_test.py                          |   2 +-
 tools/gen_attack_lab_doc.py                        |  86 ++
 tools/q12_wsl_forensic_carve.py                    | 148 ++++
 44 files changed, 3730 insertions(+), 3181 deletions(-)

### 29f94ac — Q1+Q2+Q5+Q6+Q7: WSL syscall probe & ADR, 0 sel4_call in ui_pd, G-IDLE-CPU, 9-app + VBox ps2/usb scroll matrix, kash-deb resolver/uninstall (2026-12-23)
 STATE/LOG.md                                       |    3 +
 STATE/queue.json                                   |   32 +-
 UNSAFE.md                                          |  122 +-
 build-sel4-test/rootserver-release.elf             |  Bin 7911656 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf            |  Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf                     |  Bin 8505576 -> 8505576 bytes
 docs/ADR-linux-runtime.md                          |   65 +-
 docs/SCROLL_MATRIX.md                              |   26 +-
 esp/EFI/BOOT/rootserver.elf                        |  Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                           |   76 +-
 evidence/PROVENANCE.json                           |  570 +++++++-
 evidence/hid/vbox_ps2/hid_reports.txt              |    2 +-
 evidence/hid/vbox_ps2/probe.png                    |  Bin 316698 -> 318422 bytes
 evidence/hid/vbox_ps2/result.json                  |   10 +-
 evidence/hid/vbox_ps2/serial.log                   |  411 +++---
 evidence/hid/vbox_ps2/settings_after_down.png      |  Bin 316698 -> 318690 bytes
 evidence/hid/vbox_ps2/settings_after_pgdn.png      |  Bin 316698 -> 318690 bytes
 evidence/hid/vbox_ps2/settings_after_up.png        |  Bin 316698 -> 318690 bytes
 evidence/hid/vbox_ps2/settings_before.png          |  Bin 316698 -> 318422 bytes
 evidence/hid/vbox_scroll_summary.json              |   62 +-
 evidence/hid/vbox_usb/hid_reports.txt              |    2 +
 evidence/hid/vbox_usb/probe.png                    |  Bin 0 -> 317882 bytes
 evidence/hid/vbox_usb/result.json                  |   28 +
 evidence/hid/vbox_usb/serial.log                   |  623 ++++-----
 evidence/hid/vbox_usb/settings_after_down.png      |  Bin 0 -> 317882 bytes
 evidence/hid/vbox_usb/settings_after_pgdn.png      |  Bin 0 -> 317882 bytes
 evidence/hid/vbox_usb/settings_after_up.png        |  Bin 0 -> 317882 bytes
 evidence/hid/vbox_usb/settings_before.png          |  Bin 0 -> 317882 bytes
 evidence/q2/G-IDLE-CPU/idle_cpu.serial.log         | 1222 +++++++++++++++++
 evidence/q2/G-IDLE-CPU/result.json                 |   15 +
 evidence/q2/G-NO-FREEZE/frame_0_base.png           |  Bin 347900 -> 348341 bytes
 evidence/q2/G-NO-FREEZE/frame_1_settings_open.png  |  Bin 274192 -> 274997 bytes
 evidence/q2/G-NO-FREEZE/frame_2_after_sweep.png    |  Bin 239959 -> 240362 bytes
 evidence/q2/G-NO-FREEZE/no_freeze_serial.log       |  465 ++++---
 evidence/q2/G-NO-FREEZE/result.json                |   14 +-
 evidence/q5/native_probe.json                      |   63 +
 evidence/q7/G-DEB-PARSE/result.json                |    2 +-
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 evidence/r15_2/G-SCROLL-ALL/app_About_before.png   |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_About_down.png     |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_About_up.png       |  Bin 0 -> 235047 bytes
 .../G-SCROLL-ALL/app_ActivityMonitor_before.png    |  Bin 0 -> 235047 bytes
 .../G-SCROLL-ALL/app_ActivityMonitor_down.png      |  Bin 0 -> 235047 bytes
 .../r15_2/G-SCROLL-ALL/app_ActivityMonitor_up.png  |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Browser_before.png |  Bin 0 -> 220719 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Browser_down.png   |  Bin 0 -> 241020 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Browser_up.png     |  Bin 0 -> 242835 bytes
 .../r15_2/G-SCROLL-ALL/app_Calculator_before.png   |  Bin 0 -> 235047 bytes
 .../r15_2/G-SCROLL-ALL/app_Calculator_down.png     |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Calculator_up.png  |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Files_before.png   |  Bin 0 -> 240606 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Files_down.png     |  Bin 0 -> 228397 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Files_up.png       |  Bin 0 -> 229305 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Notes_before.png   |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Notes_down.png     |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Notes_up.png       |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Photos_before.png  |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Photos_down.png    |  Bin 0 -> 235047 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Photos_up.png      |  Bin 0 -> 235047 bytes
 .../r15_2/G-SCROLL-ALL/app_Settings_before.png     |  Bin 0 -> 285850 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Settings_down.png  |  Bin 0 -> 293398 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Settings_up.png    |  Bin 0 -> 291040 bytes
 .../r15_2/G-SCROLL-ALL/app_Terminal_before.png     |  Bin 0 -> 250398 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Terminal_down.png  |  Bin 0 -> 254991 bytes
 evidence/r15_2/G-SCROLL-ALL/app_Terminal_up.png    |  Bin 0 -> 255013 bytes
 evidence/r15_2/G-SCROLL-ALL/full_9apps.json        |   74 ++
 evidence/r15_2/G-SCROLL-ALL/full_9apps.serial.log  | 1366 ++++++++++++++++++++
 evidence/r15_2/G-SCROLL-ALL/matrix_probe.png       |  Bin 0 -> 348694 bytes
 kash-os-v0.3/kash-os/crates/kash-deb/src/lib.rs    |  127 ++
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs          |  108 +-
 tests/g_idle_cpu_test.py                           |  120 ++
 tests/g_no_freeze_test.py                          |   22 +-
 tests/scroll_full_apps_matrix.py                   |  262 ++++
 tools/gen_scroll_matrix.py                         |   45 +-
 tools/q5_linux_native_probe.py                     |  161 +++
 75 files changed, 5031 insertions(+), 1069 deletions(-)

### abed5b3 — Q7: add safe #![forbid(unsafe_code)] kash-deb crate, 16-case corpus, 13 default-DENY perms, G-DEB-PARSE (2026-12-23)
 STATE/HANDOFF.md                                |  22 +
 STATE/LOG.md                                    |   1 +
 STATE/queue.json                                |   8 +-
 evidence/MANIFEST.sha256                        |   3 +-
 evidence/PROVENANCE.json                        |  11 +
 evidence/q7/G-DEB-PARSE/result.json             |  16 +
 kash-os-v0.3/kash-os/Cargo.lock                 |   7 +
 kash-os-v0.3/kash-os/Cargo.toml                 |   1 +
 kash-os-v0.3/kash-os/crates/kash-deb/Cargo.toml |  13 +
 kash-os-v0.3/kash-os/crates/kash-deb/src/lib.rs | 629 ++++++++++++++++++++++++
 tools/deb_gate.py                               |  75 +++
 11 files changed, 781 insertions(+), 5 deletions(-)

### 4e0f893 — Q2+Q5: non-blocking ui_pd, HANG_RING_MS, app_host backoff/hb, G-LOG-BUDGET, G-NO-FREEZE, ADR-linux-runtime (2026-12-23)
 STATE/LOG.md                                      |    2 +
 STATE/queue.json                                  |   16 +-
 UNSAFE.md                                         |  185 +--
 build-sel4-test/rootserver-release.elf            |  Bin 7911656 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf           |  Bin 8505576 -> 8505576 bytes
 build-sel4-test/rootserver.elf                    |  Bin 8505576 -> 8505576 bytes
 dist/apps/about_app.kapp                          |  Bin 211646 -> 211710 bytes
 dist/apps/browser_app.kapp                        |  Bin 458049 -> 458145 bytes
 dist/apps/calculator_app.kapp                     |  Bin 137312 -> 137472 bytes
 dist/apps/files_app.kapp                          |  Bin 329236 -> 329348 bytes
 dist/apps/monitor_app.kapp                        |  Bin 175424 -> 175440 bytes
 dist/apps/notes_app.kapp                          |  Bin 147028 -> 147124 bytes
 dist/apps/photos_app.kapp                         |  Bin 351663 -> 351887 bytes
 dist/apps/settings_app.kapp                       |  Bin 788657 -> 788689 bytes
 dist/apps/terminal_app.kapp                       |  Bin 367396 -> 367508 bytes
 docs/ADR-linux-runtime.md                         |   32 +
 esp/EFI/BOOT/rootserver.elf                       |  Bin 8505576 -> 8505576 bytes
 evidence/MANIFEST.sha256                          |   10 +-
 evidence/PROVENANCE.json                          |   72 +-
 evidence/q2/G-LOG-BUDGET/result.json              |   17 +
 evidence/q2/G-NO-FREEZE/frame_0_base.png          |  Bin 0 -> 347900 bytes
 evidence/q2/G-NO-FREEZE/frame_1_settings_open.png |  Bin 0 -> 274192 bytes
 evidence/q2/G-NO-FREEZE/frame_2_after_sweep.png   |  Bin 0 -> 239959 bytes
 evidence/q2/G-NO-FREEZE/no_freeze_serial.log      | 1309 +++++++++++++++++++++
 evidence/q2/G-NO-FREEZE/result.json               |   25 +
 evidence/r14/G-UI-FREEZE/result.json              |    2 +-
 kash-os-v0.3/kash-os/pd/app_host/src/lib.rs       |   17 +-
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs         |   87 +-
 tests/g_no_freeze_test.py                         |  258 ++++
 tools/log_budget_audit.py                         |   95 ++
 30 files changed, 2000 insertions(+), 127 deletions(-)

### 60f3468 — Q1: fix VirtualBox 80ee:0021 wheel_off=1, 80ee:0022/0023 MultiTouch, Stage A fallbacks, verify live VBox + QEMU scroll (2026-12-23)
 STATE/LOG.md                                       |    1 +
 STATE/queue.json                                   |    8 +-
 UNSAFE.md                                          |  263 ++--
 build-sel4-test/rootserver-release.elf             |  Bin 7899368 -> 7911656 bytes
 build-sel4-test/rootserver-selftest.elf            |  Bin 8489192 -> 8505576 bytes
 build-sel4-test/rootserver.elf                     |  Bin 8489192 -> 8505576 bytes
 dist/apps/about_app.kapp                           |  Bin 210366 -> 211646 bytes
 dist/apps/browser_app.kapp                         |  Bin 456785 -> 458049 bytes
 dist/apps/calculator_app.kapp                      |  Bin 136016 -> 137312 bytes
 dist/apps/files_app.kapp                           |  Bin 327956 -> 329236 bytes
 dist/apps/monitor_app.kapp                         |  Bin 174064 -> 175424 bytes
 dist/apps/notes_app.kapp                           |  Bin 145748 -> 147028 bytes
 dist/apps/photos_app.kapp                          |  Bin 350495 -> 351663 bytes
 dist/apps/settings_app.kapp                        |  Bin 787313 -> 788657 bytes
 dist/apps/terminal_app.kapp                        |  Bin 366116 -> 367396 bytes
 docs/SCROLL_MATRIX.md                              |   31 +
 esp/EFI/BOOT/rootserver.elf                        |  Bin 8489192 -> 8505576 bytes
 evidence/MANIFEST.sha256                           |   62 +-
 evidence/PROVENANCE.json                           |  452 +++++-
 evidence/hid/vbox_boot_diag.png                    |  Bin 0 -> 10646 bytes
 evidence/hid/vbox_diag2.png                        |  Bin 0 -> 85035 bytes
 evidence/hid/vbox_diag_serial.log                  |  898 ++++++++++++
 evidence/hid/vbox_ps2/hid_reports.txt              |    1 +
 evidence/hid/vbox_ps2/probe.png                    |  Bin 0 -> 316698 bytes
 evidence/hid/vbox_ps2/result.json                  |   24 +
 evidence/hid/vbox_ps2/serial.log                   | 1262 +++++++++++++++++
 evidence/hid/vbox_ps2/settings_after_down.png      |  Bin 0 -> 316698 bytes
 evidence/hid/vbox_ps2/settings_after_pgdn.png      |  Bin 0 -> 316698 bytes
 evidence/hid/vbox_ps2/settings_after_up.png        |  Bin 0 -> 316698 bytes
 evidence/hid/vbox_ps2/settings_before.png          |  Bin 0 -> 316698 bytes
 evidence/hid/vbox_scroll_summary.json              |   91 ++
 evidence/hid/vbox_usb/serial.log                   | 1236 +++++++++++++++++
 .../hid/vbox_usbmtscreenpluspad/hid_reports.txt    |   26 +
 evidence/hid/vbox_usbmtscreenpluspad/probe.png     |  Bin 0 -> 318396 bytes
 evidence/hid/vbox_usbmtscreenpluspad/result.json   |   28 +
 evidence/hid/vbox_usbmtscreenpluspad/serial.log    | 1451 ++++++++++++++++++++
 .../settings_after_down.png                        |  Bin 0 -> 220537 bytes
 .../vbox_usbmtscreenpluspad/settings_after_up.png  |  Bin 0 -> 223398 bytes
 .../vbox_usbmtscreenpluspad/settings_before.png    |  Bin 0 -> 232411 bytes
 evidence/hid/vbox_usbmultitouch/hid_reports.txt    |   25 +
 evidence/hid/vbox_usbmultitouch/probe.png          |  Bin 0 -> 318121 bytes
 evidence/hid/vbox_usbmultitouch/result.json        |   28 +
 evidence/hid/vbox_usbmultitouch/serial.log         | 1428 +++++++++++++++++++
 .../hid/vbox_usbmultitouch/settings_after_down.png |  Bin 0 -> 223405 bytes
 .../hid/vbox_usbmultitouch/settings_after_up.png   |  Bin 0 -> 222788 bytes
 .../hid/vbox_usbmultitouch/settings_before.png     |  Bin 0 -> 232373 bytes
 evidence/hid/vbox_usbtablet/hid_reports.txt        |   24 +
 evidence/hid/vbox_usbtablet/probe.png              |  Bin 0 -> 317289 bytes
 evidence/hid/vbox_usbtablet/result.json            |   28 +
 evidence/hid/vbox_usbtablet/serial.log             | 1407 +++++++++++++++++++
 .../hid/vbox_usbtablet/settings_after_down.png     |  Bin 0 -> 221624 bytes
 evidence/hid/vbox_usbtablet/settings_after_up.png  |  Bin 0 -> 220661 bytes
 evidence/hid/vbox_usbtablet/settings_before.png    |  Bin 0 -> 232284 bytes
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 evidence/r15_2/G-SCROLL-ALL/result.json            |   16 +-
 evidence/r15_2/G-SCROLL-ALL/usb_tablet.serial.log  |  687 +++++----
 .../G-SCROLL-ALL/usb_tablet_desktop_after.png      |  Bin 348083 -> 349436 bytes
 .../G-SCROLL-ALL/usb_tablet_desktop_before.png     |  Bin 348110 -> 349436 bytes
 evidence/r15_2/G-SCROLL-ALL/usb_tablet_probe.png   |  Bin 347972 -> 349295 bytes
 .../usb_tablet_settings_after_down.png             |  Bin 292696 -> 292331 bytes
 .../usb_tablet_settings_after_pgdn.png             |  Bin 292060 -> 292298 bytes
 .../G-SCROLL-ALL/usb_tablet_settings_after_up.png  |  Bin 292489 -> 292932 bytes
 .../G-SCROLL-ALL/usb_tablet_settings_before.png    |  Bin 280632 -> 285409 bytes
 .../kash-os/crates/kash-app-abi/src/surface.rs     |   25 +
 kash-os-v0.3/kash-os/pd/app_host/src/lib.rs        |   67 +-
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs          |   24 +-
 kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs         |   69 +-
 system/usb_allowlist.toml                          |    7 +
 tests/vbox_scroll_matrix.py                        |  258 ++++
 tools/gen_scroll_matrix.py                         |   83 ++
 70 files changed, 9452 insertions(+), 560 deletions(-)

### bf331ac — pre-Q1: R15-1 truth/repro baseline, input ring/scroll S-1..S-5, UART cap, STATE/queue bootstrap (2026-12-23)
 .gitattributes                                     |    6 +
 .gitignore                                         |    2 +
 CLAIMS.md                                          |    6 +-
 OWNER_TODO.md                                      |   27 +
 STATE/LOG.md                                       |    5 +
 STATE/queue.json                                   |  138 ++
 UNSAFE.md                                          |  276 ++--
 build-sel4-test/rootserver-release.elf             |  Bin 7895272 -> 7899368 bytes
 build-sel4-test/rootserver-selftest.elf            |  Bin 8481000 -> 8489192 bytes
 build-sel4-test/rootserver.elf                     |  Bin 8481000 -> 8489192 bytes
 claims.json                                        |    4 +-
 dist/apps/about_app.kapp                           |  Bin 210270 -> 210366 bytes
 dist/apps/browser_app.kapp                         |  Bin 456673 -> 456785 bytes
 dist/apps/calculator_app.kapp                      |  Bin 135904 -> 136016 bytes
 dist/apps/files_app.kapp                           |  Bin 327844 -> 327956 bytes
 dist/apps/monitor_app.kapp                         |  Bin 173936 -> 174064 bytes
 dist/apps/notes_app.kapp                           |  Bin 145636 -> 145748 bytes
 dist/apps/photos_app.kapp                          |  Bin 350399 -> 350495 bytes
 dist/apps/settings_app.kapp                        |  Bin 787201 -> 787313 bytes
 dist/apps/terminal_app.kapp                        |  Bin 366004 -> 366116 bytes
 docs/ADR-kernel-patches.md                         |   11 +
 docs/APP_SUPPORT.md                                |   16 +
 docs/AUDIT_PACK.md                                 |   27 +
 docs/IA32_EVAL.md                                  |   77 +-
 docs/PERFORMANCE.md                                |   17 +
 docs/SECURITY_LEVELS.md                            |   14 +
 docs/USER_MANUAL.md                                |   34 +
 docs/WHAT_THIS_CANNOT_PROTECT.md                   |   22 +
 esp/EFI/BOOT/rootserver.elf                        |  Bin 8481000 -> 8489192 bytes
 evidence.zip                                       |  Bin 3237536 -> 74209771 bytes
 evidence/MANIFEST.sha256                           |  165 +--
 evidence/PROVENANCE.json                           |  635 +++++++---
 evidence/apps/click_dock_result.json               |   34 +-
 evidence/apps/click_dock_serial.log                |  965 +++++++-------
 evidence/apps/dock_About_before.png                |  Bin 360445 -> 362290 bytes
 evidence/apps/dock_About_closed.png                |  Bin 359005 -> 360890 bytes
 evidence/apps/dock_About_open.png                  |  Bin 312372 -> 340309 bytes
 evidence/apps/dock_ActivityMonitor_before.png      |  Bin 359306 -> 361086 bytes
 evidence/apps/dock_ActivityMonitor_closed.png      |  Bin 360445 -> 362290 bytes
 evidence/apps/dock_ActivityMonitor_open.png        |  Bin 274395 -> 275824 bytes
 evidence/apps/dock_Browser_before.png              |  Bin 362094 -> 363884 bytes
 evidence/apps/dock_Browser_closed.png              |  Bin 361279 -> 362936 bytes
 evidence/apps/dock_Browser_open.png                |  Bin 220216 -> 220686 bytes
 evidence/apps/dock_Calculator_before.png           |  Bin 358302 -> 359984 bytes
 evidence/apps/dock_Calculator_closed.png           |  Bin 359279 -> 361172 bytes
 evidence/apps/dock_Calculator_open.png             |  Bin 356522 -> 358490 bytes
 evidence/apps/dock_Files_before.png                |  Bin 359970 -> 361666 bytes
 evidence/apps/dock_Files_closed.png                |  Bin 359544 -> 361209 bytes
 evidence/apps/dock_Files_open.png                  |  Bin 207053 -> 207380 bytes
 evidence/apps/dock_Notes_before.png                |  Bin 361279 -> 362936 bytes
 evidence/apps/dock_Notes_closed.png                |  Bin 358302 -> 359984 bytes
 evidence/apps/dock_Notes_open.png                  |  Bin 262203 -> 263182 bytes
 evidence/apps/dock_Photos_before.png               |  Bin 359279 -> 361172 bytes
 evidence/apps/dock_Photos_closed.png               |  Bin 359306 -> 361086 bytes
 evidence/apps/dock_Photos_open.png                 |  Bin 197829 -> 198870 bytes
 evidence/apps/dock_Settings_before.png             |  Bin 359544 -> 361209 bytes
 evidence/apps/dock_Settings_closed.png             |  Bin 362094 -> 363884 bytes
 evidence/apps/dock_Settings_open.png               |  Bin 272621 -> 273638 bytes
 evidence/apps/dock_Terminal_before.png             |  Bin 347456 -> 348508 bytes
 evidence/apps/dock_Terminal_closed.png             |  Bin 359970 -> 361666 bytes
 evidence/apps/dock_Terminal_commands.png           |  Bin 322908 -> 324251 bytes
 evidence/apps/dock_Terminal_open.png               |  Bin 248582 -> 249648 bytes
 evidence/apps/dock_desktop_base.png                |  Bin 347456 -> 348508 bytes
 evidence/apps/fuzz_r13_3.json                      |    8 +-
 evidence/apps/hostile_result.json                  |    8 +-
 evidence/e/usb_neg_serial.log                      |  885 +++++++------
 evidence/e/usb_report.txt                          |    4 +-
 evidence/e/usb_serial.log                          |  897 +++++++------
 evidence/r14/G-UI-FREEZE/result.json               |    2 +-
 evidence/r14/session/result.json                   |  106 +-
 evidence/r14/session/seabios_256m.serial.log       |  408 +++---
 evidence/r14/session/uefi_1024m.serial.log         |  806 ++++++------
 evidence/r14/session/uefi_128m.serial.log          |  222 ++--
 evidence/r14/session/uefi_512m.serial.log          |  782 ++++++------
 evidence/r14/session/uefi_512m_boot.png            |  Bin 89019 -> 90190 bytes
 evidence/r14/session/uefi_80m.serial.log           |  234 ++--
 evidence/r14/session/uefi_80m_boot.png             |  Bin 35470 -> 38338 bytes
 evidence/r15_1/G-KERNEL-REPRO/result.json          |   62 +
 evidence/r15_2/G-SCROLL-ALL/ps2.serial.log         | 1248 ++++++++++++++++++
 evidence/r15_2/G-SCROLL-ALL/ps2_desktop_after.png  |  Bin 0 -> 348812 bytes
 evidence/r15_2/G-SCROLL-ALL/ps2_desktop_before.png |  Bin 0 -> 348812 bytes
 .../r15_2/G-SCROLL-ALL/ps2_settings_after_down.png |  Bin 0 -> 348812 bytes
 .../r15_2/G-SCROLL-ALL/ps2_settings_after_pgdn.png |  Bin 0 -> 348812 bytes
 .../r15_2/G-SCROLL-ALL/ps2_settings_after_up.png   |  Bin 0 -> 348812 bytes
 .../r15_2/G-SCROLL-ALL/ps2_settings_before.png     |  Bin 0 -> 348812 bytes
 evidence/r15_2/G-SCROLL-ALL/result.json            |   56 +
 evidence/r15_2/G-SCROLL-ALL/usb_tablet.serial.log  | 1322 ++++++++++++++++++++
 .../G-SCROLL-ALL/usb_tablet_desktop_after.png      |  Bin 0 -> 348083 bytes
 .../G-SCROLL-ALL/usb_tablet_desktop_before.png     |  Bin 0 -> 348110 bytes
 evidence/r15_2/G-SCROLL-ALL/usb_tablet_probe.png   |  Bin 0 -> 347972 bytes
 .../usb_tablet_settings_after_down.png             |  Bin 0 -> 292696 bytes
 .../usb_tablet_settings_after_pgdn.png             |  Bin 0 -> 292060 bytes
 .../G-SCROLL-ALL/usb_tablet_settings_after_up.png  |  Bin 0 -> 292489 bytes
 .../G-SCROLL-ALL/usb_tablet_settings_before.png    |  Bin 0 -> 280632 bytes
 evidence/r15_3/G-INPUT-FLOOD/freeze_serial.log     | 1280 +++++++++++++++++++
 evidence/r15_3/G-INPUT-FLOOD/result.json           |   21 +
 evidence/r15_3/soak/result.json                    |   10 +
 evidence/r15_3/soak/result.serial.log              | 1277 +++++++++++++++++++
 evidence/r16/G-CRYPTO-AUDIT/result.json            |   16 +
 evidence/rebuild/kernel_tree.json                  |   32 +
 evidence/sel4_upgrade/attempts.txt                 |   23 +
 evidence/sel4_upgrade/check.json                   |   14 +
 hashes.txt                                         |    2 +-
 .../kash-os/crates/kash-app-abi/Cargo.toml         |    5 +
 .../kash-os/crates/kash-app-abi/src/surface.rs     |  160 +++
 kash-os-v0.3/kash-os/pd/app_host/src/lib.rs        |   33 +-
 kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs          |  249 ++--
 kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs         |  226 +++-
 kash-ui/kash-ui/crates/kash-ui-core/src/desktop.rs |    2 +-
 kash-ui/kash-ui/crates/kash-ui-core/src/pointer.rs |   32 +-
 .../kash-ui/crates/kash-ui-core/src/shell/style.rs |    4 +-
 reports/FINAL_R15_R18_REPORT.md                    |   50 +
 reports/R15_1_REPORT.md                            |   56 +
 seL4-patches/0001-boot_sys-acpi-config-table.patch |   38 -
 ...s-Add-UEFI-ACPI-RSDP-pass-through-via-Mul.patch |   33 +
 seL4-patches/0002-print-cpu-protections.patch      |  Bin 7280 -> 0 bytes
 ...port-measured-CR0-CR4-EFER-CPU-protection.patch |   92 ++
 seL4-patches/0003-x86-nxe-and-pte-xd.patch         |  Bin 6612 -> 0 bytes
 ...le-IA32_EFER.NXE-and-honor-x86ExecuteNeve.patch |   98 ++
 ...rt-native-Windows-CMake-Ninja-LLVM-host-b.patch |  190 +++
 tests/freeze_injection_test.py                     |  189 +++
 tests/qemu_full_session.py                         |   73 +-
 tests/scroll_all_test.py                           |  357 ++++++
 tests/soak_test.py                                 |  129 ++
 tests/usb_test.py                                  |    2 +-
 tools/capture_hid_reports.py                       |   50 +
 tools/create_source_zip.py                         |   20 +-
 tools/crypto_audit.py                              |   82 ++
 tools/fetch_sel4.py                                |  191 ++-
 tools/kash_deb_install.py                          |  155 +++
 tools/kernel_repro_gate.py                         |  243 ++++
 tools/linux_cell_hw_test.sh                        |   19 +
 tools/package_final_r15_r18.py                     |  162 +++
 tools/package_r15_1.py                             |  166 +++
 tools/queue_summary.py                             |   39 +
 tools/sel4_upgrade.py                              |  175 +++
 tools/verify_claims.py                             |   19 +-
 tools/verify_evidence.py                           |   17 +-
 138 files changed, 12186 insertions(+), 3376 deletions(-)
