# KashOS Non-Stop Execution Log

- 2026-12-23T05:27:00Z [INIT] Bootstrapped STATE/queue.json (Q1..Q17), STATE/LOG.md, OWNER_TODO.md, tools/queue_summary.py. Renamed G-NO-FREEZE -> G-INPUT-FLOOD in tests/freeze_injection_test.py.
- 2026-12-23T05:27:00Z [ENV] WSL has clang/gcc/git/python3; missing cmake/ninja-build/lld and sudo requires password. Added single apt command to OWNER_TODO.md.
- 2026-12-23T05:27:00Z [ENV] PowerShell Invoke-WebRequest to api.github.com/repos/seL4/seL4/tags succeeded (RC=0); raw attempts logged in evidence/sel4_upgrade/attempts.txt.
- 2026-12-23T05:54:30Z [Q1] REAL-PROVEN: Found & fixed VirtualBox 80ee:0021 wheel_off=1 (raw packet 00 fe 00 00 07 1c 8a 35 -> wheel=-2), added 80ee:0022/0023 MultiTouch + allowlist, Stage A fallbacks (edge/Alt+drag/mid-drag), natural_scroll/speed sync. Live VBox usbtablet=4.19%, usbmultitouch=4.12%, usbmtscreenpluspad=4.15%; QEMU usb_tablet=7.08%; G-UI-FREEZE=0.0000%.
