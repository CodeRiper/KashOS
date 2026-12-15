# Round 12 FIX-2 Report — Single Clock & Timezone (`V2`)

- **Gate Status:** `REAL-PROVEN`
- **Root Cause & Changes:**
  - Replaced hardcoded `+330` IST minute offsets with CMOS RTC synchronization (`[rtc] CMOS hardware time synced to ui-pd`) stored in `SysClock` and queried uniformly via `local_civil()`.
  - Menubar, Clock widget, lock screen clock, notifications, and app views share the single `SysClock` state synchronized in `ui_pd`.
- **Verification:**
  - Linter check (`tools/no_fake_check.py`): `UI-NO-TZ-LITERAL` / `UI-NO-LITERAL-TIME` passed across `310` scanned files (`CI Gate: PASS`).
  - Host `kash-ui-core` unit tests (`162 passed; 0 failed`).
  - Live VirtualBox screenshots ([round12_02_empty_rejected.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_02_empty_rejected.png), [round12_05_terminal.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_05_terminal.png), [round12_06_settings.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_06_settings.png)) confirm lock screen, menubar (`2:09 PM` / `2:10 PM`), and Clock widget share matching local civil time.
