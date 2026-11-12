# Milestone M12 Report: Applications (Honest STUB Ledger)

**Date:** 2026-11-12  
**Status:** STUB

---

## 1. Current State
- `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs` previously printed hardcoded terminal, file, killswitch, HTTP, and updater strings inside `rootserver`.
- Those hardcoded prints were removed and replaced with `[M12] STUB: terminal/files/settings/browser/updater PD IPC not implemented`.
- In `kash-ui (2)/kash-ui/crates/kash-ui/src/apps/secpanes.rs`, UI kill switches remain honestly labeled `"UI preference only (not enforced)"` until wired to real seL4 CNode revocation via IPC. `net.rs` uses `UrlPolicy` (removed false driver claims).

---

## 2. Raw Serial Output (`tests/qemu_serial.log:230-233`)
```
-----------------------------------------------------------------
  KashOS Milestone M12: Usable Applications (STUB)
-----------------------------------------------------------------
[M12] STUB: terminal/files/settings/browser/updater PD IPC not implemented
```

---

## 3. Gaps Required for `REAL`
- Wire Terminal, Files, Settings, Browser, and Updater as unprivileged domains / IPC clients communicating with real seL4 services (`cellmgr`, `storage`, `netvm`).
