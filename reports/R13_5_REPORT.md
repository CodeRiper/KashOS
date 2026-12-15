# KashOS Round 13 Milestone `R13-5` Report (Part 6 Users, Multi-User Zones & Real CLI)

- **Baseline:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
- **Date:** 2026-12-09
- **Status Summary:** `R13-5` verified (`REAL-PROVEN` across host unit tests, positive controls, QEMU TCG, and VirtualBox 7.2 EFI).

---

## 1. What Changed

1. **AEAD `/system` User Store & Per-User Secret-Keyed Zones (`kashfs/src/users.rs`):**
   - Implemented `UserAccountStore` persisted via `XChaCha20-Poly1305` (`kashfs-system-accounts-v1`) in `/system_accounts.kfs`, supporting first-run admin setup, optional 2FA keyfile digests, `useradd`, `userdel`, `usermod`, `passwd`, `passwd --duress`, encrypted `last` history (`set_last_enabled`), 5-minute (`300 s`) admin-only `sudo` enforcement, and per-user encrypted zones keyed solely by each user's secret (`bob` and `admin` cannot decrypt `alice`'s zone without `alice`'s secret).
   - Wired `OP_POLICY_SUDO_AUTH` (`0x0212`) and `OP_POLICY_SUDO_CHECK` (`0x0213`) into `pd_rt`, `refmon_pd`, and `policy_pd` (`SUDO_MAX_AGE_MS = 300_000`), and `OP_KFS_USER_SELFTEST` (`0x0108`) into `kashfs_pd` and `ui_pd::selftest()` / `apps_pd::terminal_app`.
2. **First-Run Admin Setup Wizard (`kash-ui-core/src/{shell/lock,desktop,users}.rs`):**
   - Added `Desktop::set_first_run_required(bool)` + `Desktop::first_run_blocked()` enforcing that `Desktop::enter()` refuses entry when `first_run_pending || !users.has_admin()`, displaying an interactive First-Run Admin Setup UI with passphrase strength meter and optional 2FA keyfile token.
3. **Full Part 6 CLI & Mini Scripting Shell (`kash-ui-core/src/{hash,apps/terminal,apps/term_ext}.rs`):**
   - Pure-Rust FIPS 180-4 SHA-256 and BLAKE3-256 (`kash-ui-core/src/hash.rs`).
   - Added scripting support in `ShellState`: `$VAR`/`${VAR}`/`$?` variables, `if ...; then ...; [else ...;] fi`, `for ... in ...; do ...; done`, `&&`/`||`, `test`/`[ ... ]`, aliases, pipes, and redirects.
   - Added Part 6 command set backed by live `SysBackend`/`SysFacts`/`Vfs`/`Users` and per-user `/Users/<login>` VFS isolation: `useradd`, `userdel`, `usermod`, `su`, admin+TTL `sudo`, `groups`, `who`, `last [--disable|--enable]`, `rmdir`, `tee`, `ln`, `sort`, `uniq`, `cut`, `tr`, `diff`, `du`, `df`, `file`, `xxd`, `sha256sum`, `b3sum`, `shred`, `kill`, `lscpu`, `lspci`, `lsusb`, `lsblk`, `mount`, `umount`, `sync`, `alias`, `man`, `protections`, `audit`, `net up/down`, `usb list/allow/deny`, `install`, `uninstall`.
   - Upgraded `tools/no_fake_check.py` `UI-CANNED-OUTPUT` across `terminal.rs` and `term_ext.rs` with positive control in `tests/test_no_fake_check.py` (`7/7`).

---

## 2. Gate Table

| Gate | Requirement | Status | Positive Control | Evidence |
|---|---|---|---|---|
| `G-USR-KASHFS` | AEAD `/system` account DB + 3-user isolation (`bob` & `admin` denied `alice`) + 5-min admin `sudo` | `REAL-PROVEN` | `--features no-user-zone-isolation` exits `101` | `cargo test -p kashfs --lib users --offline` (`4 passed`), `tests/r13_5_users_cli_test.py` (`qemu_multiuser_pd_ipc_selftest=true`, `vbox_multiuser_pd_ipc_selftest=true`) |
| `G-USR-FIRSTRUN` | No desktop entry without an account; First-Run Admin Wizard w/ strength meter + 2FA keyfile | `REAL-PROVEN` | `Desktop::enter()` blocked until first admin created (`test-bypass` positive control) | `first_run_blocks_desktop_until_admin_created` (`kash-ui-core` `170 passed`) |
| `G-CLI-PART6` | Scripting (`if`/`for`/vars/`$?`) & full Part 6 CLI without canned outputs (`UI-CANNED-OUTPUT`) | `REAL-PROVEN` | `tests/test_no_fake_check.py` (`7/7` planted linter violations caught) | `evidence/r13_5/tty3_users_cli.png`, `evidence/r13_5/terminal_app.png`, `evidence/r13_5/vbox_users_cli.png` |
| `G-R13-5-VIDEO` | Real VirtualBox 7.2 walkthrough (`60–120 s`: boot, unlock, mouse, tty3 `useradd`/`ls`/`ps`, all 9 Dock apps, F12 lock) | `REAL-PROVEN` | Keyframes verified via `read_file` | `evidence/video/R13_5.mp4` (`95.47 s`, `1,584,196 B`) |

---

## 3. Reproduction Commands (Windows)

```powershell
cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml -p kashfs --lib users --offline
cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml -p kashfs --lib users --features no-user-zone-isolation --offline
cargo test --manifest-path kash-ui\kash-ui\Cargo.toml -p kash-ui-core --offline
python -m unittest tests\test_no_fake_check.py
python -u tools\build_rust_rootserver.py
python -u tests\r13_5_users_cli_test.py
python -u tools\record_r13_5_video.py
```

---

## 4. Screenshots & Artifacts (SHA-256)

| Artifact | SHA-256 | Notes |
|---|---|---|
| `evidence/r13_5/result.json` | — | Combined Host + QEMU TCG + VirtualBox 7.2 pass record (`REAL-PROVEN`) |
| `evidence/r13_5/qemu_desktop.png` | `1aadec379ab8d42984bdcefb5a5f762141ffba12ec8127cf5e6b4d3d5680f815` | QEMU TCG desktop baseline (`1280x800`) |
| `evidence/r13_5/tty3_users_cli.png` | `340e136a1572182a84c118333631b12d30c1d3a82d887a653eca927b314d332e` | QEMU `/dev/tty3`: `selftest` (`8 passed, 0 failed` incl. multi-user AEAD), `for` loop, `lscpu`, `ps` (11 PDs) |
| `evidence/r13_5/terminal_app.png` | `ecc6ce855c7928ddf871f08c013b4c3fe6149cf8f82e383e38f58b886c9057ef` | QEMU Dock click `.kapp` `terminal-app` (`user-selftest` -> `kashfs-pd` `PASS`) |
| `evidence/r13_5/vbox_users_cli.png` | `ce7c638f10c178a20ec61319d9e5ee0dd3b1ea52f1a6684efbf6a6c46a6bdc40` | VirtualBox 7.2 EFI `/dev/tty3`: `selftest` (`8/8`), `useradd -p ... alice Alice`, `lscpu`, `ps` |
| `evidence/video/R13_5.mp4` | `715094823aaf6f6aff06295e7bc3456c31b7e47007c016c41395c80d097d8b21` | `95.466667 s` (`1,584,196 B`) VirtualBox session video; keyframes `r13_5_kf1..3.png` verified |

---

## 5. What I Still Cannot Prove

- First-run interactive wizard persistence across a blank unformatted physical disk outside the dedicated `kash-ui-core` unit test + `kashfs::users` `/system` storage tests (`tests/r13_5_users_cli_test.py` boots in existing live-session mode for automated Dock walkthroughs).
- `R13-6` (`50–100 MB` RAM target, `evidence/ui/frametimes.csv`, 6 scaling screenshots) and `R13-7`/`R13-8` are queued next.
- Physical bare-metal x86_64 execution on target hardware (`MacBook Pro mid-2012`) requires real user hardware runs (`NOT-RUN`).
