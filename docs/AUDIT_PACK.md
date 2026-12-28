# KashOS Independent Audit Pack (`R16-4`)

**Status of External Audit:** `NOT-RUN` (awaiting independent cryptography & microkernel review)
**Kernel Notice:** `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`

## Scope
1. **Microkernel baseline:** Upstream `seL4` tag `17.0.0`, commit `62e345c240a15671484530b4e6e069ce266c28d7`, patched strictly by `seL4-patches/0001..0005` (see `docs/ADR-kernel-patches.md`).
2. **Rootserver & PDs:** `kash-os-v0.3/kash-os/pd/*` (`rootserver`, `ui_pd`, `input_pd`, `usb_pd`, `storage_pd`, `net_pd`, `gateway_pd`, `kashfs_pd`, `refmon_pd`, `policy_pd`, `app_host`).
3. **KashFS:** `kash-os-v0.3/kash-os/crates/kashfs` (XChaCha20-Poly1305 per-4 KiB chunk AEAD, Argon2id KDF, BLAKE3 Merkle tree, Reed-Solomon parity over ciphertext, HMAC rollback record at `LBA 2040`, immediate crypto-shred on delete).
4. **ABI, TLS, Packaging & Capsule format:** `kash-app-abi` (`#![forbid(unsafe_code)]`, full-ring coalescing & overflow accounting), `kash-tls` (`#![forbid(unsafe_code)]`, RFC 8446 TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` / `X25519` / Ed25519 X.509v3 3-cert chain + HSTS), `kash-deb` (`#![forbid(unsafe_code)]`), and `kash-kapp` (Ed25519-signed `.kapp` v2 manifests). Supply-chain policy: `kash-os-v0.3/kash-os/deny.toml`.
5. **Unsafe audit ledger:** `UNSAFE.md` (`1179` per-block audited entries, `0` undocumented; verified by `py tools/audit_unsafe.py --check`).
6. **Automated static crypto hygiene:** `py tools/crypto_audit.py` → `evidence/r16/G-CRYPTO-AUDIT/result.json` (`zeroize_refs=26`, `constant_time_refs=23`, `rng_source_refs=84`, `xor_obfuscation_hits=0`, `debug_on_secret_hits=0`).

## Reproduction Commands
```powershell
py tools/fetch_sel4.py                                    # strict seL4 17.0.0 clone + 5 UTF-8 LF patches
py tools/audit_unsafe.py --check                          # per-block SAFETY audit
py tools/no_fake_check.py                                 # zero-simulation & provenance linter
py tools/verify_claims.py                                 # verify claims.json & regenerate CLAIMS.md
py tools/crypto_audit.py                                  # static crypto hygiene check
py tools/q9_tls13_live_gate.py                            # live OpenSSL 3.5.7 TLS 1.3 + 3-cert chain gate
py tools/build_rust_rootserver.py                         # build all .kapp, PDs, rootserver, loaders, image
py tests/g_ui_freeze_test.py                              # UI baseline regression gate
py tests/click_every_dock_app_test.py                     # 9/9 isolated Dock app lifecycle + zeroize
py tests/scroll_all_test.py                               # live QEMU QMP scroll gate
py tests/freeze_injection_test.py                         # input-flood & gap detector gate
py tools/q12_idle_privacy_gate.py --seconds 1800          # 30-min zero unsolicited traffic capture
py tools/verify_evidence.py                               # SHA-256 manifest verification
```
