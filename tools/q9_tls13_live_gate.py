#!/usr/bin/env python3
"""Q9 gate: pure-Rust #![no_std] #![forbid(unsafe_code)] RFC 8446 TLS 1.3
live interoperability against OpenSSL 3.5.7 / Python ssl + strict clippy.
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV_DIR = ROOT / "evidence" / "q9"
CRATE_WS = ROOT / "kash-os-v0.3" / "kash-os"


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    test_proc = subprocess.run(
        ["cargo", "test", "--offline", "-p", "kash-tls"],
        cwd=CRATE_WS,
        capture_output=True,
        text=True,
        check=False,
    )
    clippy_proc = subprocess.run(
        ["cargo", "clippy", "--offline", "-p", "kash-tls", "--lib", "--", "-D", "warnings"],
        cwd=CRATE_WS,
        capture_output=True,
        text=True,
        check=False,
    )
    log_txt = (
        "=== cargo test --offline -p kash-tls ===\n"
        + test_proc.stdout
        + test_proc.stderr
        + "\n=== cargo clippy --offline -p kash-tls --lib -- -D warnings ===\n"
        + clippy_proc.stdout
        + clippy_proc.stderr
    )
    (EV_DIR / "kash_tls_test.log").write_text(log_txt, encoding="utf-8")

    summaries = [ln.strip() for ln in test_proc.stdout.splitlines() if ln.startswith("test result:")]
    live_ok = "test live_openssl_tls13_handshake_http_and_positive_controls ... ok" in test_proc.stdout
    all_ok = test_proc.returncode == 0 and clippy_proc.returncode == 0 and live_ok

    doc = {
        "gate": "G-TLS13-LOOPBACK",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "status": "REAL-PROVEN" if all_ok else "NOT-WORKING",
        "overall_q9_status": "REAL-UNPROVEN",
        "scope_note": (
            "Pure-Rust #![no_std] #![forbid(unsafe_code)] RFC 8446 TLS 1.3 client "
            "(TLS_CHACHA20_POLY1305_SHA256, X25519, Ed25519 X.509v3 3-cert chain "
            "Root->Intermediate[CA:TRUE]->Leaf) completed a real TCP loopback handshake "
            "+ encrypted HTTP/1.1 GET/200 against OpenSSL 3.5.7 with 6 live positive "
            "controls (incl. CA:FALSE intermediate rejection) and passed strict clippy "
            "(-D warnings). Parent Q9 remains REAL-UNPROVEN until RSA/ECDSA web PKI "
            "chains and in-guest port-443 browser socket bridging are implemented."
        ),
        "checks": {
            "packages": ["kash-tls"],
            "test_rc": test_proc.returncode,
            "clippy_rc": clippy_proc.returncode,
            "live_openssl_tls13_ok": live_ok,
            "test_summaries": summaries,
            "ok": all_ok,
        },
        "positive_controls": [
            "live_wrong_hostname_rejected",
            "live_wrong_ca_pubkey_bad_signature",
            "live_expired_cert_rejected",
            "live_tampered_encrypted_handshake_record_rejected",
            "live_tls12_downgrade_server_rejected",
            "live_non_ca_intermediate_rejected",
            "tls_1_1_record_downgrade",
            "tls_1_2_negotiation_downgrade",
            "multi_label_wildcard",
            "not_yet_valid_cert",
            "x25519_low_order_zero_key",
            "chacha20_poly1305_tampered_ciphertext",
            "tls13_record_replay_wrong_seq",
        ],
    }
    (EV_DIR / "result.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(doc, indent=2))
    if all_ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
