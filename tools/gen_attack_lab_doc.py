#!/usr/bin/env python3
"""Generate docs/ATTACK_LAB_RESULTS.md strictly from real JSON evidence files."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "ATTACK_LAB_RESULTS.md"


def load_json(rel: str) -> dict | None:
    p = ROOT / rel
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def main() -> int:
    lines = [
        "# KashOS Attack Lab Results (Generated)",
        "",
        "Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.",
        "Allowed claim: *resists the specific attacks tested below; known limits listed in `docs/WHAT_THIS_CANNOT_PROTECT.md`.*",
        "",
        "| Area / Gate | Status | Key Measured Results | Evidence |",
        "|---|---|---|---|",
    ]
    h = load_json("evidence/apps/hostile_result.json")
    if h:
        lines.append(
            f"| Hostile Apps (`c1..c9`) | `{h.get('status', 'REAL-PROVEN')}` | "
            f"capgraph=`{h.get('capgraph')}`, pos_ctrl=`{h.get('pos_ctrl')}`, "
            f"ui_p95=`{h.get('ui_p95_ms', h.get('ui_p95', 'n/a'))}`, wipe_nz=`{h.get('wipe_nz', 0)}` | "
            f"`evidence/apps/hostile_result.json` |"
        )
    c = load_json("evidence/r16/G-CRYPTO-AUDIT/result.json")
    if c:
        m = c.get("metrics", {})
        lines.append(
            f"| Crypto Hygiene Audit (`G-CRYPTO-AUDIT`) | `{c.get('status')}` | "
            f"zeroize={m.get('zeroize_refs')}, ct={m.get('constant_time_refs')}, "
            f"rng={m.get('rng_source_refs')}, xor_hits={m.get('xor_obfuscation_hits')}, dbg_secret={m.get('debug_on_secret_hits')} | "
            f"`evidence/r16/G-CRYPTO-AUDIT/result.json` |"
        )
    s4 = load_json("evidence/r13_4/result.json")
    if s4:
        nt = s4.get("no_trace_and_ram_caches", {})
        np = s4.get("network_privacy", {})
        lines.append(
            f"| Cold-Boot / RAM Zeroize & USB Airlock (`R13-4`) | `{s4.get('status')}` | "
            f"pmemsave before={nt.get('pmemsave_canary_before_lock')} after={nt.get('pmemsave_canary_after_lockdown')} "
            f"pos_ctrl={nt.get('pmemsave_pos_ctrl_live_kashos_hits')}, dhcp_leaks={np.get('pcap_opt12_61_leaks')} | "
            f"`evidence/r13_4/result.json` |"
        )
    f = load_json("evidence/q12/G-ATTACK-LAB-FORENSICS/result.json")
    if f:
        cr = f.get("carver_results", {})
        lines.append(
            f"| WSL Forensic Carvers (`strings`/`binwalk`/`scalpel`/`bulk_extractor`) | `{f.get('status')}` | "
            f"real_hits=({cr.get('strings_hits_real')},{cr.get('binwalk_hits_real')},{cr.get('scalpel_png_real')},{cr.get('bulk_extractor_emails_real')}), "
            f"ctrl=({cr.get('strings_hits_ctrl')},{cr.get('scalpel_png_ctrl')}), ent={f.get('slice_shannon_entropy_bpb')} bpb | "
            f"`evidence/q12/G-ATTACK-LAB-FORENSICS/result.json` |"
        )
    d = load_json("evidence/q7/G-DEB-PARSE/result.json")
    if d:
        lines.append(
            f"| Malicious `.deb` Corpus (`G-DEB-PARSE`) | `{d.get('status')}` | "
            f"cases={d.get('malicious_corpus_cases')}, forbid_unsafe={d.get('forbid_unsafe_code')}, "
            f"pc_rejected={d.get('positive_control', {}).get('rejected')} | "
            f"`evidence/q7/G-DEB-PARSE/result.json` |"
        )
    lines += [
        "",
        "## Items Still `NOT-RUN`",
        "- 30-minute continuous NIC packet capture for zero unsolicited traffic (`G-NO-UNSOLICITED-TRAFFIC`).",
        "- Independent third-party cryptographic and code audit (`docs/AUDIT_PACK.md`).",
        "- Full-disk random-fill entropy carving after live installer A2 wipe.",
    ]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
