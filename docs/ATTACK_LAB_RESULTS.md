# KashOS Attack Lab Results (Generated)

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
Allowed claim: *resists the specific attacks tested below; known limits listed in `docs/WHAT_THIS_CANNOT_PROTECT.md`.*

| Area / Gate | Status | Key Measured Results | Evidence |
|---|---|---|---|
| Hostile Apps (`c1..c9`) | `REAL-PROVEN` | capgraph=`None`, pos_ctrl=`None`, ui_p95=`n/a`, wipe_nz=`0` | `evidence/apps/hostile_result.json` |
| Crypto Hygiene Audit (`G-CRYPTO-AUDIT`) | `REAL-PROVEN` | zeroize=26, ct=23, rng=84, xor_hits=0, dbg_secret=0 | `evidence/r16/G-CRYPTO-AUDIT/result.json` |
| Cold-Boot / RAM Zeroize & USB Airlock (`R13-4`) | `REAL-PROVEN` | pmemsave before=2 after=0 pos_ctrl=254, dhcp_leaks=0 | `evidence/r13_4/result.json` |
| WSL Forensic Carvers (`strings`/`binwalk`/`scalpel`/`bulk_extractor`) | `REAL-PROVEN` | real_hits=(0,0,0,0), ctrl=(1,1), ent=7.9998 bpb | `evidence/q12/G-ATTACK-LAB-FORENSICS/result.json` |
| Malicious `.deb` Corpus (`G-DEB-PARSE`) | `REAL-PROVEN` | cases=16, forbid_unsafe=True, pc_rejected=True | `evidence/q7/G-DEB-PARSE/result.json` |

## Items Still `NOT-RUN`
- 30-minute continuous NIC packet capture for zero unsolicited traffic (`G-NO-UNSOLICITED-TRAFFIC`).
- Independent third-party cryptographic and code audit (`docs/AUDIT_PACK.md`).
- Full-disk random-fill entropy carving after live installer A2 wipe.
