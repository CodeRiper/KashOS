#!/usr/bin/env python3
"""S9 gate: Honest IOMMU, entropy, and software-TPM reporting."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
IOMMU = ROOT / "kash-os-v0.3/kash-os/pd/rootserver/src/p10_iommu.rs"
ENTROPY = ROOT / "kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs"
P9 = ROOT / "kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs"
TRUST = ROOT / "kash-os-v0.3/kash-os/crates/kash-trust/src/lib.rs"


def main() -> int:
    findings = []

    iommu_txt = IOMMU.read_text(encoding="utf-8")
    if "blocked by VT-d" in iommu_txt:
        findings.append("p10_iommu.rs: claims 'blocked by VT-d' without issuing real DMA or observing a fault")
    if "IOMMU DMA isolation: SUCCESS" in iommu_txt:
        findings.append("p10_iommu.rs: unconditionally prints 'IOMMU DMA isolation: SUCCESS' even when KernelIOMMU=OFF")

    ent_txt = ENTROPY.read_text(encoding="utf-8")
    if "SP 800-90B verified" in ent_txt:
        findings.append("pd_rt/src/entropy.rs: claims 'SP 800-90B verified' on no-RDRAND SHA-256 fallback output")
    if "has_hw_entropy()" not in ent_txt or "fill_hw_entropy_checked" not in ent_txt:
        findings.append("pd_rt/src/entropy.rs: missing has_hw_entropy() / fill_hw_entropy_checked() gate for new volume keys on no-RDRAND CPUs")

    p9_txt = P9.read_text(encoding="utf-8")
    trust_txt = TRUST.read_text(encoding="utf-8")
    if "software stub" not in trust_txt.lower() and "software stub" not in p9_txt.lower():
        findings.append("p9_hardware.rs / kash-trust/src/lib.rs: software TPM fallback is not labeled 'software stub'")

    if findings:
        print(f"S9 FAIL ({len(findings)} finding(s)):")
        for f in findings:
            print(f"  - {f}")
        return 1

    print("S9 PASS: IOMMU, entropy, and software-TPM stub messages are honest")
    return 0


if __name__ == "__main__":
    sys.exit(main())
