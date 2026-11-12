# Milestone M2 Report: Hardware Capability Probe & Assurance Tiering

**Date:** 2026-11-12  
**Status:** REAL (CPUID probe + honest `"Native cells only"` when `vtx=0`, proven in QEMU & host tests)

---

## 1. What Changed
- Fixed `AssuranceTier::compute` in `kash-os-v0.3/kash-os/crates/kash-hwprobe/src/lib.rs` and `pd/rootserver/src/hwprobe.rs` so platforms with `vtx=0` evaluate `"Native cells only"` rather than `"Native+VM cells"`.
- Removed bogus CPUID `0x80000001 ECX bit 3` `has_ept` check and added explicit `svm={}` emission.
- Added `collect_hw_entropy()` (`RDTSC` + guarded `RDRAND` + serialized CPUID jitter mixed via SHA-256) and `live_rdtsc()`.

---

## 2. Exact Commands & Raw Output

### A. Host Unit Tests (`cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" -p kash-hwprobe`)
```
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

### B. Live QEMU Output (`tests/qemu_serial.log:146-151` & `evidence/m2/hwprobe.json`)
```
[hwprobe] cpu=AuthenticAMD fam=15 model=0x6b (K8 / Opteron) nx=1 smep=0 smap=0 rdrand=0 vtx=0 svm=1 ept=0
[hwprobe] iommu=absent tpm=absent secureboot=unverified fb=gop 1280x800x32 ram=457MiB
[tier] DMA unprotected | No hardware root of trust | Software entropy | Native cells only
[hwprobe-json] {"cpu":{"vendor":"AuthenticAMD","family":15,"model":107,"model_name":"K8 / Opteron","nx":true,"smep":false,"smap":false,"rdrand":false,"vtx":false,"ept":false},"iommu":"absent","tpm":"absent","secureboot":"unverified","fb":"gop 1280x800x32","ram_mib":457,"tier":["DMA unprotected","No hardware root of trust","Software entropy","Native cells only"]}
```

---

## 3. Known Gaps
- `iommu=absent`, `tpm=absent`, and `secureboot=unverified` reflect unconfigured/absent hardware security features under current QEMU + debug seL4 config.
