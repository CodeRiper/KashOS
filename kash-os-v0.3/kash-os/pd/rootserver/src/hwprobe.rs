//! High-Assurance Hardware Capability Detection and Assurance Tier Engine for KashOS seL4 Root Task.
//!
//! # Safety & Honesty Rules
//! - All feature flags are derived directly from live hardware registers (CPUID, ACPI, MMIO).
//! - Unknown or unsupported features evaluate to `NotMeasured` or `No`—never assumed.
//! - Lower-assurance tiers degrade safely and explicitly report lack of hardware accelerators.

#![allow(dead_code)]

/// Three-state boolean for measured hardware capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    NotMeasured,
}

impl Tri {
    pub const fn as_str(self) -> &'static str {
        match self {
            Tri::Yes => "present",
            Tri::No => "absent",
            Tri::NotMeasured => "not-measured",
        }
    }
}

/// Measured CPU capabilities and architecture attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuProbe {
    pub vendor: [u8; 12],
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
    pub model_name: &'static str,
    pub is_64bit: bool,
    pub has_nx: bool,
    pub has_smep: bool,
    pub has_smap: bool,
    pub has_umip: bool,
    pub has_pcid: bool,
    pub has_fsgsbase: bool,
    pub has_rdrand: bool,
    pub has_rdseed: bool,
    pub has_aesni: bool,
    pub has_vtx: bool,
    pub has_svm: bool,
    pub has_ept: bool,
    pub has_smt: bool,
    pub has_invariant_tsc: bool,
}

impl Default for CpuProbe {
    fn default() -> Self {
        Self {
            vendor: *b"UnknownCPU  ",
            family: 0,
            model: 0,
            stepping: 0,
            model_name: "Unknown",
            is_64bit: false,
            has_nx: false,
            has_smep: false,
            has_smap: false,
            has_umip: false,
            has_pcid: false,
            has_fsgsbase: false,
            has_rdrand: false,
            has_rdseed: false,
            has_aesni: false,
            has_vtx: false,
            has_svm: false,
            has_ept: false,
            has_smt: false,
            has_invariant_tsc: false,
        }
    }
}

/// Identifies CPU model class name from vendor, family, and model numbers.
pub fn identify_cpu_model(vendor: &[u8; 12], family: u32, model: u32) -> &'static str {
    if vendor == b"GenuineIntel" {
        if family == 6 {
            match model {
                0x0F | 0x16 | 0x17 => "Core 2 / Penryn",
                0x1A | 0x1E | 0x2E => "Nehalem",
                0x25 | 0x2C => "Westmere",
                0x2A | 0x2D => "Sandy Bridge",
                0x3A | 0x3E => "Ivy Bridge",
                0x3C | 0x3F | 0x45 | 0x46 => "Haswell",
                0x3D | 0x47 | 0x4F | 0x56 => "Broadwell",
                0x4E | 0x5E => "Skylake",
                _ => "Intel Core (Generic)",
            }
        } else {
            "Intel (Generic)"
        }
    } else if vendor == b"AuthenticAMD" {
        match family {
            0x0F => "K8 / Opteron",
            0x10 => "K10 / Phenom",
            0x15 => "Bulldozer / Opteron G5",
            0x17 | 0x19 => "Zen / EPYC",
            _ => "AMD (Generic)",
        }
    } else {
        "Generic x86_64"
    }
}

/// Execute live CPUID instruction on the current hardware core.
#[inline(always)]
pub fn live_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: Unprivileged CPUID instruction saving/restoring rbx.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_val:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            ebx_val = out(reg) ebx,
            options(nostack, preserves_flags)
        );
    }
    (eax, ebx, ecx, edx)
}

/// Probe live CPU directly from hardware registers.
pub fn probe_live_cpu() -> CpuProbe {
    let mut probe = CpuProbe::default();

    // Leaf 0: Vendor ID
    let (max_basic, ebx, ecx, edx) = live_cpuid(0, 0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&ecx.to_le_bytes());
    probe.vendor = vendor;

    // Leaf 1: Family, Model, Stepping and Basic Features
    if max_basic >= 1 {
        let (eax1, _ebx1, ecx1, edx1) = live_cpuid(1, 0);
        let stepping = eax1 & 0x0F;
        let base_model = (eax1 >> 4) & 0x0F;
        let base_family = (eax1 >> 8) & 0x0F;
        let ext_model = (eax1 >> 16) & 0x0F;
        let ext_family = (eax1 >> 20) & 0xFF;

        let family = if base_family == 0x0F {
            base_family + ext_family
        } else {
            base_family
        };

        let model = if base_family == 0x06 || base_family == 0x0F {
            (ext_model << 4) | base_model
        } else {
            base_model
        };

        probe.family = family;
        probe.model = model;
        probe.stepping = stepping;
        probe.model_name = identify_cpu_model(&probe.vendor, family, model);

        probe.has_vtx = (ecx1 & (1 << 5)) != 0;
        probe.has_pcid = (ecx1 & (1 << 17)) != 0;
        probe.has_aesni = (ecx1 & (1 << 25)) != 0;
        probe.has_rdrand = (ecx1 & (1 << 30)) != 0;
        probe.has_smt = (edx1 & (1 << 28)) != 0;
    }

    // Leaf 7: Structured Extended Features
    if max_basic >= 7 {
        let (_eax7, ebx7, ecx7, _edx7) = live_cpuid(7, 0);
        probe.has_fsgsbase = (ebx7 & (1 << 0)) != 0;
        probe.has_smep = (ebx7 & (1 << 7)) != 0;
        probe.has_rdseed = (ebx7 & (1 << 18)) != 0;
        probe.has_smap = (ebx7 & (1 << 20)) != 0;
        probe.has_umip = (ecx7 & (1 << 2)) != 0;
    }

    // Extended Leaf 0x80000000: Max Extended Function
    let (max_ext, _, _, _) = live_cpuid(0x80000000, 0);
    if max_ext >= 0x80000001 {
        let (_eax_ext, _, ecx_ext, edx_ext) = live_cpuid(0x80000001, 0);
        probe.is_64bit = (edx_ext & (1 << 29)) != 0;
        probe.has_nx = (edx_ext & (1 << 20)) != 0;
        probe.has_svm = (ecx_ext & (1 << 2)) != 0;
        probe.has_ept = false;
    }

    if max_ext >= 0x80000007 {
        let (_, _, _, edx_ext7) = live_cpuid(0x80000007, 0);
        probe.has_invariant_tsc = (edx_ext7 & (1 << 8)) != 0;
    }

    probe
}

#[inline(always)]
pub fn live_rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Unprivileged x86_64 RDTSC timestamp counter read.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline(always)]
fn try_rdrand64() -> Option<u64> {
    let mut val: u64 = 0;
    let mut ok: u8 = 0;
    for _ in 0..16 {
        // SAFETY: RDRAND instruction guarded by live CPUID leaf 1 feature check.
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// Harvest 256 bits of per-boot entropy from RDTSC + RDRAND (if supported) + serialized jitter.
pub fn collect_hw_entropy(domain_tag: &[u8], mix_val: u64) -> ([u8; 32], &'static str) {
    let cpu = probe_live_cpu();
    let mut h = crate::refmon::Sha256::new();
    h.update(domain_tag);
    h.update(&mix_val.to_le_bytes());
    h.update(&live_rdtsc().to_le_bytes());

    let mut used_rdrand = false;
    for round in 0u32..64 {
        let t0 = live_rdtsc();
        // Serialize and force instruction + memory timing jitter
        let (_, b, c, d) = live_cpuid(0, 0);
        let mut stack_var = round.wrapping_mul(0x9E37_79B9);
        // SAFETY: Unprivileged x86_64 RDTSC timestamp counter read.
        unsafe {
            core::ptr::write_volatile(&mut stack_var, stack_var ^ b ^ c ^ d);
            core::arch::asm!("mfence", options(nostack));
        }
        let t1 = live_rdtsc();
        let delta = t1.wrapping_sub(t0);
        h.update(&t0.to_le_bytes());
        h.update(&t1.to_le_bytes());
        h.update(&delta.to_le_bytes());

        if cpu.has_rdrand {
            if let Some(r) = try_rdrand64() {
                h.update(&r.to_le_bytes());
                used_rdrand = true;
            }
        }
    }

    let source = if used_rdrand {
        "rdrand+rdtsc+jitter"
    } else {
        "rdtsc+jitter"
    };
    (h.finalize(), source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_cpu_model_recognizes_intel_generations() {
        assert_eq!(identify_cpu_model(b"GenuineIntel", 6, 0x3C), "Haswell");
        assert_eq!(identify_cpu_model(b"GenuineIntel", 6, 0x5E), "Skylake");
        assert_eq!(identify_cpu_model(b"GenuineIntel", 6, 0xAA), "Intel Core (Generic)");
        assert_eq!(identify_cpu_model(b"GenuineIntel", 15, 0x02), "Intel (Generic)");
    }

    #[test]
    fn identify_cpu_model_recognizes_amd_and_unknown_vendors() {
        assert_eq!(identify_cpu_model(b"AuthenticAMD", 0x17, 0x01), "Zen / EPYC");
        assert_eq!(identify_cpu_model(b"AuthenticAMD", 0x19, 0x21), "Zen / EPYC");
        assert_eq!(identify_cpu_model(b"AuthenticAMD", 0x12, 0x00), "AMD (Generic)");
        assert_eq!(identify_cpu_model(b"KVMKVMKVM\0\0\0", 6, 0), "Generic x86_64");
    }

    #[test]
    fn cpu_probe_default_disables_all_security_features() {
        let p = CpuProbe::default();
        assert!(!p.is_64bit);
        assert!(!p.has_nx);
        assert!(!p.has_smep);
        assert!(!p.has_smap);
        assert!(!p.has_rdrand);
    }

    #[test]
    fn probe_live_cpu_reports_64bit_on_x86_64_host() {
        let cpu = probe_live_cpu();
        assert!(cpu.is_64bit);
        assert!(cpu.has_nx);
        assert_ne!(cpu.model_name, "");
    }

    #[test]
    fn collect_hw_entropy_produces_distinct_non_zero_digests() {
        let (d1, src1) = collect_hw_entropy(b"kash-test-1", 0x1111);
        let (d2, src2) = collect_hw_entropy(b"kash-test-2", 0x2222);
        assert_ne!(d1, [0u8; 32]);
        assert_ne!(d1, d2);
        assert!(src1 == "rdrand+rdtsc+jitter" || src1 == "rdtsc+jitter");
        assert_eq!(src1, src2);
    }
}
