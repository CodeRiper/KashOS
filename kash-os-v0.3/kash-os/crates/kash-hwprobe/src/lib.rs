//! High-Assurance Hardware Capability Detection and Assurance Tier Engine for KashOS.
//!
//! # Safety & Honesty Rules
//! - All feature flags are derived directly from live hardware registers (CPUID, ACPI, MMIO).
//! - Unknown or unsupported features evaluate to `NotMeasured` or `No`—never assumed.
//! - Lower-assurance tiers degrade safely and explicitly report lack of hardware accelerators.

#![no_std]

#[cfg(test)]
extern crate std;

/// Three-state boolean for measured hardware capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    /// Feature measured and confirmed present in hardware.
    Yes,
    /// Feature measured and confirmed absent.
    No,
    /// Hardware state could not be measured or is not supported.
    NotMeasured,
}

impl Tri {
    /// Format Tri as a concise string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Tri::Yes => "present",
            Tri::No => "absent",
            Tri::NotMeasured => "not-measured",
        }
    }
}

/// TPM hardware detection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmState {
    /// No TPM 2.0 interface detected in ACPI or MMIO.
    Absent,
    /// TPM 2.0 TIS (Memory-Mapped I/O at 0xFED40000) present.
    TisPresent,
    /// TPM 2.0 CRB (Command Response Buffer at 0xFED40040) present.
    CrbPresent,
    /// Interface not probed.
    Unknown,
}

impl TpmState {
    /// Format TPM status as a string.
    pub const fn as_str(self) -> &'static str {
        match self {
            TpmState::Absent => "absent",
            TpmState::TisPresent => "tpm2-tis",
            TpmState::CrbPresent => "tpm2-crb",
            TpmState::Unknown => "unknown",
        }
    }
}

/// Secure Boot enforcement status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBootState {
    /// Verified active via UEFI authenticated variable.
    Enforced,
    /// UEFI present but Secure Boot disabled by firmware.
    Disabled,
    /// Booted via BIOS; Secure Boot unavailable.
    NotApplicableBios,
    /// Firmware variable not yet probed.
    Unverified,
}

impl SecureBootState {
    /// Format Secure Boot state as a string.
    pub const fn as_str(self) -> &'static str {
        match self {
            SecureBootState::Enforced => "enforced",
            SecureBootState::Disabled => "disabled",
            SecureBootState::NotApplicableBios => "n/a(bios)",
            SecureBootState::Unverified => "unverified",
        }
    }
}

/// Display framebuffer parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bits per pixel.
    pub bpp: u8,
    /// Source interface ("gop", "vbe", "none").
    pub source: &'static str,
}

impl Default for FramebufferInfo {
    fn default() -> Self {
        Self {
            width: 0,
            height: 0,
            bpp: 0,
            source: "none",
        }
    }
}

/// Measured CPU capabilities and architecture attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuProbe {
    /// 12-byte CPU vendor string (e.g. "GenuineIntel", "AuthenticAMD").
    pub vendor: [u8; 12],
    /// CPU family identifier.
    pub family: u32,
    /// CPU model identifier.
    pub model: u32,
    /// CPU stepping identifier.
    pub stepping: u32,
    /// Human-readable model class name.
    pub model_name: &'static str,
    /// 64-bit Long Mode capability.
    pub is_64bit: bool,
    /// No-Execute (NX / XD) memory protection.
    pub has_nx: bool,
    /// Supervisor Mode Execution Prevention (SMEP).
    pub has_smep: bool,
    /// Supervisor Mode Access Prevention (SMAP).
    pub has_smap: bool,
    /// User-Mode Instruction Prevention (UMIP).
    pub has_umip: bool,
    /// Process-Context Identifiers (PCID).
    pub has_pcid: bool,
    /// FSGSBASE instructions.
    pub has_fsgsbase: bool,
    /// Hardware Random Number Generator (RDRAND).
    pub has_rdrand: bool,
    /// Hardware Seed Generator (RDSEED).
    pub has_rdseed: bool,
    /// AES New Instructions (AES-NI).
    pub has_aesni: bool,
    /// Intel Virtualization Technology (VT-x / VMX).
    pub has_vtx: bool,
    /// AMD Secure Virtual Machine (SVM).
    pub has_svm: bool,
    /// Extended Page Tables (EPT / NPT).
    pub has_ept: bool,
    /// Simultaneous Multithreading (SMT / Hyper-Threading).
    pub has_smt: bool,
    /// Invariant Time Stamp Counter (TSC).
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

/// Full hardware platform probe results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareProbe {
    /// Measured CPU capabilities.
    pub cpu: CpuProbe,
    /// IOMMU presence in ACPI tables (DMAR or IVRS).
    pub iommu: Tri,
    /// TPM hardware interface status.
    pub tpm: TpmState,
    /// Secure Boot enforcement status.
    pub secure_boot: SecureBootState,
    /// Framebuffer configuration.
    pub framebuffer: FramebufferInfo,
    /// Total usable RAM in MiB.
    pub ram_mib: u32,
}

/// Computed operational assurance tier based on measured hardware capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssuranceTier {
    /// IOMMU DMA status ("DMA protected (IOMMU)" or "DMA unprotected").
    pub dma: &'static str,
    /// Root-of-trust status ("Hardware root of trust" or "No hardware root of trust").
    pub trust: &'static str,
    /// Entropy source status ("Hardware entropy" or "Software entropy").
    pub entropy: &'static str,
    /// Isolation execution model ("Native+VM cells" or "Native cells only").
    pub cells: &'static str,
    /// Display tier ("GUI available" or "Text UI").
    pub ui: &'static str,
}

impl AssuranceTier {
    /// Compute assurance tier strictly according to Section 4.3 specification.
    pub fn compute(probe: &HardwareProbe) -> Self {
        let dma = match probe.iommu {
            Tri::Yes => "DMA protected (IOMMU)",
            Tri::No | Tri::NotMeasured => "DMA unprotected",
        };

        let trust = match probe.tpm {
            TpmState::TisPresent | TpmState::CrbPresent => "Hardware root of trust (TPM2)",
            TpmState::Absent | TpmState::Unknown => "No hardware root of trust",
        };

        let entropy = if probe.cpu.has_rdrand {
            "Hardware entropy"
        } else {
            "Software entropy"
        };

        let cells = if probe.cpu.has_vtx {
            "Native+VM cells"
        } else {
            "Native cells only"
        };

        let ui = if probe.framebuffer.width > 0 && probe.framebuffer.height > 0 {
            "GUI available"
        } else {
            "Text UI"
        };

        Self {
            dma,
            trust,
            entropy,
            cells,
            ui,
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

/// Parses CPU features using a pluggable CPUID reader function.
pub fn parse_cpuid<F>(read_cpuid: F) -> CpuProbe
where
    F: Fn(u32, u32) -> (u32, u32, u32, u32),
{
    let mut probe = CpuProbe::default();

    // Leaf 0: Vendor ID
    let (max_basic, ebx, ecx, edx) = read_cpuid(0, 0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&ecx.to_le_bytes());
    probe.vendor = vendor;

    // Leaf 1: Family, Model, Stepping and Basic Features
    if max_basic >= 1 {
        let (eax1, _ebx1, ecx1, edx1) = read_cpuid(1, 0);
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

        // ECX flags
        probe.has_vtx = (ecx1 & (1 << 5)) != 0;
        probe.has_pcid = (ecx1 & (1 << 17)) != 0;
        probe.has_aesni = (ecx1 & (1 << 25)) != 0;
        probe.has_rdrand = (ecx1 & (1 << 30)) != 0;

        // EDX flags
        probe.has_smt = (edx1 & (1 << 28)) != 0;
    }

    // Leaf 7: Structured Extended Features
    if max_basic >= 7 {
        let (_eax7, ebx7, ecx7, _edx7) = read_cpuid(7, 0);
        probe.has_fsgsbase = (ebx7 & (1 << 0)) != 0;
        probe.has_smep = (ebx7 & (1 << 7)) != 0;
        probe.has_rdseed = (ebx7 & (1 << 18)) != 0;
        probe.has_smap = (ebx7 & (1 << 20)) != 0;
        probe.has_umip = (ecx7 & (1 << 2)) != 0;
    }

    // Extended Leaf 0x80000000: Max Extended Function
    let (max_ext, _, _, _) = read_cpuid(0x80000000, 0);
    if max_ext >= 0x80000001 {
        let (_eax_ext, _, ecx_ext, edx_ext) = read_cpuid(0x80000001, 0);
        probe.is_64bit = (edx_ext & (1 << 29)) != 0;
        probe.has_nx = (edx_ext & (1 << 20)) != 0;
        probe.has_svm = (ecx_ext & (1 << 2)) != 0;
        probe.has_ept = false; // Ring 3 CPUID cannot measure VT-x EPT MSR capabilities
    }

    if max_ext >= 0x80000007 {
        let (_, _, _, edx_ext7) = read_cpuid(0x80000007, 0);
        probe.has_invariant_tsc = (edx_ext7 & (1 << 8)) != 0;
    }

    probe
}

/// Execute live CPUID instruction on the current hardware core.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn live_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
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
#[cfg(target_arch = "x86_64")]
pub fn probe_live_cpu() -> CpuProbe {
    parse_cpuid(live_cpuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Recorded CPUID data for 5 QEMU CPU models:
    // 1. qemu64 (basic baseline 64-bit CPU)
    // 2. Nehalem (Intel Family 6, Model 0x1A)
    // 3. Haswell (Intel Family 6, Model 0x3C, SMEP=1, RDRAND=1, AES-NI=1)
    // 4. core2duo (Intel Family 6, Model 0x0F)
    // 5. Opteron_G5 (AMD Family 0x15, SVM=1)

    fn cpuid_qemu64(leaf: u32, _sub: u32) -> (u32, u32, u32, u32) {
        match leaf {
            0 => (13, 0x756e6547, 0x6c65746e, 0x49656e69), // "GenuineIntel"
            1 => (0x00000623, 0x00010800, 0x80002001, 0x078bfbfd), // no VMX (bit 5=0), no RDRAND (bit 30=0)
            7 => (0, 0, 0, 0), // no SMEP/SMAP/UMIP
            0x80000000 => (0x80000008, 0, 0, 0),
            0x80000001 => (0, 0, 0, 0x20100800), // 64-bit=1, NX=1
            0x80000007 => (0, 0, 0, 0x00000100), // Invariant TSC
            _ => (0, 0, 0, 0),
        }
    }

    fn cpuid_nehalem(leaf: u32, _sub: u32) -> (u32, u32, u32, u32) {
        match leaf {
            0 => (11, 0x756e6547, 0x6c65746e, 0x49656e69), // "GenuineIntel"
            1 => (0x000106a5, 0x00020800, 0x0098e3fd, 0xbfebfbff), // family 6, model 0x1a (26), VMX=1
            7 => (0, 0, 0, 0), // Nehalem has no SMEP/SMAP
            0x80000000 => (0x80000008, 0, 0, 0),
            0x80000001 => (0, 0, 0x00000001, 0x28100800), // 64-bit=1, NX=1
            0x80000007 => (0, 0, 0, 0x00000100), // Invariant TSC
            _ => (0, 0, 0, 0),
        }
    }

    fn cpuid_haswell(leaf: u32, _sub: u32) -> (u32, u32, u32, u32) {
        match leaf {
            0 => (13, 0x756e6547, 0x6c65746e, 0x49656e69), // "GenuineIntel"
            1 => (0x000306c3, 0x00040800, 0x7fbae3ff, 0xbfebfbff), // family 6, model 0x3c (60), VMX=1, RDRAND=1, AES-NI=1
            7 => (0, 0x000002fb, 0, 0), // SMEP=1 (bit 7), FSGSBASE=1 (bit 0)
            0x80000000 => (0x80000008, 0, 0, 0),
            0x80000001 => (0, 0, 0x00000021, 0x2c100800), // 64-bit=1, NX=1
            0x80000007 => (0, 0, 0, 0x00000100),
            _ => (0, 0, 0, 0),
        }
    }

    fn cpuid_core2duo(leaf: u32, _sub: u32) -> (u32, u32, u32, u32) {
        match leaf {
            0 => (10, 0x756e6547, 0x6c65746e, 0x49656e69), // "GenuineIntel"
            1 => (0x000006fb, 0x00020800, 0x0000e3fd, 0xbfebfbff), // family 6, model 0x0f (15), VMX=1
            7 => (0, 0, 0, 0),
            0x80000000 => (0x80000008, 0, 0, 0),
            0x80000001 => (0, 0, 0x00000001, 0x20100800), // 64-bit=1, NX=1
            0x80000007 => (0, 0, 0, 0),
            _ => (0, 0, 0, 0),
        }
    }

    fn cpuid_opteron_g5(leaf: u32, _sub: u32) -> (u32, u32, u32, u32) {
        match leaf {
            0 => (13, 0x68747541, 0x444d4163, 0x69746e65), // "AuthenticAMD"
            1 => (0x00600f20, 0x00040800, 0x1e98220b, 0x178bfbff), // family 0x15 (21), SVM=1 in ext
            7 => (0, 0x00000008, 0, 0), // BMI1
            0x80000000 => (0x8000001e, 0, 0, 0),
            0x80000001 => (0x00600f20, 0, 0x01ebfbff, 0x2fd3fbff), // 64-bit=1, NX=1, SVM=1 (ecx bit 2)
            0x80000007 => (0, 0, 0, 0x00000100),
            _ => (0, 0, 0, 0),
        }
    }

    #[test]
    fn test_qemu64_probe() {
        let cpu = parse_cpuid(cpuid_qemu64);
        assert_eq!(&cpu.vendor, b"GenuineIntel");
        assert!(cpu.is_64bit);
        assert!(cpu.has_nx);
        assert!(!cpu.has_vtx);
        assert!(!cpu.has_smep);
        assert!(!cpu.has_rdrand);

        let hw = HardwareProbe {
            cpu,
            iommu: Tri::No,
            tpm: TpmState::Absent,
            secure_boot: SecureBootState::NotApplicableBios,
            framebuffer: FramebufferInfo { width: 1024, height: 768, bpp: 32, source: "vbe" },
            ram_mib: 512,
        };
        let tier = AssuranceTier::compute(&hw);
        assert_eq!(tier.cells, "Native cells only");
        assert_eq!(tier.entropy, "Software entropy");
        assert_eq!(tier.dma, "DMA unprotected");
        assert_eq!(tier.trust, "No hardware root of trust");
    }

    #[test]
    fn test_nehalem_probe() {
        let cpu = parse_cpuid(cpuid_nehalem);
        assert_eq!(&cpu.vendor, b"GenuineIntel");
        assert_eq!(cpu.family, 6);
        assert_eq!(cpu.model, 0x1A);
        assert_eq!(cpu.model_name, "Nehalem");
        assert!(cpu.is_64bit);
        assert!(cpu.has_nx);
        assert!(cpu.has_vtx);
        assert!(!cpu.has_smep);
        assert!(!cpu.has_rdrand);

        let hw = HardwareProbe {
            cpu,
            iommu: Tri::No,
            tpm: TpmState::Absent,
            secure_boot: SecureBootState::NotApplicableBios,
            framebuffer: FramebufferInfo { width: 1024, height: 768, bpp: 32, source: "vbe" },
            ram_mib: 512,
        };
        let tier = AssuranceTier::compute(&hw);
        assert_eq!(tier.cells, "Native+VM cells");
        assert_eq!(tier.entropy, "Software entropy");
        assert_eq!(tier.dma, "DMA unprotected");
    }

    #[test]
    fn test_haswell_probe() {
        let cpu = parse_cpuid(cpuid_haswell);
        assert_eq!(&cpu.vendor, b"GenuineIntel");
        assert_eq!(cpu.family, 6);
        assert_eq!(cpu.model, 0x3C);
        assert_eq!(cpu.model_name, "Haswell");
        assert!(cpu.is_64bit);
        assert!(cpu.has_nx);
        assert!(cpu.has_vtx);
        assert!(cpu.has_smep);
        assert!(cpu.has_rdrand);
        assert!(cpu.has_aesni);

        let hw = HardwareProbe {
            cpu,
            iommu: Tri::Yes,
            tpm: TpmState::TisPresent,
            secure_boot: SecureBootState::Enforced,
            framebuffer: FramebufferInfo { width: 1280, height: 800, bpp: 32, source: "gop" },
            ram_mib: 2048,
        };
        let tier = AssuranceTier::compute(&hw);
        assert_eq!(tier.cells, "Native+VM cells");
        assert_eq!(tier.entropy, "Hardware entropy");
        assert_eq!(tier.dma, "DMA protected (IOMMU)");
        assert_eq!(tier.trust, "Hardware root of trust (TPM2)");
    }

    #[test]
    fn test_core2duo_probe() {
        let cpu = parse_cpuid(cpuid_core2duo);
        assert_eq!(&cpu.vendor, b"GenuineIntel");
        assert_eq!(cpu.family, 6);
        assert_eq!(cpu.model, 0x0F);
        assert_eq!(cpu.model_name, "Core 2 / Penryn");
        assert!(cpu.is_64bit);
        assert!(cpu.has_nx);
        assert!(cpu.has_vtx);
        assert!(!cpu.has_smep);

        let hw = HardwareProbe {
            cpu,
            iommu: Tri::No,
            tpm: TpmState::Absent,
            secure_boot: SecureBootState::NotApplicableBios,
            framebuffer: FramebufferInfo::default(),
            ram_mib: 256,
        };
        let tier = AssuranceTier::compute(&hw);
        assert_eq!(tier.ui, "Text UI");
    }

    #[test]
    fn test_opteron_g5_probe() {
        let cpu = parse_cpuid(cpuid_opteron_g5);
        assert_eq!(&cpu.vendor, b"AuthenticAMD");
        assert_eq!(cpu.family, 21);
        assert_eq!(cpu.model_name, "Bulldozer / Opteron G5");
        assert!(cpu.is_64bit);
        assert!(cpu.has_nx);
        assert!(cpu.has_svm);
        assert!(!cpu.has_vtx);

        let hw = HardwareProbe {
            cpu,
            iommu: Tri::No,
            tpm: TpmState::Absent,
            secure_boot: SecureBootState::NotApplicableBios,
            framebuffer: FramebufferInfo { width: 1024, height: 768, bpp: 32, source: "vbe" },
            ram_mib: 1024,
        };
        let tier = AssuranceTier::compute(&hw);
        assert_eq!(tier.cells, "Native cells only");
    }

    #[test]
    fn test_probe_never_reports_unsupported_features() {
        // Assert that a basic CPU dump never magically claims SMEP or RDRAND
        let cpu = parse_cpuid(cpuid_qemu64);
        assert!(!cpu.has_smep, "Probe claimed SMEP without hardware support!");
        assert!(!cpu.has_smap, "Probe claimed SMAP without hardware support!");
        assert!(!cpu.has_rdrand, "Probe claimed RDRAND without hardware support!");
        assert!(!cpu.has_vtx, "Probe claimed VMX without hardware support!");
        assert!(!cpu.has_svm, "Probe claimed SVM without hardware support!");
    }
}
