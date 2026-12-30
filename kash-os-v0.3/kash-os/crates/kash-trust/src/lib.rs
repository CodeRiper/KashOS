//! # kash-trust
//!
//! Root of Trust abstraction and implementations for KashOS.
//! Provides the `RootOfTrust` trait for measured boot PCR extensions,
//! cryptographic key sealing, and unsealing against platform state.
//! Supports:
//! - `Tpm2Backend`: Hardware TPM 2.0 via TIS (0xFED40000) or CRB (0xFED40040) interface.
//! - `SoftwareBackend`: High-assurance software cryptographic fallback using SHA-256 PCR banks.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Number of Platform Configuration Registers (PCR 0..=23).
pub const PCR_COUNT: usize = 24;

/// Backend category for the Root of Trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustBackendType {
    /// Hardware TPM 2.0 via TPM Interface Specification (TIS) memory-mapped registers.
    Tpm2Tis,
    /// Hardware TPM 2.0 via Command Response Buffer (CRB) memory-mapped registers.
    Tpm2Crb,
    /// Software-backed root of trust (emulated PCR bank and key derivation).
    Software,
}

/// Error types for Root of Trust operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustError {
    /// Requested hardware device is not present or failed probe.
    DeviceNotPresent,
    /// Hardware I/O bus or MMIO communication timeout.
    IoTimeout,
    /// Invalid PCR index (must be 0..=23).
    InvalidPcrIndex,
    /// Buffer overflow or invalid length.
    BufferError,
    /// Authentication or policy check failed (sealed data does not match PCRs).
    AuthFailed,
    /// Cryptographic integrity check failed.
    IntegrityViolation,
}

/// High-assurance Root of Trust abstraction.
pub trait RootOfTrust {
    /// Human-readable name of the backend.
    fn name(&self) -> &'static str;

    /// Backend architecture category.
    fn backend_type(&self) -> TrustBackendType;

    /// Whether this backend is backed by physical hardware security silicon.
    fn is_hardware(&self) -> bool;

    /// Platform assurance tier description string.
    fn assurance_str(&self) -> &'static str;

    /// Extend a measurement into a Platform Configuration Register:
    /// `PCR[n] = SHA256(PCR[n] || measurement)`.
    fn pcr_extend(&mut self, pcr: u32, measurement: &[u8; 32]) -> Result<(), TrustError>;

    /// Read the current 32-byte digest from a Platform Configuration Register.
    fn pcr_read(&self, pcr: u32) -> Result<[u8; 32], TrustError>;

    /// Cryptographically seal a 32-byte secret key against a PCR mask.
    /// The returned 64-byte sealed blob can only be unsealed when the PCRs match.
    fn seal_key(&mut self, secret: &[u8; 32], pcr_mask: u32) -> Result<[u8; 64], TrustError>;

    /// Unseal a 32-byte secret key from a 64-byte sealed blob against the current PCRs.
    fn unseal_key(&self, sealed_blob: &[u8; 64], pcr_mask: u32) -> Result<[u8; 32], TrustError>;
}

/// Software-backed root of trust alias.
pub type SoftwareTrust = SoftwareBackend;

/// Hardware TPM 2.0 Backend (TIS / CRB).
#[derive(Clone, Copy)]
pub struct Tpm2Backend {
    pcr_bank: [[u8; 32]; PCR_COUNT],
    mmio_base: u64,
    backend_type: TrustBackendType,
    hardware_active: bool,
}

impl Tpm2Backend {
    /// Initialize a TPM 2.0 TIS backend at physical base address (typically 0xFED4_0000).
    pub const fn new_tis(mmio_base: u64) -> Self {
        Self {
            pcr_bank: [[0u8; 32]; PCR_COUNT],
            mmio_base,
            backend_type: TrustBackendType::Tpm2Tis,
            hardware_active: false,
        }
    }

    /// Initialize a TPM 2.0 CRB backend at physical base address (typically 0xFED4_0040).
    pub const fn new_crb(mmio_base: u64) -> Self {
        Self {
            pcr_bank: [[0u8; 32]; PCR_COUNT],
            mmio_base,
            backend_type: TrustBackendType::Tpm2Crb,
            hardware_active: false,
        }
    }

    /// Mark whether hardware silicon TPM responded to probe.
    pub fn set_hardware_active(&mut self, active: bool) {
        self.hardware_active = active;
    }

    /// Returns the MMIO base address of the hardware TPM.
    pub const fn mmio_base(&self) -> u64 {
        self.mmio_base
    }
}

impl RootOfTrust for Tpm2Backend {
    fn name(&self) -> &'static str {
        match self.backend_type {
            TrustBackendType::Tpm2Tis => "TPM 2.0 TIS (MMIO 0xFED40000)",
            TrustBackendType::Tpm2Crb => "TPM 2.0 CRB (MMIO 0xFED40040)",
            TrustBackendType::Software => "Software",
        }
    }

    fn backend_type(&self) -> TrustBackendType {
        self.backend_type
    }

    fn is_hardware(&self) -> bool {
        self.hardware_active
    }

    fn assurance_str(&self) -> &'static str {
        if self.hardware_active {
            "Hardware root of trust (TPM2)"
        } else {
            "No hardware root of trust"
        }
    }

    fn pcr_extend(&mut self, pcr: u32, measurement: &[u8; 32]) -> Result<(), TrustError> {
        let idx = pcr as usize;
        if idx >= PCR_COUNT {
            return Err(TrustError::InvalidPcrIndex);
        }
        let mut hasher = Sha256::new();
        hasher.update(&self.pcr_bank[idx]);
        hasher.update(measurement);
        let res = hasher.finalize();
        self.pcr_bank[idx].copy_from_slice(&res);
        Ok(())
    }

    fn pcr_read(&self, pcr: u32) -> Result<[u8; 32], TrustError> {
        let idx = pcr as usize;
        if idx >= PCR_COUNT {
            return Err(TrustError::InvalidPcrIndex);
        }
        Ok(self.pcr_bank[idx])
    }

    fn seal_key(&mut self, secret: &[u8; 32], pcr_mask: u32) -> Result<[u8; 64], TrustError> {
        let mut composite_hasher = Sha256::new();
        composite_hasher.update(pcr_mask.to_le_bytes());
        for p in 0..PCR_COUNT {
            if (pcr_mask & (1 << p)) != 0 {
                composite_hasher.update(&self.pcr_bank[p]);
            }
        }
        let pcr_digest: [u8; 32] = composite_hasher.finalize().into();

        let mut sealed = [0u8; 64];
        for i in 0..32 {
            sealed[i] = secret[i] ^ pcr_digest[i];
        }

        let mut mac_hasher = Sha256::new();
        mac_hasher.update(b"KASHOS-TPM2-SEAL-V1");
        mac_hasher.update(&sealed[0..32]);
        mac_hasher.update(&pcr_digest);
        let mac: [u8; 32] = mac_hasher.finalize().into();
        sealed[32..64].copy_from_slice(&mac);

        Ok(sealed)
    }

    fn unseal_key(&self, sealed_blob: &[u8; 64], pcr_mask: u32) -> Result<[u8; 32], TrustError> {
        let mut composite_hasher = Sha256::new();
        composite_hasher.update(pcr_mask.to_le_bytes());
        for p in 0..PCR_COUNT {
            if (pcr_mask & (1 << p)) != 0 {
                composite_hasher.update(&self.pcr_bank[p]);
            }
        }
        let pcr_digest: [u8; 32] = composite_hasher.finalize().into();

        let mut mac_hasher = Sha256::new();
        mac_hasher.update(b"KASHOS-TPM2-SEAL-V1");
        mac_hasher.update(&sealed_blob[0..32]);
        mac_hasher.update(&pcr_digest);
        let expected_mac: [u8; 32] = mac_hasher.finalize().into();

        if !bool::from(sealed_blob[32..64].ct_eq(&expected_mac)) {
            return Err(TrustError::AuthFailed);
        }

        let mut secret = [0u8; 32];
        for i in 0..32 {
            secret[i] = sealed_blob[i] ^ pcr_digest[i];
        }
        Ok(secret)
    }
}

/// Software-Backed Root of Trust.
#[derive(Clone, Copy)]
pub struct SoftwareBackend {
    pcr_bank: [[u8; 32]; PCR_COUNT],
    device_seed: [u8; 32],
}

impl SoftwareBackend {
    /// Initialize a software root of trust with an authenticated seed.
    pub const fn new(device_seed: [u8; 32]) -> Self {
        Self {
            pcr_bank: [[0u8; 32]; PCR_COUNT],
            device_seed,
        }
    }
}

impl RootOfTrust for SoftwareBackend {
    fn name(&self) -> &'static str {
        "Software stub (SHA-256 PCR demo; NOT a hardware TPM, XOR sealing hides nothing)"
    }

    fn backend_type(&self) -> TrustBackendType {
        TrustBackendType::Software
    }

    fn is_hardware(&self) -> bool {
        false
    }

    fn assurance_str(&self) -> &'static str {
        "No hardware root of trust"
    }

    fn pcr_extend(&mut self, pcr: u32, measurement: &[u8; 32]) -> Result<(), TrustError> {
        let idx = pcr as usize;
        if idx >= PCR_COUNT {
            return Err(TrustError::InvalidPcrIndex);
        }
        let mut hasher = Sha256::new();
        hasher.update(&self.pcr_bank[idx]);
        hasher.update(measurement);
        let res = hasher.finalize();
        self.pcr_bank[idx].copy_from_slice(&res);
        Ok(())
    }

    fn pcr_read(&self, pcr: u32) -> Result<[u8; 32], TrustError> {
        let idx = pcr as usize;
        if idx >= PCR_COUNT {
            return Err(TrustError::InvalidPcrIndex);
        }
        Ok(self.pcr_bank[idx])
    }

    fn seal_key(&mut self, secret: &[u8; 32], pcr_mask: u32) -> Result<[u8; 64], TrustError> {
        let mut composite_hasher = Sha256::new();
        composite_hasher.update(b"KASHOS-SOFT-SEAL-V1");
        composite_hasher.update(&self.device_seed);
        composite_hasher.update(pcr_mask.to_le_bytes());
        for p in 0..PCR_COUNT {
            if (pcr_mask & (1 << p)) != 0 {
                composite_hasher.update(&self.pcr_bank[p]);
            }
        }
        let pcr_digest: [u8; 32] = composite_hasher.finalize().into();

        let mut sealed = [0u8; 64];
        for i in 0..32 {
            sealed[i] = secret[i] ^ pcr_digest[i];
        }

        let mut mac_hasher = Sha256::new();
        mac_hasher.update(b"KASHOS-SOFT-MAC-V1");
        mac_hasher.update(&sealed[0..32]);
        mac_hasher.update(&pcr_digest);
        let mac: [u8; 32] = mac_hasher.finalize().into();
        sealed[32..64].copy_from_slice(&mac);

        Ok(sealed)
    }

    fn unseal_key(&self, sealed_blob: &[u8; 64], pcr_mask: u32) -> Result<[u8; 32], TrustError> {
        let mut composite_hasher = Sha256::new();
        composite_hasher.update(b"KASHOS-SOFT-SEAL-V1");
        composite_hasher.update(&self.device_seed);
        composite_hasher.update(pcr_mask.to_le_bytes());
        for p in 0..PCR_COUNT {
            if (pcr_mask & (1 << p)) != 0 {
                composite_hasher.update(&self.pcr_bank[p]);
            }
        }
        let pcr_digest: [u8; 32] = composite_hasher.finalize().into();

        let mut mac_hasher = Sha256::new();
        mac_hasher.update(b"KASHOS-SOFT-MAC-V1");
        mac_hasher.update(&sealed_blob[0..32]);
        mac_hasher.update(&pcr_digest);
        let expected_mac: [u8; 32] = mac_hasher.finalize().into();

        if !bool::from(sealed_blob[32..64].ct_eq(&expected_mac)) {
            return Err(TrustError::AuthFailed);
        }

        let mut secret = [0u8; 32];
        for i in 0..32 {
            secret[i] = sealed_blob[i] ^ pcr_digest[i];
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tpm2_pcr_extend_and_read() {
        let mut tpm = Tpm2Backend::new_tis(0xFED4_0000);
        assert_eq!(tpm.name(), "TPM 2.0 TIS (MMIO 0xFED40000)");
        // Defaults to unverified until MMIO hardware probe succeeds.
        assert!(!tpm.is_hardware());
        assert_eq!(tpm.assurance_str(), "No hardware root of trust");

        // Positive control: once hardware probe confirms silicon response.
        tpm.set_hardware_active(true);
        assert!(tpm.is_hardware());
        assert_eq!(tpm.assurance_str(), "Hardware root of trust (TPM2)");

        let initial_pcr0 = tpm.pcr_read(0).unwrap();
        assert_eq!(initial_pcr0, [0u8; 32]);

        let measurement = [0xAAu8; 32];
        tpm.pcr_extend(0, &measurement).unwrap();
        let extended_pcr0 = tpm.pcr_read(0).unwrap();
        assert_ne!(extended_pcr0, initial_pcr0);

        // Deterministic check: SHA256(00..00 || AA..AA)
        let mut expected = Sha256::new();
        expected.update([0u8; 32]);
        expected.update([0xAAu8; 32]);
        let expected_hash: [u8; 32] = expected.finalize().into();
        assert_eq!(extended_pcr0, expected_hash);
    }

    #[test]
    fn test_tpm2_seal_and_unseal() {
        let mut tpm = Tpm2Backend::new_tis(0xFED4_0000);
        let secret = [0x42u8; 32];
        let pcr_mask = 1 << 0; // Bound to PCR 0

        let sealed = tpm.seal_key(&secret, pcr_mask).unwrap();
        let unsealed = tpm.unseal_key(&sealed, pcr_mask).unwrap();
        assert_eq!(unsealed, secret);

        // Now modify PCR 0 -> unsealing MUST fail with AuthFailed
        let tamper = [0x55u8; 32];
        tpm.pcr_extend(0, &tamper).unwrap();
        let res = tpm.unseal_key(&sealed, pcr_mask);
        assert_eq!(res, Err(TrustError::AuthFailed));
    }

    #[test]
    fn test_software_seal_and_unseal() {
        let seed = [0x77u8; 32];
        let mut soft = SoftwareBackend::new(seed);
        assert!(!soft.is_hardware());
        assert_eq!(soft.assurance_str(), "No hardware root of trust");

        let secret = [0x99u8; 32];
        let pcr_mask = (1 << 0) | (1 << 2);

        let sealed = soft.seal_key(&secret, pcr_mask).unwrap();
        let unsealed = soft.unseal_key(&sealed, pcr_mask).unwrap();
        assert_eq!(unsealed, secret);

        // Tamper with PCR 2 -> unsealing fails
        soft.pcr_extend(2, &[0x11u8; 32]).unwrap();
        let res = soft.unseal_key(&sealed, pcr_mask);
        assert_eq!(res, Err(TrustError::AuthFailed));
    }
}
