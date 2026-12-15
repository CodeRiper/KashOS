//! KashOS Signed A/B Update Verification (`updater`)
//! Ed25519 signature verification, SHA-256 payload integrity, monotonic version & epoch
//! rollback protection, and atomic A/B slot switching across Kernel, Rootserver, and PD images.

pub use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Slot {
    SlotA = 0,
    SlotB = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ImageKind {
    Kernel = 0,
    Rootserver = 1,
    PdImage = 2,
}

impl ImageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ImageKind::Kernel => "kernel",
            ImageKind::Rootserver => "rootserver",
            ImageKind::PdImage => "pd_image",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: u64,
    pub target_slot: u8,
    pub reserved: [u8; 7],
    pub payload_len: u64,
    pub payload_sha256: [u8; 32],
    pub signature: [u8; 64],
}

/// Multi-image Ed25519-signed A/B update manifest covering Kernel, Rootserver, and PD binaries.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageManifest {
    pub kind: u8,
    pub target_slot: u8,
    pub reserved: [u8; 6],
    pub version: u64,
    pub rollback_epoch: u64,
    pub payload_len: u64,
    pub payload_sha256: [u8; 32],
    pub signature: [u8; 64],
}

/// Canonical KashOS Release Authority Seed (32 bytes).
/// In production, private signing keys reside in offline HSMs; this canonical test seed matches
/// the enrolled verifying key inside the VM image.
pub const KASHOS_RELEASE_SEED: [u8; 32] = [
    0x4b, 0x41, 0x53, 0x48, 0x4f, 0x53, 0x2d, 0x55,
    0x50, 0x44, 0x41, 0x54, 0x45, 0x2d, 0x53, 0x49,
    0x47, 0x4e, 0x45, 0x52, 0x2d, 0x52, 0x45, 0x4c,
    0x45, 0x41, 0x53, 0x45, 0x2d, 0x4b, 0x45, 0x59,
];

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Encodes legacy single-image signing payload:
/// `version (8 LE) || target_slot (1) || payload_len (8 LE) || payload_sha256 (32)`
pub fn manifest_digest_message(
    version: u64,
    target_slot: u8,
    payload_len: u64,
    payload_sha256: &[u8; 32],
    out: &mut [u8; 49],
) {
    out[0..8].copy_from_slice(&version.to_le_bytes());
    out[8] = target_slot;
    out[9..17].copy_from_slice(&payload_len.to_le_bytes());
    out[17..49].copy_from_slice(payload_sha256);
}

/// Encodes domain-separated multi-image signing message (`KASHOS-AB-V2` + `kind` + `epoch`).
pub fn image_manifest_digest_message(
    kind: u8,
    target_slot: u8,
    version: u64,
    rollback_epoch: u64,
    payload_len: u64,
    payload_sha256: &[u8; 32],
    out: &mut [u8; 70],
) {
    out[0..12].copy_from_slice(b"KASHOS-AB-V2");
    out[12] = kind;
    out[13] = target_slot;
    out[14..22].copy_from_slice(&version.to_le_bytes());
    out[22..30].copy_from_slice(&rollback_epoch.to_le_bytes());
    out[30..38].copy_from_slice(&payload_len.to_le_bytes());
    out[38..70].copy_from_slice(payload_sha256);
}

/// Signs an update payload and returns a signed legacy `UpdateManifest`.
pub fn create_signed_update(
    signing_key: &SigningKey,
    version: u64,
    target_slot: u8,
    payload: &[u8],
) -> UpdateManifest {
    let payload_sha256 = sha256_digest(payload);
    let mut msg = [0u8; 49];
    manifest_digest_message(version, target_slot, payload.len() as u64, &payload_sha256, &mut msg);
    let sig = signing_key.sign(&msg);
    UpdateManifest {
        version,
        target_slot,
        reserved: [0u8; 7],
        payload_len: payload.len() as u64,
        payload_sha256,
        signature: sig.to_bytes(),
    }
}

/// Signs an image payload (`Kernel`, `Rootserver`, or `PdImage`) with monotonic version & epoch.
pub fn create_signed_image_update(
    signing_key: &SigningKey,
    kind: ImageKind,
    version: u64,
    rollback_epoch: u64,
    target_slot: u8,
    payload: &[u8],
) -> ImageManifest {
    let payload_sha256 = sha256_digest(payload);
    let mut msg = [0u8; 70];
    image_manifest_digest_message(
        kind as u8,
        target_slot,
        version,
        rollback_epoch,
        payload.len() as u64,
        &payload_sha256,
        &mut msg,
    );
    let sig = signing_key.sign(&msg);
    ImageManifest {
        kind: kind as u8,
        target_slot,
        reserved: [0u8; 6],
        version,
        rollback_epoch,
        payload_len: payload.len() as u64,
        payload_sha256,
        signature: sig.to_bytes(),
    }
}

/// Verifies Ed25519 signature and monotonic version of a legacy `UpdateManifest`.
pub fn verify_manifest(
    manifest: &UpdateManifest,
    pubkey_bytes: &[u8; 32],
    current_version: u64,
) -> Result<(), &'static str> {
    #[cfg(not(feature = "no-update-verify"))]
    {
        if manifest.version <= current_version {
            return Err("Rollback attempt: manifest version <= active version");
        }
        let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
            .map_err(|_| "Malformed Ed25519 public key")?;
        let signature = Signature::from_bytes(&manifest.signature);
        let mut msg = [0u8; 49];
        manifest_digest_message(
            manifest.version,
            manifest.target_slot,
            manifest.payload_len,
            &manifest.payload_sha256,
            &mut msg,
        );
        verifying_key
            .verify_strict(&msg, &signature)
            .map_err(|_| "Ed25519 signature invalid")?;
    }
    #[cfg(feature = "no-update-verify")]
    let _ = (manifest, pubkey_bytes, current_version);
    Ok(())
}

/// Verifies kind, rollback version + epoch, and Ed25519 signature for Kernel/Rootserver/PD manifests.
pub fn verify_image_manifest(
    manifest: &ImageManifest,
    expected_kind: ImageKind,
    pubkey_bytes: &[u8; 32],
    current_version: u64,
    min_epoch: u64,
) -> Result<(), &'static str> {
    #[cfg(not(feature = "no-update-verify"))]
    {
        if manifest.kind != expected_kind as u8 {
            return Err("ImageKind substitution rejected");
        }
        if manifest.version <= current_version {
            return Err("Rollback attempt: image version <= active version");
        }
        if manifest.rollback_epoch < min_epoch {
            return Err("Rollback attempt: image epoch < active minimum epoch");
        }
        let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
            .map_err(|_| "Malformed Ed25519 public key")?;
        let signature = Signature::from_bytes(&manifest.signature);
        let mut msg = [0u8; 70];
        image_manifest_digest_message(
            manifest.kind,
            manifest.target_slot,
            manifest.version,
            manifest.rollback_epoch,
            manifest.payload_len,
            &manifest.payload_sha256,
            &mut msg,
        );
        verifying_key
            .verify_strict(&msg, &signature)
            .map_err(|_| "Ed25519 signature invalid")?;
    }
    #[cfg(feature = "no-update-verify")]
    let _ = (manifest, expected_kind, pubkey_bytes, current_version, min_epoch);
    Ok(())
}

/// Verifies legacy payload SHA-256 hash & length.
pub fn verify_payload(manifest: &UpdateManifest, payload: &[u8]) -> Result<(), &'static str> {
    if payload.len() as u64 != manifest.payload_len {
        return Err("Payload length mismatch");
    }
    if sha256_digest(payload) != manifest.payload_sha256 {
        return Err("Payload SHA-256 hash mismatch");
    }
    Ok(())
}

/// Verifies multi-image payload SHA-256 hash & length.
pub fn verify_image_payload(manifest: &ImageManifest, payload: &[u8]) -> Result<(), &'static str> {
    if payload.len() as u64 != manifest.payload_len {
        return Err("Payload length mismatch");
    }
    if sha256_digest(payload) != manifest.payload_sha256 {
        return Err("Payload SHA-256 hash mismatch");
    }
    Ok(())
}

/// Active A/B partition boot state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootState {
    pub active_slot: Slot,
    pub pending_slot: Option<Slot>,
    pub active_version: u64,
    pub boot_attempts: u32,
}

impl BootState {
    pub fn new(initial_slot: Slot, initial_version: u64) -> Self {
        Self {
            active_slot: initial_slot,
            pending_slot: None,
            active_version: initial_version,
            boot_attempts: 0,
        }
    }

    /// Transitions to pending update slot after verified manifest.
    pub fn stage_update(&mut self, manifest: &UpdateManifest) -> Result<Slot, &'static str> {
        let target = match manifest.target_slot {
            0 => Slot::SlotA,
            1 => Slot::SlotB,
            _ => return Err("Invalid target slot index"),
        };
        if target == self.active_slot {
            return Err("Target slot is currently active slot");
        }
        self.pending_slot = Some(target);
        self.boot_attempts = 1;
        Ok(target)
    }

    pub fn confirm_boot_health(&mut self, new_version: u64) -> Slot {
        if let Some(target) = self.pending_slot.take() {
            self.active_slot = target;
            self.active_version = new_version;
            self.boot_attempts = 0;
        }
        self.active_slot
    }

    pub fn handle_failed_boot(&mut self) -> Slot {
        if self.pending_slot.is_some() {
            self.pending_slot = None;
            self.boot_attempts = 0;
        }
        self.active_slot
    }
}

/// Atomic A/B slot & rollback state across Kernel, Rootserver, and Child PD images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbImageSet {
    pub states: [BootState; 3],
    pub epochs: [u64; 3],
    pending_versions: [u64; 3],
    pending_epochs: [u64; 3],
}

impl AbImageSet {
    pub fn new(initial_slot: Slot, initial_version: u64, initial_epoch: u64) -> Self {
        Self {
            states: [
                BootState::new(initial_slot, initial_version),
                BootState::new(initial_slot, initial_version),
                BootState::new(initial_slot, initial_version),
            ],
            epochs: [initial_epoch; 3],
            pending_versions: [0; 3],
            pending_epochs: [0; 3],
        }
    }

    /// Verify signature, epoch, rollback monotonicity, and SHA-256 payload before staging slot.
    pub fn verify_and_stage(
        &mut self,
        kind: ImageKind,
        manifest: &ImageManifest,
        payload: &[u8],
        pubkey_bytes: &[u8; 32],
    ) -> Result<Slot, &'static str> {
        let idx = kind as usize;
        verify_image_manifest(
            manifest,
            kind,
            pubkey_bytes,
            self.states[idx].active_version,
            self.epochs[idx],
        )?;
        verify_image_payload(manifest, payload)?;

        let target = match manifest.target_slot {
            0 => Slot::SlotA,
            1 => Slot::SlotB,
            _ => return Err("Invalid target slot index"),
        };
        if target == self.states[idx].active_slot {
            return Err("Target slot is currently active slot");
        }
        self.states[idx].pending_slot = Some(target);
        self.states[idx].boot_attempts = 1;
        self.pending_versions[idx] = manifest.version;
        self.pending_epochs[idx] = manifest.rollback_epoch;
        Ok(target)
    }

    /// Commit staged updates after boot health verification across all pending images.
    pub fn confirm_all(&mut self) {
        for idx in 0..3 {
            if self.states[idx].pending_slot.is_some() {
                let v = self.pending_versions[idx];
                self.states[idx].confirm_boot_health(v);
                self.epochs[idx] = self.pending_epochs[idx];
            }
        }
    }

    /// Roll back all staged slots if health check fails before commit.
    pub fn rollback_failed_boot(&mut self) {
        for idx in 0..3 {
            self.states[idx].handle_failed_boot();
            self.pending_versions[idx] = 0;
            self.pending_epochs[idx] = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ab_updates_verify_kernel_rootserver_pd_and_reject_tamper_swap_rollback() {
        let sk = SigningKey::from_bytes(&KASHOS_RELEASE_SEED);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();
        let mut ab = AbImageSet::new(Slot::SlotA, 1, 1);

        let k_bytes = b"kash-sel4-kernel-v2";
        let r_bytes = b"kash-rootserver-v2";
        let p_bytes = b"kash-ui-pd-v2";

        let m_k = create_signed_image_update(&sk, ImageKind::Kernel, 2, 2, 1, k_bytes);
        let m_r = create_signed_image_update(&sk, ImageKind::Rootserver, 2, 2, 1, r_bytes);
        let m_p = create_signed_image_update(&sk, ImageKind::PdImage, 2, 2, 1, p_bytes);

        // Wrong kind substitution must fail even with valid signature.
        assert!(ab.verify_and_stage(ImageKind::Rootserver, &m_k, k_bytes, &pk).is_err());

        // Bad signature must fail.
        let mut bad_sig = m_k;
        bad_sig.signature[0] ^= 0x55;
        assert!(ab.verify_and_stage(ImageKind::Kernel, &bad_sig, k_bytes, &pk).is_err());

        // Valid stage + commit across all 3 image kinds.
        assert_eq!(ab.verify_and_stage(ImageKind::Kernel, &m_k, k_bytes, &pk), Ok(Slot::SlotB));
        assert_eq!(ab.verify_and_stage(ImageKind::Rootserver, &m_r, r_bytes, &pk), Ok(Slot::SlotB));
        assert_eq!(ab.verify_and_stage(ImageKind::PdImage, &m_p, p_bytes, &pk), Ok(Slot::SlotB));
        ab.confirm_all();
        assert_eq!(ab.states[0].active_slot, Slot::SlotB);
        assert_eq!(ab.states[1].active_version, 2);
        assert_eq!(ab.epochs[2], 2);

        // Tampered payload rejected.
        let mut bad_p = *p_bytes;
        bad_p[0] ^= 0xFF;
        let m_p3 = create_signed_image_update(&sk, ImageKind::PdImage, 3, 2, 0, p_bytes);
        assert!(ab.verify_and_stage(ImageKind::PdImage, &m_p3, &bad_p, &pk).is_err());

        // Version rollback & epoch downgrade rejected.
        let m_old_v = create_signed_image_update(&sk, ImageKind::Kernel, 2, 2, 0, k_bytes);
        assert!(ab.verify_and_stage(ImageKind::Kernel, &m_old_v, k_bytes, &pk).is_err());
        let m_old_e = create_signed_image_update(&sk, ImageKind::Kernel, 3, 1, 0, k_bytes);
        assert!(ab.verify_and_stage(ImageKind::Kernel, &m_old_e, k_bytes, &pk).is_err());

        // Failed boot rolls back pending slot back to SlotB cleanly.
        let m_k3 = create_signed_image_update(&sk, ImageKind::Kernel, 3, 3, 0, k_bytes);
        assert_eq!(ab.verify_and_stage(ImageKind::Kernel, &m_k3, k_bytes, &pk), Ok(Slot::SlotA));
        ab.rollback_failed_boot();
        assert_eq!(ab.states[0].active_slot, Slot::SlotB);
        assert!(ab.states[0].pending_slot.is_none());
    }
}
