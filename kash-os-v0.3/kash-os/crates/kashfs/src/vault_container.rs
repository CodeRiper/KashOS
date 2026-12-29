//! Zeroize-on-drop encrypted Vault container (`SVLT6DIR` + dual `SVCTBL01` BLAKE3 chunk tables).
//!
//! Incorporates the strong authenticated container architecture from `CodeRiper/Kash_Vault_Black`
//! (`secure_container_format.rs`) in `#![no_std]` / `#![forbid(unsafe_code)]` Rust using KashFS's
//! audited `XChaCha20-Poly1305` AEAD (`crypto::seal` / `crypto::open`) and `BLAKE3` hashes.
//!
//! Deliberately excludes `Kash_Vault_Black`'s legacy `PANIC_STATE_OBFUSCATION_KEY = 0xA7` XOR
//! obfuscation; panic/throttle records in KashFS use `panic_state.rs` AEAD sealing exclusively.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::crypto::{open as aead_open, seal as aead_seal, Key32, Rng, NONCE, TAG};
use crate::{Error, Result};

/// Container magic matching `Kash_Vault_Black` V6 encrypted directory container.
pub const V6_INNER_MAGIC_DIR: &[u8; 8] = b"SVLT6DIR";
/// Redundant chunk integrity table magic.
pub const CHUNK_TABLE_MAGIC: &[u8; 8] = b"SVCTBL01";

/// One encrypted vault chunk record; zeroizes nonce and ciphertext bytes on drop.
#[derive(Clone, Debug)]
pub struct VaultChunkRecord {
    pub logical_index: u32,
    pub nonce: [u8; NONCE],
    pub ciphertext: Vec<u8>,
}

impl Drop for VaultChunkRecord {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.ciphertext.zeroize();
    }
}

/// Recovery statistics reported when opening a container with dual chunk tables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultRecoveryReport {
    pub total_chunks: usize,
    pub recovered_chunks: usize,
    pub used_backup_chunk_table: bool,
}

/// Sealed `SVLT6DIR` container: encrypted metadata + random size-hiding padding +
/// encrypted chunks + primary/backup BLAKE3 integrity tables + overall BLAKE3 tag.
#[derive(Clone, Debug)]
pub struct VaultContainer {
    pub metadata_nonce: [u8; NONCE],
    pub encrypted_metadata: Vec<u8>,
    pub random_padding: Vec<u8>,
    pub encrypted_chunks: Vec<VaultChunkRecord>,
    pub chunk_table_primary: Vec<u8>,
    pub chunk_table_backup: Vec<u8>,
    pub integrity_tag: [u8; 32],
}

impl Drop for VaultContainer {
    fn drop(&mut self) {
        self.metadata_nonce.zeroize();
        self.encrypted_metadata.zeroize();
        self.random_padding.zeroize();
        self.chunk_table_primary.zeroize();
        self.chunk_table_backup.zeroize();
        self.integrity_tag.zeroize();
    }
}

fn subkey(master: &Key32, domain: &str) -> Key32 {
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(&master.0);
    Key32(*h.finalize().as_bytes())
}

fn build_chunk_table(chunks: &[VaultChunkRecord]) -> Vec<u8> {
    let mut sorted: Vec<&VaultChunkRecord> = chunks.iter().collect();
    sorted.sort_by_key(|c| c.logical_index);

    let mut out = Vec::with_capacity(8 + 4 + sorted.len() * (4 + NONCE + 8 + 32) + 32);
    out.extend_from_slice(CHUNK_TABLE_MAGIC);
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    for c in sorted {
        out.extend_from_slice(&c.logical_index.to_le_bytes());
        out.extend_from_slice(&c.nonce);
        out.extend_from_slice(&(c.ciphertext.len() as u64).to_le_bytes());
        let h = blake3::hash(&c.ciphertext);
        out.extend_from_slice(h.as_bytes());
    }
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    out
}

fn verify_chunk_table(raw: &[u8]) -> Result<Vec<(u32, [u8; NONCE], u64, [u8; 32])>> {
    if raw.len() < 8 + 4 + 32 || &raw[..8] != CHUNK_TABLE_MAGIC {
        return Err(Error::Corrupt);
    }
    let body_end = raw.len() - 32;
    let expected = blake3::hash(&raw[..body_end]);
    if expected.as_bytes() != &raw[body_end..] {
        return Err(Error::Auth);
    }
    let count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let rec_len = 4 + NONCE + 8 + 32;
    if 12usize.saturating_add(count.saturating_mul(rec_len)) != body_end {
        return Err(Error::Corrupt);
    }
    let mut entries = Vec::with_capacity(count);
    let mut off = 12usize;
    for _ in 0..count {
        let idx = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        off += 4;
        let mut nonce = [0u8; NONCE];
        nonce.copy_from_slice(&raw[off..off + NONCE]);
        off += NONCE;
        let len = u64::from_le_bytes([
            raw[off], raw[off + 1], raw[off + 2], raw[off + 3],
            raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7],
        ]);
        off += 8;
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw[off..off + 32]);
        off += 32;
        entries.push((idx, nonce, len, h));
    }
    Ok(entries)
}

fn container_integrity_digest(
    meta_nonce: &[u8; NONCE],
    enc_meta: &[u8],
    padding: &[u8],
    chunks: &[VaultChunkRecord],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(V6_INNER_MAGIC_DIR);
    h.update(meta_nonce);
    h.update(&(enc_meta.len() as u64).to_le_bytes());
    h.update(enc_meta);
    h.update(&(padding.len() as u64).to_le_bytes());
    h.update(padding);
    h.update(&(chunks.len() as u32).to_le_bytes());
    for c in chunks {
        h.update(&c.logical_index.to_le_bytes());
        h.update(&c.nonce);
        h.update(&(c.ciphertext.len() as u64).to_le_bytes());
        h.update(&c.ciphertext);
    }
    *h.finalize().as_bytes()
}

/// Encrypt metadata + plaintext chunks into a sealed `VaultContainer` with random padding
/// and dual redundant `SVCTBL01` integrity tables.
pub fn seal_vault_container<R: Rng>(
    master_key: &Key32,
    rng: &mut R,
    metadata_plain: &[u8],
    chunks_plain: &[&[u8]],
    padding_len: usize,
) -> Result<VaultContainer> {
    let meta_key = subkey(master_key, "kashfs-vault-v6-metadata");
    let data_key = subkey(master_key, "kashfs-vault-v6-chunk");

    let mut metadata_nonce = [0u8; NONCE];
    rng.fill(&mut metadata_nonce)?;
    let mut encrypted_metadata = Vec::with_capacity(metadata_plain.len() + TAG);
    encrypted_metadata.extend_from_slice(metadata_plain);
    let mtag = aead_seal(&meta_key, &metadata_nonce, V6_INNER_MAGIC_DIR, &mut encrypted_metadata)?;
    encrypted_metadata.extend_from_slice(&mtag);

    let mut random_padding = alloc::vec![0u8; padding_len];
    if padding_len > 0 {
        rng.fill(&mut random_padding)?;
    }

    let mut encrypted_chunks = Vec::with_capacity(chunks_plain.len());
    for (idx, pt) in chunks_plain.iter().enumerate() {
        let mut nonce = [0u8; NONCE];
        rng.fill(&mut nonce)?;
        let mut ct = Vec::with_capacity(pt.len() + TAG);
        ct.extend_from_slice(pt);
        let aad = (idx as u32).to_le_bytes();
        let tag = aead_seal(&data_key, &nonce, &aad, &mut ct)?;
        ct.extend_from_slice(&tag);
        encrypted_chunks.push(VaultChunkRecord {
            logical_index: idx as u32,
            nonce,
            ciphertext: ct,
        });
    }

    let chunk_table_primary = build_chunk_table(&encrypted_chunks);
    let chunk_table_backup = chunk_table_primary.clone();
    let integrity_tag = container_integrity_digest(
        &metadata_nonce,
        &encrypted_metadata,
        &random_padding,
        &encrypted_chunks,
    );

    Ok(VaultContainer {
        metadata_nonce,
        encrypted_metadata,
        random_padding,
        encrypted_chunks,
        chunk_table_primary,
        chunk_table_backup,
        integrity_tag,
    })
}

/// Verify integrity tables (falling back to backup table if primary is corrupted), verify AEAD
/// tags on metadata and every chunk, and return decrypted `(metadata, chunks, recovery_report)`.
pub fn open_vault_container(
    master_key: &Key32,
    container: &VaultContainer,
) -> Result<(Vec<u8>, Vec<Vec<u8>>, VaultRecoveryReport)> {
    let (entries, used_backup) = match verify_chunk_table(&container.chunk_table_primary) {
        Ok(e) => (e, false),
        Err(_) => (verify_chunk_table(&container.chunk_table_backup)?, true),
    };

    let expected_tag = container_integrity_digest(
        &container.metadata_nonce,
        &container.encrypted_metadata,
        &container.random_padding,
        &container.encrypted_chunks,
    );
    if expected_tag != container.integrity_tag {
        return Err(Error::Auth);
    }

    if entries.len() != container.encrypted_chunks.len() || container.encrypted_metadata.len() < TAG {
        return Err(Error::Corrupt);
    }

    let meta_key = subkey(master_key, "kashfs-vault-v6-metadata");
    let data_key = subkey(master_key, "kashfs-vault-v6-chunk");

    let meta_split = container.encrypted_metadata.len() - TAG;
    let mut meta_plain = container.encrypted_metadata[..meta_split].to_vec();
    let mut mtag = [0u8; TAG];
    mtag.copy_from_slice(&container.encrypted_metadata[meta_split..]);
    aead_open(&meta_key, &container.metadata_nonce, V6_INNER_MAGIC_DIR, &mut meta_plain, &mtag)?;

    let mut out_chunks = Vec::with_capacity(entries.len());
    for (idx, nonce, len, hash) in &entries {
        let rec = container
            .encrypted_chunks
            .iter()
            .find(|c| c.logical_index == *idx)
            .ok_or(Error::Corrupt)?;
        if rec.nonce != *nonce
            || rec.ciphertext.len() as u64 != *len
            || rec.ciphertext.len() < TAG
            || blake3::hash(&rec.ciphertext).as_bytes() != hash
        {
            return Err(Error::Auth);
        }
        let split = rec.ciphertext.len() - TAG;
        let mut pt = rec.ciphertext[..split].to_vec();
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&rec.ciphertext[split..]);
        let aad = idx.to_le_bytes();
        aead_open(&data_key, &rec.nonce, &aad, &mut pt, &tag)?;
        out_chunks.push(pt);
    }

    let recovered_chunks = out_chunks.len();
    Ok((
        meta_plain,
        out_chunks,
        VaultRecoveryReport {
            total_chunks: entries.len(),
            recovered_chunks,
            used_backup_chunk_table: used_backup,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestRng(u64);
    impl Rng for TestRng {
        fn fill(&mut self, dst: &mut [u8]) -> Result<()> {
            for b in dst.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (self.0 >> 32) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn vault_v6_roundtrip_and_zero_plaintext() {
        let key = Key32([0x42; 32]);
        let mut rng = TestRng(0x1234_5678);
        let meta = br#"{"name":"secret-notes.txt","zone":"vault"}"#;
        let c0 = b"private top-secret chunk zero";
        let c1 = b"private second chunk data";

        let c = seal_vault_container(&key, &mut rng, meta, &[c0, c1], 64).unwrap();
        assert_eq!(c.random_padding.len(), 64);
        assert!(!c.encrypted_metadata.windows(6).any(|w| w == b"secret"));
        assert!(!c.encrypted_chunks[0].ciphertext.windows(6).any(|w| w == b"secret"));

        let (m, pts, rep) = open_vault_container(&key, &c).unwrap();
        assert_eq!(m, meta);
        assert_eq!(pts[0], c0);
        assert_eq!(pts[1], c1);
        assert!(!rep.used_backup_chunk_table);
        assert_eq!(rep.recovered_chunks, 2);
    }

    #[test]
    fn vault_v6_backup_table_recovery_and_tamper_reject() {
        let key = Key32([0x99; 32]);
        let mut rng = TestRng(0xBEEF);
        let mut c = seal_vault_container(&key, &mut rng, b"meta", &[b"chunk-a"], 32).unwrap();

        // Corrupt primary chunk table -> must recover cleanly via backup table.
        c.chunk_table_primary[14] ^= 0xFF;
        let (_, pts, rep) = open_vault_container(&key, &c).unwrap();
        assert!(rep.used_backup_chunk_table);
        assert_eq!(pts[0], b"chunk-a");

        // Wrong key must fail closed.
        let wrong_key = Key32([0xAA; 32]);
        assert!(open_vault_container(&wrong_key, &c).is_err());

        // Flip a ciphertext bit -> integrity & AEAD MUST reject.
        c.encrypted_chunks[0].ciphertext[0] ^= 0x01;
        assert!(open_vault_container(&key, &c).is_err());
    }
}
