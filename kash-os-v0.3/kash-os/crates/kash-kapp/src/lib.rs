//! Signed `.kapp` v2 package verification (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Archive binary framing (`KAPP_MAGIC = b"KAPP\x02\x00"`):
//! - `0..6`: magic `"KAPP\x02\x00"`
//! - `6..10`: `manifest_json_len` (`u32` LE, `<= 16 KiB`)
//! - `10..14`: `elf_len` (`u32` LE)
//! - `14..14+manifest_len`: UTF-8 JSON manifest (`app_id`, `version`, `entry`, `mem_quota_kib`, `cpu_share`,
//!   `permissions_requested`, `permissions_optional`, `sha256`, `signature`)
//! - `14+manifest_len..`: stripped ELF64 app binary (`elf_bytes`)
//!
//! Security:
//! - Public key ONLY (`KAPP_ROOT_PUBKEY`). Private signing seed NEVER ships inside OS binaries.
//! - Tampered payload (`sha256` mismatch) or malformed signature ALWAYS fails, even in Developer Mode.
//! - Unsigned packages (`signature` empty / `"unsigned"`) are refused unless `dev_mode == true`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const KAPP_MAGIC: [u8; 6] = *b"KAPP\x02\x00";

/// Public Ed25519 verifying key ONLY for KashOS `.kapp` release signing (rotated in S2).
/// Generated offline from OS CSPRNG seed outside the workspace (`~/.kashos/kapp_release.seed`).
pub const KAPP_ROOT_PUBKEY: [u8; 32] = [
    0x94, 0x10, 0x39, 0xd5, 0x9a, 0x5b, 0x2c, 0x16,
    0x4e, 0xc0, 0x76, 0x1b, 0xe8, 0x17, 0xd4, 0x43,
    0x49, 0x8e, 0x33, 0x08, 0xef, 0xd5, 0x2a, 0x4c,
    0x07, 0xc1, 0xbf, 0x4f, 0x50, 0x2b, 0x3a, 0xab,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KappError {
    BadMagic,
    Truncated,
    MalformedManifest,
    HashMismatch,
    UnsignedRefused,
    BadSignature,
    InvalidAppId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KappManifest {
    pub app_id: String,
    pub version: String,
    pub entry: String,
    pub mem_quota_kib: u32,
    pub cpu_share: u16,
    pub permissions_requested: Vec<String>,
    pub permissions_optional: Vec<String>,
    pub sha256_hex: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKapp<'a> {
    pub manifest: KappManifest,
    pub elf_bytes: &'a [u8],
    pub unsigned_dev_mode: bool,
}

fn find_json_str(json: &str, key: &str) -> Option<String> {
    let needle = alloc::format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let body = &after[1..];
    let end = body.find('"')?;
    Some(String::from(&body[..end]))
}

fn find_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = alloc::format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let end = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
    after[..end].parse::<u64>().ok()
}

fn find_json_str_array(json: &str, key: &str) -> Option<Vec<String>> {
    let needle = alloc::format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('[') {
        return None;
    }
    let end = after.find(']')?;
    let inner = after[1..end].trim();
    let mut items = Vec::new();
    if inner.is_empty() {
        return Some(items);
    }
    let mut cur = inner;
    while let Some(q0) = cur.find('"') {
        let rest_q = &cur[q0 + 1..];
        let q1 = rest_q.find('"')?;
        items.push(String::from(&rest_q[..q1]));
        cur = &rest_q[q1 + 1..];
    }
    Some(items)
}

const ALLOWED_KEYS: [&str; 9] = [
    "app_id",
    "version",
    "entry",
    "mem_quota_kib",
    "cpu_share",
    "permissions_requested",
    "permissions_optional",
    "sha256",
    "signature",
];

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn scan_json_str(b: &[u8], mut i: usize) -> Option<(usize, &str)> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let start = i;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let s = core::str::from_utf8(&b[start..i]).ok()?;
                return Some((i + 1, s));
            }
            b'\\' => return None, // Reject escape ambiguity inside manifest strings.
            c if c < 0x20 => return None,
            _ => i += 1,
        }
    }
    None
}

/// Strict bounded top-level JSON object validation: rejects duplicate keys, unknown keys,
/// unclosed braces/arrays, non-whitespace trailing garbage, and oversized manifests (S7).
fn validate_strict_manifest_keys(json: &str) -> Result<(), KappError> {
    if json.is_empty() || json.len() > 16_384 {
        return Err(KappError::MalformedManifest);
    }
    let b = json.as_bytes();
    let mut i = skip_ws(b, 0);
    if b.get(i) != Some(&b'{') {
        return Err(KappError::MalformedManifest);
    }
    i = skip_ws(b, i + 1);
    if b.get(i) == Some(&b'}') {
        return Err(KappError::MalformedManifest);
    }
    let mut seen_mask: u16 = 0;
    loop {
        let (ni, key) = scan_json_str(b, i).ok_or(KappError::MalformedManifest)?;
        let kidx = ALLOWED_KEYS
            .iter()
            .position(|k| *k == key)
            .ok_or(KappError::MalformedManifest)?;
        let bit = 1u16 << kidx;
        if (seen_mask & bit) != 0 {
            return Err(KappError::MalformedManifest); // Duplicate key refused.
        }
        seen_mask |= bit;
        i = skip_ws(b, ni);
        if b.get(i) != Some(&b':') {
            return Err(KappError::MalformedManifest);
        }
        i = skip_ws(b, i + 1);
        match b.get(i).copied().ok_or(KappError::MalformedManifest)? {
            b'"' => {
                let (end, _) = scan_json_str(b, i).ok_or(KappError::MalformedManifest)?;
                i = end;
            }
            b'[' => {
                i = skip_ws(b, i + 1);
                if b.get(i) == Some(&b']') {
                    i += 1;
                } else {
                    let mut count = 0usize;
                    loop {
                        let (end, _) = scan_json_str(b, i).ok_or(KappError::MalformedManifest)?;
                        count += 1;
                        if count > 32 {
                            return Err(KappError::MalformedManifest);
                        }
                        i = skip_ws(b, end);
                        match b.get(i).copied() {
                            Some(b',') => i = skip_ws(b, i + 1),
                            Some(b']') => {
                                i += 1;
                                break;
                            }
                            _ => return Err(KappError::MalformedManifest),
                        }
                    }
                }
            }
            b'0'..=b'9' => {
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                if i == start || i - start > 18 {
                    return Err(KappError::MalformedManifest);
                }
            }
            _ => return Err(KappError::MalformedManifest),
        }
        i = skip_ws(b, i);
        match b.get(i).copied() {
            Some(b',') => i = skip_ws(b, i + 1),
            Some(b'}') => {
                i = skip_ws(b, i + 1);
                if i != b.len() {
                    return Err(KappError::MalformedManifest); // Trailing garbage refused.
                }
                return Ok(());
            }
            _ => return Err(KappError::MalformedManifest),
        }
    }
}

pub fn parse_manifest_json(json: &str) -> Result<KappManifest, KappError> {
    validate_strict_manifest_keys(json)?;
    let app_id = find_json_str(json, "app_id").ok_or(KappError::MalformedManifest)?;
    let version = find_json_str(json, "version").ok_or(KappError::MalformedManifest)?;
    let entry = find_json_str(json, "entry").ok_or(KappError::MalformedManifest)?;
    let mem_quota_kib = find_json_u64(json, "mem_quota_kib").ok_or(KappError::MalformedManifest)? as u32;
    let cpu_share = find_json_u64(json, "cpu_share").ok_or(KappError::MalformedManifest)? as u16;
    let permissions_requested =
        find_json_str_array(json, "permissions_requested").unwrap_or_default();
    let permissions_optional =
        find_json_str_array(json, "permissions_optional").unwrap_or_default();
    let sha256_hex = find_json_str(json, "sha256").ok_or(KappError::MalformedManifest)?;
    let signature = find_json_str(json, "signature").unwrap_or_default();
    if app_id.is_empty() || version.is_empty() || entry.is_empty() {
        return Err(KappError::MalformedManifest);
    }
    Ok(KappManifest {
        app_id,
        version,
        entry,
        mem_quota_kib,
        cpu_share,
        permissions_requested,
        permissions_optional,
        sha256_hex,
        signature,
    })
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Build canonical signed payload bytes:
/// `"kashos-kapp-v2\0" || app_id || "\0" || version || "\0" || entry || "\0" || quota_le || cpu_le || sha256_raw`
pub fn canonical_signing_msg(m: &KappManifest, sha256_raw: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"kashos-kapp-v2\0");
    out.extend_from_slice(m.app_id.as_bytes());
    out.push(0);
    out.extend_from_slice(m.version.as_bytes());
    out.push(0);
    out.extend_from_slice(m.entry.as_bytes());
    out.push(0);
    out.extend_from_slice(&m.mem_quota_kib.to_le_bytes());
    out.extend_from_slice(&m.cpu_share.to_le_bytes());
    for p in m.permissions_requested.iter() {
        out.extend_from_slice(b"R:");
        out.extend_from_slice(p.as_bytes());
        out.push(0);
    }
    for p in m.permissions_optional.iter() {
        out.extend_from_slice(b"O:");
        out.extend_from_slice(p.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(sha256_raw);
    out
}

/// Verify `.kapp` v2 package hash and Ed25519 signature cleanly.
pub fn verify_kapp_bundle<'a>(
    bundle: &'a [u8],
    pubkey_bytes: &[u8; 32],
    dev_mode: bool,
) -> Result<VerifiedKapp<'a>, KappError> {
    if bundle.len() < 14 {
        return Err(KappError::Truncated);
    }
    if bundle.get(0..6) != Some(&KAPP_MAGIC) {
        return Err(KappError::BadMagic);
    }
    let mlen = u32::from_le_bytes([bundle[6], bundle[7], bundle[8], bundle[9]]) as usize;
    let elen = u32::from_le_bytes([bundle[10], bundle[11], bundle[12], bundle[13]]) as usize;
    if mlen == 0 || mlen > 16384 || 14usize.checked_add(mlen).and_then(|v| v.checked_add(elen)) != Some(bundle.len()) {
        return Err(KappError::Truncated);
    }
    let json = core::str::from_utf8(&bundle[14..14 + mlen]).map_err(|_| KappError::MalformedManifest)?;
    let manifest = parse_manifest_json(json)?;
    let valid_id = !manifest.app_id.is_empty()
        && manifest.app_id.len() <= 64
        && !manifest.app_id.contains("..")
        && manifest.app_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if !valid_id {
        return Err(KappError::InvalidAppId);
    }
    let elf_bytes = &bundle[14 + mlen..];
    let mut h = Sha256::new();
    h.update(elf_bytes);
    let actual_sha: [u8; 32] = h.finalize().into();
    let expected_sha = decode_hex::<32>(&manifest.sha256_hex).ok_or(KappError::HashMismatch)?;
    if actual_sha != expected_sha {
        return Err(KappError::HashMismatch);
    }
    if manifest.signature.is_empty() || manifest.signature == "unsigned" {
        if dev_mode {
            return Ok(VerifiedKapp { manifest, elf_bytes, unsigned_dev_mode: true });
        }
        return Err(KappError::UnsignedRefused);
    }
    let hex_sig = manifest.signature.strip_prefix("ed25519:").ok_or(KappError::BadSignature)?;
    let sig_raw = decode_hex::<64>(hex_sig).ok_or(KappError::BadSignature)?;
    let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| KappError::BadSignature)?;
    let sig = Signature::from_bytes(&sig_raw);
    let msg = canonical_signing_msg(&manifest, &actual_sha);
    vk.verify_strict(&msg, &sig).map_err(|_| KappError::BadSignature)?;
    Ok(VerifiedKapp { manifest, elf_bytes, unsigned_dev_mode: false })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn pack_test_kapp(app_id: &str, elf: &[u8], sk: Option<&SigningKey>) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(elf);
        let sha_raw: [u8; 32] = h.finalize().into();
        let mut sha_hex = String::new();
        for b in sha_raw {
            sha_hex.push_str(&alloc::format!("{:02x}", b));
        }
        let pre = alloc::format!(
            "{{\"app_id\":\"{}\",\"version\":\"1.0.0\",\"entry\":\"{}.elf\",\"mem_quota_kib\":8192,\"cpu_share\":10,\"permissions_requested\":[\"kashfs:own_zone\"],\"permissions_optional\":[],\"sha256\":\"{}\",\"signature\":\"unsigned\"}}",
            app_id, app_id, sha_hex
        );
        let sig_str = if let Some(signer) = sk {
            let m = parse_manifest_json(&pre).unwrap();
            let msg = canonical_signing_msg(&m, &sha_raw);
            let sig = signer.sign(&msg);
            let mut sh = String::from("ed25519:");
            for b in sig.to_bytes() {
                sh.push_str(&alloc::format!("{:02x}", b));
            }
            sh
        } else {
            String::from("unsigned")
        };
        let man = alloc::format!(
            "{{\"app_id\":\"{}\",\"version\":\"1.0.0\",\"entry\":\"{}.elf\",\"mem_quota_kib\":8192,\"cpu_share\":10,\"permissions_requested\":[\"kashfs:own_zone\"],\"permissions_optional\":[],\"sha256\":\"{}\",\"signature\":\"{}\"}}",
            app_id, app_id, sha_hex, sig_str
        );
        let mb = man.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(&KAPP_MAGIC);
        out.extend_from_slice(&(mb.len() as u32).to_le_bytes());
        out.extend_from_slice(&(elf.len() as u32).to_le_bytes());
        out.extend_from_slice(mb);
        out.extend_from_slice(elf);
        out
    }

    #[test]
    fn signed_and_unsigned_kapp_policy_enforced() {
        let sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let elf = b"\x7fELF\x02\x01\x01\x00test-notes-elf";

        let signed = pack_test_kapp("notes", elf, Some(&sk));
        let ok = verify_kapp_bundle(&signed, &pk, false).unwrap();
        assert_eq!(ok.manifest.app_id, "notes");
        assert!(!ok.unsigned_dev_mode);

        // Tamper ELF -> HashMismatch even in Dev Mode
        let mut tampered = signed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert_eq!(verify_kapp_bundle(&tampered, &pk, false), Err(KappError::HashMismatch));
        assert_eq!(verify_kapp_bundle(&tampered, &pk, true), Err(KappError::HashMismatch));

        // Unsigned -> refused in normal mode, permitted in Dev Mode
        let unsigned = pack_test_kapp("notes", elf, None);
        assert_eq!(verify_kapp_bundle(&unsigned, &pk, false), Err(KappError::UnsignedRefused));
        let dev_ok = verify_kapp_bundle(&unsigned, &pk, true).unwrap();
        assert!(dev_ok.unsigned_dev_mode);
    }

    #[test]
    fn s7_strict_manifest_rejects_dup_unknown_trailing_and_fuzz() {
        let base_sha = "00".repeat(32);
        // Duplicate key
        let dup = alloc::format!(
            "{{\"app_id\":\"a\",\"app_id\":\"b\",\"version\":\"1\",\"entry\":\"x\",\"mem_quota_kib\":4096,\"cpu_share\":10,\"sha256\":\"{}\",\"signature\":\"unsigned\"}}",
            base_sha
        );
        assert_eq!(parse_manifest_json(&dup), Err(KappError::MalformedManifest));
        // Unknown key
        let unk = alloc::format!(
            "{{\"app_id\":\"a\",\"evil\":1,\"version\":\"1\",\"entry\":\"x\",\"mem_quota_kib\":4096,\"cpu_share\":10,\"sha256\":\"{}\",\"signature\":\"unsigned\"}}",
            base_sha
        );
        assert_eq!(parse_manifest_json(&unk), Err(KappError::MalformedManifest));
        // Trailing garbage
        let trl = alloc::format!(
            "{{\"app_id\":\"a\",\"version\":\"1\",\"entry\":\"x\",\"mem_quota_kib\":4096,\"cpu_share\":10,\"sha256\":\"{}\",\"signature\":\"unsigned\"}} garbage",
            base_sha
        );
        assert_eq!(parse_manifest_json(&trl), Err(KappError::MalformedManifest));
        // Deterministic 500-case fuzz sweep: must never panic
        let mut seed = 0x5EED_CAFE_1234_5678u64;
        for _ in 0..500 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let len = ((seed >> 32) as usize) % 64;
            let mut s = String::new();
            for j in 0..len {
                let c = b"{}\":[],0123456789abcdefghijklmnopqrstuvwxyz\\\""[((seed.wrapping_add(j as u64 * 31) >> 8) as usize) % 44];
                s.push(c as char);
            }
            let _ = parse_manifest_json(&s);
        }
        // Oversized manifest
        let big = " ".repeat(16_385);
        assert_eq!(parse_manifest_json(&big), Err(KappError::MalformedManifest));
    }
}

