//! Safe Debian `.deb` archive parser, policy validator, `.desktop` parser, and `.kapp` v2 manifest generator.
//!
//! Enforces `#![forbid(unsafe_code)]`, zero panicking unwraps, strict `ar` member allowlisting,
//! `amd64`/`all` architecture gating, safe tar extraction rules, and default-DENY capsule permissions.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Standard Unix `ar` magic header.
pub const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// Standard Debian binary format version expected inside `debian-binary`.
pub const DEB_VERSION_2: &[u8] = b"2.0\n";

/// Default per-entry extraction size cap (64 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Default 13 capsule permissions (all default DENY in Settings).
pub const CAPSULE_PERMISSIONS: [&str; 13] = [
    "kashfs:own_zone",
    "storage:picker",
    "net:host",
    "usb:mass_storage",
    "camera",
    "mic",
    "audio:out",
    "clipboard:paste",
    "notifications",
    "background:run",
    "gpu:accel",
    "linux:ipc_shm",
    "deb:maintainer_scripts",
];

/// Errors returned by `.deb` validation and `.kapp` manifest generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebError {
    /// Missing or invalid `!<arch>\n` magic bytes.
    BadMagic,
    /// Archive or member ended prematurely.
    Truncated,
    /// Integer overflow while parsing sizes or offsets.
    Overflow,
    /// Required `.deb` member (`debian-binary`, `control.tar.*`, `data.tar.*`) is absent.
    MissingMember,
    /// Archive contains an unrecognized or duplicate member name.
    UnexpectedMember,
    /// `debian-binary` content is not `2.0`.
    UnsupportedDebVersion,
    /// Package architecture is not `amd64` or `all`.
    UnsupportedArch,
    /// Control file is missing required fields or malformed UTF-8.
    BadControl,
    /// Tar entry attempts `..` path traversal.
    PathTraversal,
    /// Tar entry uses a forbidden absolute path.
    AbsolutePath,
    /// Tar entry contains a NUL byte or ASCII control character.
    BadPathChars,
    /// Tar entry creates a block/char device node or FIFO.
    DeviceNodeForbidden,
    /// Tar entry carries setuid (`0o4000`) or setgid (`0o2000`) bits.
    SetuidForbidden,
    /// Symlink target escapes the capsule root directory.
    SymlinkEscape,
    /// Hardlink target escapes the capsule root directory.
    HardlinkEscape,
    /// Maintainer script execution is blocked by default policy.
    MaintainerScriptBlocked,
    /// Tar entry exceeds configured extraction byte limit.
    SizeLimitExceeded,
    /// Dependency or archive SHA-256 mismatch.
    HashMismatch,
}

/// Parsed view of one `ar` archive member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArMember<'a> {
    /// Member filename (trimmed of trailing spaces and `/`).
    pub name: &'a str,
    /// Raw member payload bytes.
    pub data: &'a [u8],
}

/// Parsed Debian `control` metadata.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ControlMeta {
    /// `Package` field.
    pub package: String,
    /// `Version` field.
    pub version: String,
    /// `Architecture` field (`amd64` or `all`).
    pub architecture: String,
    /// Parsed `Depends` package names.
    pub depends: Vec<String>,
    /// Parsed `Pre-Depends` package names.
    pub pre_depends: Vec<String>,
    /// `Installed-Size` in KiB.
    pub installed_size_kib: u64,
    /// `Maintainer` string.
    pub maintainer: String,
}

/// Parsed `.desktop` launcher entry metadata.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DesktopEntry {
    /// Display name.
    pub name: String,
    /// Exec command string (untrusted until validated).
    pub exec: String,
    /// Icon identifier.
    pub icon: String,
    /// Categories list.
    pub categories: String,
    /// True if `Terminal=true`.
    pub terminal: bool,
}

/// Permission grant state for one of the 13 capsule permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionState {
    /// Whether this permission is granted (`false` = DENY default).
    pub allowed: bool,
}

/// Live permission matrix for a `.deb`-backed `.kapp` capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsulePermMatrix {
    /// 13 default-DENY permission entries matching [`CAPSULE_PERMISSIONS`].
    pub flags: [PermissionState; 13],
}

impl Default for CapsulePermMatrix {
    fn default() -> Self {
        Self {
            flags: [PermissionState { allowed: false }; 13],
        }
    }
}

impl CapsulePermMatrix {
    /// Create a new matrix with all 13 permissions set to DENY.
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Look up a permission index by name.
    pub fn index_of(name: &str) -> Option<usize> {
        CAPSULE_PERMISSIONS.iter().position(|p| *p == name)
    }

    /// Update a permission by name (returns `false` for unknown permission names).
    pub fn set(&mut self, name: &str, allowed: bool) -> bool {
        if let Some(i) = Self::index_of(name) {
            if let Some(slot) = self.flags.get_mut(i) {
                slot.allowed = allowed;
                return true;
            }
        }
        false
    }

    /// Enforce a permission check. Unknown names always fail closed (`false`).
    pub fn is_allowed(&self, name: &str) -> bool {
        match Self::index_of(name).and_then(|i| self.flags.get(i)) {
            Some(slot) => slot.allowed,
            None => false,
        }
    }
}

fn is_allowed_control_tar(name: &str) -> bool {
    matches!(name, "control.tar" | "control.tar.gz" | "control.tar.xz" | "control.tar.zst")
}

fn is_allowed_data_tar(name: &str) -> bool {
    matches!(
        name,
        "data.tar" | "data.tar.gz" | "data.tar.xz" | "data.tar.zst" | "data.tar.bz2"
    )
}

fn parse_decimal_u64(field: &[u8]) -> Result<u64, DebError> {
    let s = core::str::from_utf8(field).map_err(|_| DebError::BadMagic)?.trim();
    if s.is_empty() {
        return Err(DebError::BadMagic);
    }
    let mut val = 0u64;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return Err(DebError::BadMagic);
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(DebError::Overflow)?;
    }
    Ok(val)
}

/// Strictly parse a Debian `.deb` (`ar`) archive and verify required members and version.
pub fn parse_deb_ar(data: &[u8]) -> Result<Vec<ArMember<'_>>, DebError> {
    if data.len() < AR_MAGIC.len() {
        return Err(DebError::Truncated);
    }
    if data.get(..8) != Some(AR_MAGIC.as_slice()) {
        return Err(DebError::BadMagic);
    }
    let mut pos = 8usize;
    let mut members = Vec::new();
    let mut has_ver = false;
    let mut has_ctrl = false;
    let mut has_data = false;

    while pos < data.len() {
        let hdr_end = pos.checked_add(60).ok_or(DebError::Overflow)?;
        let hdr = data.get(pos..hdr_end).ok_or(DebError::Truncated)?;
        if hdr.get(58..60) != Some(b"`\n".as_slice()) {
            return Err(DebError::BadMagic);
        }
        let raw_name = core::str::from_utf8(hdr.get(0..16).ok_or(DebError::Truncated)?)
            .map_err(|_| DebError::BadMagic)?;
        let name = raw_name.trim_end_matches(' ').trim_end_matches('/');
        let sz_u64 = parse_decimal_u64(hdr.get(48..58).ok_or(DebError::Truncated)?)?;
        let sz = usize::try_from(sz_u64).map_err(|_| DebError::Overflow)?;
        let payload_end = hdr_end.checked_add(sz).ok_or(DebError::Overflow)?;
        let payload = data.get(hdr_end..payload_end).ok_or(DebError::Truncated)?;

        if name == "debian-binary" {
            if has_ver {
                return Err(DebError::UnexpectedMember);
            }
            if payload != DEB_VERSION_2 && payload != b"2.0\r\n" && payload != b"2.0" {
                return Err(DebError::UnsupportedDebVersion);
            }
            has_ver = true;
        } else if is_allowed_control_tar(name) {
            if has_ctrl {
                return Err(DebError::UnexpectedMember);
            }
            has_ctrl = true;
        } else if is_allowed_data_tar(name) {
            if has_data {
                return Err(DebError::UnexpectedMember);
            }
            has_data = true;
        } else {
            return Err(DebError::UnexpectedMember);
        }

        members.push(ArMember { name, data: payload });
        pos = payload_end;
        if sz % 2 == 1 {
            pos = pos.checked_add(1).ok_or(DebError::Overflow)?;
        }
    }

    if !(has_ver && has_ctrl && has_data) {
        return Err(DebError::MissingMember);
    }
    Ok(members)
}

fn parse_dep_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        // Take first alternative before '|' and drop version constraint '(>= ...)'.
        let alt = p.split('|').next().unwrap_or(p).trim();
        let pkg = alt.split('(').next().unwrap_or(alt).trim();
        if !pkg.is_empty() {
            out.push(pkg.to_string());
        }
    }
    out
}

/// Parse Debian `control` metadata and enforce `amd64` / `all` architecture gating.
pub fn parse_control(text: &str) -> Result<ControlMeta, DebError> {
    let mut meta = ControlMeta::default();
    for raw_ln in text.lines() {
        let ln = raw_ln.trim_end_matches('\r');
        if ln.is_empty() || ln.starts_with(' ') || ln.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = ln.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Package" => meta.package = val.to_string(),
                "Version" => meta.version = val.to_string(),
                "Architecture" => meta.architecture = val.to_string(),
                "Depends" => meta.depends = parse_dep_list(val),
                "Pre-Depends" => meta.pre_depends = parse_dep_list(val),
                "Installed-Size" => {
                    meta.installed_size_kib = parse_decimal_u64(val.as_bytes()).unwrap_or(0);
                }
                "Maintainer" => meta.maintainer = val.to_string(),
                _ => {}
            }
        }
    }
    if meta.package.is_empty() || meta.version.is_empty() || meta.architecture.is_empty() {
        return Err(DebError::BadControl);
    }
    if meta.architecture != "amd64" && meta.architecture != "all" {
        return Err(DebError::UnsupportedArch);
    }
    Ok(meta)
}

fn check_link_stays_in_root(entry_path: &str, link_target: &str, is_hardlink: bool) -> Result<(), DebError> {
    if link_target.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(DebError::BadPathChars);
    }
    if link_target.starts_with('/') {
        return if is_hardlink {
            Err(DebError::HardlinkEscape)
        } else {
            Err(DebError::SymlinkEscape)
        };
    }
    // Track normalized directory depth starting from the entry's parent directory.
    let norm = entry_path.strip_prefix("./").unwrap_or(entry_path);
    let mut depth: i32 = 0;
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.len() > 1 {
        depth = (parts.len() - 1) as i32;
    }
    for seg in link_target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                return if is_hardlink {
                    Err(DebError::HardlinkEscape)
                } else {
                    Err(DebError::SymlinkEscape)
                };
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

/// Validate a tar member header against safe `.kapp` capsule extraction rules.
pub fn validate_tar_entry(
    path: &str,
    typeflag: u8,
    mode: u32,
    linkname: &str,
    size: u64,
    max_bytes: u64,
) -> Result<(), DebError> {
    if path.is_empty() || path.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(DebError::BadPathChars);
    }
    if path.starts_with('/') {
        return Err(DebError::AbsolutePath);
    }
    let clean = path.strip_prefix("./").unwrap_or(path);
    for seg in clean.split('/') {
        if seg == ".." {
            return Err(DebError::PathTraversal);
        }
    }
    if matches!(typeflag, b'3' | b'4' | b'6') {
        return Err(DebError::DeviceNodeForbidden);
    }
    if (mode & 0o6000) != 0 {
        return Err(DebError::SetuidForbidden);
    }
    if typeflag == b'2' {
        check_link_stays_in_root(clean, linkname, false)?;
    } else if typeflag == b'1' {
        check_link_stays_in_root(clean, linkname, true)?;
    }
    if size > max_bytes {
        return Err(DebError::SizeLimitExceeded);
    }
    Ok(())
}

/// Enforce the policy forbidding Debian maintainer scripts unless explicitly enabled.
pub fn check_maintainer_script(name: &str, perms: &CapsulePermMatrix) -> Result<(), DebError> {
    let is_script = matches!(name, "preinst" | "postinst" | "prerm" | "postrm" | "config");
    if is_script && !perms.is_allowed("deb:maintainer_scripts") {
        return Err(DebError::MaintainerScriptBlocked);
    }
    Ok(())
}

/// Parse a Freedesktop `.desktop` file into structured launcher metadata.
pub fn parse_desktop(text: &str) -> DesktopEntry {
    let mut entry = DesktopEntry::default();
    let mut in_main = false;
    for raw_ln in text.lines() {
        let ln = raw_ln.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        if ln.starts_with('[') && ln.ends_with(']') {
            in_main = ln == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some((k, v)) = ln.split_once('=') {
            match k.trim() {
                "Name" if entry.name.is_empty() => entry.name = v.trim().to_string(),
                "Exec" if entry.exec.is_empty() => entry.exec = v.trim().to_string(),
                "Icon" if entry.icon.is_empty() => entry.icon = v.trim().to_string(),
                "Categories" if entry.categories.is_empty() => entry.categories = v.trim().to_string(),
                "Terminal" => entry.terminal = v.trim().eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
    }
    entry
}

/// Compute lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Verify an offline dependency archive against its pinned lowercase hex SHA-256 digest.
pub fn verify_dep_sha256(expected_hex: &str, data: &[u8]) -> Result<(), DebError> {
    let actual = sha256_hex(data);
    if actual.len() != expected_hex.len() {
        return Err(DebError::HashMismatch);
    }
    let mut diff = 0u8;
    for (a, b) in actual.bytes().zip(expected_hex.bytes()) {
        diff |= a ^ b.to_ascii_lowercase();
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(DebError::HashMismatch)
    }
}

/// Build a deterministic `.kapp` v2 JSON manifest for an imported Debian package.
pub fn build_deb_kapp_manifest(
    meta: &ControlMeta,
    kind: &str,
    entry_bin: &str,
    deb_sha256: &str,
    mem_quota_kib: u64,
    perms: &CapsulePermMatrix,
) -> String {
    let mut requested = String::new();
    let mut first = true;
    for (i, p) in CAPSULE_PERMISSIONS.iter().enumerate() {
        if perms.flags.get(i).map(|f| f.allowed).unwrap_or(false) {
            if !first {
                requested.push_str(", ");
            }
            first = false;
            requested.push('"');
            requested.push_str(p);
            requested.push('"');
        }
    }
    format!(
        "{{\"app_id\":\"deb.{}\",\"version\":\"{}\",\"kind\":\"{}\",\"entry\":\"{}\",\"arch\":\"{}\",\"mem_quota_kib\":{},\"permissions_granted\":[{}],\"source_deb_sha256\":\"{}\"}}",
        meta.package, meta.version, kind, entry_bin, meta.architecture, mem_quota_kib, requested, deb_sha256
    )
}

/// Pinned offline Debian snapshot index record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebIndexEntry {
    /// Package name.
    pub package: String,
    /// Package version.
    pub version: String,
    /// Architecture (`amd64` or `all`).
    pub architecture: String,
    /// SHA-256 digest of the `.deb` archive from the pinned snapshot.
    pub sha256: String,
    /// Direct dependencies parsed from `Depends:`.
    pub depends: Vec<String>,
}

/// Installed `.deb` capsule record supporting safe crypto-erase uninstall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallRecord {
    /// App identifier (e.g. `deb.w3m`).
    pub app_id: String,
    /// Per-capsule encryption key material (wiped on uninstall).
    pub zone_key: [u8; 32],
    /// Live permission matrix (reset to deny-all on uninstall).
    pub perms: CapsulePermMatrix,
    /// True once crypto-erase completed.
    pub erased: bool,
}

/// Parse an offline Debian `Packages` index stanza list.
pub fn parse_packages_index(index_text: &str) -> Vec<DebIndexEntry> {
    let mut out = Vec::new();
    for stanza in index_text.split("\n\n") {
        let s = stanza.trim();
        if s.is_empty() {
            continue;
        }
        let mut pkg = String::new();
        let mut ver = String::new();
        let mut arch = String::new();
        let mut sha = String::new();
        let mut deps = Vec::new();
        for raw_ln in s.lines() {
            let ln = raw_ln.trim_end_matches('\r');
            if let Some((k, v)) = ln.split_once(':') {
                match k.trim() {
                    "Package" => pkg = v.trim().to_string(),
                    "Version" => ver = v.trim().to_string(),
                    "Architecture" => arch = v.trim().to_string(),
                    "SHA256" => sha = v.trim().to_ascii_lowercase(),
                    "Depends" => deps = parse_dep_list(v.trim()),
                    _ => {}
                }
            }
        }
        if !pkg.is_empty() && !ver.is_empty() && (arch == "amd64" || arch == "all") && sha.len() == 64 {
            out.push(DebIndexEntry { package: pkg, version: ver, architecture: arch, sha256: sha, depends: deps });
        }
    }
    out
}

/// Resolve transitive dependencies offline from a pinned `Packages` index with cycle protection.
pub fn resolve_deps_offline(root_pkg: &str, index_text: &str) -> Result<Vec<DebIndexEntry>, DebError> {
    let idx = parse_packages_index(index_text);
    let mut order: Vec<DebIndexEntry> = Vec::new();
    let mut visited: Vec<String> = Vec::new();
    let mut stack: Vec<String> = alloc::vec![root_pkg.to_string()];
    let mut steps = 0usize;

    while let Some(name) = stack.pop() {
        steps = steps.saturating_add(1);
        if steps > 512 {
            return Err(DebError::Overflow);
        }
        if visited.iter().any(|v| v == &name) {
            continue;
        }
        let Some(entry) = idx.iter().find(|e| e.package == name) else {
            return Err(DebError::MissingMember);
        };
        visited.push(name);
        for d in entry.depends.iter().rev() {
            if !visited.iter().any(|v| v == d) {
                stack.push(d.clone());
            }
        }
        order.push(entry.clone());
    }
    Ok(order)
}

/// Crypto-erase an installed `.deb` capsule record and verify zero remaining key bytes.
pub fn uninstall_crypto_erase(rec: &mut InstallRecord) -> usize {
    for b in rec.zone_key.iter_mut() {
        *b = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    rec.perms = CapsulePermMatrix::deny_all();
    rec.erased = true;
    rec.zone_key.iter().filter(|&&b| b != 0).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_ar_member(buf: &mut Vec<u8>, name: &str, data: &[u8]) {
        let mut hdr = [b' '; 60];
        let nb = name.as_bytes();
        hdr[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
        let sz = format!("{}", data.len());
        let sb = sz.as_bytes();
        hdr[48..48 + sb.len()].copy_from_slice(sb);
        hdr[58] = b'`';
        hdr[59] = b'\n';
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(data);
        if data.len() % 2 == 1 {
            buf.push(b'\n');
        }
    }

    fn make_valid_deb() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(AR_MAGIC);
        push_ar_member(&mut buf, "debian-binary", b"2.0\n");
        push_ar_member(&mut buf, "control.tar.gz", b"ctrl");
        push_ar_member(&mut buf, "data.tar.xz", b"data");
        buf
    }

    #[test]
    fn valid_deb_and_control_and_desktop_parse() {
        let deb = make_valid_deb();
        let members = parse_deb_ar(&deb).expect("valid deb");
        assert_eq!(members.len(), 3);
        let ctrl = "Package: w3m\nVersion: 0.5.3\nArchitecture: amd64\nDepends: libc6 (>= 2.34), libgc1 | libgc2\nInstalled-Size: 1024\nMaintainer: Debian\n";
        let m = parse_control(ctrl).expect("valid control");
        assert_eq!(m.package, "w3m");
        assert_eq!(m.depends, alloc::vec!["libc6", "libgc1"]);
        let d = parse_desktop("[Desktop Entry]\nName=NetSurf\nExec=netsurf-fb %u\nIcon=netsurf\nTerminal=false\n");
        assert_eq!(d.name, "NetSurf");
        assert!(!d.terminal);
        let digest = sha256_hex(&deb);
        assert!(verify_dep_sha256(&digest, &deb).is_ok());
        let man = build_deb_kapp_manifest(&m, "linux-app", "/usr/bin/w3m", &digest, 32768, &CapsulePermMatrix::deny_all());
        assert!(man.contains("\"permissions_granted\":[]"));
        assert!(man.contains("\"kind\":\"linux-app\""));
    }

    #[test]
    fn malicious_corpus_16_cases_rejected() {
        // 1. Bad magic
        assert_eq!(parse_deb_ar(b"NOT_AN_AR_ARCHIVE"), Err(DebError::BadMagic));
        // 2. Truncated magic
        assert_eq!(parse_deb_ar(b"!<ar"), Err(DebError::Truncated));
        // 3. Wrong debian-binary version
        let mut bad_ver = Vec::from(*AR_MAGIC);
        push_ar_member(&mut bad_ver, "debian-binary", b"3.0\n");
        push_ar_member(&mut bad_ver, "control.tar.gz", b"c");
        push_ar_member(&mut bad_ver, "data.tar.xz", b"d");
        assert_eq!(parse_deb_ar(&bad_ver), Err(DebError::UnsupportedDebVersion));
        // 4. Unexpected extra member
        let mut extra = make_valid_deb();
        push_ar_member(&mut extra, "evil.sh", b"#!/bin/sh");
        assert_eq!(parse_deb_ar(&extra), Err(DebError::UnexpectedMember));
        // 5. Missing data.tar
        let mut missing = Vec::from(*AR_MAGIC);
        push_ar_member(&mut missing, "debian-binary", b"2.0\n");
        push_ar_member(&mut missing, "control.tar.gz", b"c");
        assert_eq!(parse_deb_ar(&missing), Err(DebError::MissingMember));
        // 6. Duplicate control member
        let mut dup = make_valid_deb();
        push_ar_member(&mut dup, "control.tar.gz", b"c2");
        assert_eq!(parse_deb_ar(&dup), Err(DebError::UnexpectedMember));
        // 7. Truncated member payload
        let mut trunc = make_valid_deb();
        trunc.truncate(trunc.len() - 2);
        assert_eq!(parse_deb_ar(&trunc), Err(DebError::Truncated));
        // 8. Non-amd64 arch (arm64)
        assert_eq!(
            parse_control("Package: x\nVersion: 1\nArchitecture: arm64\n"),
            Err(DebError::UnsupportedArch)
        );
        // 9. Missing control fields
        assert_eq!(parse_control("Package: onlyname\n"), Err(DebError::BadControl));
        // 10. Path traversal
        assert_eq!(
            validate_tar_entry("./usr/../../etc/passwd", b'0', 0o644, "", 10, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::PathTraversal)
        );
        // 11. Absolute path
        assert_eq!(
            validate_tar_entry("/etc/shadow", b'0', 0o644, "", 10, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::AbsolutePath)
        );
        // 12. Device node (char)
        assert_eq!(
            validate_tar_entry("dev/mem", b'3', 0o600, "", 0, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::DeviceNodeForbidden)
        );
        // 13. Setuid binary
        assert_eq!(
            validate_tar_entry("usr/bin/su", b'0', 0o4755, "", 100, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::SetuidForbidden)
        );
        // 14. Symlink escape
        assert_eq!(
            validate_tar_entry("usr/bin/link", b'2', 0o777, "../../../etc/passwd", 0, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::SymlinkEscape)
        );
        // 15. Hardlink escape
        assert_eq!(
            validate_tar_entry("usr/bin/hl", b'1', 0o644, "/etc/passwd", 0, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::HardlinkEscape)
        );
        // 16. Maintainer script blocked by default + oversized tar bomb + SHA-256 mismatch
        let perms = CapsulePermMatrix::deny_all();
        assert_eq!(check_maintainer_script("postinst", &perms), Err(DebError::MaintainerScriptBlocked));
        assert_eq!(
            validate_tar_entry("usr/share/big", b'0', 0o644, "", DEFAULT_MAX_ENTRY_BYTES + 1, DEFAULT_MAX_ENTRY_BYTES),
            Err(DebError::SizeLimitExceeded)
        );
        assert_eq!(verify_dep_sha256("00".repeat(32).as_str(), b"abc"), Err(DebError::HashMismatch));
    }

    #[test]
    fn permission_matrix_default_deny_and_positive_control() {
        let mut p = CapsulePermMatrix::deny_all();
        for name in CAPSULE_PERMISSIONS {
            assert!(!p.is_allowed(name));
        }
        assert!(!p.is_allowed("unknown:perm"));
        assert!(p.set("net:host", true));
        assert!(p.is_allowed("net:host"));
        assert!(!p.is_allowed("camera"));
        assert!(p.set("net:host", false));
        assert!(!p.is_allowed("net:host"));
    }

    #[test]
    fn offline_dep_resolver_and_crypto_erase_uninstall() {
        let sha = "a".repeat(64);
        let idx = format!(
            "Package: w3m\nVersion: 0.5.3\nArchitecture: amd64\nDepends: libc6, libgc1\nSHA256: {sha}\n\n\
             Package: libc6\nVersion: 2.36\nArchitecture: amd64\nSHA256: {sha}\n\n\
             Package: libgc1\nVersion: 8.2.2\nArchitecture: amd64\nDepends: libc6\nSHA256: {sha}\n"
        );
        let plan = resolve_deps_offline("w3m", &idx).expect("resolve w3m");
        assert_eq!(plan.len(), 3);
        assert_eq!(resolve_deps_offline("missing-pkg", &idx), Err(DebError::MissingMember));

        let mut perms = CapsulePermMatrix::deny_all();
        assert!(perms.set("net:host", true));
        let mut rec = InstallRecord {
            app_id: String::from("deb.w3m"),
            zone_key: [0x5Au8; 32],
            perms,
            erased: false,
        };
        assert_eq!(uninstall_crypto_erase(&mut rec), 0);
        assert!(rec.erased);
        assert!(!rec.perms.is_allowed("net:host"));
    }
}
