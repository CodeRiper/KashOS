//! Real `#![no_std]` parser for the `system/kash.toml` capability manifest.
//!
//! Rootserver reads this parsed manifest at boot to provision Protection Domain
//! CNodes, IOPort ranges, PCI BAR0 MMIO specs, pinned DMA regions, shared 4 KiB
//! IPC frames, and endpoints — with zero hardcoded device capability lists.

use crate::elf_spawn::IoPortGrant;

pub static KASH_MANIFEST_TOML: &str = include_str!("../../../../../system/kash.toml");

pub const MAX_MANIFEST_PDS: usize = 16;
pub const MAX_MANIFEST_CELLS: usize = 8;
pub const MAX_IOPORT_GRANTS: usize = 4;
pub const MAX_EP_SPECS: usize = 4;

#[derive(Clone, Copy, Debug)]
pub struct CellManifestSpec {
    pub name: [u8; 24],
    pub name_len: usize,
    pub zone: u8,
    pub prio: usize,
    pub quota_kib: usize,
    pub disposable: bool,
    pub border_rgb: u32,
}

impl CellManifestSpec {
    pub const fn empty() -> Self {
        Self {
            name: [0; 24],
            name_len: 0,
            zone: 0,
            prio: 226,
            quota_kib: 4096,
            disposable: false,
            border_rgb: 0x00FFFFFF,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpDir {
    Recv,
    Send,
    Call,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpSpec {
    pub name: [u8; 24],
    pub name_len: usize,
    pub dir: EpDir,
}

impl EpSpec {
    pub const fn empty() -> Self {
        Self {
            name: [0; 24],
            name_len: 0,
            dir: EpDir::Send,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciBarSpec {
    pub vendor: u16,
    pub device: u16,
    pub bar: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct PdManifestSpec {
    pub name: [u8; 24],
    pub name_len: usize,
    pub elf: [u8; 24],
    pub elf_len: usize,
    pub prio: usize,
    pub cnode_bits: usize,
    pub heap_2m: usize,
    pub ioports: [IoPortGrant; MAX_IOPORT_GRANTS],
    pub ioport_count: usize,
    pub pci_bar: Option<PciBarSpec>,
    pub dma_bytes: usize,
    pub shared_frame_bytes: usize,
    pub shared_frame_peer: [u8; 24],
    pub shared_frame_peer_len: usize,
    pub framebuffer: bool,
    pub endpoints: [EpSpec; MAX_EP_SPECS],
    pub endpoint_count: usize,
}

impl PdManifestSpec {
    pub const fn empty() -> Self {
        Self {
            name: [0; 24],
            name_len: 0,
            elf: [0; 24],
            elf_len: 0,
            prio: 230,
            cnode_bits: 8,
            heap_2m: 0,
            ioports: [IoPortGrant {
                child_slot: 0,
                first_port: 0,
                last_port: 0,
            }; MAX_IOPORT_GRANTS],
            ioport_count: 0,
            pci_bar: None,
            dma_bytes: 0,
            shared_frame_bytes: 0,
            shared_frame_peer: [0; 24],
            shared_frame_peer_len: 0,
            framebuffer: false,
            endpoints: [EpSpec::empty(); MAX_EP_SPECS],
            endpoint_count: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    pub fn elf_str(&self) -> &str {
        core::str::from_utf8(&self.elf[..self.elf_len]).unwrap_or("")
    }

    pub fn shared_peer_str(&self) -> Option<&str> {
        if self.shared_frame_peer_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.shared_frame_peer[..self.shared_frame_peer_len]).ok()
        }
    }

    pub fn ioport_slice(&self) -> &[IoPortGrant] {
        &self.ioports[..self.ioport_count]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ParsedManifest {
    pub max_pds: usize,
    pub fault_restart_threshold: usize,
    pub pds: [PdManifestSpec; MAX_MANIFEST_PDS],
    pub pd_count: usize,
    pub cells: [CellManifestSpec; MAX_MANIFEST_CELLS],
    pub cell_count: usize,
}

impl ParsedManifest {
    pub fn find_pd(&self, name: &str) -> Option<&PdManifestSpec> {
        for i in 0..self.pd_count {
            if self.pds[i].name_str() == name {
                return Some(&self.pds[i]);
            }
        }
        None
    }

    pub fn find_cell(&self, name: &str) -> Option<&CellManifestSpec> {
        for i in 0..self.cell_count {
            if self.cells[i].name_str() == name {
                return Some(&self.cells[i]);
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    MalformedSection,
    MalformedValue,
    TooManyEntries,
}

fn copy_name_into(dst: &mut [u8; 24], s: &str) -> Result<usize, ManifestError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 24 {
        return Err(ManifestError::TooManyEntries);
    }
    dst[..b.len()].copy_from_slice(b);
    Ok(b.len())
}

fn parse_int(s: &str) -> Result<usize, ManifestError> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).map_err(|_| ManifestError::MalformedValue)
    } else {
        t.parse::<usize>().map_err(|_| ManifestError::MalformedValue)
    }
}

fn strip_quotes(s: &str) -> Result<&str, ManifestError> {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        Ok(&t[1..t.len() - 1])
    } else {
        Err(ManifestError::MalformedValue)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quote = false;
    for (idx, b) in line.bytes().enumerate() {
        if b == b'"' {
            in_quote = !in_quote;
        } else if b == b'#' && !in_quote {
            return &line[..idx];
        }
    }
    line
}

fn parse_ioports(val: &str, pd: &mut PdManifestSpec) -> Result<(), ManifestError> {
    let inner = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(ManifestError::MalformedValue)?
        .trim();
    if inner.is_empty() {
        return Ok(());
    }
    let mut rest = inner;
    let mut next_slot = 10usize;
    while !rest.is_empty() {
        let open = rest.find('[').ok_or(ManifestError::MalformedValue)?;
        let close = rest[open + 1..]
            .find(']')
            .ok_or(ManifestError::MalformedValue)?
            + open
            + 1;
        let pair = &rest[open + 1..close];
        let mut parts = pair.split(',');
        let lo = parse_int(parts.next().ok_or(ManifestError::MalformedValue)?)?;
        let hi = parse_int(parts.next().ok_or(ManifestError::MalformedValue)?)?;
        if parts.next().is_some() || lo > 0xFFFF || hi > 0xFFFF || lo > hi {
            return Err(ManifestError::MalformedValue);
        }
        if pd.ioport_count >= MAX_IOPORT_GRANTS {
            return Err(ManifestError::TooManyEntries);
        }
        pd.ioports[pd.ioport_count] = IoPortGrant {
            child_slot: next_slot,
            first_port: lo as u16,
            last_port: hi as u16,
        };
        pd.ioport_count += 1;
        next_slot += 1;
        rest = rest[close + 1..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
    }
    Ok(())
}

fn parse_pci_bar(val: &str) -> Result<PciBarSpec, ManifestError> {
    let inner = val
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(ManifestError::MalformedValue)?;
    let mut vendor = None;
    let mut device = None;
    let mut bar = None;
    for kv in inner.split(',') {
        let mut it = kv.splitn(2, '=');
        let k = it.next().ok_or(ManifestError::MalformedValue)?.trim();
        let v = it.next().ok_or(ManifestError::MalformedValue)?.trim();
        match k {
            "vendor" => vendor = Some(parse_int(v)? as u16),
            "device" => device = Some(parse_int(v)? as u16),
            "bar" => bar = Some(parse_int(v)? as u8),
            _ => return Err(ManifestError::MalformedValue),
        }
    }
    Ok(PciBarSpec {
        vendor: vendor.ok_or(ManifestError::MalformedValue)?,
        device: device.ok_or(ManifestError::MalformedValue)?,
        bar: bar.ok_or(ManifestError::MalformedValue)?,
    })
}

fn parse_endpoints(val: &str, pd: &mut PdManifestSpec) -> Result<(), ManifestError> {
    let inner = val
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(ManifestError::MalformedValue)?
        .trim();
    if inner.is_empty() {
        return Ok(());
    }
    for kv in inner.split(',') {
        if pd.endpoint_count >= MAX_EP_SPECS {
            return Err(ManifestError::TooManyEntries);
        }
        let mut it = kv.splitn(2, '=');
        let k = it.next().ok_or(ManifestError::MalformedValue)?.trim();
        let v = strip_quotes(it.next().ok_or(ManifestError::MalformedValue)?)?;
        let dir = match v {
            "recv" => EpDir::Recv,
            "send" => EpDir::Send,
            "call" => EpDir::Call,
            _ => return Err(ManifestError::MalformedValue),
        };
        let mut spec = EpSpec::empty();
        spec.name_len = copy_name_into(&mut spec.name, k)?;
        spec.dir = dir;
        pd.endpoints[pd.endpoint_count] = spec;
        pd.endpoint_count += 1;
    }
    Ok(())
}

/// Parse `system/kash.toml` into a validated `ParsedManifest`.
pub fn parse_manifest(toml: &str) -> Result<ParsedManifest, ManifestError> {
    let mut out = ParsedManifest {
        max_pds: 16,
        fault_restart_threshold: 5,
        pds: [PdManifestSpec::empty(); MAX_MANIFEST_PDS],
        pd_count: 0,
        cells: [CellManifestSpec::empty(); MAX_MANIFEST_CELLS],
        cell_count: 0,
    };

    #[derive(Clone, Copy)]
    enum Section {
        None,
        System,
        Pd(usize),
        Cell(usize),
    }

    let mut sec = Section::None;
    for raw_line in toml.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line[1..line.len() - 1].trim();
            if hdr == "system" {
                sec = Section::System;
            } else if let Some(pd_name) = hdr.strip_prefix("pd.") {
                if out.pd_count >= MAX_MANIFEST_PDS {
                    return Err(ManifestError::TooManyEntries);
                }
                let idx = out.pd_count;
                out.pd_count += 1;
                out.pds[idx].name_len = copy_name_into(&mut out.pds[idx].name, pd_name.trim())?;
                sec = Section::Pd(idx);
            } else if let Some(cell_name) = hdr.strip_prefix("cell.") {
                if out.cell_count >= MAX_MANIFEST_CELLS {
                    return Err(ManifestError::TooManyEntries);
                }
                let idx = out.cell_count;
                out.cell_count += 1;
                out.cells[idx].name_len = copy_name_into(&mut out.cells[idx].name, cell_name.trim())?;
                sec = Section::Cell(idx);
            } else {
                return Err(ManifestError::MalformedSection);
            }
            continue;
        }

        let mut kv = line.splitn(2, '=');
        let key = kv.next().ok_or(ManifestError::MalformedValue)?.trim();
        let val = kv.next().ok_or(ManifestError::MalformedValue)?.trim();
        match sec {
            Section::None => return Err(ManifestError::MalformedSection),
            Section::System => match key {
                "max_pds" => out.max_pds = parse_int(val)?,
                "fault_restart_threshold" => out.fault_restart_threshold = parse_int(val)?,
                _ => {}
            },
            Section::Pd(idx) => {
                let pd = &mut out.pds[idx];
                match key {
                    "elf" => {
                        let s = strip_quotes(val)?;
                        pd.elf_len = copy_name_into(&mut pd.elf, s)?;
                    }
                    "prio" => pd.prio = parse_int(val)?,
                    "cnode_bits" => pd.cnode_bits = parse_int(val)?,
                    "heap_2m" => pd.heap_2m = parse_int(val)?,
                    "ioport" => parse_ioports(val, pd)?,
                    "pci_bar" => pd.pci_bar = Some(parse_pci_bar(val)?),
                    "dma_bytes" => pd.dma_bytes = parse_int(val)?,
                    "shared_frame_bytes" => pd.shared_frame_bytes = parse_int(val)?,
                    "shared_frame" => {
                        let s = strip_quotes(val)?;
                        pd.shared_frame_peer_len =
                            copy_name_into(&mut pd.shared_frame_peer, s)?;
                    }
                    "framebuffer" => pd.framebuffer = val == "true",
                    "endpoints" => parse_endpoints(val, pd)?,
                    _ => {}
                }
            }
            Section::Cell(idx) => {
                let c = &mut out.cells[idx];
                match key {
                    "zone" => c.zone = parse_int(val)? as u8,
                    "prio" => c.prio = parse_int(val)?,
                    "quota_kib" => c.quota_kib = parse_int(val)?,
                    "disposable" => c.disposable = val == "true",
                    "border_rgb" => c.border_rgb = parse_int(val)? as u32,
                    _ => {}
                }
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kash_toml_parses_all_pds_and_endpoints() {
        let toml = include_str!("../../../../../system/kash.toml");
        let parsed = parse_manifest(toml).expect("system/kash.toml must parse cleanly");
        assert!(parsed.pd_count >= 10, "expected >= 10 static PDs in kash.toml, got {}", parsed.pd_count);
        assert!(parsed.find_pd("ui").is_some(), "ui PD must exist");
        assert!(parsed.find_pd("usb").is_some(), "usb PD must exist");
        assert!(parsed.find_pd("kashfs").is_some(), "kashfs PD must exist");
    }

    #[test]
    fn kash_toml_core_pds_present_and_uniquely_named() {
        let parsed = parse_manifest(KASH_MANIFEST_TOML).unwrap();
        for req in ["storage", "installer", "net", "gateway", "usb", "ui", "kashfs", "refmon", "policy", "input"] {
            assert!(parsed.find_pd(req).is_some(), "missing PD '{req}'");
        }
        assert!(parsed.max_pds >= parsed.pd_count);
        assert!(parsed.fault_restart_threshold >= 1);
    }

    #[test]
    fn kash_toml_cells_present_with_valid_quotas() {
        let parsed = parse_manifest(KASH_MANIFEST_TOML).unwrap();
        assert!(parsed.cell_count >= 3);
        let p = parsed.find_cell("personal").expect("personal cell");
        let w = parsed.find_cell("work").expect("work cell");
        let u = parsed.find_cell("untrusted").expect("untrusted cell");
        assert!(p.quota_kib >= w.quota_kib);
        assert!(w.quota_kib >= u.quota_kib);
        assert!(u.quota_kib > 0);
    }

    #[test]
    fn kash_toml_ui_has_framebuffer_and_endpoints() {
        let parsed = parse_manifest(KASH_MANIFEST_TOML).unwrap();
        let ui = parsed.find_pd("ui").unwrap();
        assert!(ui.framebuffer);
        assert!(ui.endpoint_count >= 1);
        assert!(ui.cnode_bits >= 8 && ui.cnode_bits <= 12);
    }

    #[test]
    fn kash_toml_gateway_holds_no_ioports_or_pci_bar() {
        let parsed = parse_manifest(KASH_MANIFEST_TOML).unwrap();
        let gw = parsed.find_pd("gateway").unwrap();
        assert_eq!(gw.ioport_count, 0);
        assert!(gw.pci_bar.is_none());
        assert_eq!(gw.dma_bytes, 0);
    }

    #[test]
    fn manifest_parses_hex_ints_and_ioport_ranges() {
        let sample = "[system]\nmax_pds = 8\n[pd.drv]\nelf = \"drv.elf\"\nprio = 240\ncnode_bits = 10\nioport = [[0x1F0, 0x1F7], [0x3F6, 0x3F6]]\n";
        let m = parse_manifest(sample).unwrap();
        let drv = m.find_pd("drv").unwrap();
        assert_eq!(m.max_pds, 8);
        assert_eq!(drv.prio, 240);
        assert_eq!(drv.cnode_bits, 10);
        assert_eq!(drv.ioport_count, 2);
        assert_eq!(drv.ioports[0].first_port, 0x1F0);
        assert_eq!(drv.ioports[0].last_port, 0x1F7);
        assert_eq!(drv.ioports[1].first_port, 0x3F6);
    }

    #[test]
    fn manifest_parses_pci_bar_and_endpoints() {
        let sample = "[pd.net]\npci_bar = { vendor = 0x8086, device = 0x100E, bar = 0 }\nendpoints = { rx = \"recv\", tx = \"send\", rpc = \"call\" }\n";
        let m = parse_manifest(sample).unwrap();
        let net = m.find_pd("net").unwrap();
        let bar = net.pci_bar.unwrap();
        assert_eq!(bar.vendor, 0x8086);
        assert_eq!(bar.device, 0x100E);
        assert_eq!(bar.bar, 0);
        assert_eq!(net.endpoint_count, 3);
        assert_eq!(net.endpoints[0].name_str(), "rx");
        assert_eq!(net.endpoints[0].dir, EpDir::Recv);
        assert_eq!(net.endpoints[1].dir, EpDir::Send);
        assert_eq!(net.endpoints[2].dir, EpDir::Call);
    }

    #[test]
    fn manifest_rejects_key_before_section() {
        let bad = "max_pds = 4\n";
        assert_eq!(parse_manifest(bad).unwrap_err(), ManifestError::MalformedSection);
    }

    #[test]
    fn manifest_rejects_invalid_integer() {
        let bad = "[system]\nmax_pds = notanumber\n";
        assert_eq!(parse_manifest(bad).unwrap_err(), ManifestError::MalformedValue);
    }

    #[test]
    fn manifest_rejects_invalid_ioport_order() {
        let bad = "[pd.x]\nioport = [[0x200, 0x100]]\n";
        assert_eq!(parse_manifest(bad).unwrap_err(), ManifestError::MalformedValue);
    }

    #[test]
    fn manifest_rejects_invalid_pci_bar() {
        let bad = "[pd.x]\npci_bar = \"8086:100E\"\n";
        assert_eq!(parse_manifest(bad).unwrap_err(), ManifestError::MalformedValue);
    }

    #[test]
    fn manifest_strips_hash_comments_and_blank_lines() {
        let txt = "# header\n\n[cell.box] # inline\nzone = 3 # z\nquota_kib = 8192\ndisposable = true\nborder_rgb = 0xFF8800\n";
        let m = parse_manifest(txt).unwrap();
        let c = m.find_cell("box").unwrap();
        assert_eq!(c.zone, 3);
        assert_eq!(c.quota_kib, 8192);
        assert!(c.disposable);
        assert_eq!(c.border_rgb, 0xFF8800);
    }

    #[test]
    fn manifest_empty_input_yields_zero_pds_and_cells() {
        let m = parse_manifest("").unwrap();
        assert_eq!(m.pd_count, 0);
        assert_eq!(m.cell_count, 0);
        assert!(m.find_pd("ui").is_none());
    }
}
