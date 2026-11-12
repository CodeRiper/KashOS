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
