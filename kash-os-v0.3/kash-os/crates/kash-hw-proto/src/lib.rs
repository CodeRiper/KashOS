//! Safe `#![forbid(unsafe_code)]` hardware protocol & descriptor codecs for
//! KashOS Q14 drivers: NVMe (Admin/IO SQE+CQE+Identify), SDHCI, Intel `e1000e`,
//! and ACPI EC battery `_BST` state decoding.
//!
//! Pure protocol layer with zero MMIO/unsafe code; hardware probing stays
//! strictly isolated in driver PDs and real bare-metal results stay
//! `NOT-RUN(owner-hardware)` until measured on physical machines.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;

/// Errors returned by hardware descriptor/state decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwProtoError {
    /// Input buffer too short for register/descriptor struct.
    ShortBuffer,
    /// Value outside hardware specification range.
    OutOfRange,
}

// ===========================================================================
// 1. NVMe 1.4 Submission / Completion Queue & Identify Controller
// ===========================================================================

/// NVMe admin opcode: Identify.
pub const NVME_ADMIN_IDENTIFY: u8 = 0x06;
/// NVMe admin opcode: Create I/O Submission Queue.
pub const NVME_ADMIN_CREATE_IOSQ: u8 = 0x01;
/// NVMe admin opcode: Create I/O Completion Queue.
pub const NVME_ADMIN_CREATE_IOCQ: u8 = 0x05;
/// NVMe admin opcode: Format NVM (crypto-erase support).
pub const NVME_ADMIN_FORMAT_NVM: u8 = 0x80;
/// NVMe NVM command: Read.
pub const NVME_CMD_READ: u8 = 0x02;
/// NVMe NVM command: Write.
pub const NVME_CMD_WRITE: u8 = 0x01;
/// NVMe NVM command: Flush.
pub const NVME_CMD_FLUSH: u8 = 0x00;

/// 64-byte NVMe Submission Queue Entry (SQE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeSqe {
    /// Command opcode.
    pub opcode: u8,
    /// Command identifier.
    pub cid: u16,
    /// Namespace ID.
    pub nsid: u32,
    /// Physical Region Page entry 1.
    pub prp1: u64,
    /// Physical Region Page entry 2.
    pub prp2: u64,
    /// Command dword 10 (e.g. LBA low / CNS).
    pub cdw10: u32,
    /// Command dword 11 (e.g. LBA high).
    pub cdw11: u32,
    /// Command dword 12 (e.g. NLB).
    pub cdw12: u32,
}

impl NvmeSqe {
    /// Encode this SQE to its 64-byte little-endian hardware layout.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        if let Some(s) = b.get_mut(0) {
            *s = self.opcode;
        }
        if let Some(s) = b.get_mut(2..4) {
            s.copy_from_slice(&self.cid.to_le_bytes());
        }
        if let Some(s) = b.get_mut(4..8) {
            s.copy_from_slice(&self.nsid.to_le_bytes());
        }
        if let Some(s) = b.get_mut(24..32) {
            s.copy_from_slice(&self.prp1.to_le_bytes());
        }
        if let Some(s) = b.get_mut(32..40) {
            s.copy_from_slice(&self.prp2.to_le_bytes());
        }
        if let Some(s) = b.get_mut(40..44) {
            s.copy_from_slice(&self.cdw10.to_le_bytes());
        }
        if let Some(s) = b.get_mut(44..48) {
            s.copy_from_slice(&self.cdw11.to_le_bytes());
        }
        if let Some(s) = b.get_mut(48..52) {
            s.copy_from_slice(&self.cdw12.to_le_bytes());
        }
        b
    }

    /// Build an NVMe Identify Controller (`CNS=1`) command.
    #[must_use]
    pub fn identify_controller(cid: u16, prp1: u64) -> Self {
        Self {
            opcode: NVME_ADMIN_IDENTIFY,
            cid,
            nsid: 0,
            prp1,
            prp2: 0,
            cdw10: 1,
            cdw11: 0,
            cdw12: 0,
        }
    }

    /// Build an NVMe Read command for `nlb` blocks (1-based) starting at `lba`.
    #[must_use]
    pub fn read_lba(cid: u16, nsid: u32, prp1: u64, lba: u64, nlb_1based: u16) -> Self {
        let nlb_0 = nlb_1based.saturating_sub(1);
        Self {
            opcode: NVME_CMD_READ,
            cid,
            nsid,
            prp1,
            prp2: 0,
            cdw10: lba as u32,
            cdw11: (lba >> 32) as u32,
            cdw12: u32::from(nlb_0),
        }
    }
}

/// Decoded 16-byte NVMe Completion Queue Entry (CQE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvmeCqe {
    /// Command-specific result dword 0.
    pub result: u32,
    /// Submission Queue head pointer.
    pub sq_head: u16,
    /// Submission Queue identifier.
    pub sq_id: u16,
    /// Matching command identifier.
    pub cid: u16,
    /// Phase tag bit.
    pub phase: bool,
    /// Status code (0 = Success).
    pub status_code: u16,
}

impl NvmeCqe {
    /// Decode a 16-byte little-endian CQE.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, HwProtoError> {
        let result = u32::from_le_bytes(
            raw.get(0..4)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let sq_head = u16::from_le_bytes(
            raw.get(8..10)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let sq_id = u16::from_le_bytes(
            raw.get(10..12)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let cid = u16::from_le_bytes(
            raw.get(12..14)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let status = u16::from_le_bytes(
            raw.get(14..16)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        Ok(Self {
            result,
            sq_head,
            sq_id,
            cid,
            phase: (status & 1) != 0,
            status_code: status >> 1,
        })
    }

    /// Whether the command completed successfully.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.status_code == 0
    }
}

/// Parsed summary fields from a 4096-byte NVMe Identify Controller payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvmeControllerInfo {
    /// PCI Vendor ID.
    pub vid: u16,
    /// Trimmed serial number string.
    pub serial: String,
    /// Trimmed model number string.
    pub model: String,
    /// Number of namespaces (`NN`).
    pub namespace_count: u32,
}

impl NvmeControllerInfo {
    /// Decode key fields from a 4096-byte Identify Controller response.
    pub fn parse(raw: &[u8]) -> Result<Self, HwProtoError> {
        if raw.len() < 520 {
            return Err(HwProtoError::ShortBuffer);
        }
        let vid = u16::from_le_bytes(
            raw.get(0..2)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let serial = String::from_utf8_lossy(raw.get(4..24).unwrap_or(&[]))
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
            .into();
        let model = String::from_utf8_lossy(raw.get(24..64).unwrap_or(&[]))
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
            .into();
        let namespace_count = u32::from_le_bytes(
            raw.get(516..520)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        Ok(Self {
            vid,
            serial,
            model,
            namespace_count,
        })
    }
}

// ===========================================================================
// 2. SDHCI (SD Host Controller Interface)
// ===========================================================================

/// SDHCI command register encoding (`CMD_INDEX << 8 | resp_type`).
#[must_use]
pub fn sdhci_encode_cmd(index: u8, has_data: bool, resp_48: bool) -> u16 {
    let mut reg = u16::from(index & 0x3F) << 8;
    if has_data {
        reg |= 1 << 5;
    }
    if resp_48 {
        reg |= 0x02;
    }
    reg
}

/// Decoded SDHCI `Present State` register flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdhciPresentState {
    /// Command inhibit (`CMD`).
    pub cmd_inhibit: bool,
    /// Data inhibit (`DAT`).
    pub dat_inhibit: bool,
    /// Card inserted stable flag.
    pub card_inserted: bool,
    /// Write-protect switch state (true = writable).
    pub writable: bool,
}

impl SdhciPresentState {
    /// Decode a 32-bit SDHCI `PRESENT_STATE` MMIO register value.
    #[must_use]
    pub fn from_u32(val: u32) -> Self {
        Self {
            cmd_inhibit: (val & (1 << 0)) != 0,
            dat_inhibit: (val & (1 << 1)) != 0,
            card_inserted: (val & (1 << 16)) != 0,
            writable: (val & (1 << 19)) != 0,
        }
    }
}

// ===========================================================================
// 3. Intel e1000e NIC PCI allowlist & legacy descriptor codec
// ===========================================================================

/// Check if `(vendor, device)` is a supported Intel `e1000e` PCI ID.
#[must_use]
pub fn is_e1000e_pci_id(vendor: u16, device: u16) -> bool {
    vendor == 0x8086
        && matches!(
            device,
            0x10D3 // 82574L (QEMU -device e1000e)
                | 0x10EA // 82577LM
                | 0x1502 // 82579LM
                | 0x153A // I217-LM
                | 0x156F // I219-LM
                | 0x15B7 // I219-LM (Skylake+)
        )
}

/// 16-byte Intel `e1000e` legacy transmit descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E1000eTxDesc {
    /// DMA physical buffer address.
    pub buffer_addr: u64,
    /// Frame byte length.
    pub length: u16,
    /// Descriptor command flags (bit 0 = EOP, bit 1 = IFCS, bit 3 = RS).
    pub cmd: u8,
    /// Hardware status byte (bit 0 = DD descriptor done).
    pub status: u8,
}

impl E1000eTxDesc {
    /// Encode to 16-byte little-endian hardware descriptor.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        if let Some(s) = b.get_mut(0..8) {
            s.copy_from_slice(&self.buffer_addr.to_le_bytes());
        }
        if let Some(s) = b.get_mut(8..10) {
            s.copy_from_slice(&self.length.to_le_bytes());
        }
        if let Some(s) = b.get_mut(11) {
            *s = self.cmd;
        }
        if let Some(s) = b.get_mut(12) {
            *s = self.status;
        }
        b
    }

    /// Decode from 16-byte little-endian hardware descriptor.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, HwProtoError> {
        let buffer_addr = u64::from_le_bytes(
            raw.get(0..8)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let length = u16::from_le_bytes(
            raw.get(8..10)
                .ok_or(HwProtoError::ShortBuffer)?
                .try_into()
                .map_err(|_| HwProtoError::ShortBuffer)?,
        );
        let cmd = *raw.get(11).ok_or(HwProtoError::ShortBuffer)?;
        let status = *raw.get(12).ok_or(HwProtoError::ShortBuffer)?;
        Ok(Self {
            buffer_addr,
            length,
            cmd,
            status,
        })
    }
}

// ===========================================================================
// 4. ACPI EC Battery `_BST` State Decoder
// ===========================================================================

/// Battery state decoded from ACPI `_BST` package tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryState {
    /// True if discharging (bit 0).
    pub discharging: bool,
    /// True if charging (bit 1).
    pub charging: bool,
    /// True if critical (bit 2).
    pub critical: bool,
    /// Remaining capacity percentage `0..=100`.
    pub percent: u8,
    /// Present voltage in millivolts.
    pub voltage_mv: u32,
}

impl BatteryState {
    /// Decode `_BST` values with strict range validation (rejects `0xFFFFFFFF` unknown).
    pub fn decode(
        state_flags: u32,
        remaining_mwh: u32,
        full_mwh: u32,
        voltage_mv: u32,
    ) -> Result<Self, HwProtoError> {
        if full_mwh == 0 || full_mwh == u32::MAX || remaining_mwh == u32::MAX || voltage_mv == u32::MAX {
            return Err(HwProtoError::OutOfRange);
        }
        let pct_u64 = (u64::from(remaining_mwh).saturating_mul(100)) / u64::from(full_mwh);
        if pct_u64 > 100 {
            return Err(HwProtoError::OutOfRange);
        }
        Ok(Self {
            discharging: (state_flags & 1) != 0,
            charging: (state_flags & 2) != 0,
            critical: (state_flags & 4) != 0,
            percent: pct_u64 as u8,
            voltage_mv,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvme_sqe_cqe_identify_and_bounds() -> Result<(), HwProtoError> {
        let sqe = NvmeSqe::read_lba(7, 1, 0x2000_0000, 0x1_0000_0042, 8);
        let bytes = sqe.to_bytes();
        assert_eq!(bytes.first().copied(), Some(NVME_CMD_READ));
        assert_eq!(bytes.get(48).copied(), Some(7)); // 0-based NLB = 8-1

        let mut cqe_raw = [0u8; 16];
        if let Some(s) = cqe_raw.get_mut(12..14) {
            s.copy_from_slice(&7u16.to_le_bytes());
        }
        if let Some(s) = cqe_raw.get_mut(14..16) {
            s.copy_from_slice(&1u16.to_le_bytes()); // phase=1, status=0
        }
        let cqe = NvmeCqe::from_bytes(&cqe_raw)?;
        assert!(cqe.is_ok() && cqe.phase && cqe.cid == 7);
        assert_eq!(NvmeCqe::from_bytes(&[0u8; 8]), Err(HwProtoError::ShortBuffer));

        let mut id = [0u8; 520];
        if let Some(s) = id.get_mut(0..2) {
            s.copy_from_slice(&0x1B36u16.to_le_bytes());
        }
        if let Some(s) = id.get_mut(4..12) {
            s.copy_from_slice(b"SN-12345");
        }
        if let Some(s) = id.get_mut(24..34) {
            s.copy_from_slice(b"QEMU NVMe ");
        }
        if let Some(s) = id.get_mut(516..520) {
            s.copy_from_slice(&1u32.to_le_bytes());
        }
        let info = NvmeControllerInfo::parse(&id)?;
        assert_eq!(info.model, "QEMU NVMe");
        assert_eq!(info.namespace_count, 1);
        Ok(())
    }

    #[test]
    fn sdhci_e1000e_and_battery_controls() -> Result<(), HwProtoError> {
        let ps = SdhciPresentState::from_u32((1 << 16) | (1 << 19));
        assert!(ps.card_inserted && ps.writable && !ps.cmd_inhibit);
        assert!(is_e1000e_pci_id(0x8086, 0x10D3));
        assert!(!is_e1000e_pci_id(0x10EC, 0x8168));

        let tx = E1000eTxDesc {
            buffer_addr: 0x1234_5678,
            length: 1514,
            cmd: 0x0B,
            status: 1,
        };
        assert_eq!(E1000eTxDesc::from_bytes(&tx.to_bytes()), Ok(tx));

        let bat = BatteryState::decode(2, 42_000, 50_000, 12_100)?;
        assert!(bat.charging && bat.percent == 84);
        // Positive control: unknown 0xFFFFFFFF or >100% rejected.
        assert_eq!(BatteryState::decode(1, 60_000, 50_000, 12_000), Err(HwProtoError::OutOfRange));
        assert_eq!(BatteryState::decode(1, u32::MAX, 50_000, 12_000), Err(HwProtoError::OutOfRange));
        Ok(())
    }
}
