//! Type definitions and parser for seL4_BootInfo.
//!
//! Mirrors the upstream seL4-17.0.0 ABI for x86_64 pc99 with CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS = 230.

/// Maximum number of untyped capabilities passed in the bootinfo frame.
pub const MAX_NUM_BOOTINFO_UNTYPED_CAPS: usize = 230;

/// seL4 Root CNode Cap Slots for the Initial Thread.
#[repr(usize)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RootCNodeCapSlot {
    Null = 0,
    InitThreadTCB = 1,
    InitThreadCNode = 2,
    InitThreadVSpace = 3,
    IRQControl = 4,
    ASIDControl = 5,
    InitThreadASIDPool = 6,
    IOPortControl = 7,
    IOSpace = 8,
    BootInfoFrame = 9,
    InitThreadIPCBuffer = 10,
    Domain = 11,
    SMMUSIDControl = 12,
    SMMUCBControl = 13,
    InitThreadSC = 14,
    SMC = 15,
}

/// A contiguous half-open region of capability slot positions [start, end).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SlotRegion {
    pub start: usize,
    pub end: usize,
}

impl SlotRegion {
    pub const fn count(&self) -> usize {
        if self.end >= self.start {
            self.end - self.start
        } else {
            0
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.count() == 0
    }
}

/// Description of an untyped memory capability.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UntypedDesc {
    /// Physical base address of the untyped region.
    pub paddr: usize,
    /// Size of the region as 2^size_bits bytes.
    pub size_bits: u8,
    /// 1 if this untyped represents hardware device memory, 0 for regular RAM.
    pub is_device: u8,
    pub _padding: [u8; 6],
}

impl UntypedDesc {
    pub const fn size_bytes(&self) -> usize {
        1usize << (self.size_bits as usize)
    }

    pub const fn is_device_mem(&self) -> bool {
        self.is_device != 0
    }
}

/// seL4 IPC Buffer structure for the initial thread.
#[repr(C, align(512))]
pub struct IpcBuffer {
    pub tag: usize,
    pub msg: [usize; 120],
    pub user_data: usize,
    pub caps_or_badges: [usize; 3],
    pub receive_cnode: usize,
    pub receive_index: usize,
    pub receive_depth: usize,
}

/// Additional BootInfo chunk header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootInfoHeader {
    pub id: usize,
    pub len: usize,
}

pub const SEL4_BOOTINFO_HEADER_PADDING: usize = 0;
pub const SEL4_BOOTINFO_HEADER_X86_VBE: usize = 1;
pub const SEL4_BOOTINFO_HEADER_X86_MBMMAP: usize = 2;
pub const SEL4_BOOTINFO_HEADER_X86_ACPI_RSDP: usize = 3;
pub const SEL4_BOOTINFO_HEADER_X86_FRAMEBUFFER: usize = 4;
pub const SEL4_BOOTINFO_HEADER_X86_TSC_FREQ: usize = 5;
pub const SEL4_BOOTINFO_HEADER_FDT: usize = 6;
pub const SEL4_BOOTINFO_HEADER_X86_CPU_PROT: usize = 7;

/// ACPI 1.0 / 2.0 Root System Description Pointer (RSDP) descriptor.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct AcpiRsdpDescriptor {
    pub signature: [u8; 8],
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub revision: u8,
    pub rsdt_address: u32,
    pub length: u32,
    pub xsdt_address: u64,
}

/// The primary seL4 boot information structure passed to the root task at entry.
#[repr(C)]
pub struct BootInfo {
    pub extra_len: usize,
    pub node_id: usize,
    pub num_nodes: usize,
    pub num_iopt_levels: usize,
    pub ipc_buffer: *mut IpcBuffer,
    pub empty: SlotRegion,
    pub shared_frames: SlotRegion,
    pub user_image_frames: SlotRegion,
    pub user_image_paging: SlotRegion,
    pub io_space_caps: SlotRegion,
    pub extra_bi_pages: SlotRegion,
    pub init_thread_cnode_size_bits: usize,
    pub init_thread_domain: usize,
    pub untyped: SlotRegion,
    pub untyped_list: [UntypedDesc; MAX_NUM_BOOTINFO_UNTYPED_CAPS],
}

impl BootInfo {
    /// Validate the integrity and sanity of the BootInfo frame.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.num_nodes == 0 {
            return Err("BootInfo: num_nodes is zero");
        }
        if self.init_thread_cnode_size_bits == 0 || self.init_thread_cnode_size_bits > 32 {
            return Err("BootInfo: invalid root CNode size bits");
        }
        if self.ipc_buffer.is_null() {
            return Err("BootInfo: null IPC buffer pointer");
        }
        let untyped_count = self.untyped.count();
        if untyped_count > MAX_NUM_BOOTINFO_UNTYPED_CAPS {
            return Err("BootInfo: untyped count exceeds kernel maximum");
        }
        Ok(())
    }

    /// Access the active untyped capability descriptors.
    pub fn untypeds(&self) -> &[UntypedDesc] {
        let count = self.untyped.count();
        if count <= MAX_NUM_BOOTINFO_UNTYPED_CAPS {
            &self.untyped_list[..count]
        } else {
            &self.untyped_list[..MAX_NUM_BOOTINFO_UNTYPED_CAPS]
        }
    }

    /// Calculate total usable RAM in bytes managed by untyped capabilities.
    pub fn total_ram_bytes(&self) -> usize {
        let mut total = 0usize;
        for u in self.untypeds() {
            if !u.is_device_mem() {
                total = total.saturating_add(u.size_bytes());
            }
        }
        total
    }

    /// Calculate total memory-mapped device I/O bytes managed by untyped capabilities.
    /// Only physical device MMIO below 4 GiB is counted (excluding the 128 TiB upper physical address placeholder).
    pub fn total_device_bytes(&self) -> usize {
        let mut total = 0usize;
        for u in self.untypeds() {
            if u.is_device_mem() && u.paddr < 0x100000000 {
                total = total.saturating_add(u.size_bytes());
            }
        }
        total
    }

    /// Count RAM untypeds.
    pub fn count_ram_untypeds(&self) -> usize {
        self.untypeds().iter().filter(|u| !u.is_device_mem()).count()
    }

    /// Count physical device memory untypeds below 4 GiB.
    pub fn count_device_untypeds(&self) -> usize {
        self.untypeds().iter().filter(|u| u.is_device_mem() && u.paddr < 0x100000000).count()
    }

    /// Walk extra bootinfo chunks appended after the primary 4 KiB BootInfo frame.
    ///
    /// # Safety
    /// Caller must ensure that `self.extra_len` bytes following `self + 4096` are mapped and valid.
    pub unsafe fn walk_extra_headers<F: FnMut(usize, usize, *const u8)>(&self, mut callback: F) {
        if self.extra_len == 0 {
            return;
        }

        let base = (self as *const Self as usize) + 4096;
        let mut offset = 0usize;

        while offset + core::mem::size_of::<BootInfoHeader>() <= self.extra_len {
            let hdr_ptr = (base + offset) as *const BootInfoHeader;
            // SAFETY: Verified within bounds [0..self.extra_len].
            let id = core::ptr::read_unaligned(core::ptr::addr_of!((*hdr_ptr).id));
            let len = core::ptr::read_unaligned(core::ptr::addr_of!((*hdr_ptr).len));

            if len < core::mem::size_of::<BootInfoHeader>() || offset + len > self.extra_len {
                break;
            }

            let data_ptr = (base + offset + core::mem::size_of::<BootInfoHeader>()) as *const u8;
            let data_len = len - core::mem::size_of::<BootInfoHeader>();

            callback(id, data_len, data_ptr);

            offset += len;
        }
    }
}
