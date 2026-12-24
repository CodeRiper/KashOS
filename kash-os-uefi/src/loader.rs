//! Real ELF64 and Multiboot loader for seL4 17.0.0 microkernel and protection domains.

use alloc::vec::Vec;
#[cfg(feature = "selftest")]
use log::info;
use uefi::mem::memory_map::MemoryMap;

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => { log::info!($($arg)*) };
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! klog_err {
    ($($arg:tt)*) => { log::error!($($arg)*) };
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! klog_err {
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! klog_serial {
    ($s:expr) => { $crate::loader::serial_print($s) };
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! klog_serial {
    ($s:expr) => {{}};
}
use uefi::proto::console::gop::GraphicsOutput;
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::cstr16;

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EM_X86_64: u16 = 62;
pub const PT_LOAD: u32 = 1;

pub const MULTIBOOT_MAGIC: u32 = 0x2BADB002;
pub const MULTIBOOT2_MAGIC: u32 = 0x36D76289;

pub const MULTIBOOT_INFO_MEM_FLAG: u32 = 1 << 0;
pub const MULTIBOOT_INFO_CMDLINE_FLAG: u32 = 1 << 2;
pub const MULTIBOOT_INFO_MODS_FLAG: u32 = 1 << 3;
pub const MULTIBOOT_INFO_MMAP_FLAG: u32 = 1 << 6;
pub const MULTIBOOT_INFO_GRAPHICS_FLAG: u32 = 1 << 11;

#[cfg(feature = "selftest")]
#[inline]
pub fn serial_outb(port: u16, val: u8) {
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
    }
}

#[cfg(feature = "selftest")]
#[inline]
pub fn serial_inb(port: u16) -> u8 {
    let mut val: u8;
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack));
    }
    val
}

pub fn serial_init() {
    #[cfg(feature = "selftest")]
    {
        serial_outb(0x3F8 + 1, 0x00); // Disable interrupts
        serial_outb(0x3F8 + 3, 0x80); // Enable DLAB
        serial_outb(0x3F8 + 0, 0x01); // 115200 baud divisor 1
        serial_outb(0x3F8 + 1, 0x00);
        serial_outb(0x3F8 + 3, 0x03); // 8 bits, no parity, 1 stop bit
        serial_outb(0x3F8 + 2, 0xC7); // Enable FIFO
        serial_outb(0x3F8 + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

#[cfg(feature = "selftest")]
pub fn serial_write_byte(b: u8) {
    let mut timeout = 10000;
    while (serial_inb(0x3F8 + 5) & 0x20) == 0 && timeout > 0 {
        timeout -= 1;
    }
    serial_outb(0x3F8, b);
}

pub fn serial_print(_s: &str) {
    #[cfg(feature = "selftest")]
    for b in _s.bytes() {
        if b == b'\n' {
            serial_write_byte(b'\r');
        }
        serial_write_byte(b);
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Header {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct MultibootModule {
    pub start: u32,
    pub end: u32,
    pub name: u32,
    pub reserved: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct MultibootMmap {
    pub size: u32,
    pub base_addr: u64,
    pub length: u64,
    pub r#type: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct MultibootInfo {
    pub flags: u32,
    pub mem_lower: u32,
    pub mem_upper: u32,
    pub boot_device: u32,
    pub cmdline: u32,
    pub mod_count: u32,
    pub mod_list: u32,
    pub syms: [u32; 4],
    pub mmap_length: u32,
    pub mmap_addr: u32,
    pub drives_length: u32,
    pub drives_addr: u32,
    pub config_table: u32,
    pub boot_loader_name: u32,
    pub apm_table: u32,
    pub vbe_control_info: u32,
    pub vbe_mode_info: u32,
    pub vbe_mode: u16,
    pub vbe_interface_seg: u16,
    pub vbe_interface_off: u16,
    pub vbe_interface_len: u16,
    pub framebuffer_addr: u64,
    pub framebuffer_pitch: u32,
    pub framebuffer_width: u32,
    pub framebuffer_height: u32,
    pub framebuffer_bpp: u8,
    pub framebuffer_type: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct StageResult {
    pub kernel_entry: u64,
    pub pml4_phys: u64,
    pub mbi_paddr: u64,
}

#[derive(Clone, Copy)]
struct DeferredKSeg {
    off: usize,
    filesz: usize,
    memsz: usize,
    paddr: u64,
}

struct PostExitPlan {
    active: bool,
    k_ptr: usize,
    k_len: usize,
    k_end_aligned: usize,
    k_seg_cnt: usize,
    k_segs: [DeferredKSeg; 8],
    mod0_need_reloc: bool,
    mod0_src: usize,
    mod0_len: usize,
    mod0_dst: usize,
    mod0_tmp: usize,
    modules_ptr_addr: usize,
}

static mut POST_EXIT_PLAN: PostExitPlan = PostExitPlan {
    active: false,
    k_ptr: 0,
    k_len: 0,
    k_end_aligned: 0,
    k_seg_cnt: 0,
    k_segs: [DeferredKSeg { off: 0, filesz: 0, memsz: 0, paddr: 0 }; 8],
    mod0_need_reloc: false,
    mod0_src: 0,
    mod0_len: 0,
    mod0_dst: 0,
    mod0_tmp: 0,
    modules_ptr_addr: 0,
};

/// Execute deferred module relocation & kernel segment copy immediately after ExitBootServices(),
/// when all BootServicesData regions have become free usable RAM.
pub fn apply_post_exit_relocations() {
    // SAFETY: Called once right after ExitBootServices while still executing in 64-bit long mode
    // with interrupts masked and identity-mapped page tables active.
    unsafe {
        let plan = &*core::ptr::addr_of!(POST_EXIT_PLAN);
        if !plan.active {
            return;
        }
        let copy_kernel = || {
            let k_base = plan.k_ptr as *const u8;
            for i in 0..plan.k_seg_cnt {
                let s = plan.k_segs[i];
                let dest = s.paddr as *mut u8;
                core::ptr::copy(k_base.add(s.off), dest, s.filesz);
            }
            for i in 0..plan.k_seg_cnt {
                let s = plan.k_segs[i];
                if s.memsz > s.filesz {
                    let dest = s.paddr as *mut u8;
                    core::ptr::write_bytes(dest.add(s.filesz), 0, s.memsz - s.filesz);
                }
            }
        };

        if plan.mod0_need_reloc && plan.mod0_dst != 0 {
            let k_start = plan.k_ptr;
            let k_end = plan.k_ptr + plan.k_len;
            let dst_end = plan.mod0_dst + plan.mod0_len;
            let dst_overlaps_k = dst_end > k_start && plan.mod0_dst < k_end;
            if !dst_overlaps_k {
                core::ptr::copy(plan.mod0_src as *const u8, plan.mod0_dst as *mut u8, plan.mod0_len);
                copy_kernel();
            } else if plan.mod0_tmp != 0 {
                core::ptr::copy(plan.mod0_src as *const u8, plan.mod0_tmp as *mut u8, plan.mod0_len);
                copy_kernel();
                core::ptr::copy(plan.mod0_tmp as *const u8, plan.mod0_dst as *mut u8, plan.mod0_len);
            } else {
                copy_kernel();
            }
            let m0 = plan.modules_ptr_addr as *mut MultibootModule;
            (*m0).start = plan.mod0_dst as u32;
            (*m0).end = (plan.mod0_dst + plan.mod0_len) as u32;
            BOOT_MODULES[0].start = plan.mod0_dst as u32;
            BOOT_MODULES[0].end = (plan.mod0_dst + plan.mod0_len) as u32;
        } else {
            copy_kernel();
        }
        POST_EXIT_PLAN.active = false;
    }
}

/// Global live telemetry of the loaded seL4 microkernel and protection domains.
pub struct KashBootTelemetry {
    pub kernel_loaded: bool,
    pub kernel_entry: u64,
    pub kernel_phys_start: u64,
    pub kernel_phys_end: u64,
    pub kernel_size: usize,
    pub cellmgr_loaded: bool,
    pub cellmgr_entry: u64,
    pub cellmgr_phys_start: u64,
    pub cellmgr_phys_end: u64,
    pub storage_loaded: bool,
    pub storage_entry: u64,
    pub storage_phys_start: u64,
    pub storage_phys_end: u64,
    pub mmap_entries_count: usize,
    pub total_usable_ram_bytes: u64,
    pub pml4_phys_addr: u64,
    pub multiboot_info_paddr: u64,
}

pub static mut BOOT_TELEMETRY: KashBootTelemetry = KashBootTelemetry {
    kernel_loaded: false,
    kernel_entry: 0,
    kernel_phys_start: 0,
    kernel_phys_end: 0,
    kernel_size: 0,
    cellmgr_loaded: false,
    cellmgr_entry: 0,
    cellmgr_phys_start: 0,
    cellmgr_phys_end: 0,
    storage_loaded: false,
    storage_entry: 0,
    storage_phys_start: 0,
    storage_phys_end: 0,
    mmap_entries_count: 0,
    total_usable_ram_bytes: 0,
    pml4_phys_addr: 0,
    multiboot_info_paddr: 0,
};

/// 4-Level x86_64 Page Table structures.
#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [u64; 512],
}

impl PageTable {
    pub const fn new() -> Self {
        Self { entries: [0; 512] }
    }
}

static mut BOOT_PML4: PageTable = PageTable::new();
static mut BOOT_PDPT_IDENT: PageTable = PageTable::new();
static mut BOOT_PDPT_HIGH: PageTable = PageTable::new();
static mut BOOT_PD_IDENT0: PageTable = PageTable::new();
static mut BOOT_PD_IDENT1: PageTable = PageTable::new();
static mut BOOT_PD_HIGH: PageTable = PageTable::new();

static mut BOOT_MULTIBOOT_INFO: MultibootInfo = MultibootInfo {
    flags: 0,
    mem_lower: 0,
    mem_upper: 0,
    boot_device: 0,
    cmdline: 0,
    mod_count: 0,
    mod_list: 0,
    syms: [0; 4],
    mmap_length: 0,
    mmap_addr: 0,
    drives_length: 0,
    drives_addr: 0,
    config_table: 0,
    boot_loader_name: 0,
    apm_table: 0,
    vbe_control_info: 0,
    vbe_mode_info: 0,
    vbe_mode: 0,
    vbe_interface_seg: 0,
    vbe_interface_off: 0,
    vbe_interface_len: 0,
    framebuffer_addr: 0,
    framebuffer_pitch: 0,
    framebuffer_width: 0,
    framebuffer_height: 0,
    framebuffer_bpp: 0,
    framebuffer_type: 0,
};

#[repr(C, align(4096))]
pub struct ModuleBuffer<const N: usize> {
    pub data: [u8; N],
}

static mut ROOTSERVER_BUFFER: ModuleBuffer<262144> = ModuleBuffer { data: [0; 262144] };

static mut BOOT_MODULES: [MultibootModule; 2] = [
    MultibootModule { start: 0, end: 0, name: 0, reserved: 0 },
    MultibootModule { start: 0, end: 0, name: 0, reserved: 0 },
];

static mut BOOT_MMAP_ENTRIES: [MultibootMmap; 48] = [
    MultibootMmap { size: 20, base_addr: 0, length: 0, r#type: 0 }; 48
];

static mut VBE_INFO_BLOCK: [u8; 512] = [0; 512];
static mut VBE_MODE_INFO_BLOCK: [u8; 256] = [0; 256];

static CMDLINE_STR: &[u8] = b"console=ttyS0 kash.security=qubes-graphene sel4.priority=high\0";
static MOD0_NAME: &[u8] = b"rootserver.elf\0";
static MOD1_NAME: &[u8] = b"storage.elf\0";
static BOOTLOADER_NAME: &[u8] = b"KashOS-UEFI-Staged-Bootloader\0";

/// Parse and validate an ELF64 binary image from memory.
pub fn parse_elf64(data: &[u8], name: &'static str) -> Result<(Elf64Header, Vec<Elf64ProgramHeader>), &'static str> {
    if data.len() < core::mem::size_of::<Elf64Header>() {
        return Err("File too small for ELF64 header");
    }

    let hdr = unsafe { core::ptr::read_unaligned(data.as_ptr() as *const Elf64Header) };

    if hdr.e_ident[0..4] != ELF_MAGIC {
        return Err("Invalid ELF magic");
    }
    if hdr.e_ident[4] != ELFCLASS64 {
        return Err("Not a 64-bit ELF");
    }
    if hdr.e_ident[5] != ELFDATA2LSB {
        return Err("Not little-endian ELF");
    }
    if hdr.e_machine != EM_X86_64 {
        return Err("Not an x86_64 ELF");
    }

    let phoff = hdr.e_phoff as usize;
    let phentsize = hdr.e_phentsize as usize;
    let phnum = hdr.e_phnum as usize;

    if phentsize != core::mem::size_of::<Elf64ProgramHeader>() {
        return Err("Invalid program header entry size (must equal size_of::<Elf64ProgramHeader>)");
    }

    let total_ph_size = match phnum.checked_mul(phentsize) {
        Some(s) => s,
        None => return Err("Program header size overflow"),
    };

    let ph_end = match phoff.checked_add(total_ph_size) {
        Some(end) => end,
        None => return Err("Program header offset overflow"),
    };

    if ph_end > data.len() {
        return Err("Program header table extends past file boundary");
    }

    let mut phdrs = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let ph = unsafe { core::ptr::read_unaligned(data.as_ptr().add(off) as *const Elf64ProgramHeader) };
        if ph.p_type == PT_LOAD {
            if ph.p_filesz > ph.p_memsz {
                return Err("Segment p_filesz exceeds p_memsz");
            }
            let seg_off = ph.p_offset as usize;
            let seg_filesz = ph.p_filesz as usize;
            let seg_end = match seg_off.checked_add(seg_filesz) {
                Some(end) => end,
                None => return Err("Segment offset + filesz overflow"),
            };
            if seg_end > data.len() {
                return Err("Segment file data extends past file boundary");
            }
            phdrs.push(ph);
        }
    }

    klog!("[ELF64] Validated '{}': entry=0x{:016X}, {} PT_LOAD segments", name, hdr.e_entry, phdrs.len());
    Ok((hdr, phdrs))
}

/// Read a file from the EFI Boot Partition using SimpleFileSystem.
pub fn read_boot_file(filename: &uefi::CStr16) -> Result<Vec<u8>, &'static str> {
    let mut sfs = match uefi::boot::get_image_file_system(uefi::boot::image_handle()) {
        Ok(s) => s,
        Err(_) => {
            let sfs_handle = match uefi::boot::get_handle_for_protocol::<SimpleFileSystem>() {
                Ok(h) => h,
                Err(_) => match uefi::boot::find_handles::<SimpleFileSystem>() {
                    Ok(ref hs) if !hs.is_empty() => hs[0],
                    _ => return Err("SimpleFileSystem protocol not found"),
                },
            };
            unsafe {
                match uefi::boot::open_protocol::<SimpleFileSystem>(
                    uefi::boot::OpenProtocolParams {
                        handle: sfs_handle,
                        agent: uefi::boot::image_handle(),
                        controller: None,
                    },
                    uefi::boot::OpenProtocolAttributes::GetProtocol,
                ) {
                    Ok(s) => s,
                    Err(_) => return Err("Failed to open SimpleFileSystem via GetProtocol"),
                }
            }
        }
    };

    let mut root = match sfs.open_volume() {
        Ok(r) => r,
        Err(_) => return Err("Failed to open root volume"),
    };

    let handle = match root.open(filename, FileMode::Read, FileAttribute::empty()) {
        Ok(h) => h,
        Err(_) => {
            let slice = filename.as_slice_with_nul();
            if slice.len() > 1 && slice[0] == '\\' {
                match uefi::CStr16::from_char16_with_nul(&slice[1..]) {
                    Ok(stripped) => match root.open(stripped, FileMode::Read, FileAttribute::empty()) {
                        Ok(h) => h,
                        Err(_) => return Err("Failed to open file on EFI volume (tried stripped)"),
                    },
                    Err(_) => return Err("Failed to strip leading slash"),
                }
            } else {
                return Err("Failed to open file on EFI volume");
            }
        }
    };

    let mut file = match handle.into_regular_file() {
        Some(f) => f,
        None => return Err("Opened handle is not a regular file"),
    };

    let mut info_buf = [0u8; 256];
    let exact_cap = match file.get_info::<FileInfo>(&mut info_buf) {
        Ok(fi) => fi.file_size() as usize,
        Err(_) => 65536,
    };
    let mut data = Vec::with_capacity(exact_cap.max(65536));
    let mut chunk = [0u8; 65536];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return Err("Error reading file chunks"),
        }
    }

    klog!("[BOOTLOADER] Read {} bytes from EFI volume", data.len());
    Ok(data)
}

/// Stream a boot file directly into UEFI `LOADER_DATA` pages in `[min_addr, max_addr]`,
/// avoiding `AllocatePool` fragmentation and double-copying on low-RAM (64 MiB) machines.
fn read_boot_file_to_pages(
    path: &uefi::CStr16,
    min_addr: usize,
    max_addr: u64,
) -> Result<(*mut u8, usize), &'static str> {
    let mut fs = match uefi::boot::get_image_file_system(uefi::boot::image_handle()) {
        Ok(fs) => fs,
        Err(_) => return Err("Failed to open image filesystem"),
    };
    let mut root = match fs.open_volume() {
        Ok(r) => r,
        Err(_) => return Err("Failed to open root volume"),
    };
    let handle = match root.open(path, FileMode::Read, FileAttribute::empty()) {
        Ok(h) => h,
        Err(_) => {
            let s = alloc::string::ToString::to_string(path);
            if s.starts_with('\\') {
                match uefi::CString16::try_from(&s[1..]) {
                    Ok(cs) => match root.open(&cs, FileMode::Read, FileAttribute::empty()) {
                        Ok(h) => h,
                        Err(_) => return Err("Failed to open file on EFI volume (stripped)"),
                    },
                    Err(_) => return Err("Failed to strip leading slash"),
                }
            } else {
                return Err("Failed to open file on EFI volume");
            }
        }
    };
    let mut file = match handle.into_regular_file() {
        Some(f) => f,
        None => return Err("Opened handle is not a regular file"),
    };
    let mut info_buf = [0u8; 256];
    let exact_len = match file.get_info::<FileInfo>(&mut info_buf) {
        Ok(fi) => fi.file_size() as usize,
        Err(_) => return Err("Failed to query file size"),
    };
    if exact_len == 0 {
        return Err("Boot file is empty");
    }
    let pages = (exact_len + 4095) / 4096;
    let mut holds: [Option<core::ptr::NonNull<u8>>; 8] = [None; 8];
    let mut chosen: Option<core::ptr::NonNull<u8>> = None;
    for slot in holds.iter_mut() {
        match uefi::boot::allocate_pages(
            uefi::boot::AllocateType::MaxAddress(max_addr),
            uefi::boot::MemoryType::LOADER_DATA,
            pages,
        ) {
            Ok(p) => {
                if (p.as_ptr() as usize) >= min_addr {
                    chosen = Some(p);
                    break;
                }
                *slot = Some(p);
            }
            Err(_) => break,
        }
    }
    for h in holds.into_iter().flatten() {
        unsafe {
            let _ = uefi::boot::free_pages(h, pages);
        }
    }
    let dst = match chosen {
        Some(p) => p.as_ptr(),
        None => {
            // Fallback: accept any page allocation below max_addr if min_addr had no hole.
            match uefi::boot::allocate_pages(
                uefi::boot::AllocateType::MaxAddress(max_addr),
                uefi::boot::MemoryType::LOADER_DATA,
                pages,
            ) {
                Ok(p) => p.as_ptr(),
                Err(_) => return Err("Insufficient physical pages for boot module"),
            }
        }
    };
    let mut off = 0usize;
    let mut chunk = [0u8; 65536];
    while off < exact_len {
        let want = (exact_len - off).min(chunk.len());
        match file.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                unsafe {
                    core::ptr::copy_nonoverlapping(chunk.as_ptr(), dst.add(off), n);
                }
                off += n;
            }
            Err(_) => {
                unsafe {
                    let _ = uefi::boot::free_pages(core::ptr::NonNull::new_unchecked(dst), pages);
                }
                return Err("Error reading boot module into pages");
            }
        }
    }
    klog!("[BOOTLOADER] Streamed {} bytes directly to 0x{:08X}", off, dst as usize);
    Ok((dst, off))
}

/// Set up real 4-level x86_64 page tables for seL4.
/// Identity maps physical 0..2 GiB and maps higher-half 0xFFFFFFFF80000000 to physical 0..1 GiB.
/// Guaranteed to allocate tables in low physical memory (< 1 GiB) so they remain accessible in 32-bit handoff.
pub fn setup_4level_page_tables() -> u64 {
    unsafe {
        let page_ptr: *mut PageTable = match uefi::boot::allocate_pages(
            uefi::boot::AllocateType::MaxAddress(0x3FFF_FFFF),
            uefi::boot::MemoryType::LOADER_DATA,
            6,
        ) {
            Ok(p) => p.as_ptr() as *mut PageTable,
            Err(_) => core::ptr::addr_of_mut!(BOOT_PML4),
        };

        let p_pml4 = page_ptr as u64;
        let p_pdpt_ident = p_pml4 + 4096;
        let p_pdpt_high = p_pml4 + 8192;
        let p_pd_ident0 = p_pml4 + 12288;
        let p_pd_ident1 = p_pml4 + 16384;
        let p_pd_high = p_pml4 + 20480;

        let pml4 = &mut *(page_ptr.add(0));
        let pdpt_ident = &mut *(page_ptr.add(1));
        let pdpt_high = &mut *(page_ptr.add(2));
        let pd_ident0 = &mut *(page_ptr.add(3));
        let pd_ident1 = &mut *(page_ptr.add(4));
        let pd_high = &mut *(page_ptr.add(5));

        pml4.entries = [0; 512];
        pdpt_ident.entries = [0; 512];
        pdpt_high.entries = [0; 512];
        pd_ident0.entries = [0; 512];
        pd_ident1.entries = [0; 512];
        pd_high.entries = [0; 512];

        // PML4: Entry 0 -> Identity PDPT (Present | Writable | User = 0x7)
        pml4.entries[0] = p_pdpt_ident | 0x7;
        // PML4: Entry 511 -> Higher-half PDPT (Present | Writable = 0x3)
        pml4.entries[511] = p_pdpt_high | 0x3;

        // PDPT Identity: Entry 0 -> PD0 (0..1 GiB), Entry 1 -> PD1 (1..2 GiB)
        pdpt_ident.entries[0] = p_pd_ident0 | 0x7;
        pdpt_ident.entries[1] = p_pd_ident1 | 0x7;

        // PDPT Higher-Half: Entry 510 maps 0xFFFFFFFF80000000
        pdpt_high.entries[510] = p_pd_high | 0x3;

        // Populate PD_IDENT0: 512 x 2 MiB huge pages = 1 GiB (0x00000000..0x40000000)
        for i in 0..512 {
            let phys = (i as u64) * 0x200000;
            pd_ident0.entries[i] = phys | 0x87; // Present | Writable | User | PageSize 2MB
        }

        // Populate PD_IDENT1: 512 x 2 MiB huge pages = 1 GiB (0x40000000..0x80000000)
        for i in 0..512 {
            let phys = 0x40000000 + (i as u64) * 0x200000;
            pd_ident1.entries[i] = phys | 0x87;
        }

        // Populate PD_HIGH: 512 x 2 MiB huge pages mapping to physical 0..1 GiB
        for i in 0..512 {
            let phys = (i as u64) * 0x200000;
            pd_high.entries[i] = phys | 0x83; // Present | Writable | PageSize 2MB
        }

        klog!("[PAGING] Real 4-Level Page Tables configured at PML4 0x{:016X}", p_pml4);
        p_pml4
    }
}

/// Stage the official seL4 17.0.0 microkernel and userspace protection domains into memory.
pub fn stage_sel4_system(gop: &mut GraphicsOutput) -> Result<StageResult, &'static str> {
    klog!("--------------------------------------------------");
    klog!("  EXECUTING REAL seL4 17.0.0 MICROKERNEL STAGING  ");
    klog!("--------------------------------------------------");
    klog_serial!("[BOOTLOADER] Reading KERNEL.ELF and ROOTSERVER.ELF from EFI partition...\n");

    // 1. Read KERNEL.ELF, ROOTSERVER.ELF, and optional STORAGE.ELF BEFORE copying kernel segments to physical RAM
    //    so UEFI pool allocations cannot collide with `0x100000..k_max_paddr` or place boot modules inside kernel RAM.
    let kernel_bytes = read_boot_file(cstr16!("\\EFI\\BOOT\\KERNEL.ELF"))
        .or_else(|_| read_boot_file(cstr16!("EFI\\BOOT\\kernel.elf")))
        .map_err(|_| "Failed to load /EFI/BOOT/kernel.elf from boot volume")?;

    let (k_hdr, k_phdrs) = parse_elf64(&kernel_bytes, "seL4 17.0.0 Microkernel")?;
    let mut k_min_paddr = u64::MAX;
    let mut k_max_paddr = 0u64;

    for ph in &k_phdrs {
        if ph.p_paddr < k_min_paddr { k_min_paddr = ph.p_paddr; }
        if ph.p_paddr + ph.p_memsz > k_max_paddr { k_max_paddr = ph.p_paddr + ph.p_memsz; }
        klog!("[seL4] Segment: Phys 0x{:08X}..0x{:08X} (Virt 0x{:016X}, Filesz: {} KB, Memsz: {} KB)",
            ph.p_paddr, ph.p_paddr + ph.p_memsz, ph.p_vaddr, ph.p_filesz / 1024, ph.p_memsz / 1024);

        let offset = ph.p_offset as usize;
        let filesz = ph.p_filesz as usize;
        let memsz = ph.p_memsz as usize;
        let paddr = ph.p_paddr as usize;

        if paddr < 0x100000 || paddr.checked_add(memsz).map_or(true, |end| end > 0x100000000) {
            return Err("seL4 segment physical load address out of valid RAM bounds");
        }
        if offset.checked_add(filesz).map_or(true, |end| end > kernel_bytes.len()) {
            return Err("seL4 segment file offset out of bounds");
        }
        if filesz > memsz {
            return Err("seL4 segment filesz exceeds memsz");
        }
    }
    let k_end_aligned = ((k_max_paddr as usize) + 4095) & !4095;

    // 2. Stream Root Task: check optional RECOVERY.FLAG first (loads cli-only RECOVERY.ELF rescue image),
    //    otherwise load ROOTSERVER.ELF (Module 0) directly into physical pages above `k_end_aligned`
    //    so UEFI AllocatePool never needs an 8+ MiB contiguous heap buffer on 64 MiB VMs.
    let recovery_requested = read_boot_file(cstr16!("\\EFI\\BOOT\\RECOVERY.FLAG"))
        .or_else(|_| read_boot_file(cstr16!("EFI\\BOOT\\recovery.flag")))
        .is_ok();
    let (rs_raw_ptr, rootserver_len) = if recovery_requested {
        klog_serial!("[BOOTLOADER] RECOVERY MODE requested via RECOVERY.FLAG -> loading RECOVERY.ELF\n");
        read_boot_file_to_pages(cstr16!("\\EFI\\BOOT\\RECOVERY.ELF"), k_end_aligned, 0x7FFF_FFFF)
            .or_else(|_| read_boot_file_to_pages(cstr16!("EFI\\BOOT\\recovery.elf"), k_end_aligned, 0x7FFF_FFFF))
            .or_else(|_| read_boot_file_to_pages(cstr16!("\\EFI\\BOOT\\ROOTSERVER.ELF"), k_end_aligned, 0x7FFF_FFFF))
            .map_err(|_| "Failed to load /EFI/BOOT/recovery.elf from boot volume")?
    } else {
        read_boot_file_to_pages(cstr16!("\\EFI\\BOOT\\ROOTSERVER.ELF"), k_end_aligned, 0x7FFF_FFFF)
            .or_else(|_| read_boot_file_to_pages(cstr16!("EFI\\BOOT\\rootserver.elf"), k_end_aligned, 0x7FFF_FFFF))
            .or_else(|_| read_boot_file_to_pages(cstr16!("\\EFI\\BOOT\\ROOTSRV.ELF"), k_end_aligned, 0x7FFF_FFFF))
            .or_else(|_| read_boot_file_to_pages(cstr16!("\\EFI\\BOOT\\rootsrv.elf"), k_end_aligned, 0x7FFF_FFFF))
            .or_else(|_| read_boot_file_to_pages(cstr16!("\\EFI\\BOOT\\CELLMGR.ELF"), k_end_aligned, 0x7FFF_FFFF))
            .map_err(|_| "Failed to load /EFI/BOOT/rootserver.elf from boot volume")?
    };
    let rootserver_slice = unsafe { core::slice::from_raw_parts(rs_raw_ptr, rootserver_len) };

    let (r_hdr, _r_phdrs) = parse_elf64(rootserver_slice, "seL4 Root Server (Initial Task)")?;

    // 3. Optionally read STORAGE.ELF (Module 1) if present on EFI partition
    let opt_storage = read_boot_file(cstr16!("\\EFI\\BOOT\\STORAGE.ELF"))
        .or_else(|_| read_boot_file(cstr16!("EFI\\BOOT\\storage.elf")))
        .ok();
    let storage_parsed = match opt_storage {
        Some(bytes) => {
            let (s_hdr, _) = parse_elf64(&bytes, "kash-storage-pd (Block I/O Driver PD)")?;
            Some((bytes, s_hdr))
        }
        None => None,
    };

    // Helper: allocate pages strictly in [min_addr, max_addr] so modules/MBI never collide with kernel [0x100000, k_end_aligned)
    let alloc_pages_safe = |pages: usize, min_addr: usize, max_addr: u64| -> Option<core::ptr::NonNull<u8>> {
        let mut holds: [Option<core::ptr::NonNull<u8>>; 8] = [None; 8];
        let mut chosen: Option<core::ptr::NonNull<u8>> = None;
        for slot in holds.iter_mut() {
            match uefi::boot::allocate_pages(
                uefi::boot::AllocateType::MaxAddress(max_addr),
                uefi::boot::MemoryType::LOADER_DATA,
                pages,
            ) {
                Ok(p) => {
                    if (p.as_ptr() as usize) >= min_addr {
                        chosen = Some(p);
                        break;
                    }
                    *slot = Some(p);
                }
                Err(_) => break,
            }
        }
        for h in holds.into_iter().flatten() {
            unsafe {
                let _ = uefi::boot::free_pages(h, pages);
            }
        }
        chosen
    };

    // 4. Setup 4-Level Page Tables (PML4, PDPT, PD)
    let pml4_phys = setup_4level_page_tables();

    // 5. Build Multiboot 1 Data Structures
    let mode_info = gop.current_mode_info();
    let (w, h) = mode_info.resolution();
    let stride = mode_info.stride();
    let fb_base = gop.frame_buffer().as_mut_ptr() as u64;

    let mbi_paddr: u64;
    unsafe {
        // Module 0: rootserver.elf — must sit strictly at [k_end_aligned, 0x7FFF_0000) so seL4
        // `boot_sys.c` assert(mods_end_paddr > ki_p_reg.end) holds and kernel RAM is never overlapped.
        let mut rootserver_ptr = rs_raw_ptr as usize;

        if rootserver_ptr < k_end_aligned || rootserver_ptr >= 0x7FFF_0000 {
            let pages = (rootserver_len + 4095) / 4096;
            if let Some(p) = alloc_pages_safe(pages, k_end_aligned, 0x7FFF_FFFF) {
                let dst = p.as_ptr();
                core::ptr::copy_nonoverlapping(rs_raw_ptr, dst, rootserver_len);
                rootserver_ptr = dst as usize;
            }
        }

        // Allocate a dedicated 2-page low-memory block ([k_end_aligned, 0x3FFF_FFFF]) for Multiboot 1 struct and data
        let mbi_block = match alloc_pages_safe(2, k_end_aligned, 0x3FFF_FFFF) {
            Some(p) => p.as_ptr(),
            None => match uefi::boot::allocate_pages(
                uefi::boot::AllocateType::MaxAddress(0x3FFF_FFFF),
                uefi::boot::MemoryType::LOADER_DATA,
                2,
            ) {
                Ok(p) => p.as_ptr(),
                Err(_) => core::ptr::addr_of_mut!(BOOT_MULTIBOOT_INFO) as *mut u8,
            },
        };
        core::ptr::write_bytes(mbi_block, 0, 8192);

        let mbi_ptr = mbi_block as *mut MultibootInfo;
        let modules_ptr = (mbi_block as usize + 256) as *mut MultibootModule;
        let mmap_ptr = (mbi_block as usize + 512) as *mut MultibootMmap;
        let vbe_info_ptr = (mbi_block as usize + 2048) as *mut u8;
        let vbe_mode_ptr = (mbi_block as usize + 2560) as *mut u8;
        let cmdline_ptr = (mbi_block as usize + 3072) as *mut u8;
        let loader_name_ptr = (mbi_block as usize + 3200) as *mut u8;
        let mod0_name_ptr = (mbi_block as usize + 3300) as *mut u8;
        let mod1_name_ptr = (mbi_block as usize + 3400) as *mut u8;

        core::ptr::copy_nonoverlapping(CMDLINE_STR.as_ptr(), cmdline_ptr, CMDLINE_STR.len());
        core::ptr::copy_nonoverlapping(BOOTLOADER_NAME.as_ptr(), loader_name_ptr, BOOTLOADER_NAME.len());
        core::ptr::copy_nonoverlapping(MOD0_NAME.as_ptr(), mod0_name_ptr, MOD0_NAME.len());
        core::ptr::copy_nonoverlapping(MOD1_NAME.as_ptr(), mod1_name_ptr, MOD1_NAME.len());

        (*modules_ptr.add(0)).start = rootserver_ptr as u32;
        (*modules_ptr.add(0)).end = (rootserver_ptr + rootserver_len) as u32;
        (*modules_ptr.add(0)).name = mod0_name_ptr as u32;
        (*modules_ptr.add(0)).reserved = 0;

        BOOT_MODULES[0].start = rootserver_ptr as u32;
        BOOT_MODULES[0].end = (rootserver_ptr + rootserver_len) as u32;
        BOOT_MODULES[0].name = mod0_name_ptr as u32;
        BOOT_MODULES[0].reserved = 0;

        let mod_count: u32 = if let Some((storage_bytes, s_hdr)) = storage_parsed {
            let storage_len = storage_bytes.len();
            let storage_slice = storage_bytes.leak();
            let mut storage_ptr = storage_slice.as_ptr() as usize;

            if storage_ptr < k_end_aligned || storage_ptr >= 0x7FFF_0000 {
                let pages = (storage_len + 4095) / 4096;
                if let Some(p) = alloc_pages_safe(pages, k_end_aligned, 0x7FFF_FFFF) {
                    let dst = p.as_ptr();
                    core::ptr::copy_nonoverlapping(storage_slice.as_ptr(), dst, storage_len);
                    storage_ptr = dst as usize;
                }
            }

            (*modules_ptr.add(1)).start = storage_ptr as u32;
            (*modules_ptr.add(1)).end = (storage_ptr + storage_len) as u32;
            (*modules_ptr.add(1)).name = mod1_name_ptr as u32;
            (*modules_ptr.add(1)).reserved = 0;

            BOOT_MODULES[1].start = storage_ptr as u32;
            BOOT_MODULES[1].end = (storage_ptr + storage_len) as u32;
            BOOT_MODULES[1].name = mod1_name_ptr as u32;
            BOOT_MODULES[1].reserved = 0;

            BOOT_TELEMETRY.storage_loaded = true;
            BOOT_TELEMETRY.storage_entry = s_hdr.e_entry;
            BOOT_TELEMETRY.storage_phys_start = storage_ptr as u64;
            BOOT_TELEMETRY.storage_phys_end = (storage_ptr as u64) + (storage_len as u64);
            klog!("[seL4] Module 1 (storage.elf): 0x{:08X}..0x{:08X} ({} KB)",
                storage_ptr, storage_ptr + storage_len, storage_len / 1024);
            2
        } else {
            BOOT_TELEMETRY.storage_loaded = false;
            1
        };

        // Query memory map from UEFI, coalescing adjacent contiguous descriptors of identical type
        let mut mmap_count = 0;
        let mut total_usable: u64 = 0;
        let mut conventional_bytes: u64 = 0;
        let mut reclaimed_bs_bytes: u64 = 0;
        if let Ok(mmap) = uefi::boot::memory_map(uefi::boot::MemoryType::LOADER_DATA) {
            klog_serial!("[mmap] --- REAL UEFI MEMORY MAP & RECLAMATION DECISIONS ---\n");
            for desc in mmap.entries() {
                let bytes = desc.page_count * 4096;
                let (is_usable, _decision, _reason) = match desc.ty {
                    uefi::boot::MemoryType::CONVENTIONAL => {
                        conventional_bytes += bytes;
                        (true, "USABLE", "Conventional RAM")
                    }
                    uefi::boot::MemoryType::BOOT_SERVICES_CODE => {
                        reclaimed_bs_bytes += bytes;
                        (true, "USABLE", "Reclaimed BootServicesCode after ExitBootServices")
                    }
                    uefi::boot::MemoryType::BOOT_SERVICES_DATA => {
                        reclaimed_bs_bytes += bytes;
                        (true, "USABLE", "Reclaimed BootServicesData after ExitBootServices")
                    }
                    uefi::boot::MemoryType::ACPI_RECLAIM => (false, "RECLAIM", "ACPI Reclaimable Tables"),
                    uefi::boot::MemoryType::RUNTIME_SERVICES_CODE => (false, "RESERVED", "UEFI RuntimeServicesCode"),
                    uefi::boot::MemoryType::RUNTIME_SERVICES_DATA => (false, "RESERVED", "UEFI RuntimeServicesData"),
                    uefi::boot::MemoryType::ACPI_NON_VOLATILE => (false, "RESERVED", "ACPI Non-Volatile Storage (NVS)"),
                    uefi::boot::MemoryType::LOADER_CODE => (false, "RESERVED", "Active UEFI Loader Code"),
                    uefi::boot::MemoryType::LOADER_DATA => (false, "RESERVED", "Active Kernel/Rootserver Staging Buffer"),
                    _ => (false, "RESERVED", "Hardware/Firmware Reserved"),
                };

                let mtype = if is_usable {
                    1
                } else if desc.ty == uefi::boot::MemoryType::ACPI_RECLAIM {
                    3
                } else {
                    2
                };

                #[cfg(feature = "selftest")]
                serial_print(
                    alloc::format!(
                        "[mmap] 0x{:08X}..0x{:08X} ({} KiB) ty={:?} -> {} ({})\n",
                        desc.phys_start,
                        desc.phys_start + bytes,
                        bytes / 1024,
                        desc.ty,
                        _decision,
                        _reason
                    )
                    .as_str(),
                );

                if is_usable {
                    total_usable += bytes;
                }

                if mmap_count > 0 && (*mmap_ptr.add(mmap_count - 1)).r#type == mtype
                    && (*mmap_ptr.add(mmap_count - 1)).base_addr + (*mmap_ptr.add(mmap_count - 1)).length == desc.phys_start
                {
                    // Coalesce contiguous region of identical type
                    (*mmap_ptr.add(mmap_count - 1)).length += bytes;
                    BOOT_MMAP_ENTRIES[mmap_count - 1].length += bytes;
                } else if mmap_count < 48 {
                    let entry = MultibootMmap {
                        size: 20,
                        base_addr: desc.phys_start,
                        length: bytes,
                        r#type: mtype,
                    };
                    *mmap_ptr.add(mmap_count) = entry;
                    BOOT_MMAP_ENTRIES[mmap_count] = entry;
                    mmap_count += 1;
                }
            }
            klog!(
                "[mmap] conventional={} KiB reclaimed_bs={} KiB total_usable={} KiB",
                conventional_bytes / 1024,
                reclaimed_bs_bytes / 1024,
                total_usable / 1024
            );
            klog_serial!("[mmap] --- END OF UEFI MEMORY MAP ---\n");
        }

        let mut acpi_rsdp_paddr: u32 = 0;
        uefi::system::with_config_table(|slice| {
            for entry in slice {
                if entry.guid == uefi::table::cfg::ConfigTableEntry::ACPI2_GUID
                    || entry.guid == uefi::table::cfg::ConfigTableEntry::ACPI_GUID
                {
                    acpi_rsdp_paddr = entry.address as u32;
                    break;
                }
            }
        });

        // Populate VBE 3.0 control + mode info blocks from live UEFI GOP so seL4's MBI1 parser
        // forwards the hardware framebuffer into BootInfo (`SEL4_BOOTINFO_HEADER_X86_VBE`).
        if fb_base != 0 && w > 0 && h > 0 {
            let pitch = (stride * 4) as u16;
            let vbe_info_slice = core::slice::from_raw_parts_mut(vbe_info_ptr, 512);
            vbe_info_slice.fill(0);
            vbe_info_slice[0..4].copy_from_slice(b"VESA");
            vbe_info_slice[4..6].copy_from_slice(&0x0300u16.to_le_bytes());

            let vbe_mode_slice = core::slice::from_raw_parts_mut(vbe_mode_ptr, 256);
            vbe_mode_slice.fill(0);
            vbe_mode_slice[0..2].copy_from_slice(&0x009Bu16.to_le_bytes()); // supported + color + graphics + LFB
            vbe_mode_slice[16..18].copy_from_slice(&pitch.to_le_bytes());
            vbe_mode_slice[18..20].copy_from_slice(&(w as u16).to_le_bytes());
            vbe_mode_slice[20..22].copy_from_slice(&(h as u16).to_le_bytes());
            vbe_mode_slice[25] = 32; // bpp
            vbe_mode_slice[27] = 6;  // direct color RGB
            vbe_mode_slice[31..40].copy_from_slice(&[8, 16, 8, 8, 8, 0, 8, 24, 0]);
            vbe_mode_slice[40..44].copy_from_slice(&(fb_base as u32).to_le_bytes());
            vbe_mode_slice[50..52].copy_from_slice(&pitch.to_le_bytes());
        }

        // Fill Multiboot 1 struct in low memory (< 1 GiB)
        let mbi = &mut *mbi_ptr;
        mbi.flags = MULTIBOOT_INFO_MEM_FLAG | MULTIBOOT_INFO_CMDLINE_FLAG | MULTIBOOT_INFO_MODS_FLAG | MULTIBOOT_INFO_MMAP_FLAG | MULTIBOOT_INFO_GRAPHICS_FLAG;
        mbi.mem_lower = 640;
        mbi.mem_upper = ((total_usable / 1024) as u32).saturating_sub(1024);
        mbi.cmdline = cmdline_ptr as u32;
        mbi.mod_count = mod_count;
        mbi.mod_list = modules_ptr as u32;
        mbi.mmap_length = (mmap_count * core::mem::size_of::<MultibootMmap>()) as u32;
        mbi.mmap_addr = mmap_ptr as u32;
        mbi.config_table = acpi_rsdp_paddr;
        mbi.boot_loader_name = loader_name_ptr as u32;
        mbi.vbe_control_info = vbe_info_ptr as u32;
        mbi.vbe_mode_info = vbe_mode_ptr as u32;
        mbi.vbe_mode = 0x4118;
        mbi.framebuffer_addr = fb_base;
        mbi.framebuffer_pitch = (stride * 4) as u32;
        mbi.framebuffer_width = w as u32;
        mbi.framebuffer_height = h as u32;
        mbi.framebuffer_bpp = 32;
        mbi.framebuffer_type = 1; // RGB

        BOOT_MULTIBOOT_INFO = *mbi;
        mbi_paddr = mbi_ptr as u64;

        // Record live telemetry
        let kernel_len = kernel_bytes.len();
        let k_leak = kernel_bytes.leak();
        let mut k_ptr_val = k_leak.as_ptr() as usize;
        if k_ptr_val < k_end_aligned || k_ptr_val >= 0x7FFF_0000 {
            let k_pages = (kernel_len + 4095) / 4096;
            if let Some(kp) = alloc_pages_safe(k_pages, k_end_aligned, 0x7FFF_FFFF) {
                core::ptr::copy_nonoverlapping(k_leak.as_ptr(), kp.as_ptr(), kernel_len);
                k_ptr_val = kp.as_ptr() as usize;
            }
        }

        let mut mod0_need_reloc = false;
        let mut mod0_dst = 0usize;
        let mut mod0_tmp = 0usize;
        if rootserver_ptr < k_end_aligned || rootserver_ptr >= 0x7FFF_0000 {
            mod0_need_reloc = true;
            let mbi_lo = mbi_block as u64;
            let mbi_hi = mbi_lo + 8192;
            let need_with_scratch = (rootserver_len as u64) + (rootserver_len as u64) + 0x8_0000;
            let min_u = k_end_aligned as u64;
            let max_u = 0x7FFF_0000u64;
            // Find coalesced USABLE region >= k_end_aligned large enough for rootserver.elf + seL4 unpack buffer
            for idx in 0..mmap_count {
                let e = BOOT_MMAP_ENTRIES[idx];
                if e.r#type != 1 {
                    continue;
                }
                let lo = e.base_addr.max(min_u);
                let hi = e.base_addr.saturating_add(e.length).min(max_u);
                if hi <= lo {
                    continue;
                }
                let spans = if mbi_lo < hi && mbi_hi > lo {
                    [(lo, mbi_lo), (mbi_hi, hi)]
                } else {
                    [(lo, hi), (0, 0)]
                };
                for (sa, sb) in spans {
                    let s_aligned = (sa + 4095) & !4095;
                    if sb > s_aligned && (sb - s_aligned) >= need_with_scratch {
                        mod0_dst = s_aligned as usize;
                        break;
                    }
                }
                if mod0_dst != 0 {
                    break;
                }
            }
            // Also find a disjoint temporary region in case mod0_dst overlaps kernel_bytes staging buffer
            let k_lo = k_ptr_val as u64;
            let k_hi = (k_ptr_val + kernel_len) as u64;
            for idx in (0..mmap_count).rev() {
                let e = BOOT_MMAP_ENTRIES[idx];
                if e.r#type != 1 {
                    continue;
                }
                let lo = e.base_addr.max(min_u);
                let hi = e.base_addr.saturating_add(e.length).min(max_u);
                if hi <= lo {
                    continue;
                }
                let s_aligned = (lo + 4095) & !4095;
                if hi <= s_aligned || (hi - s_aligned) < (rootserver_len as u64) + 4096 {
                    continue;
                }
                // Pick highest sub-slice not overlapping kernel buffer or mbi_block
                let cand = (hi - (rootserver_len as u64)) & !4095;
                let cand_end = cand + (rootserver_len as u64);
                let ov_k = cand_end > k_lo && cand < k_hi;
                let ov_mbi = cand_end > mbi_lo && cand < mbi_hi;
                if cand >= min_u && !ov_k && !ov_mbi {
                    mod0_tmp = cand as usize;
                    break;
                }
            }
        }

        let plan = &mut *core::ptr::addr_of_mut!(POST_EXIT_PLAN);
        plan.k_ptr = k_ptr_val;
        plan.k_len = kernel_len;
        plan.k_end_aligned = k_end_aligned;
        plan.k_seg_cnt = k_phdrs.len().min(8);
        for (i, ph) in k_phdrs.iter().take(8).enumerate() {
            plan.k_segs[i] = DeferredKSeg {
                off: ph.p_offset as usize,
                filesz: ph.p_filesz as usize,
                memsz: ph.p_memsz as usize,
                paddr: ph.p_paddr,
            };
        }
        plan.mod0_need_reloc = mod0_need_reloc;
        plan.mod0_src = rootserver_ptr;
        plan.mod0_len = rootserver_len;
        plan.mod0_dst = mod0_dst;
        plan.mod0_tmp = mod0_tmp;
        plan.modules_ptr_addr = modules_ptr as usize;
        plan.active = true;

        BOOT_TELEMETRY.kernel_loaded = true;
        BOOT_TELEMETRY.kernel_entry = k_hdr.e_entry;
        BOOT_TELEMETRY.kernel_phys_start = k_min_paddr;
        BOOT_TELEMETRY.kernel_phys_end = k_max_paddr;
        BOOT_TELEMETRY.kernel_size = kernel_len;

        BOOT_TELEMETRY.cellmgr_loaded = true;
        BOOT_TELEMETRY.cellmgr_entry = r_hdr.e_entry;
        BOOT_TELEMETRY.cellmgr_phys_start = (if mod0_dst != 0 { mod0_dst } else { rootserver_ptr }) as u64;
        BOOT_TELEMETRY.cellmgr_phys_end = BOOT_TELEMETRY.cellmgr_phys_start + (rootserver_len as u64);

        BOOT_TELEMETRY.mmap_entries_count = mmap_count;
        BOOT_TELEMETRY.total_usable_ram_bytes = total_usable;
        BOOT_TELEMETRY.pml4_phys_addr = pml4_phys;
        BOOT_TELEMETRY.multiboot_info_paddr = mbi_paddr;

        let _mod0_start = if mod0_dst != 0 { mod0_dst } else { rootserver_ptr };
        let _mod0_end = _mod0_start + rootserver_len;

        klog!("[seL4] Multiboot 1 struct active at physical 0x{:016X}", mbi_paddr);
        klog!("[seL4] Module 0 (rootserver.elf): 0x{:08X}..0x{:08X} ({} KB)",
            _mod0_start, _mod0_end, rootserver_len / 1024);
        klog!("[seL4] Total Usable RAM: {} MiB in {} descriptors", total_usable / (1024 * 1024), mmap_count);

        klog_serial!("[BOOTLOADER] seL4 kernel/module placement scheduled for post-ExitBootServices\n");
        klog_serial!("[BOOTLOADER] Multiboot 1 struct configured at physical pointer\n");
        klog_serial!("[BOOTLOADER] Staging complete. Ready for seL4 entry.\n");
    }

    Ok(StageResult {
        kernel_entry: k_hdr.e_entry,
        pml4_phys,
        mbi_paddr,
    })
}
