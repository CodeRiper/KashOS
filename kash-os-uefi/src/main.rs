#![no_main]
#![no_std]

extern crate alloc;

#[macro_use]
mod loader;

#[cfg(feature = "selftest")]
use log::info;
use uefi::prelude::*;
use uefi::proto::console::gop::GraphicsOutput;

#[cfg(feature = "selftest")]
fn read_fw_cfg_gop_res() -> Option<(usize, usize)> {
    unsafe {
        let out16 = |port: u16, val: u16| {
            core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack));
        };
        let in8 = |port: u16| -> u8 {
            let v: u8;
            core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack));
            v
        };
        out16(0x510, 0x0000);
        let sig = [in8(0x511), in8(0x511), in8(0x511), in8(0x511)];
        if &sig != b"QEMU" {
            return None;
        }
        out16(0x510, 0x0019);
        let cnt = u32::from_be_bytes([in8(0x511), in8(0x511), in8(0x511), in8(0x511)]).min(64);
        let mut target_sel: Option<u16> = None;
        let mut target_sz: usize = 0;
        for _ in 0..cnt {
            let mut ent = [0u8; 64];
            for b in &mut ent {
                *b = in8(0x511);
            }
            let sz = u32::from_be_bytes([ent[0], ent[1], ent[2], ent[3]]) as usize;
            let sel = u16::from_be_bytes([ent[4], ent[5]]);
            let name = &ent[8..64];
            let nul = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            if &name[..nul] == b"opt/kashos.gop" && sz > 0 && sz <= 32 {
                target_sel = Some(sel);
                target_sz = sz;
                break;
            }
        }
        let sel = target_sel?;
        out16(0x510, sel);
        let mut buf = [0u8; 32];
        for i in 0..target_sz {
            buf[i] = in8(0x511);
        }
        let s = core::str::from_utf8(&buf[..target_sz]).ok()?.trim();
        let (w_s, h_s) = s.split_once('x')?;
        Some((w_s.trim().parse().ok()?, h_s.trim().parse().ok()?))
    }
}

#[entry]
fn main() -> Status {
    uefi::helpers::init().unwrap();
    klog!("==================================================");
    klog!("     KASH-OS v0.3 HIGH-ASSURANCE UEFI BOOTLOADER  ");
    klog!("==================================================");

    // Initialize serial COM1 (0x3F8) only in selftest/debug builds.
    loader::serial_init();
    klog_serial!("\n==================================================\n");
    klog_serial!("  seL4 17.0.0 MICROKERNEL STAGED BOOTLOADER\n");
    klog_serial!("==================================================\n");

    // 1. Locate and Open GOP
    klog!("Locating GOP Graphics protocol...");
    let gop_handle = match uefi::boot::get_handle_for_protocol::<GraphicsOutput>() {
        Ok(h) => h,
        Err(_e) => {
            klog!("get_handle_for_protocol failed: {:?}, trying find_handles...", _e);
            match uefi::boot::find_handles::<GraphicsOutput>() {
                Ok(handles) if !handles.is_empty() => handles[0],
                _ => {
                    klog_err!("No GOP handle found!");
                    klog_serial!("[BOOTLOADER] FATAL: No GOP handle found! Halting.\n");
                    loop { unsafe { core::arch::asm!("hlt", options(nomem, nostack)); } }
                }
            }
        }
    };

    let mut gop = match uefi::boot::open_protocol_exclusive::<GraphicsOutput>(gop_handle) {
        Ok(g) => g,
        Err(_e) => {
            klog!("open_protocol_exclusive failed ({:?}), opening with GetProtocol...", _e);
            unsafe {
                match uefi::boot::open_protocol::<GraphicsOutput>(
                    uefi::boot::OpenProtocolParams {
                        handle: gop_handle,
                        agent: uefi::boot::image_handle(),
                        controller: None,
                    },
                    uefi::boot::OpenProtocolAttributes::GetProtocol,
                ) {
                    Ok(g) => g,
                    Err(_e2) => {
                        klog_err!("Fatal: Failed to open GOP with GetProtocol: {:?}", _e2);
                        klog_serial!("[BOOTLOADER] FATAL: Failed to open GOP. Halting.\n");
                        loop { core::arch::asm!("hlt", options(nomem, nostack)); }
                    }
                }
            }
        }
    };

    #[cfg(feature = "selftest")]
    {
        if let Some((tw, th)) = read_fw_cfg_gop_res() {
            let mut match_mode = None;
            for m in gop.modes() {
                if m.info().resolution() == (tw, th) {
                    match_mode = Some(m);
                    break;
                }
            }
            if let Some(m) = match_mode {
                let _ = gop.set_mode(&m);
            }
        }
    }

    let _mode_info = gop.current_mode_info();
    #[cfg(feature = "selftest")]
    {
        let (w, h) = _mode_info.resolution();
        let stride = _mode_info.stride();
        let pfmt = _mode_info.pixel_format();
        info!("Display initialized: {}x{} (stride: {}, format: {:?})", w, h, stride, pfmt);

        loader::serial_print("[gop] Querying available display modes from UEFI GOP:\n");
        for (idx, m) in gop.modes().enumerate() {
            let (mw, mh) = m.info().resolution();
            let mstride = m.info().stride();
            let mpfmt = m.info().pixel_format();
            loader::serial_print(
                alloc::format!(
                    "[gop] mode #{}: {}x{} stride={} format={:?}\n",
                    idx, mw, mh, mstride, mpfmt
                )
                .as_str(),
            );
        }
        loader::serial_print(
            alloc::format!(
                "[gop] native selected mode: {}x{} stride={} format={:?}\n",
                w, h, stride, pfmt
            )
            .as_str(),
        );
    }

    // Staged Secondary Bootloader: Load real seL4 microkernel & protection domains
    klog!("==================================================");
    klog!("  STAGED seL4 17.0.0 MICROKERNEL BOOTLOADER SETUP ");
    klog!("==================================================");
    let stage = match loader::stage_sel4_system(&mut gop) {
        Ok(s) => {
            klog!("[BOOTLOADER] seL4 17.0.0 microkernel and Root Task staged into memory!");
            s
        }
        Err(_e) => {
            klog_err!("[BOOTLOADER] FATAL: Staged loader failed: {}. Halting.", _e);
            klog_serial!("[BOOTLOADER] FATAL: seL4 staging failed. Halting.\n");
            loop {
                unsafe { core::arch::asm!("hlt", options(nomem, nostack)); }
            }
        }
    };
    klog!("==================================================");

#[repr(C, align(16))]
struct TrampolineGdt {
    null: u64,
    code32: u64,
    data32: u64,
}

static GDT32: TrampolineGdt = TrampolineGdt {
    null: 0,
    code32: 0x00CF9A000000FFFF, // 32-bit flat code: Base=0, Limit=4GB, Exec/Read
    data32: 0x00CF92000000FFFF, // 32-bit flat data: Base=0, Limit=4GB, Read/Write
};

#[repr(C, packed)]
struct GdtDescriptor {
    limit: u16,
    base: u64,
}

static mut GDTR32: GdtDescriptor = GdtDescriptor {
    limit: 23,
    base: 0,
};

    klog!("[BOOTLOADER] Calling ExitBootServices...");
    klog_serial!("[BOOTLOADER] Exiting UEFI Boot Services and jumping to seL4 in 32-bit protected mode (paging off)...\n");

    // Drop GOP protocol before exiting boot services
    drop(gop);

    // Prepare low-memory GDT and trampoline below 1 GiB so transition code
    // remains executable when entering 32-bit protected mode regardless of total RAM.
    let gdt_ptr = (stage.mbi_paddr + 3800) as *mut u64;
    let trampoline_ptr = (stage.mbi_paddr + 3840) as *mut u8;

    unsafe {
        *gdt_ptr.add(0) = 0x0000000000000000;
        *gdt_ptr.add(1) = 0x00CF9A000000FFFF; // 32-bit flat code (0x08)
        *gdt_ptr.add(2) = 0x00CF92000000FFFF; // 32-bit flat data (0x10)
        GDTR32.base = gdt_ptr as u64;
        GDTR32.limit = 23;
    }

    // 55-byte position-independent 32-bit transition trampoline
    let trampoline_code: [u8; 55] = [
        0xB8, 0x10, 0x00, 0x00, 0x00,       // mov eax, 0x10
        0x8E, 0xD8,                         // mov ds, eax
        0x8E, 0xC0,                         // mov es, eax
        0x8E, 0xD0,                         // mov ss, eax
        0x8E, 0xE0,                         // mov fs, eax
        0x8E, 0xE8,                         // mov gs, eax
        0x0F, 0x20, 0xC0,                   // mov eax, cr0
        0x25, 0xFF, 0xFF, 0xFF, 0x7F,       // and eax, 0x7FFFFFFF (disable PG bit 31)
        0x0F, 0x22, 0xC0,                   // mov cr0, eax
        0xB9, 0x80, 0x00, 0x00, 0xC0,       // mov ecx, 0xC0000080 (IA32_EFER)
        0x0F, 0x32,                         // rdmsr
        0x80, 0xE4, 0xFE,                   // and ah, 0xFE (disable LME bit 8)
        0x0F, 0x30,                         // wrmsr
        0x0F, 0x20, 0xE0,                   // mov eax, cr4
        0x24, 0xDF,                         // and al, 0xDF (disable PAE bit 5)
        0x0F, 0x22, 0xE0,                   // mov cr4, eax
        0xB8, 0x02, 0xB0, 0xAD, 0x2B,       // mov eax, 0x2BADB002 (MULTIBOOT_BOOTLOADER_MAGIC)
        0x89, 0xFB,                         // mov ebx, edi (multiboot_info struct pointer)
        0xFF, 0xE6,                         // jmp esi (seL4 kernel entry)
    ];

    unsafe {
        core::ptr::copy_nonoverlapping(trampoline_code.as_ptr(), trampoline_ptr, trampoline_code.len());
    }

    // Exit UEFI Boot Services
    let mem_map = unsafe {
        uefi::boot::exit_boot_services(None)
    };
    core::mem::forget(mem_map);
    loader::apply_post_exit_relocations();

    unsafe {
        core::arch::asm!(
            "cli",
            "lgdt [{gdtr}]",
            "push 0x08",
            "push {tramp}",
            "retfq",
            gdtr = in(reg) core::ptr::addr_of!(GDTR32),
            tramp = in(reg) trampoline_ptr as u64,
            in("edi") stage.mbi_paddr as u32,
            in("esi") stage.kernel_entry as u32,
            options(noreturn)
        );
    }
}
