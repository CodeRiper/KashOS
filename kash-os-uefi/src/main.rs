#![no_main]
#![no_std]

extern crate alloc;

mod loader;

use log::info;
use uefi::prelude::*;
use uefi::proto::console::gop::GraphicsOutput;

#[entry]
fn main() -> Status {
    uefi::helpers::init().unwrap();
    info!("==================================================");
    info!("     KASH-OS v0.3 HIGH-ASSURANCE UEFI BOOTLOADER  ");
    info!("==================================================");

    // Initialize serial COM1 (0x3F8) for QEMU and bare-metal serial logging
    loader::serial_init();
    loader::serial_print("\n==================================================\n");
    loader::serial_print("  seL4 17.0.0 MICROKERNEL STAGED BOOTLOADER\n");
    loader::serial_print("==================================================\n");

    // 1. Locate and Open GOP
    info!("Locating GOP Graphics protocol...");
    let gop_handle = match uefi::boot::get_handle_for_protocol::<GraphicsOutput>() {
        Ok(h) => h,
        Err(e) => {
            info!("get_handle_for_protocol failed: {:?}, trying find_handles...", e);
            match uefi::boot::find_handles::<GraphicsOutput>() {
                Ok(handles) if !handles.is_empty() => handles[0],
                _ => {
                    log::error!("No GOP handle found!");
                    loader::serial_print("[BOOTLOADER] FATAL: No GOP handle found! Halting.\n");
                    loop { unsafe { core::arch::asm!("hlt", options(nomem, nostack)); } }
                }
            }
        }
    };

    let mut gop = match uefi::boot::open_protocol_exclusive::<GraphicsOutput>(gop_handle) {
        Ok(g) => g,
        Err(e) => {
            info!("open_protocol_exclusive failed ({:?}), opening with GetProtocol...", e);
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
                    Err(e2) => {
                        log::error!("Fatal: Failed to open GOP with GetProtocol: {:?}", e2);
                        loader::serial_print("[BOOTLOADER] FATAL: Failed to open GOP. Halting.\n");
                        loop { core::arch::asm!("hlt", options(nomem, nostack)); }
                    }
                }
            }
        }
    };

    let mode_info = gop.current_mode_info();
    let (w, h) = mode_info.resolution();
    let stride = mode_info.stride();
    let pfmt = mode_info.pixel_format();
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

    // Staged Secondary Bootloader: Load real seL4 microkernel & protection domains
    info!("==================================================");
    info!("  STAGED seL4 17.0.0 MICROKERNEL BOOTLOADER SETUP ");
    info!("==================================================");
    let stage = match loader::stage_sel4_system(&mut gop) {
        Ok(s) => {
            info!("[BOOTLOADER] seL4 17.0.0 microkernel and Root Task staged into memory!");
            s
        }
        Err(e) => {
            log::error!("[BOOTLOADER] FATAL: Staged loader failed: {}. Halting.", e);
            loader::serial_print("[BOOTLOADER] FATAL: seL4 staging failed. Halting.\n");
            loop {
                unsafe { core::arch::asm!("hlt", options(nomem, nostack)); }
            }
        }
    };
    info!("==================================================");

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

    info!("[BOOTLOADER] Calling ExitBootServices...");
    loader::serial_print("[BOOTLOADER] Exiting UEFI Boot Services and jumping to seL4 in 32-bit protected mode (paging off)...\n");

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
