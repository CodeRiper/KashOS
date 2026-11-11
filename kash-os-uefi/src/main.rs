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

    // Staged Secondary Bootloader: Load real seL4 microkernel & protection domains
    info!("==================================================");
    info!("  STAGED seL4 17.0.0 MICROKERNEL BOOTLOADER SETUP ");
    info!("==================================================");
    let stage = match loader::stage_sel4_system(&mut gop) {
        Ok(s) => {
            info!("[BOOTLOADER] seL4 17.0.0 microkernel and Protection Domains staged into memory!");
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

    let hw_env = kash_ui::apps::installer::probe_hardware_environment();
    info!("[BOOTLOADER] Dynamic Hardware Detection: {}", hw_env.profile_name);
    info!("[BOOTLOADER] Primary Storage Bus: {}", hw_env.storage_bus);
    if hw_env.is_vm {
        info!("[BOOTLOADER] Hypervisor Environment Detected · Pass-Through Virtual Block I/O");
    } else {
        info!("[BOOTLOADER] Physical Bare-Metal Profile · Direct Hardware Sensor Control");
    }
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

    unsafe {
        GDTR32.base = core::ptr::addr_of!(GDT32) as u64;
    }

    // Exit UEFI Boot Services
    let mem_map = unsafe {
        uefi::boot::exit_boot_services(None)
    };
    core::mem::forget(mem_map);

    unsafe {
        core::arch::asm!(
            "cli",
            "lgdt [rip + {gdtr}]",
            "push 0x08",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            ".code32",
            "2:",
            "mov eax, 0x10",
            "mov ds, eax",
            "mov es, eax",
            "mov ss, eax",
            "mov fs, eax",
            "mov gs, eax",
            "mov eax, cr0",
            "btr eax, 31",
            "mov cr0, eax",
            "mov ecx, 0xC0000080",
            "rdmsr",
            "btr eax, 8",
            "wrmsr",
            "mov eax, cr4",
            "btr eax, 5",
            "mov cr4, eax",
            "mov eax, 0x2BADB002",
            "mov ebx, edi",
            "jmp esi",
            gdtr = sym GDTR32,
            in("edi") stage.mbi_paddr as u32,
            in("esi") stage.kernel_entry as u32,
            options(noreturn)
        );
    }
}
