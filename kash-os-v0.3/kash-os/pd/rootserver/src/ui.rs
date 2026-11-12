//! KashOS Milestone M6: PS/2 Input & UI Domain Placeholder (STUB)
//! Live UEFI GOP framebuffer mapping and interactive kash-ui PD scheduling are not wired in rootserver.

use crate::bootinfo::IpcBuffer;
use crate::syscall::{
    sel4_x86_ioport_control_issue, sel4_x86_ioport_in8, CAP_INIT_THREAD_CNODE,
};

pub unsafe fn run_milestone_m6(
    ioport_control_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M6: Input & UI Compositor (STUB)");
    println!("-----------------------------------------------------------------");

    let ps2_ioport_slot = *dest_slot;
    *dest_slot += 1;

    let res_issue = sel4_x86_ioport_control_issue(
        ioport_control_cap,
        0x60,
        0x64,
        CAP_INIT_THREAD_CNODE,
        ps2_ioport_slot,
        64,
        ipc,
    );

    if res_issue.is_ok() {
        if let Ok(status) = sel4_x86_ioport_in8(ps2_ioport_slot, 0x64) {
            println!("[ps2] ioport 0x64 status=0x{:02x}", status);
        }
    }
    println!("[M6] STUB: GOP framebuffer mapping and isolated kash-ui PD input loop not implemented");
}
