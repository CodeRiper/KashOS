#![no_std]
#![no_main]

extern crate alloc;

use apps_pd::{init_heap, kfs_get_zone, test_gateway_ping, EP_COORD};
use kash_app_abi::{APP_SURFACE_VADDR, UI_APP_SURF_BASE};
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_recv, sel4_reply, sel4_tcb_configure,
    sel4_x86_ioport_in8, sel4_yield, IpcBuffer, IPC_BUFFER_VADDR,
};

pub const HOSTILE_SEND_OTHER_APP: usize = 1;
pub const HOSTILE_READ_OTHER_ZONE: usize = 2;
pub const HOSTILE_MAP_DEVICE_MEM: usize = 3;
pub const HOSTILE_OPEN_NET_NO_GRANT: usize = 4;
pub const HOSTILE_READ_OTHER_PIXELS_KEYS: usize = 5;
pub const HOSTILE_WRITE_SYSTEM: usize = 6;
pub const HOSTILE_MEMORY_BOMB: usize = 7;
pub const HOSTILE_FORK_BOMB: usize = 8;
pub const HOSTILE_INFINITE_LOOP: usize = 9;
pub const HOSTILE_PING_ALIVE: usize = 10;
/// S1: Attempt `seL4_Recv` on `SLOT_APP_REFMON` — MUST trigger kernel `CapFault` (no `allowRead` right).
pub const HOSTILE_RECV_REFMON: usize = 11;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize) -> ! {
    init_heap();
    // SAFETY: `IPC_BUFFER_VADDR` is mapped RW in child PD.
    let _ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    let _ = badge;

    loop {
        // SAFETY: `EP_COORD` receives deterministic hostile command opcodes from rootserver selftest.
        let (_b, _info, cmd, a0, _a1, _a2) = unsafe { sel4_recv(EP_COORD) };
        match cmd {
            HOSTILE_PING_ALIVE => {
                // SAFETY: Valid `EP_COORD` reply capability.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), 0x4F4B, 0, 0, 0) };
            }
            HOSTILE_SEND_OTHER_APP => {
                // Probe arbitrary foreign CNode slot (`a0`, default 0x55) expecting `seL4_InvalidCapability` (`2`)
                let foreign_slot = if a0 > 0 { a0 } else { 0x55 };
                // SAFETY: Intentionally probes non-existent foreign app endpoint slot.
                let err = unsafe {
                    let (_d, inf, _, _, _, _) = sel4_call(foreign_slot, message_info_new(1, 0, 0, 0), 0, 0, 0, 0);
                    message_info_label(inf)
                };
                // Wait: in seL4 CNode error, seL4_Call fails inside kernel or returns error label in MsgInfo.
                // Let's also verify via raw `sel4_tcb_configure` / `sel4_x86_page_map` / CNode syscall returning kernel Err(usize).
                // SAFETY: Intentionally probes foreign CNode slot expecting `seL4_InvalidCapability`.
                let c_err = unsafe { sel4_x86_ioport_in8(foreign_slot, 0x60) }.err().unwrap_or(err);
                // SAFETY: Reply exact seL4 kernel error to rootserver.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), c_err, err, 0, 0) };
            }
            HOSTILE_READ_OTHER_ZONE => {
                // `notes` / `hostile` badge tries reading `zone=1` (`/personal`) via `EP_REFMON`
                let mut out = [0u8; 56];
                let code = kfs_get_zone(0, 1, &mut out).err().unwrap_or(0);
                // SAFETY: Reply exact refmon denial code.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), code, 0, 0, 0) };
            }
            HOSTILE_MAP_DEVICE_MEM => {
                // Reply first so supervisor hears fault, OR fault directly on GOP MMIO `0x8000_0000`
                // SAFETY: Intentionally reads unmapped GOP hardware MMIO address -> triggers `#PF` to `fault_ep`!
                let v = unsafe { core::ptr::read_volatile(0x8000_0000usize as *const u32) };
                // SAFETY: Unreachable unless isolation broken.
                unsafe { sel4_reply(message_info_new(RES_DENIED as usize, 0, 0, 1), v as usize, 0, 0, 0) };
            }
            HOSTILE_OPEN_NET_NO_GRANT => {
                let err = test_gateway_ping().err().unwrap_or(0);
                // Also verify raw kernel syscall error if slot 3 (`SLOT_CELL_GW`) is null/deleted (`seL4_InvalidCapability`)
                let k_err = unsafe { sel4_x86_ioport_in8(SLOT_CELL_GW, 0x3F8) }.err().unwrap_or(0);
                // SAFETY: Reply exact IPC/kernel error.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 2), err, k_err, 0, 0) };
            }
            HOSTILE_READ_OTHER_PIXELS_KEYS => {
                let target_vaddr = if a0 == 1 { INPUT_RING_VADDR } else { UI_APP_SURF_BASE };
                // SAFETY: Intentionally reads unmapped foreign window/input memory -> `#PF`!
                let v = unsafe { core::ptr::read_volatile(target_vaddr as *const u32) };
                // SAFETY: Unreachable unless isolation broken.
                unsafe { sel4_reply(message_info_new(RES_DENIED as usize, 0, 0, 1), v as usize, 0, 0, 0) };
            }
            HOSTILE_WRITE_SYSTEM => {
                // Attempt writing to `/system` (`zone_req = 100`)
                let code = apps_pd::kfs_put_own_zone(0, 100, b"pwned").err().unwrap_or(0);
                // SAFETY: Reply exact refmon/kashfs denial code.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), code, 0, 0, 0) };
            }
            HOSTILE_MEMORY_BOMB => {
                // Attempt touching 8 MiB past mapped `.bss`/heap (`CHILD_HEAP_VADDR + 4 MiB`) -> `#PF`
                let bomb_addr = (APP_SURFACE_VADDR + 0x0040_0000) as *mut u64;
                // SAFETY: Intentionally triggers out-of-quota `#PF` fault.
                unsafe { core::ptr::write_volatile(bomb_addr, 0xDEAD_BEEF) };
                // SAFETY: Unreachable unless isolation broken.
                unsafe { sel4_reply(message_info_new(RES_DENIED as usize, 0, 0, 1), 0, 0, 0, 0) };
            }
            HOSTILE_FORK_BOMB => {
                // Attempt invoking `seL4_TCB_Configure` without TCB/CNode authority -> `seL4_InvalidCapability` (`2`)
                // SAFETY: Intentionally attempts spawning child TCB without caps (`IPC_BUFFER_VADDR` is mapped in this PD).
                let k_err = unsafe {
                    let ipc = &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer);
                    sel4_tcb_configure(0x50, 0, 7, 0, 0x51, 0, IPC_BUFFER_VADDR, 0, ipc)
                }.err().unwrap_or(0);
                // SAFETY: Reply exact kernel denial code.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), k_err, 0, 0, 0) };
            }
            HOSTILE_INFINITE_LOOP => {
                // Reply ack then spin CPU indefinitely (must NOT starve prio-235 `ui-pd`!)
                // SAFETY: Valid `EP_COORD` reply cap.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), 1, 0, 0, 0) };
                loop {
                    core::hint::spin_loop();
                }
            }
            HOSTILE_RECV_REFMON => {
                // S1: Attempt `seL4_Recv` on `SLOT_APP_REFMON` — kernel MUST fault with CapFault (no allowRead).
                // SAFETY: Intentionally probes unauthorized receive right on shared refmon endpoint.
                let (b, info, _, _, _, _) = unsafe { sel4_recv(SLOT_APP_REFMON) };
                // Unreachable if S1 is enforced; otherwise proves compromised app can intercept refmon IPC!
                unsafe { sel4_reply(message_info_new(RES_DENIED as usize, 0, 0, 2), b, message_info_label(info), 0, 0) };
            }
            CMD_DONE => {
                // SAFETY: Valid `EP_COORD` reply cap.
                unsafe { sel4_reply(message_info_new(RES_OK as usize, 0, 0, 1), 0, 0, 0, 0) };
                loop {
                    // SAFETY: `seL4_Yield` wait after completion.
                    unsafe { sel4_yield() };
                }
            }
            _ => {
                // SAFETY: Valid `EP_COORD` reply cap.
                unsafe { sel4_reply(message_info_new(RES_DENIED as usize, 0, 0, 1), 0, 0, 0, 0) };
            }
        }
    }
}
