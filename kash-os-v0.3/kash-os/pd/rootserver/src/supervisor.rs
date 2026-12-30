//! KashOS Capability Manifest Loader, Unprivileged Driver Orchestrator & Supervisor (P1).
//!
//! Replaces monolithic rootserver drivers with:
//! - Manifest-driven spawning (`system/kash.toml`) of `storage-pd`, `installer-pd`, `net-pd`, `gateway-pd`
//! - Least-privilege CSpace/VSpace isolation (zero device IOPorts or device MMIO frames retained by rootserver)
//! - Negative IOPort fault enforcement (`inb(0x1F7)` -> `#GP` without IOPort cap) & badge write-deny test
//! - Supervisor crash/restart of `storage-pd` and `net-pd` with hardware state recovery & kernel CNode audit

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    alloc_zeroed_persistent_frame, alloc_zeroed_shared_frame, audit_root_cnode,
    drop_root_shared_templates, reclaim_and_remap_cnode_frames, record_tmp_ioport_deleted,
    spawn_elf_domain, ExtraCapGrant, IoPortGrant, SharedFrameGrant, SpawnConfig, CHILD_MMIO_VADDR,
    CHILD_SHARED_VADDR, RIGHTS_ALL, RIGHTS_CALL_CLIENT, RIGHTS_READ_RECV, RIGHTS_RW, RIGHTS_WRITE_SEND,
};
use crate::manifest::{parse_manifest, KASH_MANIFEST_TOML, PciBarSpec};
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_delete, sel4_cnode_mint, sel4_cnode_revoke,
    sel4_recv, sel4_send, sel4_syscall, sel4_tcb_resume, sel4_tcb_suspend,
    sel4_x86_ioport_control_issue, sel4_x86_ioport_in32, sel4_x86_ioport_in8,
    sel4_x86_ioport_out16, sel4_x86_ioport_out32, sel4_x86_ioport_out8, CAP_INIT_THREAD_CNODE,
    CAP_IO_PORT_CONTROL,
};
use pd_rt::proto::*;

#[derive(Clone, Copy)]
struct HwGateSupervisor {
    init: bool,
    ep_usb: usize,
    usb_tcb: usize,
    usb_present: bool,
    usb_on: bool,
    net_tcb: usize,
    net_cnode: usize,
    net_cnode_bits: usize,
    gw_tcb: usize,
    gw_cnode: usize,
    gw_cnode_bits: usize,
    ep_frame_tx: usize,
    ep_gw_ctl: usize,
    ep_gw_sup: usize,
    net_present: bool,
    net_on: bool,
    ep_refmon: usize,
    ep_ui_to_client: usize,
    lockdown_active: bool,
    revoked_mask: usize,
}

impl HwGateSupervisor {
    const fn empty() -> Self {
        Self {
            init: false,
            ep_usb: 0,
            usb_tcb: 0,
            usb_present: false,
            usb_on: false,
            net_tcb: 0,
            net_cnode: 0,
            net_cnode_bits: 0,
            gw_tcb: 0,
            gw_cnode: 0,
            gw_cnode_bits: 0,
            ep_frame_tx: 0,
            ep_gw_ctl: 0,
            ep_gw_sup: 0,
            net_present: false,
            net_on: false,
            ep_refmon: 0,
            ep_ui_to_client: 0,
            lockdown_active: false,
            revoked_mask: (1 << HW_GATE_CAMERA) | (1 << HW_GATE_MIC) | (1 << HW_GATE_BT) | (1 << HW_GATE_WIFI) | (1 << HW_GATE_NFC),
        }
    }
}

static mut HW_GATE: HwGateSupervisor = HwGateSupervisor::empty();

// SAFETY: Performs ACPI/QEMU poweroff or PCI 0xCF9 hard reset using short-lived IOPort grant.
unsafe fn hardware_reboot_or_shutdown(
    is_reboot: bool,
    net_cnode: usize,
    net_cnode_bits: usize,
    ipc: &mut IpcBuffer,
) {
    let slot = 4090usize;
    if is_reboot {
        if net_cnode != 0 {
            let _ = sel4_cnode_delete(net_cnode, 10, net_cnode_bits);
        }
        let rc_iss1 = sel4_x86_ioport_control_issue(
            CAP_IO_PORT_CONTROL,
            0x0CF9,
            0x0CF9,
            CAP_INIT_THREAD_CNODE,
            slot,
            64,
            ipc,
        );
        let r1 = sel4_x86_ioport_out8(slot, 0x0CF9, 0x02);
        let r2 = sel4_x86_ioport_out8(slot, 0x0CF9, 0x06);
        let r3 = sel4_x86_ioport_out8(slot, 0x0CF9, 0x0E);
        println!("[supervisor] reboot 0xCF9 iss={:?} out=({:?},{:?},{:?})", rc_iss1, r1, r2, r3);
        // Fallback 1: legacy 8042 keyboard controller reset (0x64 <- 0xFE)
        let slot2 = 4091usize;
        let rc_iss2 = sel4_x86_ioport_control_issue(CAP_IO_PORT_CONTROL, 0x0064, 0x0064, CAP_INIT_THREAD_CNODE, slot2, 64, ipc);
        let r4 = sel4_x86_ioport_out8(slot2, 0x0064, 0xFE);
        println!("[supervisor] reboot 0x64 iss={:?} out={:?}", rc_iss2, r4);
        // Fallback 2: Fast System Control Port A reset (0x92 <- 0x01)
        let slot3 = 4083usize;
        let rc_iss3 = sel4_x86_ioport_control_issue(CAP_IO_PORT_CONTROL, 0x0092, 0x0092, CAP_INIT_THREAD_CNODE, slot3, 64, ipc);
        let r5 = sel4_x86_ioport_out8(slot3, 0x0092, 0x01);
        println!("[supervisor] reboot 0x92 iss={:?} out={:?}", rc_iss3, r5);
    } else {
        // QEMU/Bochs (0x604), VirtualBox PIIX4 (0x4004), VirtualBox ICH9 (0xB004), plus real ACPI FADT PM1a_CNT_BLK.
        // Deduplicate ports and try common S5 SLP_TYP encodings with diagnostic return codes.
        let pm1a = crate::p9_hardware::RECORDED_ACPI.pm1a_cnt_blk as u16;
        let candidates: [u16; 4] = [pm1a, 0x4004, 0x0604, 0xB004];
        let mut seen = [0u16; 4];
        let mut nseen = 0usize;
        let vals: [u16; 5] = [0x3400, 0x2000, 0x3800, 0x2C00, 0x3C00];
        for &port in &candidates {
            if port == 0 || seen[..nseen].contains(&port) { continue; }
            seen[nseen] = port;
            let pslot = 4084usize + nseen;
            nseen += 1;
            let rc_iss = sel4_x86_ioport_control_issue(
                CAP_IO_PORT_CONTROL,
                port as usize,
                (port + 1) as usize,
                CAP_INIT_THREAD_CNODE,
                pslot,
                64,
                ipc,
            );
            let mut rc_out: Result<(), usize> = Ok(());
            for &val in &vals {
                rc_out = sel4_x86_ioport_out16(pslot, port, val);
            }
            println!(
                "[supervisor] acpi poweroff port={:#x} slot={} issue_rc={:?} last_out_rc={:?}",
                port, pslot, rc_iss, rc_out
            );
        }
    }
    loop {
        core::hint::spin_loop();
    }
}

// SAFETY: Caller ensures `g.ep_ui_to_client` is valid Send cap to `ui-pd` and `ui-pd` loop is running.
unsafe fn push_hw_gate_ui(g: &HwGateSupervisor) {
    if g.ep_ui_to_client != 0 {
        let _ = sel4_send(
            g.ep_ui_to_client,
            message_info_new(UI_CMD_HW_GATE_STATE, 0, 0, 2),
            g.revoked_mask,
            g.lockdown_active as usize,
            0,
            0,
        );
    }
}

/// Handle `SUP_CMD_HW_GATE`, `SUP_CMD_LOCKDOWN`, `SUP_CMD_USB_*`, `SUP_CMD_LINK_FLAP`, `TERM_CMD_SHUTDOWN`.
// SAFETY: Single-threaded rootserver event loop owns `HW_GATE`.
pub unsafe fn handle_hw_gate_ipc(mr0: usize, mr1: usize, mr2: usize, ipc: &mut IpcBuffer) -> bool {
    let g = &mut *core::ptr::addr_of_mut!(HW_GATE);
    if !g.init {
        return false;
    }
    match mr0 {
        TERM_CMD_SHUTDOWN => {
            let is_reboot = mr1 == 2;
            println!(
                "[supervisor] {} requested -> executing hardware {}",
                if is_reboot { "reboot" } else { "shutdown" },
                if is_reboot { "reset(0xCF9)" } else { "poweroff(0x604/0x4004)" }
            );
            hardware_reboot_or_shutdown(is_reboot, g.net_cnode, g.net_cnode_bits, ipc);
            true
        }
        SUP_CMD_HW_GATE => {
            let dev = mr1;
            let enable = mr2 != 0;
            if enable && g.lockdown_active && (dev == HW_GATE_USB || dev == HW_GATE_NET) {
                println!("[hw-gate] dev={} enable DENIED (LOCKDOWN active until reboot)", dev);
                push_hw_gate_ui(g);
                return true;
            }
            match dev {
                HW_GATE_USB => {
                    if !enable {
                        if g.ep_usb != 0 {
                            let _ = sel4_syscall(g.ep_usb, message_info_new(USB_CMD_SET_SESSION, 0, 0, 1), USB_SESSION_LOCKED, 0, 0, 0);
                        }
                        if g.usb_tcb != 0 {
                            let _ = sel4_tcb_suspend(g.usb_tcb);
                        }
                        g.usb_on = false;
                        g.revoked_mask |= 1 << HW_GATE_USB;
                        println!("[hw-gate] dev=USB -> Off (capability revoked, tcb suspended)");
                    } else if g.usb_present {
                        if g.usb_tcb != 0 {
                            let _ = sel4_tcb_resume(g.usb_tcb);
                        }
                        if g.ep_usb != 0 {
                            let _ = sel4_syscall(g.ep_usb, message_info_new(USB_CMD_SET_SESSION, 0, 0, 1), USB_SESSION_UNLOCKED, 0, 0, 0);
                        }
                        g.usb_on = true;
                        g.revoked_mask &= !(1 << HW_GATE_USB);
                        println!("[hw-gate] dev=USB -> On (tcb resumed)");
                    }
                }
                HW_GATE_NET => {
                    if !enable {
                        if g.gw_cnode != 0 {
                            let _ = sel4_cnode_delete(g.gw_cnode, 1, g.gw_cnode_bits);
                        }
                        if g.gw_tcb != 0 {
                            let _ = sel4_tcb_suspend(g.gw_tcb);
                        }
                        if g.net_tcb != 0 {
                            let _ = sel4_tcb_suspend(g.net_tcb);
                        }
                        g.net_on = false;
                        g.revoked_mask |= 1 << HW_GATE_NET;
                        crate::app_launcher::set_telemetry_net_link(false, ipc);
                        println!("[hw-gate] dev=Network -> Off (capability revoked, net/gw suspended & EP_FRAME_TX deleted)");
                    } else if g.net_present {
                        if g.gw_cnode != 0 && g.ep_frame_tx != 0 {
                            let _ = sel4_cnode_mint(
                                g.gw_cnode,
                                1,
                                g.gw_cnode_bits,
                                CAP_INIT_THREAD_CNODE,
                                g.ep_frame_tx,
                                64,
                                RIGHTS_ALL,
                                BADGE_GW_TO_NET,
                                ipc,
                            );
                        }
                        if g.net_tcb != 0 {
                            let _ = sel4_tcb_resume(g.net_tcb);
                        }
                        if g.gw_tcb != 0 {
                            let _ = sel4_tcb_resume(g.gw_tcb);
                        }
                        g.net_on = true;
                        g.revoked_mask &= !(1 << HW_GATE_NET);
                        crate::app_launcher::set_telemetry_net_link(true, ipc);
                        println!("[hw-gate] dev=Network -> On (EP_FRAME_TX restored & net/gw resumed)");
                    }
                }
                HW_GATE_CAMERA | HW_GATE_MIC | HW_GATE_BT | HW_GATE_WIFI | HW_GATE_NFC => {
                    let name = match dev {
                        HW_GATE_CAMERA => "Camera",
                        HW_GATE_MIC => "Microphone",
                        HW_GATE_BT => "Bluetooth",
                        HW_GATE_WIFI => "Wi-Fi",
                        _ => "NFC",
                    };
                    // No physical Camera/Mic/BT/Wi-Fi/NFC controller bound on QEMU/VBox test hardware; cap remains revoked.
                    if enable {
                        g.revoked_mask |= 1 << dev;
                        println!("[hw-gate] dev={} -> Off (hardware absent, capability remains revoked)", name);
                    } else {
                        g.revoked_mask |= 1 << dev;
                        println!("[hw-gate] dev={} -> Off (capability revoked)", name);
                    }
                }
                _ => {}
            }
            push_hw_gate_ui(g);
            true
        }
        SUP_CMD_LOCKDOWN => {
            g.lockdown_active = true;
            g.revoked_mask |= (1 << HW_GATE_USB) | (1 << HW_GATE_NET) | 0x1F;
            if g.ep_usb != 0 {
                let _ = sel4_syscall(g.ep_usb, message_info_new(USB_CMD_REVOKE_ALL, 0, 0, 0), 0, 0, 0, 0);
            }
            if g.usb_tcb != 0 {
                let _ = sel4_tcb_suspend(g.usb_tcb);
            }
            g.usb_on = false;
            if g.gw_cnode != 0 {
                let _ = sel4_cnode_delete(g.gw_cnode, 1, g.gw_cnode_bits);
            }
            if g.gw_tcb != 0 {
                let _ = sel4_tcb_suspend(g.gw_tcb);
            }
            if g.net_tcb != 0 {
                let _ = sel4_tcb_suspend(g.net_tcb);
            }
            g.net_on = false;
            crate::app_launcher::set_telemetry_net_link(false, ipc);
            let app_nz = crate::app_launcher::close_all_kapps(false, ipc);
            println!("[hw-gate] LOCKDOWN ACTIVE: USB + Network suspended & caps revoked until reboot (app_nz={})", app_nz);
            push_hw_gate_ui(g);
            true
        }
        SUP_CMD_USB_SESSION => {
            if g.ep_usb != 0 && g.usb_on {
                let _ = sel4_syscall(g.ep_usb, message_info_new(USB_CMD_SET_SESSION, 0, 0, 1), mr1, 0, 0, 0);
            }
            true
        }
        SUP_CMD_USB_APPROVE => {
            if g.lockdown_active || !g.usb_on || g.ep_usb == 0 {
                println!("[hw-gate] usb airlock approve DENIED (usb_on={} lockdown={})", g.usb_on, g.lockdown_active);
            } else {
                let (_d, info, r0, r1, r2, _) = sel4_syscall(
                    g.ep_usb,
                    message_info_new(USB_CMD_AIRLOCK_APPROVE, 0, 0, 2),
                    mr1,
                    mr2,
                    0,
                    0,
                );
                let ok = message_info_label(info) as u32 == RES_OK;
                if g.ep_ui_to_client != 0 {
                    let _ = sel4_send(
                        g.ep_ui_to_client,
                        message_info_new(UI_CMD_USB_AIRLOCK_STATE, 0, 0, 4),
                        mr1,
                        ok as usize,
                        r1,
                        r2,
                    );
                }
                let _ = r0;
            }
            true
        }
        SUP_CMD_HUB_APPROVE => {
            if g.lockdown_active || !g.usb_on || g.ep_usb == 0 {
                println!("[hw-gate] usb hub approve DENIED (usb_on={} lockdown={})", g.usb_on, g.lockdown_active);
            } else {
                let (_d, _info, attached, _ok, _, _) = sel4_syscall(
                    g.ep_usb,
                    message_info_new(USB_CMD_HUB_APPROVE, 0, 0, 1),
                    mr1,
                    0,
                    0,
                    0,
                );
                println!("[usb-hub] supervisor forwarded hub approve vidpid=0x{:08x} attached_hid={}", mr1, attached);
            }
            true
        }
        SUP_CMD_LINK_FLAP => {
            if !g.lockdown_active && g.net_on && g.ep_gw_sup != 0 {
                let (_d, _info, mac48, leaks, _, _) = sel4_syscall(
                    g.ep_gw_sup,
                    message_info_new(GW_OP_LINK_FLAP, 0, 0, 1),
                    GW_OP_LINK_FLAP,
                    0,
                    0,
                    0,
                );
                let _ = (mac48, leaks);
            } else {
                println!("[hw-gate] link-flap DENIED (net_on={} lockdown={})", g.net_on, g.lockdown_active);
            }
            true
        }
        #[cfg(feature = "selftest")]
        SUP_CMD_SUSPEND_SVC => {
            let target_tcb = match mr1 {
                SUSPEND_SVC_KASHFS => crate::m4_ipc::get_kashfs_tcb(),
                SUSPEND_SVC_REFMON => crate::m4_ipc::get_refmon_tcb(),
                _ => 0,
            };
            let suspend = mr2 != 0;
            if target_tcb != 0 {
                if suspend {
                    let _ = sel4_tcb_suspend(target_tcb);
                    println!("[selftest-suspend] svc={} tcb=#{} suspended", mr1, target_tcb);
                } else {
                    let _ = sel4_tcb_resume(target_tcb);
                    println!("[selftest-suspend] svc={} tcb=#{} resumed", mr1, target_tcb);
                }
            } else {
                println!("[selftest-suspend] svc={} missing tcb", mr1);
            }
            true
        }
        _ => false,
    }
}

pub static STORAGE_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/storage_pd.stripped");
pub static INSTALLER_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/installer_pd.stripped");
pub static NET_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/net_pd.stripped");
pub static GATEWAY_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/gateway_pd.stripped");
pub static USB_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/usb_pd.stripped");

/// Raw x86-64 payload (`mov edx, 0x1F7; in al, dx; jmp $`) executed in Ring-3 with IOPL=0
/// inside a zero-IOPort probe domain to verify CPU/seL4 `#GP` trap isolation.
static PROBE_IOPORT_CODE: [u8; 8] = [0xBA, 0xF7, 0x01, 0x00, 0x00, 0xEC, 0xEB, 0xFE];

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`.
#[inline]
unsafe fn alloc_ep(_untyped_cap: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> Result<usize, usize> {
    let ep = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_endpoint(ep, ipc)?;
    Ok(ep)
}

#[inline(always)]
fn pci_cfg_addr(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((off as u32) & 0xFC)
}

// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `push_fw_cfg_wg_peer`.
#[cfg(feature = "selftest")]
unsafe fn push_fw_cfg_wg_peer(ep_gw_ctl: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) {
    let tmp_io = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Temporary QEMU fw_cfg IOPort 0x510..=0x511 cap, deleted immediately below.
    if unsafe {
        sel4_x86_ioport_control_issue(
            CAP_IO_PORT_CONTROL,
            0x510,
            0x511,
            CAP_INIT_THREAD_CNODE,
            tmp_io,
            64,
            ipc,
        )
    }
    .is_err()
    {
        return;
    }

    let mut cfg_blob: Option<[u8; 144]> = None;
    // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
    let ok_sig = unsafe { sel4_x86_ioport_out16(tmp_io, 0x510, 0x0000) }.is_ok();
    if ok_sig {
        let mut sig = [0u8; 4];
        for b in &mut sig {
            *b = unsafe { sel4_x86_ioport_in8(tmp_io, 0x511) }.unwrap_or(0xFF);
        }
        // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
        if &sig == b"QEMU" && unsafe { sel4_x86_ioport_out16(tmp_io, 0x510, 0x0019) }.is_ok() {
            let mut cnt_b = [0u8; 4];
            for b in &mut cnt_b {
                *b = unsafe { sel4_x86_ioport_in8(tmp_io, 0x511) }.unwrap_or(0);
            }
            let cnt = u32::from_be_bytes(cnt_b).min(64);
            let mut target_sel: Option<u16> = None;
            let mut target_size: u32 = 0;
            for _ in 0..cnt {
                let mut ent = [0u8; 64];
                for b in &mut ent {
                    *b = unsafe { sel4_x86_ioport_in8(tmp_io, 0x511) }.unwrap_or(0);
                }
                let sz = u32::from_be_bytes([ent[0], ent[1], ent[2], ent[3]]);
                let sel = u16::from_be_bytes([ent[4], ent[5]]);
                let name = &ent[8..64];
                let nul = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                if &name[..nul] == b"opt/kashos.wg_peer" && sz == 144 {
                    target_sel = Some(sel);
                    target_size = sz;
                    break;
                }
            }
            if let Some(sel) = target_sel {
                // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
                if target_size == 144 && unsafe { sel4_x86_ioport_out16(tmp_io, 0x510, sel) }.is_ok() {
                    let mut blob = [0u8; 144];
                    for b in &mut blob {
                        *b = unsafe { sel4_x86_ioport_in8(tmp_io, 0x511) }.unwrap_or(0);
                    }
                    if &blob[0..4] == b"KWGP" {
                        cfg_blob = Some(blob);
                    }
                }
            }
        }
    }

    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, tmp_io, 64) };
    record_tmp_ioport_deleted(tmp_io);

    if let Some(blob) = cfg_blob {
        let port = u16::from_le_bytes([blob[4], blob[5]]);
        let host_len = (blob[6] as usize).min(64);
        let client_ip = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
        let server_ip = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]);
        for i in 0..4 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&blob[16 + i * 8..24 + i * 8]);
            ipc.msg[4 + i] = usize::from_le_bytes(w);
        }
        for i in 0..4 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&blob[48 + i * 8..56 + i * 8]);
            ipc.msg[8 + i] = usize::from_le_bytes(w);
        }
        for i in 0..8 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&blob[80 + i * 8..88 + i * 8]);
            ipc.msg[12 + i] = usize::from_le_bytes(w);
        }
        let mr1 = (client_ip as usize) | ((server_ip as usize) << 32);
        let mr2 = (port as usize) | (host_len << 16);
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        let _ = unsafe {
            sel4_syscall(
                ep_gw_ctl,
                message_info_new(GW_OP_SET_PEER_CFG, 0, 0, 20),
                GW_OP_SET_PEER_CFG,
                mr1,
                mr2,
                GW_PEER_CFG_MAGIC as usize,
            )
        };
        ipc.msg[4..20].fill(0);
    }
}

/// Issue a temporary PCI config IOPort cap (`0xCF8..=0xCFF`) to read a matching BAR paddr for
/// child `net-pd` MMIO provisioning, then immediately delete the temporary root IOPort cap.
// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `discover_pci_bar_and_drop_ioport`.
unsafe fn discover_pci_bar_and_drop_ioport(
    spec: PciBarSpec,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Option<u64> {
    let tmp_io = *dest_slot;
    *dest_slot += 1;
    // SAFETY: CAP_IO_PORT_CONTROL issues exact PCI config range 0xCF8..=0xCFF; deleted right below.
    if unsafe {
        sel4_x86_ioport_control_issue(
            CAP_IO_PORT_CONTROL,
            0xCF8,
            0xCFF,
            CAP_INIT_THREAD_CNODE,
            tmp_io,
            64,
            ipc,
        )
    }
    .is_err()
    {
        return None;
    }

    // Live PCI bus enumeration and device probing for Milestone P9
    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    unsafe {
        crate::p9_hardware::enumerate_pci(tmp_io);
    }

    let mut found: Option<u64> = None;
    let bar_off = 0x10u8 + spec.bar * 4;
    'outer: for dev in 0..32u8 {
        // SAFETY: Valid tmp_io IOPort cap 0xCF8..=0xCFF.
        let Ok(v0) = (unsafe {
            sel4_x86_ioport_out32(tmp_io, 0xCF8, pci_cfg_addr(0, dev, 0, 0))
                .and_then(|_| sel4_x86_ioport_in32(tmp_io, 0xCFC))
        }) else {
            continue;
        };
        if (v0 & 0xFFFF) == 0xFFFF {
            continue;
        }
        // SAFETY: Valid tmp_io IOPort cap 0xCF8..=0xCFF.
        let hdr = unsafe {
            sel4_x86_ioport_out32(tmp_io, 0xCF8, pci_cfg_addr(0, dev, 0, 0x0C))
                .and_then(|_| sel4_x86_ioport_in32(tmp_io, 0xCFC))
        }
        .unwrap_or(0);
        let max_func = if ((hdr >> 16) & 0x8000) != 0 { 8u8 } else { 1u8 };
        for func in 0..max_func {
            // SAFETY: Valid tmp_io IOPort cap 0xCF8..=0xCFF.
            let Ok(v) = (unsafe {
                sel4_x86_ioport_out32(tmp_io, 0xCF8, pci_cfg_addr(0, dev, func, 0))
                    .and_then(|_| sel4_x86_ioport_in32(tmp_io, 0xCFC))
            }) else {
                continue;
            };
            let vid = (v & 0xFFFF) as u16;
            let did = ((v >> 16) & 0xFFFF) as u16;
            if vid == spec.vendor
                && (did == spec.device || did == 0x1004 || did == 0x100F || did == 0x1539 || did == 0x10D3)
            {
                // SAFETY: Valid tmp_io IOPort cap 0xCF8..=0xCFF.
                let bar = unsafe {
                    sel4_x86_ioport_out32(tmp_io, 0xCF8, pci_cfg_addr(0, dev, func, bar_off))
                        .and_then(|_| sel4_x86_ioport_in32(tmp_io, 0xCFC))
                }
                .unwrap_or(0);
                if (bar & 0x01) == 0 && (bar & 0xFFFF_FFF0) != 0 {
                    found = Some((bar & 0xFFFF_FFF0) as u64);
                    break 'outer;
                }
            }
        }
    }

    // SAFETY: Immediately delete temporary PCI config IOPort cap from rootserver CNode.
    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, tmp_io, 64) };
    record_tmp_ioport_deleted(tmp_io);
    found
}

/// Shared IPC endpoints & 4 KiB frames allocated once before M4 so `kashfs-pd`, `storage-pd`,
/// and `ui-pd` form one connected boot path (`input-pd -> ui-pd -> kashfs-pd -> storage-pd`).
pub struct P2SharedHandles {
    pub ep_block: usize,
    pub ep_ui: usize,
    pub ep_kashfs: usize,
    pub ep_refmon: usize,
    pub ep_ui_ready: usize,
    pub ep_gw_ctl: usize,
    pub ntfn_kfs_lock: usize,
    pub shm_blk: usize,
    pub shm_pass: usize,
    pub shm_telemetry: usize,
    pub shm_input: usize,
    pub surf_frames: [[usize; CELL_SURF_PAGES]; 3],
}

/// Allocate shared kernel endpoints and 4 KiB IPC frames before spawning PDs.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_p2_handles`.
pub unsafe fn alloc_p2_handles(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<P2SharedHandles, usize> {
    // SAFETY: Rootserver owns initial untyped RAM & monotonically advances `dest_slot`.
    unsafe {
        let ep_block = alloc_ep(untyped_cap, dest_slot, ipc)?;
        let ep_ui = alloc_ep(untyped_cap, dest_slot, ipc)?;
        let ep_kashfs = alloc_ep(untyped_cap, dest_slot, ipc)?;
        let ep_refmon = alloc_ep(untyped_cap, dest_slot, ipc)?;
        let ep_ui_ready = alloc_ep(untyped_cap, dest_slot, ipc)?;
        let ep_gw_ctl = alloc_ep(untyped_cap, dest_slot, ipc)?;
        let ntfn_kfs_lock = *dest_slot;
        *dest_slot += 1;
        crate::syscall::sel4_untyped_retype(
            untyped_cap,
            crate::syscall::OBJ_NOTIFICATION,
            0,
            CAP_INIT_THREAD_CNODE,
            ntfn_kfs_lock,
            1,
            ipc,
        )?;
        let shm_blk = alloc_zeroed_shared_frame(untyped_cap, dest_slot, ipc)?;
        let shm_pass = alloc_zeroed_shared_frame(untyped_cap, dest_slot, ipc)?;
        let shm_telemetry = alloc_zeroed_persistent_frame(untyped_cap, dest_slot, ipc)?;
        let shm_input = alloc_zeroed_persistent_frame(untyped_cap, dest_slot, ipc)?;
        let mut surf_frames = [[0usize; CELL_SURF_PAGES]; 3];
        for c in 0..3 {
            for p in 0..CELL_SURF_PAGES {
                surf_frames[c][p] = alloc_zeroed_persistent_frame(untyped_cap, dest_slot, ipc)?;
            }
        }
        Ok(P2SharedHandles {
            ep_block,
            ep_ui,
            ep_kashfs,
            ep_refmon,
            ep_ui_ready,
            ep_gw_ctl,
            ntfn_kfs_lock,
            shm_blk,
            shm_pass,
            shm_telemetry,
            shm_input,
            surf_frames,
        })
    }
}

/// Parse `system/kash.toml`, launch unprivileged storage/installer/ui/input/net/gateway PDs,
/// run P1 negative-fault + badge-policy + crash/restart + rootserver CNode zero-device-cap audit.
// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_p1_drivers_and_ui`.
pub unsafe fn run_p1_drivers_and_ui(
    bi: &BootInfo,
    untyped_cap: usize,
    fb_paddr: u64,
    fb_w: usize,
    fb_h: usize,
    fb_stride_px: usize,
    fb_bpp: u8,
    p2h: &P2SharedHandles,
    ram_mib: usize,
    tsc_mhz: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    let manifest = match parse_manifest(KASH_MANIFEST_TOML) {
        Ok(m) => m,
        Err(e) => {
            println!("[manifest] FAIL parsing system/kash.toml: {:?}", e);
            return;
        }
    };
    println!(
        "[manifest] parsed {} PDs from system/kash.toml (max_pds={}, fault_threshold={})",
        manifest.pd_count, manifest.max_pds, manifest.fault_restart_threshold
    );

    let Some(storage_spec) = manifest.find_pd("storage") else {
        println!("[manifest] missing [pd.storage]");
        return;
    };
    let Some(installer_spec) = manifest.find_pd("installer") else {
        println!("[manifest] missing [pd.installer]");
        return;
    };
    let Some(net_spec) = manifest.find_pd("net") else {
        println!("[manifest] missing [pd.net]");
        return;
    };
    let Some(gw_spec) = manifest.find_pd("gateway") else {
        println!("[manifest] missing [pd.gateway]");
        return;
    };

    // SAFETY: Single-threaded rootserver init allocating driver fault/control endpoints & net frame.
    let (ep_driver_fault, ep_installer, ep_frame_tx, shm_net) = unsafe {
        let Ok(f) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
        let Ok(i) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
        let Ok(ft) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
        let Ok(sn) = alloc_zeroed_shared_frame(untyped_cap, dest_slot, ipc) else { return; };
        (f, i, ft, sn)
    };
    let ep_gw_ctl = p2h.ep_gw_ctl;
    let ep_block = p2h.ep_block;
    let shm_blk = p2h.shm_blk;

    // Live PCI bus enumeration and device probing for Milestone P9 & Part D drivers
    let bar0_paddr = match net_spec.pci_bar {
        // SAFETY: Discovers BAR0 & deletes temporary root PCI IOPort slot immediately.
        Some(pb) => unsafe { discover_pci_bar_and_drop_ioport(pb, dest_slot, ipc) }.unwrap_or(0),
        None => 0,
    };
    println!("[supervisor] discovered net BAR0 paddr=0x{:x}", bar0_paddr);

    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    let (storage_mode, virtio_io, ahci_bar5, nvme_bar0) = unsafe {
        let nb = if crate::p9_hardware::RECORDED_PCI.has_nvme {
            crate::p9_hardware::RECORDED_PCI.nvme_bar0
        } else {
            0u64
        };
        if crate::p9_hardware::RECORDED_PCI.has_virtio_blk && crate::p9_hardware::RECORDED_PCI.virtio_blk_io != 0 {
            (2usize, crate::p9_hardware::RECORDED_PCI.virtio_blk_io, 0u64, nb)
        } else if crate::p9_hardware::RECORDED_PCI.has_ahci && crate::p9_hardware::RECORDED_PCI.ahci_bar5 != 0 {
            (1usize, 0u16, crate::p9_hardware::RECORDED_PCI.ahci_bar5, nb)
        } else {
            (0usize, 0u16, 0u64, nb)
        }
    };
    if nvme_bar0 != 0 && ram_mib > 104 {
        println!("[supervisor] spawning nvme-probe BAR0=0x{:x}", nvme_bar0);
        // SAFETY: Spawns isolated 1-shot nvme-probe PD owning only NVMe BAR0 MMIO (0x4000) + 5 DMA frames.
        if let Ok(nvme_dom) = unsafe {
            spawn_elf_domain(
                bi,
                &SpawnConfig {
                    name: "nvme-probe",
                    elf_bytes: STORAGE_PD_ELF,
                    fault_ep: ep_driver_fault,
                    fault_badge: 0x0000_00F9,
                    heap_2m_pages: 0,
                    mmio_paddr: nvme_bar0,
                    mmio_bytes: 0x4000,
                    dma_4k_pages: 5,
                    dma_child_slot_base: 32,
                    priority: 255,
                    arg_rdi: 0,
                    arg_rsi: 3,
                    arg_rdx: 0,
                    ..Default::default()
                },
                untyped_cap,
                dest_slot,
                ipc,
            )
        } {
            // Brief cooperative wait for isolated nvme-probe to run Identify + LBA0 Read
            for _ in 0..80 {
                // SAFETY: Yielding to let nvme-probe execute against NVMe BAR0 MMIO.
                unsafe { pd_rt::syscall::sel4_yield() };
            }
            // SAFETY: Stop 1-shot probe after completion.
            let _ = unsafe { sel4_tcb_suspend(nvme_dom.tcb) };
        }
    }
    let virtio_ioport = [IoPortGrant {
        child_slot: 10,
        first_port: virtio_io,
        last_port: virtio_io.saturating_add(0x7F),
    }];
    let storage_ioports: &[IoPortGrant] = if storage_mode == 2 {
        &virtio_ioport
    } else {
        storage_spec.ioport_slice()
    };

    // -----------------------------------------------------------------
    // 1. Storage PD + Installer PD (M5)
    // -----------------------------------------------------------------
    let storage_caps = [ExtraCapGrant {
        child_slot: 1,
        src_cap: ep_block,
        rights: RIGHTS_READ_RECV,
        badge: 0,
    }];
    let storage_shm = [SharedFrameGrant {
        root_frame_cap: shm_blk,
        vaddr: CHILD_SHARED_VADDR,
        rights: RIGHTS_RW,
        child_slot: 20,
    }];

    // SAFETY: Rootserver owns child CNode/PML4/TCB allocation.
    let storage_v0 = match unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "storage-pd",
                elf_bytes: STORAGE_PD_ELF,
                fault_ep: ep_driver_fault,
                fault_badge: 0xF101,
                cnode_bits: storage_spec.cnode_bits,
                caps: &storage_caps,
                ioports: storage_ioports,
                shared_frames: &storage_shm,
                heap_2m_pages: storage_spec.heap_2m,
                mmio_paddr: if storage_mode == 1 { ahci_bar5 } else { 0 },
                mmio_bytes: if storage_mode == 1 { 0x1000 } else { 0 },
                dma_4k_pages: if storage_mode != 0 { 8 } else { 0 },
                dma_child_slot_base: 32,
                priority: storage_spec.prio,
                arg_rdi: 0,
                arg_rsi: storage_mode,
                arg_rdx: virtio_io as usize,
                ..Default::default()
            },
            untyped_cap,
            dest_slot,
            ipc,
        )
    } {
        Ok(d) => d,
        Err(e) => {
            println!("[supervisor] failed spawning storage-pd err={}", e);
            return;
        }
    };

    let installer_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: ep_block,
            rights: RIGHTS_CALL_CLIENT,
            badge: BADGE_STORAGE_INSTALLER,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_installer,
            rights: RIGHTS_READ_RECV,
            badge: 0,
        },
    ];
    let installer_shm = [SharedFrameGrant {
        root_frame_cap: shm_blk,
        vaddr: CHILD_SHARED_VADDR,
        rights: RIGHTS_RW,
        child_slot: 20,
    }];

    // SAFETY: Spawns unprivileged installer-pd (0 ATA ports, using EP_BLOCK IPC).
    let slot_start_installer = *dest_slot;
    let scratch_ut = crate::meminfo::get_scratch_ut();
    let installer_dom = unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "installer-pd",
                elf_bytes: INSTALLER_PD_ELF,
                fault_ep: ep_driver_fault,
                fault_badge: 0xF102,
                cnode_bits: installer_spec.cnode_bits,
                caps: &installer_caps,
                ioports: installer_spec.ioport_slice(),
                shared_frames: &installer_shm,
                heap_2m_pages: installer_spec.heap_2m,
                priority: installer_spec.prio,
                ..Default::default()
            },
            scratch_ut,
            dest_slot,
            ipc,
        )
    };
    let mut disk_mode = 0usize;
    if let Ok(ref idom) = installer_dom {
        // SAFETY: Invokes installer-pd synchronously to run M5 partition check/setup over EP_BLOCK.
        let (_d, _ri, _ok, mode, _, _) =
            unsafe { sel4_syscall(ep_installer, message_info_new(1, 0, 0, 1), 1, 0, 0, 0) };
        disk_mode = mode;

        // Rule 1.3: Destroy installer-pd after installation and reclaim untyped memory
        let free_b = crate::meminfo::get_free_bytes();
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_tcb_suspend(idom.tcb) };
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, idom.cnode, 64) };
        for s in (slot_start_installer..*dest_slot).rev() {
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
        }
        *dest_slot = slot_start_installer;
        // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
        unsafe {
            crate::meminfo::revoke_scratch_ut();
        }
        let free_a = crate::meminfo::get_free_bytes();
        println!(
            "[mem] free before={} KiB after={} KiB (installer-pd destroyed and memory reclaimed)",
            free_b / 1024,
            free_a / 1024
        );
    } else {
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
    }

    let boot_info_word = pack_boot_info_word(
        ram_mib,
        tsc_mhz,
        ram_mib < 440,
        disk_mode == 1,
        disk_mode == 2,
    );

    // -----------------------------------------------------------------
    // 2. M6 + P2 UI Compositor + PS/2 Input PDs
    // -----------------------------------------------------------------
    // SAFETY: Spawns ui-pd & input-pd wired to kashfs-pd for connected P2 unlock.
    unsafe {
        crate::ui::run_milestone_m6(
            bi,
            untyped_cap,
            fb_paddr,
            fb_w,
            fb_h,
            fb_stride_px,
            fb_bpp,
            p2h,
            boot_info_word,
            dest_slot,
            ipc,
        );
    }

    // -----------------------------------------------------------------
    // 3. Net PD + Gateway PD (M7) — Lazy-deferred on low-RAM <= 104 MiB
    // -----------------------------------------------------------------
    let lazy_low_ram = ram_mib <= 104;
    if lazy_low_ram {
        println!(
            "[mem:lazy] deferring net-pd gateway-pd usb-pd (ram={} MiB <= 104 MiB, on-demand)",
            ram_mib
        );
    }

    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    let (nic_mode, rtl_io) = unsafe {
        if bar0_paddr != 0 {
            (1usize, 0u16)
        } else if crate::p9_hardware::RECORDED_PCI.has_rtl8139 && crate::p9_hardware::RECORDED_PCI.rtl8139_io != 0 {
            (2usize, crate::p9_hardware::RECORDED_PCI.rtl8139_io)
        } else {
            (0usize, 0u16)
        }
    };
    let rtl_ioports = [
        IoPortGrant {
            child_slot: 10,
            first_port: 0xCF8,
            last_port: 0xCFF,
        },
        IoPortGrant {
            child_slot: 11,
            first_port: rtl_io,
            last_port: rtl_io.saturating_add(0xFF),
        },
    ];
    let net_ioports: &[IoPortGrant] = if nic_mode == 2 {
        &rtl_ioports
    } else {
        net_spec.ioport_slice()
    };

    let net_caps = [ExtraCapGrant {
        child_slot: 1,
        src_cap: ep_frame_tx,
        rights: RIGHTS_READ_RECV,
        badge: 0,
    }];
    let net_shm = [SharedFrameGrant {
        root_frame_cap: shm_net,
        vaddr: CHILD_SHARED_VADDR,
        rights: RIGHTS_RW,
        child_slot: 20,
    }];
    let dma_pages = net_spec.dma_bytes / 4096;

    let net_v0_opt: Option<crate::elf_spawn::SpawnedElfDomain> = if !lazy_low_ram {
        // SAFETY: Spawns unprivileged net-pd holding BAR0 device frames (moved) + DMA frames + 0xCF8..=0xCFF.
        match unsafe {
            spawn_elf_domain(
                bi,
                &SpawnConfig {
                    name: "net-pd",
                    elf_bytes: NET_PD_ELF,
                    fault_ep: ep_driver_fault,
                    fault_badge: 0xF201,
                    cnode_bits: net_spec.cnode_bits,
                    caps: &net_caps,
                    ioports: net_ioports,
                    shared_frames: &net_shm,
                    mmio_paddr: if nic_mode == 1 { bar0_paddr } else { 0 },
                    mmio_bytes: if nic_mode == 1 && bar0_paddr != 0 { 0x8000 } else { 0 },
                    dma_4k_pages: dma_pages,
                    dma_child_slot_base: 32,
                    priority: net_spec.prio,
                    arg_rdi: nic_mode,
                    arg_rsi: 0,
                    arg_rdx: rtl_io as usize,
                    ..Default::default()
                },
                untyped_cap,
                dest_slot,
                ipc,
            )
        } {
            Ok(d) => Some(d),
            Err(e) => {
                println!("[supervisor] failed spawning net-pd err={}", e);
                return;
            }
        }
    } else {
        None
    };

    let gw_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: ep_frame_tx,
            rights: RIGHTS_CALL_CLIENT,
            badge: BADGE_GW_TO_NET,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_gw_ctl,
            rights: RIGHTS_READ_RECV,
            badge: 0,
        },
    ];
    let gw_shm = [SharedFrameGrant {
        root_frame_cap: shm_net,
        vaddr: CHILD_SHARED_VADDR,
        rights: RIGHTS_RW,
        child_slot: 20,
    }];

    let gw_dom: Result<crate::elf_spawn::SpawnedElfDomain, usize> = if !lazy_low_ram {
        // SAFETY: Spawns unprivileged gateway-pd (0 PCI/MMIO/DMA caps).
        unsafe {
            spawn_elf_domain(
                bi,
                &SpawnConfig {
                    name: "gateway-pd",
                    elf_bytes: GATEWAY_PD_ELF,
                    fault_ep: ep_driver_fault,
                    fault_badge: 0xF202,
                    cnode_bits: gw_spec.cnode_bits,
                    caps: &gw_caps,
                    shared_frames: &gw_shm,
                    heap_2m_pages: gw_spec.heap_2m,
                    priority: gw_spec.prio,
                    ..Default::default()
                },
                untyped_cap,
                dest_slot,
                ipc,
            )
        }
    } else {
        Err(0)
    };
    if !lazy_low_ram {
        if let Ok(ref gd) = gw_dom {
            let _ = gd;
            #[cfg(feature = "selftest")]
            // SAFETY: Reads optional test peer config from QEMU fw_cfg and immediately deletes IOPort 0x510..=0x511.
            unsafe { push_fw_cfg_wg_peer(ep_gw_ctl, dest_slot, ipc) };
            // SAFETY: Invokes gateway-pd to run M7 network flow via net-pd IPC.
            let _ = unsafe { sel4_syscall(ep_gw_ctl, message_info_new(1, 0, 0, 1), 1, 0, 0, 0) };
        } else {
            println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        }
    }

    // -----------------------------------------------------------------
    // 3b. USB PD (Part E - Isolated USB Host Controller & Policy Engine)
    // -----------------------------------------------------------------
    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let _ = unsafe { crate::ui::read_cmos_unix_secs(dest_slot, ipc) };
    let mut ep_usb_cap = 0usize;
    let mut usb_dom_opt: Option<crate::elf_spawn::SpawnedElfDomain> = None;
    if !lazy_low_ram {
    if let Some(usb_spec) = manifest.find_pd("usb") {
        // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
        let ep_usb = unsafe { alloc_ep(untyped_cap, dest_slot, ipc).unwrap_or(0) };
        ep_usb_cap = ep_usb;
        // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
        let xhci_bar = unsafe { crate::p9_hardware::RECORDED_PCI.xhci_bar0 };
        // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
        let ehci_bar = unsafe { crate::p9_hardware::RECORDED_PCI.ehci_bar0 };
        // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
        let has_xhci = unsafe { crate::p9_hardware::RECORDED_PCI.has_xhci };
        // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
        let has_ehci = unsafe { crate::p9_hardware::RECORDED_PCI.has_ehci };
        let use_xhci = has_xhci && xhci_bar != 0;
        let use_ehci = !use_xhci && has_ehci && ehci_bar != 0;
        if !use_xhci && !use_ehci {
            println!("[supervisor] usb-pd dormant (no xHCI/EHCI BAR0 detected on PCI)");
        } else {
            let irq8_slot = *dest_slot;
            *dest_slot += 1;
            let ntfn_rtc_slot = *dest_slot;
            *dest_slot += 1;
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let irq8_ok = unsafe {
                let r_irq = crate::syscall::sel4_irq_control_get_ioapic(
                    crate::syscall::CAP_IRQ_CONTROL,
                    CAP_INIT_THREAD_CNODE,
                    irq8_slot,
                    64,
                    0,
                    8,    // ISA IRQ 8: MC146818 CMOS RTC
                    0,    // edge triggered
                    0,    // active high
                    0x38, // IDT vector 0x38
                    ipc,
                );
                let r_ntfn = crate::meminfo::alloc_retype(
                    crate::syscall::OBJ_NOTIFICATION,
                    0,
                    CAP_INIT_THREAD_CNODE,
                    ntfn_rtc_slot,
                    1,
                    crate::meminfo::MemCategory::KernelObjects,
                    ipc,
                );
                if r_irq.is_ok() && r_ntfn.is_ok() {
                    let _ = crate::syscall::sel4_irq_handler_set_notification(irq8_slot, ntfn_rtc_slot, ipc);
                    let _ = crate::syscall::sel4_irq_handler_ack(irq8_slot);
                    true
                } else {
                    false
                }
            };
            let usb_caps_rtc = [
                ExtraCapGrant {
                    child_slot: 1,
                    src_cap: ep_usb,
                    rights: RIGHTS_READ_RECV,
                    badge: 0,
                },
                ExtraCapGrant {
                    child_slot: 2,
                    src_cap: p2h.ep_ui,
                    rights: RIGHTS_WRITE_SEND,
                    badge: BADGE_INPUT_TO_UI,
                },
                ExtraCapGrant {
                    child_slot: 3,
                    src_cap: ntfn_rtc_slot,
                    rights: RIGHTS_READ_RECV,
                    badge: 0,
                },
                ExtraCapGrant {
                    child_slot: 4,
                    src_cap: irq8_slot,
                    rights: RIGHTS_ALL,
                    badge: 0,
                },
            ];
            let usb_caps_plain = [
                ExtraCapGrant {
                    child_slot: 1,
                    src_cap: ep_usb,
                    rights: RIGHTS_READ_RECV,
                    badge: 0,
                },
                ExtraCapGrant {
                    child_slot: 2,
                    src_cap: p2h.ep_ui,
                    rights: RIGHTS_WRITE_SEND,
                    badge: BADGE_INPUT_TO_UI,
                },
            ];
            let usb_rtc_io = [crate::elf_spawn::IoPortGrant {
                child_slot: 5,
                first_port: 0x70,
                last_port: 0x71,
            }];
            let usb_shm = [SharedFrameGrant {
                root_frame_cap: p2h.shm_input,
                vaddr: pd_rt::proto::INPUT_RING_VADDR,
                rights: crate::elf_spawn::RIGHTS_RW,
                child_slot: 23,
            }];
            // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
            usb_dom_opt = match unsafe {
                spawn_elf_domain(
                    bi,
                    &SpawnConfig {
                        name: "usb-pd",
                        elf_bytes: USB_PD_ELF,
                        fault_ep: ep_driver_fault,
                        fault_badge: 0xF301,
                        cnode_bits: usb_spec.cnode_bits,
                        caps: if irq8_ok { &usb_caps_rtc } else { &usb_caps_plain },
                        ioports: if irq8_ok { &usb_rtc_io } else { usb_spec.ioport_slice() },
                        shared_frames: &usb_shm,
                        heap_2m_pages: usb_spec.heap_2m,
                        mmio_paddr: if use_xhci { xhci_bar } else { ehci_bar },
                        mmio_bytes: if use_xhci { 0x10000 } else { 0x1000 },
                        dma_4k_pages: 20,
                        dma_child_slot_base: 32,
                        priority: usb_spec.prio,
                        arg_rdi: if use_xhci { 1 } else { 2 },
                        arg_rsi: if irq8_ok { 1 } else { 0 },
                        ..Default::default()
                    },
                    untyped_cap,
                    dest_slot,
                    ipc,
                )
            } {
                Ok(d) => Some(d),
                Err(e) => {
                    println!("[supervisor] failed spawning usb-pd err={}", e);
                    None
                }
            };
        }
    }
    }

    // -----------------------------------------------------------------
    // 4. P1 Privilege, Negative Fault & Supervisor Restart Verification
    // -----------------------------------------------------------------
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Phase P1: Unprivileged Drivers & Least-Privilege Audit");
    println!("-----------------------------------------------------------------");

    // 4a. Unprivileged cell-pd(badge=3) raw write lba=0 -> DENIED by storage-pd
    let ep_blk_cell3 = *dest_slot;
    *dest_slot += 1;
    let mut cell_deny_ok = false;
    // SAFETY: Mint unprivileged cell badge on EP_BLOCK.
    if unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_blk_cell3,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_block,
            64,
            RIGHTS_CALL_CLIENT,
            CELL_ID_PERSONAL as usize,
            ipc,
        )
    }
    .is_ok()
    {
        // SAFETY: Sends raw WRITE lba=0 using cell badge.
        let (_d, rinfo, _, _, _, _) = unsafe {
            sel4_syscall(
                ep_blk_cell3,
                message_info_new(BLK_OP_WRITE as usize, 0, 0, 2),
                BLK_OP_WRITE as usize,
                0,
                0,
                0,
            )
        };
        if message_info_label(rinfo) as u32 == BLK_STATUS_ERR_DENIED {
            cell_deny_ok = true;
        }
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_cell3, 64) };
    }

    // 4b. Negative hardware IOPort probe (unprivileged domain attempts `inb(0x1F7)` without IOPort cap -> #GP)
    let mut neg_ioport_ok = false;
    let slot_start_probe = *dest_slot;
    let ephem_probe_ut = crate::meminfo::get_scratch_ut();
    // SAFETY: Reuses M1 minimal Ring-3 spawner (0 IOPort caps, IOPL=0) from dedicated scratch untyped.
    if let Ok(probe_dom) = unsafe {
        crate::spawn_child_domain(
            "unprivileged-probe",
            &PROBE_IOPORT_CODE,
            ep_driver_fault,
            0,
            0xFA01,
            false,
            ephem_probe_ut,
            dest_slot,
            ipc,
        )
    } {
        // SAFETY: Resume probe -> CPU raises #GP on `in al, dx` -> seL4 delivers UserException to ep_driver_fault.
        let _ = unsafe { sel4_tcb_resume(probe_dom.tcb) };
        let (fbadge, finfo, fip, _, _, _) = unsafe { sel4_recv(ep_driver_fault) };
        let flbl = message_info_label(finfo);
        println!("[debug] probe fault: fbadge=0x{:x} flbl={} fip=0x{:x}", fbadge, flbl, fip);
        if fbadge == 0xFA01 && flbl == crate::syscall::FAULT_USER_EXCEPTION {
            neg_ioport_ok = true;
            println!(
                "[fault] unprivileged-probe inb(0x1F7) -> UserException #GP caught (badge=0x{:x}, ip=0x{:x})",
                fbadge, fip
            );
        }
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_tcb_suspend(probe_dom.tcb) };
        for s in (slot_start_probe..*dest_slot).rev() {
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
        }
        *dest_slot = slot_start_probe;
        // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
        unsafe { crate::meminfo::revoke_scratch_ut(); }
    }

    // 4c. Real crash/restart of storage-pd (#DE fault -> supervisor catches -> spawns gen=1 -> IPC ok)
    let ep_blk_sup = *dest_slot;
    *dest_slot += 1;
    let mut storage_restart_ok = false;
    // SAFETY: Mint supervisor badge on EP_BLOCK.
    if unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_blk_sup,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_block,
            64,
            RIGHTS_CALL_CLIENT,
            BADGE_STORAGE_SUPERVISOR,
            ipc,
        )
    }
    .is_ok()
    {
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        #[cfg(feature = "selftest")]
        unsafe {
            let (_d, _, _, _, _, _) = sel4_syscall(ep_blk_sup, message_info_new(BLK_OP_TEST_JOURNAL as usize, 0, 0, 0), 0, 0, 0, 0);
        }

        // SAFETY: Non-blocking send triggers #DE fault in storage-pd v0 BEFORE reply.
        let t0_blk = crate::hwprobe::live_rdtsc();
        unsafe { sel4_send(ep_blk_sup, message_info_new(BLK_OP_TEST_FAULT as usize, 0, 0, 0), 0, 0, 0, 0) };
        let (fbadge, finfo, fip, _, _, _) = unsafe { sel4_recv(ep_driver_fault) };
        let flbl = message_info_label(finfo);
        println!("[debug] storage-pd fault: fbadge=0x{:x} flbl={} fip=0x{:x}", fbadge, flbl, fip);
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_tcb_suspend(storage_v0.tcb) };
        for io in storage_ioports {
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_delete(storage_v0.cnode, io.child_slot, storage_v0.cnode_bits) };
        }

        if fbadge == 0xF101 && flbl == crate::syscall::FAULT_USER_EXCEPTION {
            // SAFETY: Restart fresh storage-pd (generation=1).
            if let Ok(mut storage_v1) = unsafe {
                spawn_elf_domain(
                    bi,
                    &SpawnConfig {
                        name: "storage-pd-v1",
                        elf_bytes: STORAGE_PD_ELF,
                        fault_ep: ep_driver_fault,
                        fault_badge: 0xF101,
                        cnode_bits: storage_spec.cnode_bits,
                        caps: &storage_caps,
                        ioports: storage_ioports,
                        shared_frames: &storage_shm,
                        heap_2m_pages: storage_spec.heap_2m,
                        mmio_paddr: 0,
                        mmio_bytes: 0,
                        dma_4k_pages: if storage_mode != 0 { 8 } else { 0 },
                        dma_child_slot_base: 32,
                        priority: storage_spec.prio,
                        arg_rdi: 1,
                        arg_rsi: storage_mode,
                        arg_rdx: virtio_io as usize,
                        start_immediately: false,
                        ..Default::default()
                    },
                    untyped_cap,
                    dest_slot,
                    ipc,
                )
            } {
                let mut mmio_ok = true;
                if storage_v0.moved_dev_count > 0 {
                    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
                    mmio_ok = unsafe {
                        reclaim_and_remap_cnode_frames(
                            storage_v0.cnode,
                            storage_v0.cnode_bits,
                            storage_v0.moved_dev_start,
                            storage_v0.moved_dev_count,
                            &mut storage_v1,
                            CHILD_MMIO_VADDR,
                            untyped_cap,
                            dest_slot,
                            ipc,
                        )
                    }
                    .is_ok();
                }
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, storage_v0.tcb, 64) };
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, storage_v0.cnode, 64) };
                if mmio_ok {
                    // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
                    let _ = unsafe { sel4_tcb_resume(storage_v1.tcb) };
                    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                    let (_d, _ri, r0, r1, _, _) = unsafe {
                        sel4_syscall(ep_blk_sup, message_info_new(BLK_OP_PING as usize, 0, 0, 0), 0, 0, 0, 0)
                    };
                    if r0 == 0x4F4B && r1 == 1 {
                        storage_restart_ok = true;
                        let t1_blk = crate::hwprobe::live_rdtsc();
                        let dt_blk_us = if tsc_mhz > 0 { (t1_blk.saturating_sub(t0_blk)) / tsc_mhz as u64 } else { 0 };
                        println!(
                            "[supervisor] storage-pd fault caught (label={}, ip=0x{:x}) -> restarted (gen=1) -> block IPC ok",
                            flbl, fip
                        );
                        println!("[bench] storage_pd_restart_us={}", dt_blk_us);
                        // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
                        if let Some((secs, mod_buf, mlen)) = unsafe {
                            crate::elf_spawn::query_storage_info_via_shm(shm_blk, ep_blk_sup, untyped_cap, dest_slot, ipc)
                        } {
                            // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                            unsafe {
                                crate::p9_hardware::RECORDED_STORAGE_SECTORS = secs;
                                crate::p9_hardware::RECORDED_STORAGE_MODEL = mod_buf;
                                crate::p9_hardware::RECORDED_STORAGE_MODEL_LEN = mlen;
                            }
                        }
                    }
                }
            }
        }
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64) };
    }

    // 4d. Real crash/restart of net-pd (#DE fault -> supervisor catches -> reclaims BAR0 MMIO -> spawns gen=1 -> IPC ok)
    let mut net_restart_ok = false;
    let mut active_net_tcb = 0usize;
    let mut active_net_cnode = 0usize;
    let mut active_net_cnode_bits = 0usize;
    if let Some(net_v0) = net_v0_opt {
        let ep_net_sup = *dest_slot;
        *dest_slot += 1;
        active_net_tcb = net_v0.tcb;
        active_net_cnode = net_v0.cnode;
        active_net_cnode_bits = net_v0.cnode_bits;
        // SAFETY: Mint supervisor badge on EP_FRAME_TX.
        if unsafe {
            sel4_cnode_mint(
                CAP_INIT_THREAD_CNODE,
                ep_net_sup,
                64,
                CAP_INIT_THREAD_CNODE,
                ep_frame_tx,
                64,
                RIGHTS_ALL,
                BADGE_NET_SUPERVISOR,
                ipc,
            )
        }
        .is_ok()
        {
            // SAFETY: Non-blocking send triggers #DE fault in net-pd v0 BEFORE reply.
            let t0_net = crate::hwprobe::live_rdtsc();
            unsafe { sel4_send(ep_net_sup, message_info_new(NET_OP_TEST_FAULT as usize, 0, 0, 0), 0, 0, 0, 0) };
            let (fbadge, finfo, fip, _, _, _) = unsafe { sel4_recv(ep_driver_fault) };
            let flbl = message_info_label(finfo);
            println!("[debug] net-pd fault: fbadge=0x{:x} flbl={} fip=0x{:x}", fbadge, flbl, fip);
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_tcb_suspend(net_v0.tcb) };
            for io in net_ioports {
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let _ = unsafe { sel4_cnode_delete(net_v0.cnode, io.child_slot, net_v0.cnode_bits) };
            }

            if fbadge == 0xF201 && flbl == crate::syscall::FAULT_USER_EXCEPTION {
                // SAFETY: Restart fresh net-pd (generation=1) with start_immediately=false if MMIO must be reclaimed.
                if let Ok(mut net_v1) = unsafe {
                    spawn_elf_domain(
                        bi,
                        &SpawnConfig {
                            name: "net-pd-v1",
                            elf_bytes: NET_PD_ELF,
                            fault_ep: ep_driver_fault,
                            fault_badge: 0xF201,
                            cnode_bits: net_spec.cnode_bits,
                            caps: &net_caps,
                            ioports: net_ioports,
                            shared_frames: &net_shm,
                            dma_4k_pages: dma_pages,
                            dma_child_slot_base: 32,
                            priority: net_spec.prio,
                            arg_rdi: nic_mode,
                            arg_rsi: 1,
                            arg_rdx: rtl_io as usize,
                            start_immediately: false,
                            ..Default::default()
                        },
                        untyped_cap,
                        dest_slot,
                        ipc,
                    )
                } {
                    let mut mmio_ok = true;
                    if net_v0.moved_dev_count > 0 {
                        // SAFETY: Moves BAR0 device frames from net_v0 CNode to net_v1 PML4 + CNode cleanly.
                        mmio_ok = unsafe {
                            reclaim_and_remap_cnode_frames(
                                net_v0.cnode,
                                net_v0.cnode_bits,
                                net_v0.moved_dev_start,
                                net_v0.moved_dev_count,
                                &mut net_v1,
                                CHILD_MMIO_VADDR,
                                untyped_cap,
                                dest_slot,
                                ipc,
                            )
                        }
                        .is_ok();
                    }
                    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, net_v0.tcb, 64) };
                    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, net_v0.cnode, 64) };
                    if mmio_ok {
                        // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
                        let _ = unsafe { sel4_tcb_resume(net_v1.tcb) };
                        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                        let (_d, _ri, r0, r1, _, _) = unsafe {
                            sel4_syscall(ep_net_sup, message_info_new(NET_OP_PING as usize, 0, 0, 0), 0, 0, 0, 0)
                        };
                        if r0 == 0x4F4B && r1 == 1 {
                            active_net_tcb = net_v1.tcb;
                            active_net_cnode = net_v1.cnode;
                            active_net_cnode_bits = net_v1.cnode_bits;
                            net_restart_ok = true;
                            let t1_net = crate::hwprobe::live_rdtsc();
                            let dt_net_us = if tsc_mhz > 0 { (t1_net.saturating_sub(t0_net)) / tsc_mhz as u64 } else { 0 };
                            println!(
                                "[supervisor] net-pd fault caught (label={}, ip=0x{:x}) -> restarted (gen=1) -> frame IPC ok",
                                flbl, fip
                            );
                            println!("[bench] net_pd_restart_us={}", dt_net_us);
                            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                            let (_sd, sinfo, stpt, srx, _stx, smac48) = unsafe {
                                sel4_syscall(ep_net_sup, message_info_new(NET_OP_GET_STATS as usize, 0, 0, 0), 0, 0, 0, 0)
                            };
                            if message_info_label(sinfo) as u32 == NET_STATUS_OK {
                                // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                                unsafe {
                                    crate::p9_hardware::RECORDED_NET_TX_PKTS = stpt as u64;
                                    crate::p9_hardware::RECORDED_NET_RX_PKTS = srx as u64;
                                    for mi in 0..6 {
                                        crate::p9_hardware::RECORDED_NET_MAC[mi] = ((smac48 >> (mi * 8)) & 0xFF) as u8;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_net_sup, 64) };
        }
    }

    // Retain a single dedicated copy of `shm_blk` for on-demand `lazy-kapp` disk reads
    // before `drop_root_shared_templates()` deletes the temporary boot template slots.
    #[cfg(feature = "lazy-kapp")]
    // SAFETY: Single-threaded rootserver copies live `shm_blk` cap into unused `dest_slot`.
    unsafe {
        let lazy_shm = *dest_slot;
        *dest_slot += 1;
        if crate::syscall::sel4_cnode_copy(
            CAP_INIT_THREAD_CNODE,
            lazy_shm,
            64,
            CAP_INIT_THREAD_CNODE,
            shm_blk,
            64,
            RIGHTS_ALL,
            ipc,
        )
        .is_ok()
        {
            crate::app_launcher::set_lazy_kapp_disk(ep_block, lazy_shm);
        }
    }
    // 4e. Drop rootserver shared-frame templates and run kernel-verified CNode audit
    // SAFETY: All children hold their own independent copied/mapped frame caps.
    unsafe { drop_root_shared_templates() };
    // SAFETY: Walks rootserver dynamic CNode slots against kernel X86PageGetAddress and IOPort probes.
    let (leaked_io, leaked_dev) = unsafe { audit_root_cnode(bi, *dest_slot) };

    let net_check_ok = lazy_low_ram || net_restart_ok;
    if cell_deny_ok
        && neg_ioport_ok
        && storage_restart_ok
        && net_check_ok
        && leaked_io == 0
        && leaked_dev == 0
    {
        if lazy_low_ram {
            println!("[MILESTONE P1] Unprivileged drivers & rootserver least-privilege: SUCCESS (lazy-net deferred)");
        } else {
            println!("[MILESTONE P1] Unprivileged drivers & rootserver least-privilege: SUCCESS");
        }
    } else {
        println!(
            "[MILESTONE P1] Unprivileged drivers & rootserver least-privilege: FAIL (deny={} gp={} sr={} nr={} io={} dev={})",
            cell_deny_ok, neg_ioport_ok, storage_restart_ok, net_restart_ok, leaked_io, leaked_dev
        );
    }

    // SAFETY: Record live USB/Network/Gateway/UI supervisor handles for Part 4 Hardware Gate & Lockdown.
    let ui_ctl_slot = *dest_slot;
    *dest_slot += 1;
    let _ = unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ui_ctl_slot,
            64,
            CAP_INIT_THREAD_CNODE,
            p2h.ep_ui,
            64,
            RIGHTS_WRITE_SEND,
            BADGE_ROOT_TO_UI,
            ipc,
        )
    };
    let sup_gw_slot = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Valid `ep_gw_ctl` capability minted once with `BADGE_SUP_TO_GW` into unique `*dest_slot`.
    let sup_gw_ok = unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            sup_gw_slot,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_gw_ctl,
            64,
            RIGHTS_CALL_CLIENT,
            BADGE_SUP_TO_GW,
            ipc,
        )
        .is_ok()
    };
    // SAFETY: Single-threaded rootserver init records Hardware Gate caps into `HW_GATE`.
    unsafe {
        let g = &mut *core::ptr::addr_of_mut!(HW_GATE);
        g.init = true;
        g.ep_usb = ep_usb_cap;
        g.usb_tcb = usb_dom_opt.as_ref().map(|d| d.tcb).unwrap_or(0);
        g.usb_present = usb_dom_opt.is_some();
        g.usb_on = g.usb_present;
        g.net_tcb = active_net_tcb;
        g.net_cnode = active_net_cnode;
        g.net_cnode_bits = active_net_cnode_bits;
        g.gw_tcb = gw_dom.as_ref().map(|d| d.tcb).unwrap_or(0);
        g.gw_cnode = gw_dom.as_ref().map(|d| d.cnode).unwrap_or(0);
        g.gw_cnode_bits = gw_dom.as_ref().map(|d| d.cnode_bits).unwrap_or(0);
        g.ep_frame_tx = ep_frame_tx;
        g.ep_gw_ctl = ep_gw_ctl;
        g.ep_gw_sup = if sup_gw_ok { sup_gw_slot } else { 0 };
        g.net_present = bar0_paddr != 0 && net_restart_ok;
        g.net_on = g.net_present;
        g.ep_refmon = p2h.ep_refmon;
        g.ep_ui_to_client = ui_ctl_slot;
        if !g.usb_on {
            g.revoked_mask |= 1 << HW_GATE_USB;
        }
        if !g.net_on {
            g.revoked_mask |= 1 << HW_GATE_NET;
        }
    }

    // -----------------------------------------------------------------
    // 5. Phase P5: Per-Cell WireGuard+smoltcp, Firewall & Cap-Revoke KS
    // -----------------------------------------------------------------
    if lazy_low_ram {
        println!("[MILESTONE P5] Deferred on low-RAM <= 104 MiB -> NOT-RUN");
    } else if bar0_paddr != 0 && net_restart_ok {
        if let Ok(ref gd) = gw_dom {
            // SAFETY: Runs P5 per-cell tunnel & capability-revoke killswitch after P1 audit.
            unsafe {
                crate::p5_net::run_p5_network(
                    bi,
                    untyped_cap,
                    ep_gw_ctl,
                    ep_frame_tx,
                    gd,
                    ep_driver_fault,
                    tsc_mhz,
                    dest_slot,
                    ipc,
                );
            }
        }
    } else {
        println!("[MILESTONE P5] NIC absent or net-pd inactive -> NOT-RUN");
    }
}
