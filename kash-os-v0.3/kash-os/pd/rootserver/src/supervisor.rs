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
    CHILD_SHARED_VADDR, RIGHTS_ALL, RIGHTS_READ_RECV, RIGHTS_RW, RIGHTS_WRITE_SEND,
};
use crate::manifest::{parse_manifest, KASH_MANIFEST_TOML, PciBarSpec};
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_delete, sel4_cnode_mint, sel4_recv,
    sel4_send, sel4_syscall, sel4_tcb_resume, sel4_tcb_suspend, sel4_untyped_retype,
    sel4_x86_ioport_control_issue, sel4_x86_ioport_in32, sel4_x86_ioport_out32,
    CAP_INIT_THREAD_CNODE, CAP_IO_PORT_CONTROL, OBJ_ENDPOINT,
};
use pd_rt::proto::*;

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

#[inline]
unsafe fn alloc_ep(untyped_cap: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> Result<usize, usize> {
    let ep = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Untyped RAM cap and destination CNode slot managed monotonically by rootserver.
    unsafe { sel4_untyped_retype(untyped_cap, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, ep, 1, ipc)? };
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

/// Issue a temporary PCI config IOPort cap (`0xCF8..=0xCFF`) to read a matching BAR paddr for
/// child `net-pd` MMIO provisioning, then immediately delete the temporary root IOPort cap.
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
                && (did == spec.device || did == 0x1004 || did == 0x100F || did == 0x1539)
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
    pub shm_blk: usize,
    pub shm_pass: usize,
    pub surf_frames: [[usize; CELL_SURF_PAGES]; 3],
}

/// Allocate shared kernel endpoints and 4 KiB IPC frames before spawning PDs.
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
        let shm_blk = alloc_zeroed_shared_frame(untyped_cap, dest_slot, ipc)?;
        let shm_pass = alloc_zeroed_shared_frame(untyped_cap, dest_slot, ipc)?;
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
            shm_blk,
            shm_pass,
            surf_frames,
        })
    }
}

/// Parse `system/kash.toml`, launch unprivileged storage/installer/ui/input/net/gateway PDs,
/// run P1 negative-fault + badge-policy + crash/restart + rootserver CNode zero-device-cap audit.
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

    let (storage_mode, virtio_io, ahci_bar5) = unsafe {
        if crate::p9_hardware::RECORDED_PCI.has_virtio_blk && crate::p9_hardware::RECORDED_PCI.virtio_blk_io != 0 {
            (2usize, crate::p9_hardware::RECORDED_PCI.virtio_blk_io, 0u64)
        } else if crate::p9_hardware::RECORDED_PCI.has_ahci && crate::p9_hardware::RECORDED_PCI.ahci_bar5 != 0 {
            (1usize, 0u16, crate::p9_hardware::RECORDED_PCI.ahci_bar5)
        } else {
            (0usize, 0u16, 0u64)
        }
    };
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
                mmio_bytes: if storage_mode == 1 { 0x2000 } else { 0 },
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
            rights: RIGHTS_ALL,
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
            untyped_cap,
            dest_slot,
            ipc,
        )
    };
    let mut disk_mode = 0usize;
    if installer_dom.is_ok() {
        // SAFETY: Invokes installer-pd synchronously to run M5 partition check/setup over EP_BLOCK.
        let (_d, _ri, _ok, mode, _, _) =
            unsafe { sel4_syscall(ep_installer, message_info_new(1, 0, 0, 1), 1, 0, 0, 0) };
        disk_mode = mode;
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
    // 3. Net PD + Gateway PD (M7)
    // -----------------------------------------------------------------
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

    // SAFETY: Spawns unprivileged net-pd holding BAR0 device frames (moved) + DMA frames + 0xCF8..=0xCFF.
    let net_v0 = match unsafe {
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
        Ok(d) => d,
        Err(e) => {
            println!("[supervisor] failed spawning net-pd err={}", e);
            return;
        }
    };

    let gw_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: ep_frame_tx,
            rights: RIGHTS_ALL,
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

    // SAFETY: Spawns unprivileged gateway-pd (0 PCI/MMIO/DMA caps).
    let gw_dom = unsafe {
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
    };
    if let Ok(ref gd) = gw_dom {
        let _ = gd;
        // SAFETY: Invokes gateway-pd to run M7 network flow via net-pd IPC.
        let _ = unsafe { sel4_syscall(ep_gw_ctl, message_info_new(1, 0, 0, 1), 1, 0, 0, 0) };
    } else {
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
    }

    // -----------------------------------------------------------------
    // 3b. USB PD (Part E - Isolated USB Host Controller & Policy Engine)
    // -----------------------------------------------------------------
    if let Some(usb_spec) = manifest.find_pd("usb") {
        let ep_usb = unsafe { alloc_ep(untyped_cap, dest_slot, ipc).unwrap_or(0) };
        let usb_caps = [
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
        let xhci_bar = unsafe { crate::p9_hardware::RECORDED_PCI.xhci_bar0 };
        let has_xhci = unsafe { crate::p9_hardware::RECORDED_PCI.has_xhci };
        let _usb_dom = unsafe {
            spawn_elf_domain(
                bi,
                &SpawnConfig {
                    name: "usb-pd",
                    elf_bytes: USB_PD_ELF,
                    fault_ep: ep_driver_fault,
                    fault_badge: 0xF301,
                    cnode_bits: usb_spec.cnode_bits,
                    caps: &usb_caps,
                    ioports: usb_spec.ioport_slice(),
                    shared_frames: &[],
                    heap_2m_pages: usb_spec.heap_2m,
                    mmio_paddr: if has_xhci { xhci_bar } else { 0 },
                    mmio_bytes: if has_xhci { 0x10000 } else { 0 },
                    dma_4k_pages: if has_xhci { 16 } else { 0 },
                    dma_child_slot_base: 32,
                    priority: usb_spec.prio,
                    arg_rdi: if has_xhci { 1 } else { 0 },
                    ..Default::default()
                },
                untyped_cap,
                dest_slot,
                ipc,
            )
        };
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
            RIGHTS_ALL,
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
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_cell3, 64) };
    }

    // 4b. Negative hardware IOPort probe (unprivileged domain attempts `inb(0x1F7)` without IOPort cap -> #GP)
    let mut neg_ioport_ok = false;
    // SAFETY: Reuses M1 minimal Ring-3 spawner (0 IOPort caps, IOPL=0).
    if let Ok(probe_dom) = unsafe {
        crate::spawn_child_domain(
            "unprivileged-probe",
            &PROBE_IOPORT_CODE,
            ep_driver_fault,
            0,
            0xFA01,
            false,
            untyped_cap,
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
        let _ = unsafe { sel4_tcb_suspend(probe_dom.tcb) };
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, probe_dom.cnode, 64) };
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
            RIGHTS_ALL,
            BADGE_STORAGE_SUPERVISOR,
            ipc,
        )
    }
    .is_ok()
    {
        // SAFETY: Non-blocking send triggers #DE fault in storage-pd v0 BEFORE reply.
        let t0_blk = crate::hwprobe::live_rdtsc();
        unsafe { sel4_send(ep_blk_sup, message_info_new(BLK_OP_TEST_FAULT as usize, 0, 0, 0), 0, 0, 0, 0) };
        let (fbadge, finfo, fip, _, _, _) = unsafe { sel4_recv(ep_driver_fault) };
        let flbl = message_info_label(finfo);
        println!("[debug] storage-pd fault: fbadge=0x{:x} flbl={} fip=0x{:x}", fbadge, flbl, fip);
        let _ = unsafe { sel4_tcb_suspend(storage_v0.tcb) };
        for io in storage_ioports {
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
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, storage_v0.tcb, 64) };
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, storage_v0.cnode, 64) };
                if mmio_ok {
                    let _ = unsafe { sel4_tcb_resume(storage_v1.tcb) };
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
                    }
                }
            }
        }
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64) };
    }

    // 4d. Real crash/restart of net-pd (#DE fault -> supervisor catches -> reclaims BAR0 MMIO -> spawns gen=1 -> IPC ok)
    let ep_net_sup = *dest_slot;
    *dest_slot += 1;
    let mut net_restart_ok = false;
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
        let _ = unsafe { sel4_tcb_suspend(net_v0.tcb) };
        for io in net_ioports {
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
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, net_v0.tcb, 64) };
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, net_v0.cnode, 64) };
                if mmio_ok {
                    let _ = unsafe { sel4_tcb_resume(net_v1.tcb) };
                    let (_d, _ri, r0, r1, _, _) = unsafe {
                        sel4_syscall(ep_net_sup, message_info_new(NET_OP_PING as usize, 0, 0, 0), 0, 0, 0, 0)
                    };
                    if r0 == 0x4F4B && r1 == 1 {
                        net_restart_ok = true;
                        let t1_net = crate::hwprobe::live_rdtsc();
                        let dt_net_us = if tsc_mhz > 0 { (t1_net.saturating_sub(t0_net)) / tsc_mhz as u64 } else { 0 };
                        println!(
                            "[supervisor] net-pd fault caught (label={}, ip=0x{:x}) -> restarted (gen=1) -> frame IPC ok",
                            flbl, fip
                        );
                        println!("[bench] net_pd_restart_us={}", dt_net_us);
                    }
                }
            }
        }
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_net_sup, 64) };
    }

    // 4e. Drop rootserver shared-frame templates and run kernel-verified CNode audit
    // SAFETY: All children hold their own independent copied/mapped frame caps.
    unsafe { drop_root_shared_templates() };
    // SAFETY: Walks rootserver dynamic CNode slots against kernel X86PageGetAddress and IOPort probes.
    let (leaked_io, leaked_dev) = unsafe { audit_root_cnode(bi, *dest_slot) };

    if cell_deny_ok
        && neg_ioport_ok
        && storage_restart_ok
        && net_restart_ok
        && leaked_io == 0
        && leaked_dev == 0
    {
        println!("[MILESTONE P1] Unprivileged drivers & rootserver least-privilege: SUCCESS");
    } else {
        println!(
            "[MILESTONE P1] Unprivileged drivers & rootserver least-privilege: FAIL (deny={} gp={} sr={} nr={} io={} dev={})",
            cell_deny_ok, neg_ioport_ok, storage_restart_ok, net_restart_ok, leaked_io, leaked_dev
        );
    }

    // -----------------------------------------------------------------
    // 5. Phase P5: Per-Cell WireGuard+smoltcp, Firewall & Cap-Revoke KS
    // -----------------------------------------------------------------
    if bar0_paddr != 0 && net_restart_ok {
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
