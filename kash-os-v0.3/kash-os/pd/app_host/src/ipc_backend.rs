//! Capability-confined `SysBackend` implementation for isolated `app_host` PDs.
//!
//! Every privileged call goes through `EP_REFMON` (badged by seL4 kernel with this cell's badge).
//! Telemetry reads (`ps`, `mem`, `net`, `storage`, `hardware`) require the read-only telemetry
//! page to be mapped by `rootserver` (`has_telemetry == true`). Zero hardcoded fallbacks.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use kash_ui_core::backend::{
    BackendErr, CapInfo, HardwareTelemetry, MemInfo, NetInfo, PdInfo, StorageInfo, SysBackend,
    TestRow, VaultInfo,
};
use kash_ui_core::registry::{Perm, PS};
use pd_rt::proto::*;
use pd_rt::syscall::{message_info_label, message_info_new, sel4_call};

use crate::EP_REFMON;

fn cstr_trim(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from(core::str::from_utf8(&b[..n]).unwrap_or(""))
}

/// Real IPC-backed `SysBackend` confined by this app cell's kernel badge and mapped caps.
pub struct IpcBackend {
    badge: usize,
    has_refmon: bool,
    has_telemetry: bool,
}

impl IpcBackend {
    /// Create a new `IpcBackend` matching the app's granted capabilities.
    pub fn new(badge: usize, has_telemetry: bool) -> Self {
        let has_refmon = badge != BADGE_APP_CALCULATOR;
        Self { badge, has_refmon, has_telemetry }
    }

    fn read_telemetry(&self) -> Option<&'static LiveTelemetry> {
        if !self.has_telemetry {
            return None;
        }
        // SAFETY: `rootserver` mapped read-only `TELEMETRY_VADDR` when `has_telemetry` is true.
        let tel = unsafe { &*(TELEMETRY_VADDR as *const LiveTelemetry) };
        if tel.magic == TELEMETRY_MAGIC { Some(tel) } else { None }
    }
}

impl SysBackend for IpcBackend {
    fn ps(&mut self) -> Result<Vec<PdInfo>, BackendErr> {
        let Some(tel) = self.read_telemetry() else {
            return Err(BackendErr::Denied);
        };
        let mut out = Vec::new();
        let cnt = (tel.pd_count as usize).min(tel.pds.len());
        for i in 0..cnt {
            let e = &tel.pds[i];
            if e.alive == 0 {
                continue;
            }
            out.push(PdInfo {
                pid: e.pid as usize,
                name: cstr_trim(&e.name),
                tier: e.tier as usize,
                state: if e.alive == 1 { String::from("ACTIVE") } else { String::from("STOPPED") },
                mem_quota_kib: e.mem_kib as usize,
                caps: e.caps as usize,
            });
        }
        Ok(out)
    }

    fn mem(&mut self) -> Result<MemInfo, BackendErr> {
        let Some(tel) = self.read_telemetry() else {
            return Err(BackendErr::Denied);
        };
        Ok(MemInfo {
            total_kib: tel.ram_total_kib as usize,
            free_kib: tel.ram_free_kib as usize,
            used_kib: tel.ram_used_kib as usize,
        })
    }

    fn caps(&mut self) -> Result<Vec<CapInfo>, BackendErr> {
        let mut out = Vec::new();
        if self.has_refmon {
            out.push(CapInfo { slot: SLOT_APP_REFMON, name: String::from("EP_REFMON (Call)"), badge: self.badge, rights: String::from("CallOnly") });
        }
        out.push(CapInfo { slot: SLOT_CELL_UI, name: String::from("EP_UI (Send)"), badge: self.badge, rights: String::from("SendOnly") });
        out.push(CapInfo { slot: SLOT_APP_SURF, name: String::from("OWN_SURFACE_2M"), badge: 0, rights: String::from("RW") });
        if self.has_telemetry {
            out.push(CapInfo { slot: 22, name: String::from("TELEMETRY_RO"), badge: 0, rights: String::from("RO") });
        }
        Ok(out)
    }

    fn net(&mut self) -> Result<NetInfo, BackendErr> {
        let Some(tel) = self.read_telemetry() else {
            return Err(BackendErr::Denied);
        };
        if tel.nic_present == 0 {
            return Err(BackendErr::Unavailable(String::from("No NIC hardware detected")));
        }
        let m = tel.nic_mac;
        let mac = if m.iter().all(|&b| b == 0) {
            None
        } else {
            Some(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]))
        };
        let ip = if tel.net_ip == [0, 0, 0, 0] {
            None
        } else {
            Some(format!("{}.{}.{}.{}", tel.net_ip[0], tel.net_ip[1], tel.net_ip[2], tel.net_ip[3]))
        };
        Ok(NetInfo {
            ip,
            mac,
            link_up: tel.nic_link_up != 0,
            tx_pkts: tel.tx_pkts as usize,
            rx_pkts: tel.rx_pkts as usize,
            tx_bytes: tel.tx_bytes as usize,
            rx_bytes: tel.rx_bytes as usize,
        })
    }

    fn vault(&mut self) -> Result<VaultInfo, BackendErr> {
        if !self.has_refmon || self.badge == BADGE_APP_SETTINGS {
            // Settings owns no file zone; avoid spamming `kashfs-pd` DENIED logs every frame.
            return Err(BackendErr::Denied);
        }
        // SAFETY: `EP_REFMON` holds badged Call cap to `refmon-pd` (authorized only for allowed zones).
        let (_b, inf, r0, _, _, _) = unsafe {
            sel4_call(EP_REFMON, message_info_new(OP_KFS_LIST as usize, 0, 0, 1), self.badge, 0, 0, 0)
        };
        if message_info_label(inf) == RES_OK as usize {
            Ok(VaultInfo { sealed: false, active_handles: r0 })
        } else {
            Err(BackendErr::Denied)
        }
    }

    fn selftest(&mut self) -> Result<Vec<TestRow>, BackendErr> {
        let Some(tel) = self.read_telemetry() else {
            return Err(BackendErr::Denied);
        };
        let names = [
            "1. seL4 CNode/Untyped Isolation",
            "2. GOP Framebuffer Mapping",
            "3. Shared Frame Passphrase Zeroize",
            "4. Microkernel Badged IPC Routing",
            "5. W^X & NX Page Fault Enforcement",
            "6. SMP / Multi-PD Driver Recovery",
            "7. Storage Block Quota & Audit",
        ];
        let mut rows = Vec::new();
        for i in 0..(tel.selftest_total as usize).min(names.len()) {
            rows.push(TestRow { name: String::from(names[i]), ok: i < tel.selftest_passed as usize });
        }
        if self.has_refmon {
            static KFS_SELFTEST_CACHE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
            let cached = KFS_SELFTEST_CACHE.load(core::sync::atomic::Ordering::Relaxed);
            let ok = if cached != 0 {
                cached == 2
            } else {
                // SAFETY: Live cross-PD query to `refmon-pd -> kashfs-pd` (cached once per app session to avoid frame-rate UART/IPC floods).
                let (_b, inf, r0, _, _, _) = unsafe {
                    sel4_call(EP_REFMON, message_info_new(OP_KFS_USER_SELFTEST as usize, 0, 0, 1), self.badge, 0, 0, 0)
                };
                let pass = message_info_label(inf) == RES_OK as usize && r0 == 1;
                KFS_SELFTEST_CACHE.store(if pass { 2 } else { 1 }, core::sync::atomic::Ordering::Relaxed);
                pass
            };
            rows.push(TestRow { name: String::from("8. KashFS Multi-User AEAD & Sudo 5m Policy"), ok });
        }
        Ok(rows)
    }

    fn time(&mut self) -> Option<i64> {
        let t = crate::UNIX_SECS_SHARED.load(core::sync::atomic::Ordering::Relaxed);
        if t > 0 { Some(t) } else { None }
    }

    fn storage(&mut self) -> Result<StorageInfo, BackendErr> {
        let Some(tel) = self.read_telemetry() else {
            return Err(BackendErr::Denied);
        };
        Ok(StorageInfo {
            disk_present: tel.disk_present != 0,
            disk_model: cstr_trim(&tel.disk_model),
            total_bytes: tel.disk_sectors.saturating_mul(512),
            kashfs_bytes: tel.kashfs_part_sectors.saturating_mul(512),
            slots_active: tel.kashfs_slots_active,
            slots_total: tel.kashfs_slots_total,
        })
    }

    fn hardware(&mut self) -> Result<HardwareTelemetry, BackendErr> {
        let Some(tel) = self.read_telemetry() else {
            return Err(BackendErr::Denied);
        };
        Ok(HardwareTelemetry {
            cpu_vendor: cstr_trim(&tel.cpu_vendor),
            cpu_model: cstr_trim(&tel.cpu_model),
            cpu_cores: tel.cpu_cores,
            boot_fp: tel.boot_fp,
            fb_w: tel.fb_w,
            fb_h: tel.fb_h,
            fb_bpp: tel.fb_bpp,
            has_audio: (tel.hw_flags & TEL_HW_AUDIO) != 0,
            has_bt: (tel.hw_flags & TEL_HW_BT) != 0,
            has_wifi: (tel.hw_flags & TEL_HW_WIFI) != 0,
            has_ahci: (tel.hw_flags & TEL_HW_AHCI) != 0,
            has_e1000: (tel.hw_flags & TEL_HW_E1000) != 0,
            has_xhci: (tel.hw_flags & TEL_HW_XHCI) != 0,
            has_ps2_kbd: (tel.hw_flags & TEL_HW_PS2_KBD) != 0,
            has_ps2_mouse: (tel.hw_flags & TEL_HW_PS2_MOUSE) != 0,
            nic_name: cstr_trim(&tel.nic_name),
            usb_hid_name: cstr_trim(&tel.usb_hid_name),
        })
    }

    fn set_perm(&mut self, app_idx: usize, perm: Perm, state: PS) -> Result<(), BackendErr> {
        if !self.has_refmon || self.badge != BADGE_APP_SETTINGS {
            return Err(BackendErr::Denied);
        }
        let pid = match perm {
            Perm::Camera => PERM_ID_CAMERA,
            Perm::Microphone => PERM_ID_MICROPHONE,
            Perm::Sensors | Perm::Location => PERM_ID_SENSORS,
            Perm::Bluetooth | Perm::Network | Perm::LocalNet | Perm::RawSocket => PERM_ID_NETWORK,
            Perm::Clipboard => PERM_ID_CLIPBOARD,
            Perm::Storage | Perm::Files | Perm::FullDisk | Perm::Photos | Perm::Usb => PERM_ID_STORAGE,
            _ => return Err(BackendErr::Denied),
        };
        let pst = match state {
            PS::Deny => PERM_STATE_DENY,
            PS::Ask => PERM_STATE_ASK,
            PS::Allow => PERM_STATE_ALLOW,
            PS::NA => return Err(BackendErr::Denied),
        };
        // SAFETY: `EP_REFMON` holds badged Call cap; `refmon-pd` validates `badge == BADGE_APP_SETTINGS`.
        let (_b, inf, _, _, _, _) = unsafe {
            sel4_call(
                EP_REFMON,
                message_info_new(OP_POLICY_SET_PERM as usize, 0, 0, 3),
                app_idx,
                pid,
                pst,
                0,
            )
        };
        if message_info_label(inf) == RES_OK as usize {
            Ok(())
        } else {
            Err(BackendErr::Denied)
        }
    }

    fn fs_list(&mut self, zone_id: usize) -> Result<usize, BackendErr> {
        if !self.has_refmon {
            return Err(BackendErr::Denied);
        }
        // SAFETY: `EP_REFMON` holds badged Call cap; `kashfs-pd` enforces caller's own zone.
        let (_b, inf, r0, _, _, _) = unsafe {
            sel4_call(EP_REFMON, message_info_new(OP_KFS_LIST as usize, 0, 0, 4), self.badge, 0, 0, zone_id)
        };
        if message_info_label(inf) == RES_OK as usize {
            Ok(r0)
        } else {
            Err(BackendErr::Denied)
        }
    }

    fn fs_write(&mut self, zone_id: usize, slot: usize, data: &[u8]) -> Result<(), BackendErr> {
        if !self.has_refmon {
            return Err(BackendErr::Denied);
        }
        let n = data.len().min(512);
        let words = (n + 7) / 8;
        // SAFETY: Thread-local seL4 IPC buffer is mapped RW for this PD; payload occupies `msg[4..4+words]`.
        unsafe {
            let ipc = &mut *(pd_rt::syscall::IPC_BUFFER_VADDR as *mut pd_rt::syscall::IpcBuffer);
            for idx in 0..words {
                let mut w = [0u8; 8];
                for b in 0..8 {
                    let pos = idx * 8 + b;
                    if pos < n {
                        w[b] = data[pos];
                    }
                }
                ipc.msg[4 + idx] = usize::from_le_bytes(w);
            }
            let (_b, inf, _, _, _, _) = sel4_call(
                EP_REFMON,
                message_info_new(OP_KFS_PUT as usize, 0, 0, 4 + words),
                self.badge,
                n,
                slot,
                zone_id,
            );
            if message_info_label(inf) == RES_OK as usize {
                Ok(())
            } else {
                Err(BackendErr::Denied)
            }
        }
    }

    fn fs_read(&mut self, zone_id: usize, slot: usize) -> Result<Vec<u8>, BackendErr> {
        if !self.has_refmon {
            return Err(BackendErr::Denied);
        }
        // SAFETY: `EP_REFMON` holds badged Call cap; returned bytes live inside `ipc.msg[4..]`.
        unsafe {
            let (_b, inf, r0, _, _, _) = sel4_call(
                EP_REFMON,
                message_info_new(OP_KFS_GET as usize, 0, 0, 4),
                self.badge,
                0,
                slot,
                zone_id,
            );
            if message_info_label(inf) != RES_OK as usize {
                return Err(BackendErr::Denied);
            }
            let n = r0.min(512);
            let words = (n + 7) / 8;
            let ipc = &*(pd_rt::syscall::IPC_BUFFER_VADDR as *const pd_rt::syscall::IpcBuffer);
            let mut out = Vec::with_capacity(n);
            for idx in 0..words {
                let w = ipc.msg[4 + idx].to_le_bytes();
                for b in 0..8 {
                    if out.len() < n {
                        out.push(w[b]);
                    }
                }
            }
            Ok(out)
        }
    }

    fn fs_delete(&mut self, zone_id: usize, slot: usize) -> Result<(), BackendErr> {
        if !self.has_refmon {
            return Err(BackendErr::Denied);
        }
        // SAFETY: `EP_REFMON` holds badged Call cap; `kashfs-pd` enforces caller's own zone.
        let (_b, inf, _, _, _, _) = unsafe {
            sel4_call(EP_REFMON, message_info_new(OP_KFS_DELETE as usize, 0, 0, 4), self.badge, 0, slot, zone_id)
        };
        if message_info_label(inf) == RES_OK as usize {
            Ok(())
        } else {
            Err(BackendErr::Denied)
        }
    }
}
