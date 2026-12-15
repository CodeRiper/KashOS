//! KashOS Milestone M10 (Phase P6): Measured Hardware Protections & Live Fault Probes.
//!
//! Reads kernel-reported `CR0` / `CR4` / `IA32_EFER` from `SEL4_BOOTINFO_HEADER_X86_CPU_PROT`,
//! combines with live CPUID features (`CpuProbe`), inspects ACPI tables (`DMAR`/`IVRS`/`TPM2`/`TCPA`),
//! verifies ELF W^X mappings (`ELF_WX_VIOLATIONS == 0`), executes real isolated fault probes
//! (NX execute-never `#PF`, unmapped guard-page `#PF`, `.text` W^X write `#PF`, and stack-canary `#UD`),
//! and forwards measured protection state to `ui-pd` (`UI_CMD_SET_HW_STATUS`).

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    probe_acpi_tables, spawn_elf_domain, ExtraCapGrant, SpawnConfig, CHILD_HEAP_VADDR,
    CHILD_STACK_PAGES, CHILD_STACK_TOP, RIGHTS_ALL, RIGHTS_RW,
};
use crate::hwprobe::CpuProbe;
use crate::supervisor::P2SharedHandles;
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_delete, sel4_cnode_mint, sel4_cnode_revoke, sel4_recv,
    sel4_reply, sel4_send, sel4_tcb_suspend, sel4_untyped_retype, CAP_INIT_THREAD_CNODE,
    OBJ_ENDPOINT,
};
use pd_rt::proto::*;

static CELL_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/cell_pd.stripped");

const SEL4_FAULT_USER_EXCEPTION: usize = 3;
const SEL4_FAULT_VM_FAULT: usize = 5;

#[derive(Clone, Copy, Default)]
pub struct MeasuredProtections {
    pub boot_prot_valid: bool,
    pub cr0: u64,
    pub cr4: u64,
    pub efer: u64,
    pub nx_efer: bool,
    pub wp_cr0: bool,
    pub smep_cr4: bool,
    pub smap_cr4: bool,
    pub umip_cr4: bool,
    pub pcid_cr4: bool,
    pub fsgsbase_cr4: bool,
    pub cet_cr4: bool,
    pub wx_ok: bool,
    pub acpi_mapped: bool,
    pub dmar_present: bool,
    pub ivrs_present: bool,
    pub tpm2_present: bool,
    pub tcpa_present: bool,
    pub iommu_enforcing: bool,
    pub probe_nx_ok: bool,
    pub probe_guard_ok: bool,
    pub probe_wx_ok: bool,
    pub probe_canary_ok: bool,
    pub flags_mask: usize,
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_single_fault_probe`.
unsafe fn run_single_fault_probe(
    bi: &BootInfo,
    untyped_cap: usize,
    name: &'static str,
    probe_idx: usize,
    cmd: usize,
    arg0: usize,
    expect_label: usize,
    expect_prefetch: Option<usize>,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> (bool, usize, usize, usize, usize) {
    let snap = crate::meminfo::take_snapshot();
    let slot_start = *dest_slot;
    let ep_probe = *dest_slot;
    *dest_slot += 1;
    // Retype endpoint via dedicated untyped or meminfo pool with capacity pre-checks
    let use_dedicated = untyped_cap != 0 && untyped_cap != crate::meminfo::get_primary_untyped();
    let ep_res = if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, ep_probe, 1, ipc)
    } else {
        crate::meminfo::alloc_endpoint(ep_probe, ipc).map(|_| ())
    };
    if ep_res.is_err() {
        return (false, 0, 0, 0, 0);
    }

    let fault_badge = 0xF000usize + probe_idx;
    let caps = [ExtraCapGrant {
        child_slot: 2, // EP_COORD in cell_pd
        src_cap: ep_probe,
        rights: RIGHTS_ALL,
        badge: 0,
    }];
    let cfg = SpawnConfig {
        name,
        elf_bytes: CELL_PD_ELF,
        fault_ep: ep_probe,
        fault_badge,
        cnode_bits: 10,
        caps: &caps,
        priority: 224,
        arg_rdi: 90 + probe_idx,
        start_immediately: true,
        ..Default::default()
    };
    // SAFETY: Spawns ephemeral least-privilege cell_pd probe domain with no device caps.
    let dom = match spawn_elf_domain(bi, &cfg, untyped_cap, dest_slot, ipc) {
        Ok(d) => d,
        Err(e) => {
            println!("[m10] failed to spawn {}: err={}", name, e);
            return (false, 0, 0, 0, 0);
        }
    };

    // Wait for child's initial EP_COORD call
    let (b0, _, _, _, _, _) = sel4_recv(ep_probe);
    if b0 != 0 {
        let _ = sel4_tcb_suspend(dom.tcb);
        return (false, 0, 0, 0, 0);
    }
    sel4_reply(message_info_new(0, 0, 0, 3), cmd, arg0, 0, 0);

    // Wait for hardware fault on fault_badge OR unexpected RES_DENIED on badge=0
    let (badge, f_info, f_mr0, f_mr1, f_mr2, f_mr3) = sel4_recv(ep_probe);
    let lbl = message_info_label(f_info);
    let _ = sel4_tcb_suspend(dom.tcb);

    let res = if badge != fault_badge {
        (false, lbl, f_mr0, f_mr1, f_mr2)
    } else {
        let label_match = lbl == expect_label;
        let pf_match = match expect_prefetch {
            Some(want) => f_mr2 == want,
            None => true,
        };
        let _ = f_mr3;
        (label_match && pf_match, lbl, f_mr0, f_mr1, f_mr2)
    };

    // SAFETY: Clean up all capability slots allocated for this probe domain and restore untypeds.
    let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, untyped_cap, 64);
    for s in (slot_start..*dest_slot).rev() {
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
    }
    *dest_slot = slot_start;
    crate::meminfo::restore_snapshot(&snap);
    res
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m10`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn run_milestone_m10(
    bi: &BootInfo,
    untyped_cap: usize,
    cpu: &CpuProbe,
    boot_prot_valid: bool,
    cr0: u64,
    cr4: u64,
    efer: u64,
    rsdt_paddr: u64,
    xsdt_paddr: u64,
    rsdp_rev: u8,
    p2h: &P2SharedHandles,
    ui_available: bool,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> MeasuredProtections {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M10 (P6): Measured Hardware Protections");
    println!("-----------------------------------------------------------------");

    let mut m = MeasuredProtections::default();
    m.boot_prot_valid = boot_prot_valid;
    m.cr0 = cr0;
    m.cr4 = cr4;
    m.efer = efer;

    m.wp_cr0 = boot_prot_valid && (cr0 & (1 << 16)) != 0;
    m.nx_efer = boot_prot_valid && (efer & (1 << 11)) != 0;
    m.smep_cr4 = boot_prot_valid && (cr4 & (1 << 20)) != 0;
    m.smap_cr4 = boot_prot_valid && (cr4 & (1 << 21)) != 0;
    m.umip_cr4 = boot_prot_valid && (cr4 & (1 << 11)) != 0;
    m.fsgsbase_cr4 = boot_prot_valid && (cr4 & (1 << 16)) != 0;
    m.pcid_cr4 = boot_prot_valid && (cr4 & (1 << 17)) != 0;
    m.cet_cr4 = boot_prot_valid && (cr4 & (1 << 23)) != 0;

    let wx_violations = crate::elf_spawn::elf_wx_violations();
    m.wx_ok = wx_violations == 0;

    let acpi = probe_acpi_tables(bi, untyped_cap, rsdt_paddr, xsdt_paddr, rsdp_rev, dest_slot, ipc);
    crate::p9_hardware::record_acpi(acpi);
    m.acpi_mapped = acpi.mapped_ok;
    m.dmar_present = acpi.dmar_present;
    m.ivrs_present = acpi.ivrs_present;
    m.tpm2_present = acpi.tpm2_present;
    m.tcpa_present = acpi.tcpa_present;
    m.iommu_enforcing = bi.num_iopt_levels != 0 && bi.num_iopt_levels != usize::MAX;

    println!(
        "[m10] kernel regs valid={} cr0=0x{:x} cr4=0x{:x} efer=0x{:x}",
        m.boot_prot_valid, m.cr0, m.cr4, m.efer
    );
    println!(
        "[m10] cr_bits wp={} nx_efer={} smep={}(cpuid={}) smap={}(cpuid={}) umip={}(cpuid={}) pcid={}(cpuid={}) fsgsbase={}(cpuid={}) cet={}",
        m.wp_cr0,
        m.nx_efer,
        m.smep_cr4,
        cpu.has_smep,
        m.smap_cr4,
        cpu.has_smap,
        m.umip_cr4,
        cpu.has_umip,
        m.pcid_cr4,
        cpu.has_pcid,
        m.fsgsbase_cr4,
        cpu.has_fsgsbase,
        m.cet_cr4
    );
    println!(
        "[m10] acpi_mapped={} tables={} dmar={} ivrs={} tpm2={} tcpa={} iommu_enforcing={} elf_wx_violations={}",
        m.acpi_mapped,
        acpi.tables_scanned,
        m.dmar_present,
        m.ivrs_present,
        m.tpm2_present,
        m.tcpa_present,
        m.iommu_enforcing,
        wx_violations
    );

    if m.dmar_present || m.ivrs_present {
        println!(
            "[m10] IOMMU ACPI table present in ACPI, enforcing={}",
            if m.iommu_enforcing { "yes" } else { "no (KernelIOMMU=OFF)" }
        );
    } else {
        println!(
            "[m10] IOMMU DMAR/IVRS absent in ACPI, enforcing={}",
            if m.iommu_enforcing { "yes" } else { "no" }
        );
    }

    // Live Probe 1: Execute code on NX stack page -> expect VMFault with prefetch=1
    let (nx_ok, nx_lbl, nx_ip, nx_addr, nx_pf) = run_single_fault_probe(
        bi,
        untyped_cap,
        "m10-probe-nx",
        1,
        CMD_PROBE_NX,
        0,
        SEL4_FAULT_VM_FAULT,
        Some(1),
        dest_slot,
        ipc,
    );
    m.probe_nx_ok = nx_ok;
    println!(
        "[m10] probe_nx ok={} lbl={} ip=0x{:x} addr=0x{:x} prefetch={}",
        nx_ok, nx_lbl, nx_ip, nx_addr, nx_pf
    );

    // Live Probe 2: Write to unmapped stack guard page directly below child stack
    let guard_vaddr = CHILD_STACK_TOP - CHILD_STACK_PAGES * 4096 - 2048;
    let (guard_ok, g_lbl, g_ip, g_addr, g_pf) = run_single_fault_probe(
        bi,
        untyped_cap,
        "m10-probe-guard",
        2,
        CMD_PROBE_GUARD,
        guard_vaddr,
        SEL4_FAULT_VM_FAULT,
        Some(0),
        dest_slot,
        ipc,
    );
    m.probe_guard_ok = guard_ok && ((g_addr & !0xFFF) == (guard_vaddr & !0xFFF));
    println!(
        "[m10] probe_guard ok={} lbl={} ip=0x{:x} addr=0x{:x} expect_page=0x{:x} prefetch={}",
        m.probe_guard_ok,
        g_lbl,
        g_ip,
        g_addr,
        guard_vaddr & !0xFFF,
        g_pf
    );

    // Live Probe 2b: Write to unmapped guard page directly below child heap (`CHILD_HEAP_VADDR - 2048`)
    let heap_guard_vaddr = CHILD_HEAP_VADDR - 2048;
    let (hguard_ok, hg_lbl, hg_ip, hg_addr, hg_pf) = run_single_fault_probe(
        bi,
        untyped_cap,
        "m10-probe-heap-guard",
        5,
        CMD_PROBE_GUARD,
        heap_guard_vaddr,
        SEL4_FAULT_VM_FAULT,
        Some(0),
        dest_slot,
        ipc,
    );
    let heap_guard_ok = hguard_ok && ((hg_addr & !0xFFF) == (heap_guard_vaddr & !0xFFF));
    println!(
        "[m10] probe_heap_guard ok={} lbl={} ip=0x{:x} addr=0x{:x} expect_page=0x{:x} prefetch={}",
        heap_guard_ok,
        hg_lbl,
        hg_ip,
        hg_addr,
        heap_guard_vaddr & !0xFFF,
        hg_pf
    );

    // Live Probe 3: Write to Read-Only executable .text page (W^X enforcement)
    let (wx_ok, wx_lbl, wx_ip, wx_addr, wx_pf) = run_single_fault_probe(
        bi,
        untyped_cap,
        "m10-probe-wx",
        3,
        CMD_PROBE_WX,
        0,
        SEL4_FAULT_VM_FAULT,
        Some(0),
        dest_slot,
        ipc,
    );
    m.probe_wx_ok = wx_ok;
    println!(
        "[m10] probe_wx ok={} lbl={} ip=0x{:x} addr=0x{:x} prefetch={}",
        wx_ok, wx_lbl, wx_ip, wx_addr, wx_pf
    );

    // Live Probe 4: Stack canary mismatch trap (`#UD` -> UserException)
    let (can_ok, c_lbl, c_ip, c_mr1, _) = run_single_fault_probe(
        bi,
        untyped_cap,
        "m10-probe-canary",
        4,
        CMD_PROBE_CANARY,
        0,
        SEL4_FAULT_USER_EXCEPTION,
        None,
        dest_slot,
        ipc,
    );
    m.probe_canary_ok = can_ok;
    println!(
        "[m10] probe_canary ok={} lbl={} ip=0x{:x} vec=0x{:x}",
        can_ok, c_lbl, c_ip, c_mr1
    );

    let mut mask = 0usize;
    if m.nx_efer && m.probe_nx_ok {
        mask |= HW_FLAG_NX;
    }
    if m.wx_ok && m.probe_wx_ok {
        mask |= HW_FLAG_WX;
    }
    if m.smep_cr4 {
        mask |= HW_FLAG_SMEP;
    }
    if m.smap_cr4 {
        mask |= HW_FLAG_SMAP;
    }
    if m.umip_cr4 {
        mask |= HW_FLAG_UMIP;
    }
    if m.cet_cr4 {
        mask |= HW_FLAG_CET;
    }
    if m.iommu_enforcing {
        mask |= HW_FLAG_IOMMU_ENFORCING;
    }
    if m.dmar_present || m.ivrs_present {
        mask |= HW_FLAG_IOMMU_ACPI;
    }
    if m.tpm2_present || m.tcpa_present {
        mask |= HW_FLAG_TPM_ACPI;
    }
    if m.pcid_cr4 {
        mask |= HW_FLAG_PCID;
    }
    if m.fsgsbase_cr4 {
        mask |= HW_FLAG_FSGSBASE;
    }
    if m.probe_nx_ok {
        mask |= HW_FLAG_NX_PROBED;
    }
    if m.probe_guard_ok {
        mask |= HW_FLAG_GUARD_PROBED;
    }
    if m.probe_wx_ok {
        mask |= HW_FLAG_WX_PROBED;
    }
    if m.probe_canary_ok {
        mask |= HW_FLAG_CANARY_PROBED;
    }
    m.flags_mask = mask;

    // Also pass CPUID capability bits in word 3 so UI / tests can distinguish Absent vs Off.
    let mut cpuid_mask = 0usize;
    if cpu.has_nx {
        cpuid_mask |= HW_FLAG_NX;
    }
    if cpu.has_smep {
        cpuid_mask |= HW_FLAG_SMEP;
    }
    if cpu.has_smap {
        cpuid_mask |= HW_FLAG_SMAP;
    }
    if cpu.has_umip {
        cpuid_mask |= HW_FLAG_UMIP;
    }
    if cpu.has_pcid {
        cpuid_mask |= HW_FLAG_PCID;
    }
    if cpu.has_fsgsbase {
        cpuid_mask |= HW_FLAG_FSGSBASE;
    }

    if ui_available {
        let ep_root_to_ui = *dest_slot;
        *dest_slot += 1;
        if sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_root_to_ui,
            64,
            CAP_INIT_THREAD_CNODE,
            p2h.ep_ui,
            64,
            RIGHTS_RW,
            BADGE_ROOT_TO_UI,
            ipc,
        )
        .is_ok()
        {
            sel4_send(
                ep_root_to_ui,
                message_info_new(UI_CMD_SET_HW_STATUS, 0, 0, 4),
                mask,
                cpuid_mask,
                m.cr4 as usize,
                m.efer as usize,
            );
            println!(
                "[m10] sent measured HwStatus mask=0x{:x} cpuid=0x{:x} to ui-pd (badge={})",
                mask, cpuid_mask, BADGE_ROOT_TO_UI
            );
        }
    }

    if m.boot_prot_valid && m.probe_nx_ok && m.probe_guard_ok && m.probe_wx_ok && m.probe_canary_ok {
        println!("[MILESTONE M10] Hardware Protections (CR0/CR4/EFER + NX/Guard/WX/Canary faults): MEASURED PASS");
    } else {
        println!("[MILESTONE M10] Hardware Protections: FAIL");
    }
    m
}
