//! Real hardware Intel VT-x / EPT 64-bit guest VM runner (`#[cfg(feature = "vtx64")]`).
//!
//! Uses `seL4 17.0.0` (`CONFIG_VTX=1, CONFIG_X86_64_VTX_64BIT_GUESTS=1, CONFIG_IOMMU=0`)
//! `X86VCPU` + `X86EPT*` capabilities and `seL4_SysVMEnter (-29)` to execute unmodified
//! 64-bit guest machine code inside hardware VT-x/EPT non-root mode.
//!
//! This is the verified foundation for booting a real `x86_64` Linux `bzImage`
//! (`vmlinuz-virt` + Debian rootfs containing `lynx`, `netsurf-fb`, `firefox-esr`).

use crate::bootinfo::IpcBuffer;
use crate::elf_spawn::ROOT_SCRATCH_VADDR;
use crate::syscall::*;
use core::sync::atomic::{AtomicUsize, Ordering};

const RIGHTS_RW: usize = 0x03;

static VMM_DONE_EP: AtomicUsize = AtomicUsize::new(0);
static VMM_IPC_ADDR: AtomicUsize = AtomicUsize::new(0);
static VMM_GUEST_PPC: AtomicUsize = AtomicUsize::new(0);
static VMM_GUEST_RIP: AtomicUsize = AtomicUsize::new(0);
static mut VMM_OUT_BUF: [u8; 64] = [0u8; 64];
static VMM_OUT_LEN: AtomicUsize = AtomicUsize::new(0);
static VMM_EXITS: AtomicUsize = AtomicUsize::new(0);
static VMM_LAST_REASON: AtomicUsize = AtomicUsize::new(0);
static VMM_LAST_QUAL: AtomicUsize = AtomicUsize::new(0);
static VMM_LAST_GPA: AtomicUsize = AtomicUsize::new(0);
static VMM_LAST_RIP: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
static mut VMM_SAVED_RSP: usize = 0;

/// Thread-private `seL4_SysVMEnter (-29)` using `VMM_SAVED_RSP` (never clobbers rootserver's `SYSCALL_SAVED_RSP`).
// SAFETY: Dedicated VMM thread owns its attached X86VCPU and EPT root.
#[inline(always)]
unsafe fn vmm_sys_vmenter(rip: usize, ppc: usize, mr2: usize) -> (usize, usize, usize, usize, usize) {
    let mut out_info: usize = 3; // msg_len = 3 (EIP, PPC, INT_INFO)
    let mut out_mr0: usize = rip;
    let mut out_mr1: usize = ppc;
    let mut out_mr2: usize = mr2;
    let mut out_mr3: usize = 0;
    core::arch::asm!(
        "lea r11, [rip + VMM_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + VMM_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -29isize => _,
        inout("rsi") out_info,
        inout("r10") out_mr0,
        inout("r8")  out_mr1,
        inout("r9")  out_mr2,
        inout("r15") out_mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        out("rdi") _,
        options(nostack),
    );
    (out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Thread-private `seL4_SysSend (-3)` using `VMM_SAVED_RSP` (never clobbers rootserver's `SYSCALL_SAVED_RSP`).
// SAFETY: Dedicated VMM thread sends on a valid Send endpoint cap.
#[inline(always)]
unsafe fn vmm_sys_send(dest: usize, info: usize, mr0: usize) {
    core::arch::asm!(
        "lea r11, [rip + VMM_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + VMM_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -3isize => _,
        inout("rdi") dest => _,
        inout("rsi") info => _,
        inout("r10") mr0 => _,
        out("r8") _,
        out("r9") _,
        out("r15") _,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );
}

/// Pure-integer VMM thread loop (zero SSE/XMM instructions so seL4 lazy FPU never traps `#NM`).
#[inline(never)]
extern "C" fn vmm_thread_entry() -> ! {
    let ep = VMM_DONE_EP.load(Ordering::Acquire);
    let ipc_addr = VMM_IPC_ADDR.load(Ordering::Acquire);
    let ppc = VMM_GUEST_PPC.load(Ordering::Acquire);
    let mut rip = VMM_GUEST_RIP.load(Ordering::Acquire);
    let mut out_len = 0usize;
    let mut exits = 0usize;
    let mut status = 0usize; // 1 = OK (HLT), 2 = unexpected exit, 3 = notif, 4 = max exits

    for _ in 0..64 {
        // SAFETY: Dedicated VMM thread owns its attached X86VCPU and EPT root.
        let (tag, m0, _m1, _m2, m3) = unsafe { vmm_sys_vmenter(rip, ppc, 0) };
        if tag != SEL4_VMENTER_RESULT_FAULT {
            status = 3;
            VMM_LAST_REASON.store(tag, Ordering::Release);
            break;
        }
        exits += 1;
        // SAFETY: Reads MR4..MR10 directly from this VMM thread's mapped IpcBuffer.
        let (qual, instr_len, gpa, guest_rax) = unsafe {
            let buf = &*(ipc_addr as *const IpcBuffer);
            (buf.msg[4], buf.msg[5], buf.msg[6], buf.msg[10])
        };
        if m3 == EXIT_REASON_IO {
            let port = (qual >> 16) & 0xFFFF;
            let is_in = (qual & (1 << 3)) != 0;
            if !is_in && port == 0x3F8 && out_len < 64 {
                // SAFETY: Single VMM thread writes VMM_OUT_BUF before signaling VMM_DONE_EP.
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!(VMM_OUT_BUF).cast::<u8>().add(out_len),
                        (guest_rax & 0xFF) as u8,
                    );
                }
                out_len += 1;
            }
            rip = m0.wrapping_add(instr_len);
        } else if m3 == EXIT_REASON_HLT {
            status = 1;
            break;
        } else {
            status = 2;
            VMM_LAST_REASON.store(m3, Ordering::Release);
            VMM_LAST_QUAL.store(qual, Ordering::Release);
            VMM_LAST_GPA.store(gpa, Ordering::Release);
            VMM_LAST_RIP.store(m0, Ordering::Release);
            break;
        }
    }
    if status == 0 {
        status = 4;
    }
    VMM_OUT_LEN.store(out_len, Ordering::Release);
    VMM_EXITS.store(exits, Ordering::Release);
    // SAFETY: Valid Send endpoint cap to wake rootserver once without touching SYSCALL_SAVED_RSP.
    unsafe {
        vmm_sys_send(ep, message_info_new(status, 0, 0, 1), status);
    }
    loop {
        core::hint::spin_loop();
    }
}

#[repr(align(4096))]
struct AlignedStack([u8; 8192]);
static mut VMM_STACK: AlignedStack = AlignedStack([0u8; 8192]);

#[inline(always)]
fn ret_err(ret: usize, mr0: usize) -> usize {
    let l = message_info_label(ret);
    if l != 0 { l } else { mr0 }
}

// Intel SDM Vol. 3C VMCS field encodings (subset required for 64-bit IA-32e guest).
const VMX_GUEST_ES_SELECTOR: usize = 0x0800;
const VMX_GUEST_CS_SELECTOR: usize = 0x0802;
const VMX_GUEST_SS_SELECTOR: usize = 0x0804;
const VMX_GUEST_DS_SELECTOR: usize = 0x0806;
const VMX_GUEST_FS_SELECTOR: usize = 0x0808;
const VMX_GUEST_GS_SELECTOR: usize = 0x080A;
const VMX_GUEST_LDTR_SELECTOR: usize = 0x080C;
const VMX_GUEST_TR_SELECTOR: usize = 0x080E;
const VMX_GUEST_EFER: usize = 0x2806;
const VMX_CONTROL_PRIMARY_PROC: usize = 0x4002;
const VMX_CONTROL_ENTRY_CTLS: usize = 0x4012;
const VMX_CONTROL_SECONDARY_PROC: usize = 0x401E;
const VMX_GUEST_ES_LIMIT: usize = 0x4800;
const VMX_GUEST_CS_LIMIT: usize = 0x4802;
const VMX_GUEST_SS_LIMIT: usize = 0x4804;
const VMX_GUEST_DS_LIMIT: usize = 0x4806;
const VMX_GUEST_FS_LIMIT: usize = 0x4808;
const VMX_GUEST_GS_LIMIT: usize = 0x480A;
const VMX_GUEST_LDTR_LIMIT: usize = 0x480C;
const VMX_GUEST_TR_LIMIT: usize = 0x480E;
const VMX_GUEST_GDTR_LIMIT: usize = 0x4810;
const VMX_GUEST_IDTR_LIMIT: usize = 0x4812;
const VMX_GUEST_ES_AR: usize = 0x4814;
const VMX_GUEST_CS_AR: usize = 0x4816;
const VMX_GUEST_SS_AR: usize = 0x4818;
const VMX_GUEST_DS_AR: usize = 0x481A;
const VMX_GUEST_FS_AR: usize = 0x481C;
const VMX_GUEST_GS_AR: usize = 0x481E;
const VMX_GUEST_LDTR_AR: usize = 0x4820;
const VMX_GUEST_TR_AR: usize = 0x4822;
const VMX_GUEST_CR0: usize = 0x6800;
const VMX_GUEST_CR3: usize = 0x6802;
const VMX_GUEST_CR4: usize = 0x6804;
const VMX_GUEST_ES_BASE: usize = 0x6806;
const VMX_GUEST_CS_BASE: usize = 0x6808;
const VMX_GUEST_SS_BASE: usize = 0x680A;
const VMX_GUEST_DS_BASE: usize = 0x680C;
const VMX_GUEST_FS_BASE: usize = 0x680E;
const VMX_GUEST_GS_BASE: usize = 0x6810;
const VMX_GUEST_LDTR_BASE: usize = 0x6812;
const VMX_GUEST_TR_BASE: usize = 0x6814;
const VMX_GUEST_GDTR_BASE: usize = 0x6816;
const VMX_GUEST_IDTR_BASE: usize = 0x6818;
const VMX_GUEST_RSP: usize = 0x681C;
const VMX_GUEST_RIP: usize = 0x681E;
const VMX_GUEST_RFLAGS: usize = 0x6820;

const EXIT_REASON_HLT: usize = 12;
const EXIT_REASON_IO: usize = 30;
const SEL4_VMENTER_RESULT_FAULT: usize = 1;

// Guest physical layout (7 x 4 KiB pages mapped identity in EPT 0x0000..=0x6FFF).
const GPA_PML4: usize = 0x1000;
const GPA_PDPT: usize = 0x2000;
const GPA_PD: usize = 0x3000;
const GPA_GDT: usize = 0x4000;
const GPA_CODE: usize = 0x5000;
const GPA_STACK: usize = 0x6000;

/// Real 64-bit guest machine code executed inside Intel VT-x/EPT non-root mode.
/// Writes `"VMM_REAL_VTX64_OK"` byte-by-byte to port `0x3F8` (`out dx, al`), then executes `hlt`.
static GUEST_CODE_64: &[u8] = &[
    // 0: lea rsi, [rip + 14]  -> points to byte 21 ("VMM_REAL_VTX64_OK\0")
    0x48, 0x8D, 0x35, 0x0E, 0x00, 0x00, 0x00,
    // 7: mov dx, 0x03F8
    0x66, 0xBA, 0xF8, 0x03,
    // 11: lodsb
    0xAC,
    // 12: test al, al
    0x84, 0xC0,
    // 14: jz +3 (offset 19: hlt)
    0x74, 0x03,
    // 16: out dx, al
    0xEE,
    // 17: jmp -8 (offset 11: lodsb)
    0xEB, 0xF8,
    // 19: hlt
    0xF4,
    // 20: jmp -3 (safety loop after hlt)
    0xEB, 0xFD,
    // 22? wait: 0..7 (7) + 7..11 (4) + 11 (1) + 12..14 (2) + 14..16 (2) + 16 (1) + 17..19 (2) + 19 (1) + 20..22 (2) -> msg starts at 22!
    b'V', b'M', b'M', b'_', b'R', b'E', b'A', b'L', b'_',
    b'V', b'T', b'X', b'6', b'4', b'_', b'O', b'K', 0x00,
];

// SAFETY: Caller supplies valid capability slots and mapped IpcBuffer for vtx64 kernel invocations.
unsafe fn vcpu_write_vmcs(vcpu: usize, field: usize, val: usize) -> Result<(), usize> {
    let info = message_info_new(INV_X86_VCPU_WRITE_VMCS_VTX64, 0, 0, 2);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(vcpu, info, field, val, 0, 0);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

// SAFETY: Caller supplies valid VCPU cap and 15-register array (`EAX,EBX,ECX,EDX,ESI,EDI,EBP,R8..R15`).
unsafe fn vcpu_write_regs(vcpu: usize, regs: &[usize; 15], ipc: &mut IpcBuffer) -> Result<(), usize> {
    for (i, &v) in regs.iter().enumerate() {
        ipc.msg[i] = v;
    }
    let info = message_info_new(INV_X86_VCPU_WRITE_REGS_VTX64, 0, 0, 15);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(vcpu, info, regs[0], regs[1], regs[2], regs[3]);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

// SAFETY: Caller supplies valid TCB and EPT PML4 capabilities.
unsafe fn tcb_set_ept_root(tcb: usize, ept_pml4: usize, ipc: &mut IpcBuffer) -> Result<(), usize> {
    ipc.caps_or_badges[0] = ept_pml4;
    let info = message_info_new(INV_TCB_SET_EPT_ROOT_VTX64, 0, 1, 0);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(tcb, info, 0, 0, 0, 0);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

// SAFETY: Caller supplies valid VCPU and TCB capabilities.
unsafe fn vcpu_set_tcb(vcpu: usize, tcb: usize, ipc: &mut IpcBuffer) -> Result<(), usize> {
    ipc.caps_or_badges[0] = tcb;
    let info = message_info_new(INV_X86_VCPU_SET_TCB_VTX64, 0, 1, 0);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(vcpu, info, 0, 0, 0, 0);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

// SAFETY: Caller supplies valid EPT structure cap, EPT PML4 cap, and guest physical address.
unsafe fn ept_struct_map(label: usize, obj_cap: usize, ept_pml4: usize, gpa: usize, ipc: &mut IpcBuffer) -> Result<(), usize> {
    ipc.caps_or_badges[0] = ept_pml4;
    let info = message_info_new(label, 0, 1, 2);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(obj_cap, info, gpa, 0, 0, 0);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

// SAFETY: Caller supplies valid 4K frame cap, EPT PML4 cap, and guest physical address.
unsafe fn ept_page_map(frame_cap: usize, ept_pml4: usize, gpa: usize, ipc: &mut IpcBuffer) -> Result<(), usize> {
    ipc.caps_or_badges[0] = ept_pml4;
    // rights = 0x0F (seL4_AllRights), attr = 0 (write-back default)
    let info = message_info_new(INV_X86_PAGE_MAP_EPT_VTX64, 0, 1, 3);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(frame_cap, info, gpa, 0x0F, 0, 0);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

/// Retype, populate, enter, and verify a real 64-bit guest executing in Intel VT-x/EPT non-root mode.
/// Cleanly revokes the temporary untyped afterwards so normal KashOS desktop boot continues unimpeded.
// SAFETY: Single-threaded rootserver with initialized `meminfo` pool and `dest_slot` cursor.
pub unsafe fn run_vtx64_guest_probe(dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS VT-x/EPT 64-Bit Guest VMM Probe (seL4 CONFIG_VTX=1)");
    println!("-----------------------------------------------------------------");

    // 1. Carve 1 MiB (bits=20) temporary untyped for VCPU + EPT tables + 6 guest 4K frames.
    let ut_slot = *dest_slot;
    *dest_slot += 1;
    let Ok(_parent_ut) = crate::meminfo::alloc_untyped(20, ut_slot, ipc) else {
        println!("[vtx-vmm] SKIP: could not allocate 1 MiB untyped for VCPU/EPT probe");
        return false;
    };
    let ut_vmm = ut_slot;

    let base_slot = *dest_slot;
    let vcpu_cap = base_slot;
    let ept_pml4 = base_slot + 1;
    let ept_pdpt = base_slot + 2;
    let ept_pd = base_slot + 3;
    let ept_pt = base_slot + 4;
    let guest_frames: [usize; 6] = [
        base_slot + 5,  // GPA 0x1000 PML4
        base_slot + 6,  // GPA 0x2000 PDPT
        base_slot + 7,  // GPA 0x3000 PD
        base_slot + 8,  // GPA 0x4000 GDT
        base_slot + 9,  // GPA 0x5000 CODE
        base_slot + 10, // GPA 0x6000 STACK
    ];
    let gpas: [usize; 6] = [GPA_PML4, GPA_PDPT, GPA_PD, GPA_GDT, GPA_CODE, GPA_STACK];
    let copy_frames: [usize; 6] = [
        base_slot + 11,
        base_slot + 12,
        base_slot + 13,
        base_slot + 14,
        base_slot + 15,
        base_slot + 16,
    ];
    let vmm_tcb = base_slot + 17;
    let vmm_ep = base_slot + 18;
    let vmm_ipc_frame = base_slot + 19;
    *dest_slot += 24;

    let vmm_ipc_vaddr = ROOT_SCRATCH_VADDR + 8 * 4096;

    let res = (|| -> Result<(usize, [u8; 64], usize), (&'static str, usize)> {
        // 2. Retype VCPU (16 KiB) + EPT hierarchy (4 KiB each) + 6 guest 4K frames + VMM TCB/EP/IPC frame.
        sel4_untyped_retype(ut_vmm, OBJ_X86_VCPU_VTX, SEL4_X86_VCPU_BITS, CAP_INIT_THREAD_CNODE, vcpu_cap, 1, ipc)
            .map_err(|e| ("retype VCPU", e))?;
        sel4_untyped_retype(ut_vmm, OBJ_X86_EPT_PML4_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pml4, 1, ipc)
            .map_err(|e| ("retype EPT_PML4", e))?;
        sel4_untyped_retype(ut_vmm, OBJ_X86_EPT_PDPT_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pdpt, 1, ipc)
            .map_err(|e| ("retype EPT_PDPT", e))?;
        sel4_untyped_retype(ut_vmm, OBJ_X86_EPT_PD_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pd, 1, ipc)
            .map_err(|e| ("retype EPT_PD", e))?;
        sel4_untyped_retype(ut_vmm, OBJ_X86_EPT_PT_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pt, 1, ipc)
            .map_err(|e| ("retype EPT_PT", e))?;
        for &fc in &guest_frames {
            sel4_untyped_retype(ut_vmm, OBJ_X86_4K, 12, CAP_INIT_THREAD_CNODE, fc, 1, ipc)
                .map_err(|e| ("retype guest 4K", e))?;
        }
        sel4_untyped_retype(ut_vmm, OBJ_TCB, 11, CAP_INIT_THREAD_CNODE, vmm_tcb, 1, ipc)
            .map_err(|e| ("retype VMM TCB", e))?;
        sel4_untyped_retype(ut_vmm, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, vmm_ep, 1, ipc)
            .map_err(|e| ("retype VMM EP", e))?;
        sel4_untyped_retype(ut_vmm, OBJ_X86_4K, 12, CAP_INIT_THREAD_CNODE, vmm_ipc_frame, 1, ipc)
            .map_err(|e| ("retype VMM IPC frame", e))?;
        sel4_x86_page_map(vmm_ipc_frame, CAP_INIT_THREAD_VSPACE, vmm_ipc_vaddr, RIGHTS_RW, 0, ipc)
            .map_err(|e| ("map VMM IPC frame", e))?;
        core::ptr::write_bytes(vmm_ipc_vaddr as *mut u8, 0, 4096);
        println!("[vtx-vmm] retyped VCPU(cap={}) + EPT PML4/PDPT/PD/PT + 6 guest 4K frames + VMM TCB", vcpu_cap);

        // 3. Assign ASID to EPT_PML4, then map EPT hierarchy & guest pages (identity GPA 0x1000..=0x6FFF).
        sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, ept_pml4, ipc)
            .map_err(|e| ("ASIDPoolAssign EPT_PML4", e))?;
        ept_struct_map(INV_X86_EPT_PDPT_MAP_VTX64, ept_pdpt, ept_pml4, 0, ipc)
            .map_err(|e| ("EPT_PDPT_Map", e))?;
        ept_struct_map(INV_X86_EPT_PD_MAP_VTX64, ept_pd, ept_pml4, 0, ipc)
            .map_err(|e| ("EPT_PD_Map", e))?;
        ept_struct_map(INV_X86_EPT_PT_MAP_VTX64, ept_pt, ept_pml4, 0, ipc)
            .map_err(|e| ("EPT_PT_Map", e))?;
        for i in 0..6 {
            sel4_cnode_copy(
                CAP_INIT_THREAD_CNODE, copy_frames[i], 64,
                CAP_INIT_THREAD_CNODE, guest_frames[i], 64,
                RIGHTS_RW, ipc,
            ).map_err(|e| ("copy frame for root write", e))?;
            sel4_x86_page_map(copy_frames[i], CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR + i * 4096, RIGHTS_RW, 0, ipc)
                .map_err(|e| ("map guest frame into scratch", e))?;
            core::ptr::write_bytes((ROOT_SCRATCH_VADDR + i * 4096) as *mut u8, 0, 4096);
        }

        // Write guest 64-bit identity page tables (PML4 -> PDPT -> PD 2MiB PS=1 @ 0x0).
        let pml4_ptr = (ROOT_SCRATCH_VADDR) as *mut u64;
        let pdpt_ptr = (ROOT_SCRATCH_VADDR + 4096) as *mut u64;
        let pd_ptr = (ROOT_SCRATCH_VADDR + 2 * 4096) as *mut u64;
        core::ptr::write_volatile(pml4_ptr, (GPA_PDPT as u64) | 0x03);
        core::ptr::write_volatile(pdpt_ptr, (GPA_PD as u64) | 0x03);
        core::ptr::write_volatile(pd_ptr, 0x0083); // 2 MiB identity page @ 0x0 (P|W|PS)

        // Write guest 64-bit GDT (null, CS=0x08, DS=0x10, TSS=0x18).
        let gdt_ptr = (ROOT_SCRATCH_VADDR + 3 * 4096) as *mut u64;
        core::ptr::write_volatile(gdt_ptr.add(0), 0);
        core::ptr::write_volatile(gdt_ptr.add(1), 0x00AF_9A00_0000_FFFF);
        core::ptr::write_volatile(gdt_ptr.add(2), 0x00CF_9200_0000_FFFF);
        core::ptr::write_volatile(gdt_ptr.add(3), 0x0000_8900_0000_0067);
        core::ptr::write_volatile(gdt_ptr.add(4), 0);

        // Copy real 64-bit guest machine code (fix lea displacement = 22 - 7 = 15 = 0x0F).
        let code_ptr = (ROOT_SCRATCH_VADDR + 4 * 4096) as *mut u8;
        core::ptr::copy_nonoverlapping(GUEST_CODE_64.as_ptr(), code_ptr, GUEST_CODE_64.len());
        core::ptr::write_volatile(code_ptr.add(3), 0x0F);

        for i in 0..6 {
            let _ = sel4_x86_page_unmap(copy_frames[i]);
            ept_page_map(guest_frames[i], ept_pml4, gpas[i], ipc)
                .map_err(|e| ("EPT_Page_Map", e))?;
        }
        println!("[vtx-vmm] mapped EPT 0x1000..=0x6FFF + loaded 64-bit guest code ({} bytes)", GUEST_CODE_64.len());

        // 4. Configure dedicated pure-integer VMM TCB, bind EPT root & VCPU (never touches rootserver FPU/SSE!).
        sel4_tcb_configure(
            vmm_tcb,
            vmm_ep,
            CAP_INIT_THREAD_CNODE,
            0,
            CAP_INIT_THREAD_VSPACE,
            0,
            vmm_ipc_vaddr,
            vmm_ipc_frame,
            ipc,
        ).map_err(|e| ("TCBConfigure VMM", e))?;
        sel4_tcb_set_priority(vmm_tcb, CAP_INIT_THREAD_TCB, 254, ipc)
            .map_err(|e| ("TCBSetPriority VMM", e))?;
        tcb_set_ept_root(vmm_tcb, ept_pml4, ipc)
            .map_err(|e| ("TCBSetEPTRoot", e))?;
        vcpu_set_tcb(vcpu_cap, vmm_tcb, ipc)
            .map_err(|e| ("X86VCPUSetTCB", e))?;

        // 5. Configure VMCS for 64-bit IA-32e guest with EPT, HLT exiting, and I/O exiting.
        let ppc = (1usize << 7) | (1usize << 24) | (1usize << 31); // HLT_EXIT | UNCOND_IO_EXIT | ACTIVATE_SECONDARY
        let spc = 1usize << 1; // ENABLE_EPT
        let entry_ctls = 1usize << 9; // IA32E_MODE_GUEST
        vcpu_write_vmcs(vcpu_cap, VMX_CONTROL_PRIMARY_PROC, ppc).map_err(|e| ("VMCS PPC", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_CONTROL_SECONDARY_PROC, spc).map_err(|e| ("VMCS SPC", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_CONTROL_ENTRY_CTLS, entry_ctls).map_err(|e| ("VMCS ENTRY", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CR0, 0x8000_0033).map_err(|e| ("VMCS CR0", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CR3, GPA_PML4).map_err(|e| ("VMCS CR3", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CR4, 0x0000_2020).map_err(|e| ("VMCS CR4", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_EFER, 0x0000_0500).map_err(|e| ("VMCS EFER", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_RFLAGS, 0x2).map_err(|e| ("VMCS RFLAGS", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_RIP, GPA_CODE).map_err(|e| ("VMCS RIP", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_RSP, GPA_STACK + 0xF00).map_err(|e| ("VMCS RSP", e))?;

        // Segment registers (64-bit flat code/data, busy 64-bit TSS, unusable LDTR).
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CS_SELECTOR, 0x08).map_err(|e| ("CS sel", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CS_BASE, 0).map_err(|e| ("CS base", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CS_LIMIT, 0xFFFF_FFFF).map_err(|e| ("CS lim", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_CS_AR, 0xA09B).map_err(|e| ("CS ar", e))?;
        for &(sel_f, base_f, lim_f, ar_f) in &[
            (VMX_GUEST_ES_SELECTOR, VMX_GUEST_ES_BASE, VMX_GUEST_ES_LIMIT, VMX_GUEST_ES_AR),
            (VMX_GUEST_SS_SELECTOR, VMX_GUEST_SS_BASE, VMX_GUEST_SS_LIMIT, VMX_GUEST_SS_AR),
            (VMX_GUEST_DS_SELECTOR, VMX_GUEST_DS_BASE, VMX_GUEST_DS_LIMIT, VMX_GUEST_DS_AR),
            (VMX_GUEST_FS_SELECTOR, VMX_GUEST_FS_BASE, VMX_GUEST_FS_LIMIT, VMX_GUEST_FS_AR),
            (VMX_GUEST_GS_SELECTOR, VMX_GUEST_GS_BASE, VMX_GUEST_GS_LIMIT, VMX_GUEST_GS_AR),
        ] {
            vcpu_write_vmcs(vcpu_cap, sel_f, 0x10).map_err(|e| ("SEG sel", e))?;
            vcpu_write_vmcs(vcpu_cap, base_f, 0).map_err(|e| ("SEG base", e))?;
            vcpu_write_vmcs(vcpu_cap, lim_f, 0xFFFF_FFFF).map_err(|e| ("SEG lim", e))?;
            vcpu_write_vmcs(vcpu_cap, ar_f, 0xC093).map_err(|e| ("SEG ar", e))?;
        }
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_LDTR_SELECTOR, 0).map_err(|e| ("LDTR sel", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_LDTR_BASE, 0).map_err(|e| ("LDTR base", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_LDTR_LIMIT, 0).map_err(|e| ("LDTR lim", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_LDTR_AR, 0x10000).map_err(|e| ("LDTR ar", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_TR_SELECTOR, 0x18).map_err(|e| ("TR sel", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_TR_BASE, 0).map_err(|e| ("TR base", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_TR_LIMIT, 0x67).map_err(|e| ("TR lim", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_TR_AR, 0x008B).map_err(|e| ("TR ar", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_GDTR_BASE, GPA_GDT).map_err(|e| ("GDTR base", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_GDTR_LIMIT, 0x27).map_err(|e| ("GDTR lim", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_IDTR_BASE, 0).map_err(|e| ("IDTR base", e))?;
        vcpu_write_vmcs(vcpu_cap, VMX_GUEST_IDTR_LIMIT, 0).map_err(|e| ("IDTR lim", e))?;

        let regs = [0usize; 15];
        vcpu_write_regs(vcpu_cap, &regs, ipc).map_err(|e| ("VCPUWriteRegisters", e))?;

        // 6. Start dedicated VMM thread (runs SysVMEnter loop cleanly with zero SSE instructions!).
        VMM_DONE_EP.store(vmm_ep, Ordering::Release);
        VMM_IPC_ADDR.store(vmm_ipc_vaddr, Ordering::Release);
        VMM_GUEST_PPC.store(ppc, Ordering::Release);
        VMM_GUEST_RIP.store(GPA_CODE, Ordering::Release);
        VMM_OUT_LEN.store(0, Ordering::Release);
        VMM_EXITS.store(0, Ordering::Release);

        let stack_top = ((core::ptr::addr_of!(VMM_STACK) as usize + 8192 - 16) & !0xF) - 8;
        let mut ctx = UserContext::default();
        ctx.rip = vmm_thread_entry as *const () as usize;
        ctx.rsp = stack_top;
        ctx.rflags = 0x2;
        sel4_tcb_write_registers(vmm_tcb, false, 0, &ctx, ipc)
            .map_err(|e| ("TCBWriteRegisters VMM", e))?;
        sel4_tcb_resume(vmm_tcb).map_err(|e| ("TCBResume VMM", e))?;

        let (_b, _info, status, _, _, _) = sel4_recv(vmm_ep);
        let _ = sel4_tcb_suspend(vmm_tcb);
        let _ = sel4_x86_page_unmap(vmm_ipc_frame);

        let exits = VMM_EXITS.load(Ordering::Acquire);
        let out_len = VMM_OUT_LEN.load(Ordering::Acquire).min(64);
        let mut out_buf = [0u8; 64];
        for i in 0..out_len {
            out_buf[i] = core::ptr::read_volatile(core::ptr::addr_of!(VMM_OUT_BUF).cast::<u8>().add(i));
        }
        if status == 1 {
            Ok((exits, out_buf, out_len))
        } else {
            println!(
                "[vtx-vmm] VMExit stop status={} reason={} qual=0x{:x} rip=0x{:x} gpa=0x{:x}",
                status,
                VMM_LAST_REASON.load(Ordering::Acquire),
                VMM_LAST_QUAL.load(Ordering::Acquire),
                VMM_LAST_RIP.load(Ordering::Acquire),
                VMM_LAST_GPA.load(Ordering::Acquire),
            );
            Err(("VMM exit status", status))
        }
    })();

    // Revoke children inside temporary untyped and keep parent slot intact for clean boot continuation.
    let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ut_vmm, 64);

    match res {
        Ok((exits, out_buf, out_len)) => {
            let s = core::str::from_utf8(&out_buf[..out_len]).unwrap_or("<invalid>");
            println!(
                "[vtx-vmm] REAL-PROVEN: 64-bit guest executed in Intel VT-x/EPT non-root mode! exits={} output=\"{}\"",
                exits, s
            );
            s == "VMM_REAL_VTX64_OK"
        }
        Err((stage, code)) => {
            println!("[vtx-vmm] FAILED at {}: code={} (0x{:x})", stage, code, code);
            false
        }
    }
}
