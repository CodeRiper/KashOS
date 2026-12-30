//! seL4 microkernel system call wrappers for x86_64 ABI.

use crate::bootinfo::IpcBuffer;

/// Invocation label constants from seL4 invocation.h.
pub const INVOCATION_UNTYPED_RETYPE: usize = 1;
pub const INVOCATION_TCB_READ_REGISTERS: usize = 2;
pub const INVOCATION_TCB_WRITE_REGISTERS: usize = 3;
pub const INVOCATION_TCB_CONFIGURE: usize = 5;
pub const INVOCATION_TCB_SET_PRIORITY: usize = 6;
pub const INVOCATION_TCB_SET_SPACE: usize = 10;
pub const INVOCATION_TCB_SUSPEND: usize = 11;
pub const INVOCATION_TCB_RESUME: usize = 12;
pub const INVOCATION_TCB_BIND_NOTIFICATION: usize = 13;
pub const INVOCATION_TCB_SET_AFFINITY: usize = 15;
// Dynamic invocation labels depending on whether seL4 was compiled with SMP, IOMMU, and/or VTX
static mut IOMMU_ACTIVE: bool = false;
static mut SMP_ACTIVE: bool = false;
static mut VTX_ACTIVE: bool = false;

pub fn set_vtx_enabled(enabled: bool) {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe {
        VTX_ACTIVE = enabled;
    }
}

pub fn is_vtx_enabled() -> bool {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe { VTX_ACTIVE }
}

#[inline(always)]
pub fn vtx_offset() -> usize {
    if is_vtx_enabled() { 1 } else { 0 }
}

pub fn set_iommu_enabled(enabled: bool) {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe {
        IOMMU_ACTIVE = enabled;
    }
}

pub fn is_iommu_enabled() -> bool {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe { IOMMU_ACTIVE }
}

pub fn set_smp_enabled(enabled: bool) {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe {
        SMP_ACTIVE = enabled;
    }
}

pub fn is_smp_enabled() -> bool {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe { SMP_ACTIVE }
}

#[inline(always)]
pub fn smp_offset() -> usize {
    if is_smp_enabled() { 1 } else { 0 }
}

#[inline(always)]
pub fn inv_cnode_revoke() -> usize {
    17 + smp_offset()
}

#[inline(always)]
pub fn inv_cnode_delete() -> usize {
    18 + smp_offset()
}

#[inline(always)]
pub fn inv_cnode_copy() -> usize {
    20 + smp_offset()
}

#[inline(always)]
pub fn inv_cnode_mint() -> usize {
    21 + smp_offset()
}

#[inline(always)]
pub fn inv_cnode_move() -> usize {
    22 + smp_offset()
}

#[inline(always)]
pub fn vtx64_offset() -> usize {
    if cfg!(feature = "vtx64") { 2 } else { 0 }
}

#[inline(always)]
pub fn inv_x86_pdpt_map() -> usize {
    33 + smp_offset()
}

#[inline(always)]
pub fn inv_x86_page_directory_map() -> usize {
    35 + smp_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_page_table_map() -> usize {
    37 + smp_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_page_map() -> usize {
    (if is_iommu_enabled() { 41 } else { 39 }) + smp_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_page_unmap() -> usize {
    (if is_iommu_enabled() { 42 } else { 40 }) + smp_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_page_get_address() -> usize {
    (if is_iommu_enabled() { 44 } else { 41 }) + smp_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_asid_pool_assign() -> usize {
    (if is_iommu_enabled() { 46 } else { 43 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_control_issue() -> usize {
    (if is_iommu_enabled() { 47 } else { 44 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_in8() -> usize {
    (if is_iommu_enabled() { 48 } else { 45 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_in16() -> usize {
    (if is_iommu_enabled() { 49 } else { 46 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_in32() -> usize {
    (if is_iommu_enabled() { 50 } else { 47 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_out8() -> usize {
    (if is_iommu_enabled() { 51 } else { 48 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_out16() -> usize {
    (if is_iommu_enabled() { 52 } else { 49 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_ioport_out32() -> usize {
    (if is_iommu_enabled() { 53 } else { 50 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

#[inline(always)]
pub fn inv_x86_irq_issue_ioapic() -> usize {
    (if is_iommu_enabled() { 54 } else { 51 }) + smp_offset() + vtx_offset() + vtx64_offset()
}

/// Also check `vtx64_offset()` on first probe inside `sel4_x86_ioport_control_issue` (compiled with `vtx64` feature).
/// Note: `INV_X86_*_VTX64` constants below match `/tmp/sel4_vtx64/gen_headers/arch/api/invocation.h`
/// (`CONFIG_VTX=1, CONFIG_X86_64_VTX_64BIT_GUESTS=1, CONFIG_IOMMU=0`).
pub const INV_X86_VCPU_READ_MSR_VTX64: usize = 35;
pub const INV_X86_VCPU_WRITE_MSR_VTX64: usize = 36;
pub const INV_X86_PAGE_MAP_EPT_VTX64: usize = 44;
pub const INV_TCB_SET_EPT_ROOT_VTX64: usize = 56;
pub const INV_X86_VCPU_SET_TCB_VTX64: usize = 57;
pub const INV_X86_VCPU_READ_VMCS_VTX64: usize = 58;
pub const INV_X86_VCPU_WRITE_VMCS_VTX64: usize = 59;
pub const INV_X86_VCPU_ENABLE_IOPORT_VTX64: usize = 60;
pub const INV_X86_VCPU_DISABLE_IOPORT_VTX64: usize = 61;
pub const INV_X86_VCPU_WRITE_REGS_VTX64: usize = 62;
pub const INV_X86_EPT_PDPT_MAP_VTX64: usize = 63;
pub const INV_X86_EPT_PD_MAP_VTX64: usize = 65;
pub const INV_X86_EPT_PT_MAP_VTX64: usize = 67;

pub const OBJ_X86_VCPU_VTX: usize = 11;
pub const OBJ_X86_EPT_PML4_VTX: usize = 12;
pub const OBJ_X86_EPT_PDPT_VTX: usize = 13;
pub const OBJ_X86_EPT_PD_VTX: usize = 14;
pub const OBJ_X86_EPT_PT_VTX: usize = 15;
pub const SEL4_X86_VCPU_BITS: usize = 14;
pub const SEL4_X86_EPT_BITS: usize = 12;

/// Invoke `seL4_SysVMEnter` (`-29`) to enter Intel VT-x/EPT guest non-root mode.
/// Returns `(result_tag, mr0, mr1, mr2, mr3)`.
///
/// # Safety
/// Caller TCB must have a configured `X86VCPU` and valid `EPTPML4` root attached.
#[inline(always)]
pub unsafe fn sel4_vmenter(
    eip: usize,
    control_ppc: usize,
    interrupt_info: usize,
) -> (usize, usize, usize, usize, usize) {
    let mut info: usize = 3; // msg_len = 3 (EIP, PPC, INT_INFO)
    let mut mr0: usize = eip;
    let mut mr1: usize = control_ppc;
    let mut mr2: usize = interrupt_info;
    let mut mr3: usize = 0;
    let mut badge: usize = 0;
    core::arch::asm!(
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -29isize => _,
        inout("rdi") badge,
        inout("rsi") info,
        inout("r10") mr0,
        inout("r8")  mr1,
        inout("r9")  mr2,
        inout("r15") mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );
    let _ = badge;
    (info, mr0, mr1, mr2, mr3)
}

/// Verified invocation labels for `CONFIG_VTX=1, CONFIG_IOMMU=0, CONFIG_X86_64_VTX_64BIT_GUESTS=0`
/// from `/tmp/sel4_vtx_noiommu/gen_headers/arch/api/invocation.h`.
pub const INV_X86_PAGE_MAP_EPT: usize = 42;
pub const INV_TCB_SET_EPT_ROOT: usize = 54;
pub const INV_X86_VCPU_SET_TCB: usize = 55;
pub const INV_X86_VCPU_READ_VMCS: usize = 56;
pub const INV_X86_VCPU_WRITE_VMCS: usize = 57;
pub const INV_X86_VCPU_ENABLE_IOPORT: usize = 58;
pub const INV_X86_VCPU_DISABLE_IOPORT: usize = 59;
pub const INV_X86_VCPU_WRITE_REGS: usize = 60;
pub const INV_X86_EPT_PDPT_MAP: usize = 61;
pub const INV_X86_EPT_PD_MAP: usize = 63;
pub const INV_X86_EPT_PT_MAP: usize = 65;

pub const INVOCATION_X86_IO_PAGE_TABLE_MAP: usize = 39;
pub const INVOCATION_X86_IO_PAGE_TABLE_UNMAP: usize = 40;
pub const INVOCATION_X86_PAGE_MAP_IO: usize = 43;

pub const OBJ_X86_IO_PAGE_TABLE: usize = 11;

/// Fault tags from seL4 types_gen.h.
pub const FAULT_NULL_FAULT: usize = 0;
pub const FAULT_CAP_FAULT: usize = 1;
pub const FAULT_UNKNOWN_SYSCALL: usize = 2;
pub const FAULT_USER_EXCEPTION: usize = 3;
pub const FAULT_VM_FAULT: usize = 5;

/// Object types from seL4 objecttype.h (x86_64).
pub const OBJ_UNTYPED: usize = 0;
pub const OBJ_TCB: usize = 1;
pub const OBJ_ENDPOINT: usize = 2;
pub const OBJ_NOTIFICATION: usize = 3;
pub const OBJ_CNODE: usize = 4;
pub const OBJ_X86_PDPT: usize = 5;
pub const OBJ_X64_PML4: usize = 6;
pub const OBJ_X86_4K: usize = 7;
pub const OBJ_X86_LARGE_PAGE: usize = 8;
pub const OBJ_X86_PAGE_TABLE: usize = 9;
pub const OBJ_X86_PAGE_DIR: usize = 10;

/// Root CNode capability slot indices from seL4 bootinfo_types.h.
pub const CAP_INIT_THREAD_TCB: usize = 1;
pub const CAP_INIT_THREAD_CNODE: usize = 2;
pub const CAP_INIT_THREAD_VSPACE: usize = 3;
pub const CAP_IRQ_CONTROL: usize = 4;
pub const CAP_ASID_CONTROL: usize = 5;
pub const CAP_INIT_THREAD_ASID_POOL: usize = 6;
pub const CAP_IO_PORT_CONTROL: usize = 7;
pub const CAP_IO_SPACE: usize = 8;
pub const CAP_BOOT_INFO_FRAME: usize = 9;
pub const CAP_INIT_THREAD_IPC_BUFFER: usize = 10;
pub const CAP_DOMAIN: usize = 11;

/// Construct a raw 64-bit seL4 MessageInfo word.
#[inline(always)]
pub const fn message_info_new(label: usize, caps_unwrapped: usize, extra_caps: usize, length: usize) -> usize {
    ((label & 0xFFFFFFFFFFFFF) << 12)
        | ((caps_unwrapped & 0x7) << 9)
        | ((extra_caps & 0x3) << 7)
        | (length & 0x7F)
}

/// Extract label from a raw seL4 MessageInfo word.
#[inline(always)]
pub const fn message_info_label(info: usize) -> usize {
    (info >> 12) & 0xFFFFFFFFFFFFF
}

/// Extract length from a raw seL4 MessageInfo word.
#[inline(always)]
pub const fn message_info_length(info: usize) -> usize {
    info & 0x7F
}

use core::sync::atomic::{AtomicU64, Ordering};

pub struct SyscallMeter {
    pub call: AtomicU64,
    pub send: AtomicU64,
    pub nb_send: AtomicU64,
    pub recv: AtomicU64,
    pub nb_recv: AtomicU64,
    pub reply: AtomicU64,
    pub reply_recv: AtomicU64,
    pub signal: AtomicU64,
    pub wait: AtomicU64,
    pub nb_wait: AtomicU64,
    pub poll: AtomicU64,
    pub yield_cnt: AtomicU64,
    pub debug_put_char: AtomicU64,
    pub untyped_retype: AtomicU64,
    pub cnode_copy: AtomicU64,
    pub cnode_mint: AtomicU64,
    pub cnode_move: AtomicU64,
    pub cnode_mutate: AtomicU64,
    pub cnode_rotate: AtomicU64,
    pub cnode_delete: AtomicU64,
    pub cnode_revoke: AtomicU64,
    pub tcb_configure: AtomicU64,
    pub tcb_resume: AtomicU64,
    pub tcb_suspend: AtomicU64,
    pub tcb_set_priority: AtomicU64,
    pub tcb_bind_notification: AtomicU64,
    pub irq_control_get: AtomicU64,
    pub irq_handler_set_notification: AtomicU64,
    pub irq_handler_ack: AtomicU64,
    pub x86_page_map: AtomicU64,
    pub x86_page_unmap: AtomicU64,
    pub x86_ioport: AtomicU64,
    pub iospace_iopagetable: AtomicU64,
    pub asidpool_assign: AtomicU64,
}

pub static METER: SyscallMeter = SyscallMeter {
    call: AtomicU64::new(0),
    send: AtomicU64::new(0),
    nb_send: AtomicU64::new(0),
    recv: AtomicU64::new(0),
    nb_recv: AtomicU64::new(0),
    reply: AtomicU64::new(0),
    reply_recv: AtomicU64::new(0),
    signal: AtomicU64::new(0),
    wait: AtomicU64::new(0),
    nb_wait: AtomicU64::new(0),
    poll: AtomicU64::new(0),
    yield_cnt: AtomicU64::new(0),
    debug_put_char: AtomicU64::new(0),
    untyped_retype: AtomicU64::new(0),
    cnode_copy: AtomicU64::new(0),
    cnode_mint: AtomicU64::new(0),
    cnode_move: AtomicU64::new(0),
    cnode_mutate: AtomicU64::new(0),
    cnode_rotate: AtomicU64::new(0),
    cnode_delete: AtomicU64::new(0),
    cnode_revoke: AtomicU64::new(0),
    tcb_configure: AtomicU64::new(0),
    tcb_resume: AtomicU64::new(0),
    tcb_suspend: AtomicU64::new(0),
    tcb_set_priority: AtomicU64::new(0),
    tcb_bind_notification: AtomicU64::new(0),
    irq_control_get: AtomicU64::new(0),
    irq_handler_set_notification: AtomicU64::new(0),
    irq_handler_ack: AtomicU64::new(0),
    x86_page_map: AtomicU64::new(0),
    x86_page_unmap: AtomicU64::new(0),
    x86_ioport: AtomicU64::new(0),
    iospace_iopagetable: AtomicU64::new(0),
    asidpool_assign: AtomicU64::new(0),
};

pub fn print_syscall_meter_table() {
    println!("\n[meter] ==================== seL4 Syscall & Invocation Meter ====================");
    println!("[meter] SYSCALL                 COUNT   STATUS/REASON");
    println!("[meter] Call                    {:5}   ACTIVE", METER.call.load(Ordering::Relaxed));
    println!("[meter] Send                    {:5}   ACTIVE", METER.send.load(Ordering::Relaxed));
    println!("[meter] NBSend                  {:5}   UNUSED (synchronous IPC used)", METER.nb_send.load(Ordering::Relaxed));
    println!("[meter] Recv                    {:5}   ACTIVE", METER.recv.load(Ordering::Relaxed));
    println!("[meter] NBRecv                  {:5}   UNUSED (blocking event loops used)", METER.nb_recv.load(Ordering::Relaxed));
    println!("[meter] Reply                   {:5}   ACTIVE", METER.reply.load(Ordering::Relaxed));
    println!("[meter] ReplyRecv               {:5}   ACTIVE", METER.reply_recv.load(Ordering::Relaxed));
    println!("[meter] Signal                  {:5}   ACTIVE (notifications)", METER.signal.load(Ordering::Relaxed));
    println!("[meter] Wait                    {:5}   ACTIVE (notifications / IRQ wait)", METER.wait.load(Ordering::Relaxed));
    println!("[meter] NBWait                  {:5}   UNUSED (blocking wait used)", METER.nb_wait.load(Ordering::Relaxed));
    println!("[meter] Poll                    {:5}   UNUSED (event driven)", METER.poll.load(Ordering::Relaxed));
    println!("[meter] Yield                   {:5}   ACTIVE", METER.yield_cnt.load(Ordering::Relaxed));
    println!("[meter] DebugPutChar            {:5}   UNUSED (COM1 UART IOPort driver used in userspace)", METER.debug_put_char.load(Ordering::Relaxed));
    println!("[meter] INVOCATION              COUNT   STATUS/REASON");
    println!("[meter] Untyped_Retype          {:5}   ACTIVE", METER.untyped_retype.load(Ordering::Relaxed));
    println!("[meter] CNode_Copy              {:5}   ACTIVE", METER.cnode_copy.load(Ordering::Relaxed));
    println!("[meter] CNode_Mint              {:5}   ACTIVE", METER.cnode_mint.load(Ordering::Relaxed));
    println!("[meter] CNode_Move              {:5}   UNUSED (mint preferred for capability delegation)", METER.cnode_move.load(Ordering::Relaxed));
    println!("[meter] CNode_Mutate            {:5}   UNUSED (unmodified badge transfer)", METER.cnode_mutate.load(Ordering::Relaxed));
    println!("[meter] CNode_Rotate            {:5}   UNUSED (single-slot minting)", METER.cnode_rotate.load(Ordering::Relaxed));
    println!("[meter] CNode_Delete            {:5}   ACTIVE (ephemeral domain teardown)", METER.cnode_delete.load(Ordering::Relaxed));
    println!("[meter] CNode_Revoke            {:5}   ACTIVE (resource cleanup)", METER.cnode_revoke.load(Ordering::Relaxed));
    println!("[meter] TCB_Configure           {:5}   ACTIVE (domain thread creation)", METER.tcb_configure.load(Ordering::Relaxed));
    println!("[meter] TCB_Resume              {:5}   ACTIVE (domain thread execution)", METER.tcb_resume.load(Ordering::Relaxed));
    println!("[meter] TCB_Suspend             {:5}   ACTIVE (fault and teardown handling)", METER.tcb_suspend.load(Ordering::Relaxed));
    println!("[meter] TCB_SetPriority         {:5}   ACTIVE (thread priority assignment)", METER.tcb_set_priority.load(Ordering::Relaxed));
    println!("[meter] TCB_BindNotification    {:5}   ACTIVE (notification endpoint binding)", METER.tcb_bind_notification.load(Ordering::Relaxed));
    println!("[meter] IRQControl_Get          {:5}   ACTIVE (PS/2 keyboard, mouse, NIC IRQ allocation)", METER.irq_control_get.load(Ordering::Relaxed));
    println!("[meter] IRQHandler_SetNotif     {:5}   ACTIVE (notification binding)", METER.irq_handler_set_notification.load(Ordering::Relaxed));
    println!("[meter] IRQHandler_Ack          {:5}   ACTIVE (IRQ acknowledge loop)", METER.irq_handler_ack.load(Ordering::Relaxed));
    println!("[meter] X86_Page_Map            {:5}   ACTIVE (4-level page table mapping)", METER.x86_page_map.load(Ordering::Relaxed));
    println!("[meter] X86_Page_Unmap          {:5}   ACTIVE (ephemeral unmapping)", METER.x86_page_unmap.load(Ordering::Relaxed));
    println!("[meter] X86_IOPort              {:5}   ACTIVE (hardware I/O port dispatch)", METER.x86_ioport.load(Ordering::Relaxed));
    println!("[meter] IOSpace_IOPageTable     {:5}   {}", METER.iospace_iopagetable.load(Ordering::Relaxed), if METER.iospace_iopagetable.load(Ordering::Relaxed) > 0 { "ACTIVE" } else { "UNUSED (IOMMU hardware not detected)" });
    println!("[meter] ASIDPool_Assign         {:5}   ACTIVE (hardware ASID assignment)", METER.asidpool_assign.load(Ordering::Relaxed));
    println!("[meter] =========================================================================");
}

#[no_mangle]
static mut SYSCALL_SAVED_RSP: usize = 0;

/// Invoke a capability via seL4_SysCall (-1) per x86_64 seL4 ABI.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_syscall`.
#[inline(always)]
pub unsafe fn sel4_syscall(
    dest: usize,
    info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    METER.call.fetch_add(1, Ordering::Relaxed);
    let mut out_dest: usize = dest;
    let mut out_info: usize = info;
    let mut out_mr0: usize = mr0;
    let mut out_mr1: usize = mr1;
    let mut out_mr2: usize = mr2;
    let mut out_mr3: usize = mr3;

    core::arch::asm!(
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -1isize => _,
        inout("rdi") out_dest,
        inout("rsi") out_info,
        inout("r10") out_mr0,
        inout("r8")  out_mr1,
        inout("r9")  out_mr2,
        inout("r15") out_mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );

    (out_dest, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Send an IPC message via seL4_SysSend (-3).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_send`.
#[inline(always)]
pub unsafe fn sel4_send(
    dest: usize,
    info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) {
    METER.send.fetch_add(1, Ordering::Relaxed);
    core::arch::asm!(
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov rsp, [r11]",
        in("rdx") -3isize,
        in("rdi") dest,
        in("rsi") info,
        in("r10") mr0,
        in("r8")  mr1,
        in("r9")  mr2,
        in("r15") mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );
}

/// Reply to a waiting IPC client via seL4_SysReply (-6).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_reply`.
#[inline(always)]
pub unsafe fn sel4_reply(
    info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) {
    METER.reply.fetch_add(1, Ordering::Relaxed);
    core::arch::asm!(
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov rsp, [r11]",
        in("rdx") -6isize,
        in("rsi") info,
        in("r10") mr0,
        in("r8")  mr1,
        in("r9")  mr2,
        in("r15") mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );
}

/// Wait/receive/reply atomic IPC via `seL4_SysReplyRecv` (`-2`).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_reply_recv`.
#[inline(always)]
pub unsafe fn sel4_reply_recv(
    src: usize,
    reply_info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    METER.reply_recv.fetch_add(1, Ordering::Relaxed);
    let mut out_badge: usize = src;
    let mut out_info: usize = reply_info;
    let mut out_mr0: usize = mr0;
    let mut out_mr1: usize = mr1;
    let mut out_mr2: usize = mr2;
    let mut out_mr3: usize = mr3;

    core::arch::asm!(
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -2isize => _,
        inout("rdi") out_badge,
        inout("rsi") out_info,
        inout("r10") out_mr0,
        inout("r8")  out_mr1,
        inout("r9")  out_mr2,
        inout("r15") out_mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );

    (out_badge, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Receive an IPC message or fault notification via seL4_SysRecv (-5).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_recv`.
#[inline(always)]
pub unsafe fn sel4_recv(
    src: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    METER.recv.fetch_add(1, Ordering::Relaxed);
    let mut out_badge: usize = src;
    let mut out_info: usize = 0;
    let mut out_mr0: usize = 0;
    let mut out_mr1: usize = 0;
    let mut out_mr2: usize = 0;
    let mut out_mr3: usize = 0;

    core::arch::asm!(
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + SYSCALL_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -5isize => _,
        inout("rdi") out_badge,
        inout("rsi") out_info,
        inout("r10") out_mr0,
        inout("r8")  out_mr1,
        inout("r9")  out_mr2,
        inout("r15") out_mr3,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );

    (out_badge, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

#[inline(always)]
fn sel4_ret_err(ret_info: usize, mr0: usize) -> usize {
    let lbl = message_info_label(ret_info);
    if lbl != 0 {
        lbl
    } else {
        mr0
    }
}

/// Perform `seL4_Untyped_Retype` on an untyped memory capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_untyped_retype`.
pub unsafe fn sel4_untyped_retype(
    untyped_cap: usize,
    obj_type: usize,
    size_bits: usize,
    root_cnode: usize,
    dest_offset: usize,
    num_objects: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    METER.untyped_retype.fetch_add(1, Ordering::Relaxed);
    ipc.caps_or_badges[0] = root_cnode;
    ipc.msg[4] = dest_offset;
    ipc.msg[5] = num_objects;

    let info = message_info_new(INVOCATION_UNTYPED_RETYPE, 0, 1, 6);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        untyped_cap,
        info,
        obj_type,
        size_bits,
        0,
        0,
    );

    let err_label = message_info_label(ret_info);
    if err_label == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Set thread execution priority.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_set_priority`.
pub unsafe fn sel4_tcb_set_priority(
    tcb_cap: usize,
    authority: usize,
    priority: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = authority;
    let info = message_info_new(INVOCATION_TCB_SET_PRIORITY, 0, 1, 1);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        tcb_cap,
        info,
        priority,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Set thread core affinity in SMP configuration.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_set_affinity`.
pub unsafe fn sel4_tcb_set_affinity(
    tcb_cap: usize,
    affinity: usize,
    _ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let info = message_info_new(INVOCATION_TCB_SET_AFFINITY, 0, 0, 1);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        tcb_cap,
        info,
        affinity,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Set thread x86_64 `FS_BASE` (`TLS_BASE`) register via seL4 `TCBSetTLSBase`.
// SAFETY: Caller must supply valid TCB capability slot and mapped IpcBuffer.
pub unsafe fn sel4_tcb_set_tls_base(
    tcb_cap: usize,
    tls_base: usize,
    _ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let label = if is_smp_enabled() { 16 } else { 15 };
    let info = message_info_new(label, 0, 0, 1);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, tls_base, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Set/clear per-thread `seL4_TCBFlag` bits (requires kernel patch 0005 for `0x2` Linux personality).
// SAFETY: Caller must supply valid TCB capability slot and mapped IpcBuffer.
pub unsafe fn sel4_tcb_set_flags(
    tcb_cap: usize,
    clear_flags: usize,
    set_flags: usize,
    _ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let label = if is_smp_enabled() { 17 } else { 16 };
    let info = message_info_new(label, 0, 0, 2);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, clear_flags, set_flags, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Copy a capability from `src_root[src_index]` into `dest_cnode[dest_index]`.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_copy`.
pub unsafe fn sel4_cnode_copy(
    dest_cnode: usize,
    dest_index: usize,
    dest_depth: usize,
    src_root: usize,
    src_index: usize,
    src_depth: usize,
    rights: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = src_root;
    ipc.msg[4] = rights;

    let info = message_info_new(inv_cnode_copy(), 0, 1, 5);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        dest_cnode,
        info,
        dest_index,
        dest_depth,
        src_index,
        src_depth,
    );

    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Mint a badged capability from `src_root[src_index]` into `dest_cnode[dest_index]`.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_mint`.
pub unsafe fn sel4_cnode_mint(
    dest_cnode: usize,
    dest_index: usize,
    dest_depth: usize,
    src_root: usize,
    src_index: usize,
    src_depth: usize,
    rights: usize,
    badge: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = src_root;
    ipc.msg[4] = rights;
    ipc.msg[5] = badge;

    let info = message_info_new(inv_cnode_mint(), 0, 1, 6);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        dest_cnode,
        info,
        dest_index,
        dest_depth,
        src_index,
        src_depth,
    );

    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Move a capability from `src_root[src_index]` into `dest_cnode[dest_index]`, leaving `src_root[src_index]` empty.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_move`.
pub unsafe fn sel4_cnode_move(
    dest_cnode: usize,
    dest_index: usize,
    dest_depth: usize,
    src_root: usize,
    src_index: usize,
    src_depth: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = src_root;
    let info = message_info_new(inv_cnode_move(), 0, 1, 4);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        dest_cnode,
        info,
        dest_index,
        dest_depth,
        src_index,
        src_depth,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Revoke all child capabilities derived from `cnode[index]`.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_revoke`.
pub unsafe fn sel4_cnode_revoke(
    cnode: usize,
    index: usize,
    depth: usize,
) -> Result<(), usize> {
    let info = message_info_new(inv_cnode_revoke(), 0, 0, 2);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(cnode, info, index, depth, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Delete capability at `cnode[index]`.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_delete`.
pub unsafe fn sel4_cnode_delete(
    cnode: usize,
    index: usize,
    depth: usize,
) -> Result<(), usize> {
    let info = message_info_new(inv_cnode_delete(), 0, 0, 2);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(cnode, info, index, depth, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Assign a PML4 capability to an ASID pool.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_asid_pool_assign`.
pub unsafe fn sel4_asid_pool_assign(
    asid_pool: usize,
    vspace: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = vspace;
    let inv = inv_x86_asid_pool_assign();
    let info = message_info_new(inv, 0, 1, 0);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(asid_pool, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        return Ok(());
    }
    if !is_vtx_enabled() {
        ipc.caps_or_badges[0] = vspace;
        let info_vtx = message_info_new(inv + 1, 0, 1, 0);
        let (_d2, ret2, mr0_2, _, _, _) = sel4_syscall(asid_pool, info_vtx, 0, 0, 0, 0);
        if message_info_label(ret2) == 0 {
            set_vtx_enabled(true);
            return Ok(());
        }
        return Err(sel4_ret_err(ret2, mr0_2));
    }
    Err(sel4_ret_err(ret_info, mr0))
}

/// Configure TCB CSpace, VSpace, fault endpoint, and IPC buffer frame simultaneously.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_configure`.
pub unsafe fn sel4_tcb_configure(
    tcb: usize,
    fault_ep: usize,
    cspace_root: usize,
    cspace_root_data: usize,
    vspace_root: usize,
    vspace_root_data: usize,
    buffer_vaddr: usize,
    buffer_frame: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = cspace_root;
    ipc.caps_or_badges[1] = vspace_root;
    ipc.caps_or_badges[2] = buffer_frame;
    let info = message_info_new(INVOCATION_TCB_CONFIGURE, 0, 3, 4);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(
        tcb,
        info,
        fault_ep,
        cspace_root_data,
        vspace_root_data,
        buffer_vaddr,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Configure TCB space: fault endpoint, CSpace root with guard data, VSpace root.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_set_space`.
pub unsafe fn sel4_tcb_set_space(
    tcb: usize,
    fault_ep: usize,
    cspace_root: usize,
    cspace_root_data: usize,
    vspace_root: usize,
    vspace_root_data: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = cspace_root;
    ipc.caps_or_badges[1] = vspace_root;
    let info = message_info_new(INVOCATION_TCB_SET_SPACE, 0, 2, 3);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(
        tcb,
        info,
        fault_ep,
        cspace_root_data,
        vspace_root_data,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// User context register file for x86_64 architecture (20 registers = 160 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserContext {
    pub rip: usize,
    pub rsp: usize,
    pub rflags: usize,
    pub rax: usize,
    pub rbx: usize,
    pub rcx: usize,
    pub rdx: usize,
    pub rsi: usize,
    pub rdi: usize,
    pub rbp: usize,
    pub r8: usize,
    pub r9: usize,
    pub r10: usize,
    pub r11: usize,
    pub r12: usize,
    pub r13: usize,
    pub r14: usize,
    pub r15: usize,
    pub fs_base: usize,
    pub gs_base: usize,
}

/// Write user registers to a target thread's TCB.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_write_registers`.
pub unsafe fn sel4_tcb_write_registers(
    tcb: usize,
    resume_target: bool,
    arch_flags: u8,
    regs: &UserContext,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let count = 20usize;
    let mr0 = (if resume_target { 1usize } else { 0usize }) | ((arch_flags as usize) << 8);
    let mr1 = count;
    let mr2 = regs.rip;
    let mr3 = regs.rsp;

    // Registers starting at rflags are copied into IPC buffer message registers.
    let reg_slice = core::slice::from_raw_parts(&regs.rflags as *const usize, 18);
    for (i, &val) in reg_slice.iter().enumerate() {
        ipc.msg[4 + i] = val;
    }

    let info = message_info_new(INVOCATION_TCB_WRITE_REGISTERS, 0, 0, 22);
    let (_dest, ret_info, ret_mr0, _, _, _) = sel4_syscall(
        tcb,
        info,
        mr0,
        mr1,
        mr2,
        mr3,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(ret_mr0)
    }
}

/// Map a Page Directory Pointer Table (PDPT) into a PML4.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_pdpt_map`.
pub unsafe fn sel4_x86_pdpt_map(
    pdpt: usize,
    pml4: usize,
    vaddr: usize,
    attr: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = pml4;
    let info = message_info_new(inv_x86_pdpt_map(), 0, 1, 2);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(pdpt, info, vaddr, attr, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Map a Page Directory (PD) into a PML4 / PDPT.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_directory_map`.
pub unsafe fn sel4_x86_page_directory_map(
    pd: usize,
    pml4: usize,
    vaddr: usize,
    attr: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = pml4;
    let info = message_info_new(inv_x86_page_directory_map(), 0, 1, 2);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(pd, info, vaddr, attr, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Map a Page Table (PT) into a PML4 / PD.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_table_map`.
pub unsafe fn sel4_x86_page_table_map(
    pt: usize,
    pml4: usize,
    vaddr: usize,
    attr: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = pml4;
    let info = message_info_new(inv_x86_page_table_map(), 0, 1, 2);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(pt, info, vaddr, attr, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Map a 4 KiB physical page into a VSpace.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_map`.
pub unsafe fn sel4_x86_page_map(
    frame: usize,
    vspace: usize,
    vaddr: usize,
    rights: usize,
    attr: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = vspace;
    let info = message_info_new(inv_x86_page_map(), 0, 1, 3);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(frame, info, vaddr, rights, attr, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Unmap a page frame from its VSpace.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_unmap`.
pub unsafe fn sel4_x86_page_unmap(frame: usize) -> Result<(), usize> {
    let info = message_info_new(inv_x86_page_unmap(), 0, 0, 0);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(frame, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Query the physical RAM address backing a 4 KiB frame capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_get_address`.
pub unsafe fn sel4_x86_page_get_address(frame: usize) -> Result<usize, usize> {
    let info = message_info_new(inv_x86_page_get_address(), 0, 0, 0);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(frame, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(mr0)
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Suspend thread execution.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_suspend`.
pub unsafe fn sel4_tcb_suspend(tcb_cap: usize) -> Result<(), usize> {
    let info = message_info_new(INVOCATION_TCB_SUSPEND, 0, 0, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Resume thread execution.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_resume`.
pub unsafe fn sel4_tcb_resume(tcb_cap: usize) -> Result<(), usize> {
    let info = message_info_new(INVOCATION_TCB_RESUME, 0, 0, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Bind a Notification capability to a TCB (`seL4_TCB_BindNotification`, label 13).
// SAFETY: Caller supplies valid TCB cap, Read-capable Notification cap, and mapped `IpcBuffer`.
pub unsafe fn sel4_tcb_bind_notification(
    tcb_cap: usize,
    ntfn_cap: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = ntfn_cap;
    let info = message_info_new(INVOCATION_TCB_BIND_NOTIFICATION, 0, 1, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, 0, 0, 0, 0);
    METER.tcb_bind_notification.fetch_add(1, Ordering::Relaxed);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Issue an seL4 X86 IOPort capability for a port range [first_port, last_port].
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_control_issue`.
pub unsafe fn sel4_x86_ioport_control_issue(
    ioport_control: usize,
    first_port: usize,
    last_port: usize,
    root_cnode: usize,
    dest_index: usize,
    dest_depth: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = root_cnode;
    let inv = inv_x86_ioport_control_issue();
    let info = message_info_new(inv, 0, 1, 4);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_control,
        info,
        first_port,
        last_port,
        dest_index,
        dest_depth,
    );
    if message_info_label(ret_info) == 0 {
        return Ok(());
    }
    // Runtime probe for KernelVTX=ON (X86PageMapEPT shifts ASID/IOPort/IRQ labels by +1).
    if !is_vtx_enabled() {
        let info_vtx = message_info_new(inv + 1, 0, 1, 4);
        ipc.caps_or_badges[0] = root_cnode;
        let (_d2, ret2, mr0_2, _, _, _) = sel4_syscall(
            ioport_control,
            info_vtx,
            first_port,
            last_port,
            dest_index,
            dest_depth,
        );
        if message_info_label(ret2) == 0 {
            set_vtx_enabled(true);
            return Ok(());
        }
        return Err(sel4_ret_err(ret2, mr0_2));
    }
    Err(sel4_ret_err(ret_info, mr0))
}

pub const INVOCATION_IRQ_ISSUE_IRQ_HANDLER: usize = 26;
pub const INVOCATION_IRQ_ACK: usize = 27;
pub const INVOCATION_IRQ_SET_HANDLER: usize = 28;
pub const INVOCATION_IRQ_CLEAR: usize = 29;
pub const INVOCATION_X86_IRQ_ISSUE_IOAPIC: usize = 51;

/// Mint an IRQHandler capability from IRQControl for an x86 IOAPIC pin (e.g. pin 1 keyboard, pin 12 mouse).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_control_get_ioapic`.
pub unsafe fn sel4_irq_control_get_ioapic(
    irq_control: usize,
    root_cnode: usize,
    dest_index: usize,
    dest_depth: usize,
    ioapic: usize,
    pin: usize,
    level: usize,
    polarity: usize,
    vector: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = root_cnode;
    ipc.msg[0] = dest_index;
    ipc.msg[1] = dest_depth;
    ipc.msg[2] = ioapic;
    ipc.msg[3] = pin;
    ipc.msg[4] = level;
    ipc.msg[5] = polarity;
    ipc.msg[6] = vector;
    let info = message_info_new(inv_x86_irq_issue_ioapic(), 0, 1, 7);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        irq_control,
        info,
        dest_index,
        dest_depth,
        ioapic,
        pin,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Mint an IRQHandler capability from IRQControl for an ISA IRQ vector (e.g. IRQ 1 keyboard, IRQ 12 mouse).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_control_get`.
pub unsafe fn sel4_irq_control_get(
    irq_control: usize,
    irq: usize,
    root_cnode: usize,
    dest_index: usize,
    dest_depth: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = root_cnode;
    let info = message_info_new(INVOCATION_IRQ_ISSUE_IRQ_HANDLER, 0, 1, 3);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        irq_control,
        info,
        irq,
        dest_index,
        dest_depth,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Set the Notification object which the kernel signals on interrupts for this IRQHandler.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_handler_set_notification`.
pub unsafe fn sel4_irq_handler_set_notification(
    irq_handler: usize,
    notification: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = notification;
    let info = message_info_new(INVOCATION_IRQ_SET_HANDLER, 0, 1, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        irq_handler,
        info,
        0,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Acknowledge an interrupt and re-enable it via IRQHandler capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_handler_ack`.
pub unsafe fn sel4_irq_handler_ack(irq_handler: usize) -> Result<(), usize> {
    let info = message_info_new(INVOCATION_IRQ_ACK, 0, 0, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        irq_handler,
        info,
        0,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Read 8-bit byte from an I/O port via seL4 IOPort capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_in8`.
pub unsafe fn sel4_x86_ioport_in8(
    ioport_cap: usize,
    port: u16,
) -> Result<u8, usize> {
    let info = message_info_new(inv_x86_ioport_in8(), 0, 0, 1);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_cap,
        info,
        port as usize,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok((mr0 & 0xFF) as u8)
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Write 8-bit byte to an I/O port via seL4 IOPort capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_out8`.
pub unsafe fn sel4_x86_ioport_out8(
    ioport_cap: usize,
    port: u16,
    val: u8,
) -> Result<(), usize> {
    let info = message_info_new(inv_x86_ioport_out8(), 0, 0, 2);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_cap,
        info,
        port as usize,
        val as usize,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Read 16-bit word from an I/O port via seL4 IOPort capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_in16`.
pub unsafe fn sel4_x86_ioport_in16(
    ioport_cap: usize,
    port: u16,
) -> Result<u16, usize> {
    let info = message_info_new(inv_x86_ioport_in16(), 0, 0, 1);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_cap,
        info,
        port as usize,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok((mr0 & 0xFFFF) as u16)
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Write 16-bit word to an I/O port via seL4 IOPort capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_out16`.
pub unsafe fn sel4_x86_ioport_out16(
    ioport_cap: usize,
    port: u16,
    val: u16,
) -> Result<(), usize> {
    let info = message_info_new(inv_x86_ioport_out16(), 0, 0, 2);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_cap,
        info,
        port as usize,
        val as usize,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Read 32-bit dword from an I/O port via seL4 IOPort capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_in32`.
pub unsafe fn sel4_x86_ioport_in32(
    ioport_cap: usize,
    port: u16,
) -> Result<u32, usize> {
    let info = message_info_new(inv_x86_ioport_in32(), 0, 0, 1);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_cap,
        info,
        port as usize,
        0,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok((mr0 & 0xFFFFFFFF) as u32)
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Write 32-bit dword to an I/O port via seL4 IOPort capability.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_out32`.
pub unsafe fn sel4_x86_ioport_out32(
    ioport_cap: usize,
    port: u16,
    val: u32,
) -> Result<(), usize> {
    let info = message_info_new(inv_x86_ioport_out32(), 0, 0, 2);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        ioport_cap,
        info,
        port as usize,
        val as usize,
        0,
        0,
    );
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Map an IO Page Table into an IOSpace capability at `ioaddr`.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_io_page_table_map`.
pub unsafe fn sel4_x86_io_page_table_map(
    io_page_table: usize,
    iospace: usize,
    ioaddr: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = iospace;
    let info = message_info_new(INVOCATION_X86_IO_PAGE_TABLE_MAP, 0, 1, 1);
    let (_dest, ret_info, mr0, _, _, _) = sel4_syscall(io_page_table, info, ioaddr, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(sel4_ret_err(ret_info, mr0))
    }
}

/// Map a 4 KiB RAM frame into an IOSpace capability at `ioaddr` with permissions `rights`.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_map_io`.
pub unsafe fn sel4_x86_page_map_io(
    frame: usize,
    iospace: usize,
    rights: usize,
    ioaddr: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ipc.caps_or_badges[0] = iospace;
    let info = message_info_new(INVOCATION_X86_PAGE_MAP_IO, 0, 1, 2);
    let (_dest, ret_info, _mr0, _, _, _) = sel4_syscall(frame, info, rights, ioaddr, 0, 0);
    let label = message_info_label(ret_info);
    if label == 0 {
        Ok(())
    } else {
        Err(label)
    }
}

/// Derive a PCI-device-specific IOSpace capability from master IOSpace.
// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `mint_device_iospace`.
pub unsafe fn mint_device_iospace(
    master_iospace: usize,
    domain_id: u16,
    pci_bus: u8,
    pci_dev: u8,
    pci_fun: u8,
    dest_cnode: usize,
    dest_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let cap_data = ((domain_id as usize) << 16)
        | ((pci_bus as usize) << 8)
        | ((pci_dev as usize) << 3)
        | (pci_fun as usize);
    sel4_cnode_mint(
        dest_cnode,
        dest_slot,
        64,
        CAP_INIT_THREAD_CNODE,
        master_iospace,
        64,
        7,
        cap_data,
        ipc,
    )
}
