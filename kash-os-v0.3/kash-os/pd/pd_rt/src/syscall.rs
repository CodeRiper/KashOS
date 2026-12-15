//! Native seL4 x86_64 syscall ABI wrappers shared by rootserver and spawned PDs.

pub const IPC_BUFFER_VADDR: usize = 0x1800_0000;

/// Invocation label constants from seL4 invocation.h.
pub const INVOCATION_UNTYPED_RETYPE: usize = 1;
pub const INVOCATION_TCB_READ_REGISTERS: usize = 2;
pub const INVOCATION_TCB_WRITE_REGISTERS: usize = 3;
pub const INVOCATION_TCB_CONFIGURE: usize = 5;
pub const INVOCATION_TCB_SET_PRIORITY: usize = 6;
pub const INVOCATION_TCB_SET_SPACE: usize = 10;
pub const INVOCATION_TCB_SUSPEND: usize = 11;
pub const INVOCATION_TCB_RESUME: usize = 12;
pub const INVOCATION_CNODE_REVOKE: usize = 17;
pub const INVOCATION_CNODE_DELETE: usize = 18;
pub const INVOCATION_CNODE_COPY: usize = 20;
pub const INVOCATION_CNODE_MINT: usize = 21;
pub const INVOCATION_X86_PDPT_MAP: usize = 33;
pub const INVOCATION_X86_PAGE_DIRECTORY_MAP: usize = 35;
pub const INVOCATION_X86_PAGE_TABLE_MAP: usize = 37;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub static TOTAL_INVOCATIONS: AtomicU64 = AtomicU64::new(0);
pub static INVOCATIONS_CALL: AtomicU64 = AtomicU64::new(0);
pub static INVOCATIONS_SEND: AtomicU64 = AtomicU64::new(0);
pub static INVOCATIONS_RECV: AtomicU64 = AtomicU64::new(0);
pub static INVOCATIONS_REPLY_RECV: AtomicU64 = AtomicU64::new(0);
pub static INVOCATIONS_REPLY: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub fn record_invocation(info: usize, kind: u8) {
    TOTAL_INVOCATIONS.fetch_add(1, Ordering::Relaxed);
    match kind {
        1 => { INVOCATIONS_CALL.fetch_add(1, Ordering::Relaxed); }
        2 => { INVOCATIONS_SEND.fetch_add(1, Ordering::Relaxed); }
        3 => { INVOCATIONS_RECV.fetch_add(1, Ordering::Relaxed); }
        4 => { INVOCATIONS_REPLY_RECV.fetch_add(1, Ordering::Relaxed); }
        5 => { INVOCATIONS_REPLY.fetch_add(1, Ordering::Relaxed); }
        _ => {}
    }
}

pub fn get_invocation_stats() -> (u64, u64, u64, u64, u64, u64) {
    (
        TOTAL_INVOCATIONS.load(Ordering::Relaxed),
        INVOCATIONS_CALL.load(Ordering::Relaxed),
        INVOCATIONS_SEND.load(Ordering::Relaxed),
        INVOCATIONS_RECV.load(Ordering::Relaxed),
        INVOCATIONS_REPLY_RECV.load(Ordering::Relaxed),
        INVOCATIONS_REPLY.load(Ordering::Relaxed),
    )
}

static IOMMU_ACTIVE: AtomicBool = AtomicBool::new(false);
static SMP_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn set_smp_enabled(enabled: bool) {
    SMP_ACTIVE.store(enabled, Ordering::Release);
}

pub fn is_smp_enabled() -> bool {
    SMP_ACTIVE.load(Ordering::Acquire)
}

#[inline(always)]
pub fn smp_offset() -> usize {
    if is_smp_enabled() { 1 } else { 0 }
}

#[inline(always)]
pub fn inv_cnode_mint() -> usize {
    21 + smp_offset()
}

pub fn set_iommu_enabled(enabled: bool) {
    IOMMU_ACTIVE.store(enabled, Ordering::Release);
}

pub fn is_iommu_enabled() -> bool {
    IOMMU_ACTIVE.load(Ordering::Acquire)
}

#[inline(always)]
pub fn inv_ioport_in8() -> usize { if is_iommu_enabled() { 48 } else { 45 } }
#[inline(always)]
pub fn inv_ioport_in16() -> usize { if is_iommu_enabled() { 49 } else { 46 } }
#[inline(always)]
pub fn inv_ioport_in32() -> usize { if is_iommu_enabled() { 50 } else { 47 } }
#[inline(always)]
pub fn inv_ioport_out8() -> usize { if is_iommu_enabled() { 51 } else { 48 } }
#[inline(always)]
pub fn inv_ioport_out16() -> usize { if is_iommu_enabled() { 52 } else { 49 } }
#[inline(always)]
pub fn inv_ioport_out32() -> usize { if is_iommu_enabled() { 53 } else { 50 } }
#[inline(always)]
pub fn inv_page_get_address() -> usize { if is_iommu_enabled() { 44 } else { 41 } }

pub const INVOCATION_X86_PAGE_MAP: usize = 39;
pub const INVOCATION_X86_PAGE_UNMAP: usize = 40;
pub const INVOCATION_X86_PAGE_GET_ADDRESS: usize = 41;
pub const INVOCATION_X86_ASID_POOL_ASSIGN: usize = 43;
pub const INVOCATION_X86_IOPORT_CONTROL_ISSUE: usize = 44;
pub const INVOCATION_X86_IOPORT_IN8: usize = 45;
pub const INVOCATION_X86_IOPORT_IN16: usize = 46;
pub const INVOCATION_X86_IOPORT_IN32: usize = 47;
pub const INVOCATION_X86_IOPORT_OUT8: usize = 48;
pub const INVOCATION_X86_IOPORT_OUT16: usize = 49;
pub const INVOCATION_X86_IOPORT_OUT32: usize = 50;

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

/// Native seL4 IPC Buffer structure (matches `libsel4` `seL4_IPCBuffer`).
#[repr(C)]
pub struct IpcBuffer {
    pub tag: usize,
    pub msg: [usize; 120],
    pub user_data: usize,
    pub caps_or_badges: [usize; 3],
    pub receive_cnode: usize,
    pub receive_index: usize,
    pub receive_depth: usize,
}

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

#[inline(always)]
pub const fn message_info_new(
    label: usize,
    caps_unwrapped: usize,
    extra_caps: usize,
    length: usize,
) -> usize {
    ((label & 0xFFFFFFFFFFFFF) << 12)
        | ((caps_unwrapped & 0x7) << 9)
        | ((extra_caps & 0x3) << 7)
        | (length & 0x7F)
}

#[inline(always)]
pub const fn message_info_label(info: usize) -> usize {
    (info >> 12) & 0xFFFFFFFFFFFFF
}

#[inline(always)]
pub const fn message_info_length(info: usize) -> usize {
    info & 0x7F
}

/// Emit a single byte via `seL4_SysDebugPutChar` (`-9`).
#[inline(always)]
pub fn sel4_debug_put_char(c: u8) {
    // SAFETY: seL4 x86_64 syscall ABI via syscall instruction preserving rsp in r12.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            in("rdx") -9isize,
            in("rdi") c as usize,
            in("rsi") 0usize,
            in("r10") 0usize,
            in("r8")  0usize,
            in("r9")  0usize,
            in("r15") 0usize,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
}

/// Invoke / Call a capability or endpoint via `seL4_SysCall` (`-1`).
///
/// # Safety
/// Caller must provide valid CPtr and configured IPC buffer if `length > 4` or `extra_caps > 0`.
#[inline(always)]
pub unsafe fn sel4_call(
    dest: usize,
    info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    record_invocation(info, 1);
    let mut out_dest = dest;
    let mut out_info = info;
    let mut out_mr0 = mr0;
    let mut out_mr1 = mr1;
    let mut out_mr2 = mr2;
    let mut out_mr3 = mr3;

    // SAFETY: Follows x86_64 seL4 `syscall` register ABI; `r12` preserves `rsp` across non-MCS fastsyscall.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            inout("rdx") -1isize => _,
            inout("rdi") out_dest,
            inout("rsi") out_info,
            inout("r10") out_mr0,
            inout("r8")  out_mr1,
            inout("r9")  out_mr2,
            inout("r15") out_mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
    (out_dest, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Reply to current caller and atomically wait for next IPC via `seL4_SysReplyRecv` (`-2`).
///
/// # Safety
/// Must be called from a domain owning receive rights on `ep_cap`.
#[inline(always)]
pub unsafe fn sel4_reply_recv(
    ep_cap: usize,
    reply_info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    record_invocation(reply_info, 4);
    let mut out_badge = ep_cap;
    let mut out_info = reply_info;
    let mut out_mr0 = mr0;
    let mut out_mr1 = mr1;
    let mut out_mr2 = mr2;
    let mut out_mr3 = mr3;

    // SAFETY: Follows x86_64 seL4 `SysReplyRecv (-2)` ABI; `r12` preserves `rsp`.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            inout("rdx") -2isize => _,
            inout("rdi") out_badge,
            inout("rsi") out_info,
            inout("r10") out_mr0,
            inout("r8")  out_mr1,
            inout("r9")  out_mr2,
            inout("r15") out_mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
    (out_badge, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Wait/receive on an endpoint (`seL4_SysRecv`, `-5`).
///
/// # Safety
/// Caller must hold Receive capability at `src`.
#[inline(always)]
pub unsafe fn sel4_recv(src: usize) -> (usize, usize, usize, usize, usize, usize) {
    record_invocation(0, 3);
    let mut out_badge = src;
    let mut out_info = 0usize;
    let mut out_mr0 = 0usize;
    let mut out_mr1 = 0usize;
    let mut out_mr2 = 0usize;
    let mut out_mr3 = 0usize;

    // SAFETY: Follows x86_64 seL4 `SysRecv (-5)` ABI; `r12` preserves `rsp`.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            inout("rdx") -5isize => _,
            inout("rdi") out_badge,
            inout("rsi") out_info,
            inout("r10") out_mr0,
            inout("r8")  out_mr1,
            inout("r9")  out_mr2,
            inout("r15") out_mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
    (out_badge, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Non-blocking receive on an endpoint (`seL4_SysNBRecv`, `-8`).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_nbrecv`.
pub unsafe fn sel4_nbrecv(src: usize) -> (usize, usize, usize, usize, usize, usize) {
    record_invocation(0, 3);
    let mut out_badge = src;
    let mut out_info = 0usize;
    let mut out_mr0 = 0usize;
    let mut out_mr1 = 0usize;
    let mut out_mr2 = 0usize;
    let mut out_mr3 = 0usize;

    // SAFETY: Follows x86_64 seL4 `SysNBRecv (-8)` ABI; `r12` preserves `rsp`.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            inout("rdx") -8isize => _,
            inout("rdi") out_badge,
            inout("rsi") out_info,
            inout("r10") out_mr0,
            inout("r8")  out_mr1,
            inout("r9")  out_mr2,
            inout("r15") out_mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
    (out_badge, out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Yield the current thread's remaining timeslice (`seL4_SysYield`, `-7`).
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_yield`.
#[inline(always)]
pub unsafe fn sel4_yield() {
    // SAFETY: seL4 x86_64 syscall ABI via syscall instruction preserving rsp in r12.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            inout("rdx") -7isize => _,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
}

/// Wait on a notification object (`seL4_Wait` / `seL4_Recv`). Returns badge.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_wait`.
#[inline(always)]
pub unsafe fn sel4_wait(ntfn: usize) -> usize {
    let (badge, _, _, _, _, _) = sel4_recv(ntfn);
    badge
}

/// Acknowledge an IRQ via `seL4_IRQHandler_Ack` invocation.
// SAFETY: Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_handler_ack`.
#[inline(always)]
pub unsafe fn sel4_irq_handler_ack(irq_handler: usize) -> Result<(), usize> {
    let info = message_info_new(27, 0, 0, 0); // INVOCATION_IRQ_ACK = 27
    let (_dest, ret_info, _mr0, _, _, _) = sel4_call(irq_handler, info, 0, 0, 0, 0);
    let label = message_info_label(ret_info);
    if label == 0 {
        Ok(())
    } else {
        Err(label)
    }
}

/// Send an IPC message (`seL4_SysSend`, `-3`).
///
/// # Safety
/// Caller must hold Send capability at `dest`.
#[inline(always)]
pub unsafe fn sel4_send(dest: usize, info: usize, mr0: usize, mr1: usize, mr2: usize, mr3: usize) {
    record_invocation(info, 2);
    // SAFETY: Follows x86_64 seL4 `SysSend (-3)` ABI; `r12` preserves `rsp`.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            in("rdx") -3isize,
            in("rdi") dest,
            in("rsi") info,
            in("r10") mr0,
            in("r8")  mr1,
            in("r9")  mr2,
            in("r15") mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
}

/// Non-blocking send an IPC message (`seL4_SysNBSend`, `-4`).
///
/// # Safety
/// Caller must hold Send capability at `dest`.
#[inline(always)]
pub unsafe fn sel4_nbsend(dest: usize, info: usize, mr0: usize, mr1: usize, mr2: usize, mr3: usize) {
    record_invocation(info, 1);
    // SAFETY: Follows x86_64 seL4 `SysNBSend (-4)` ABI; `r12` preserves `rsp`.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            in("rdx") -4isize,
            in("rdi") dest,
            in("rsi") info,
            in("r10") mr0,
            in("r8")  mr1,
            in("r9")  mr2,
            in("r15") mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
}

/// Reply to caller (`seL4_SysReply`, `-6`).
///
/// # Safety
/// Valid only when holding an implicit caller reply capability.
#[inline(always)]
pub unsafe fn sel4_reply(info: usize, mr0: usize, mr1: usize, mr2: usize, mr3: usize) {
    record_invocation(info, 5);
    // SAFETY: Follows x86_64 seL4 `SysReply (-6)` ABI; `r12` preserves `rsp`.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "syscall",
            "mov rsp, r12",
            in("rdx") -6isize,
            in("rsi") info,
            in("r10") mr0,
            in("r8")  mr1,
            in("r9")  mr2,
            in("r15") mr3,
            out("r12") _,
            out("rcx") _,
            out("r11") _,
            out("rax") _,
            options(nostack),
        );
    }
}

/// Read 8-bit port via an X86 IOPort capability.
///
/// # Safety
/// Caller must hold IOPort cap covering `port`.
pub unsafe fn sel4_x86_ioport_in8(ioport_cap: usize, port: u16) -> Result<u8, usize> {
    let inv = inv_ioport_in8();
    let info = message_info_new(inv, 0, 0, 1);
    let (_dest, ret_info, mr0, _, _, _) = unsafe { sel4_call(ioport_cap, info, port as usize, 0, 0, 0) };
    if message_info_label(ret_info) == 0 {
        return Ok((mr0 & 0xFF) as u8);
    }
    // Auto-detect IOMMU: if standard invocation failed on first try, probe alternate
    let alt_inv = if inv == 45 { 48 } else { 45 };
    let info_alt = message_info_new(alt_inv, 0, 0, 1);
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (_dest, ret_info_alt, mr0_alt, _, _, _) = unsafe { sel4_call(ioport_cap, info_alt, port as usize, 0, 0, 0) };
    let err_alt = message_info_label(ret_info_alt);
    if err_alt == 0 {
        set_iommu_enabled(alt_inv == 48);
        Ok((mr0_alt & 0xFF) as u8)
    } else {
        Err(err_alt)
    }
}

/// Write 8-bit port via an X86 IOPort capability.
///
/// # Safety
/// Caller must hold IOPort cap covering `port`.
pub unsafe fn sel4_x86_ioport_out8(ioport_cap: usize, port: u16, val: u8) -> Result<(), usize> {
    let inv = inv_ioport_out8();
    let info = message_info_new(inv, 0, 0, 2);
    let (_dest, ret_info, _mr0, _, _, _) =
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe { sel4_call(ioport_cap, info, port as usize, val as usize, 0, 0) };
    if message_info_label(ret_info) == 0 {
        return Ok(());
    }
    let alt_inv = if inv == 48 { 51 } else { 48 };
    let info_alt = message_info_new(alt_inv, 0, 0, 2);
    let (_dest, ret_info_alt, _mr0_alt, _, _, _) =
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe { sel4_call(ioport_cap, info_alt, port as usize, val as usize, 0, 0) };
    let err_alt = message_info_label(ret_info_alt);
    if err_alt == 0 {
        set_iommu_enabled(alt_inv == 51);
        Ok(())
    } else {
        Err(err_alt)
    }
}

/// Read 16-bit port via an X86 IOPort capability.
///
/// # Safety
/// Caller must hold IOPort cap covering `port..=port+1`.
pub unsafe fn sel4_x86_ioport_in16(ioport_cap: usize, port: u16) -> Result<u16, usize> {
    let inv = inv_ioport_in16();
    let info = message_info_new(inv, 0, 0, 1);
    let (_dest, ret_info, mr0, _, _, _) = unsafe { sel4_call(ioport_cap, info, port as usize, 0, 0, 0) };
    if message_info_label(ret_info) == 0 {
        return Ok((mr0 & 0xFFFF) as u16);
    }
    let alt_inv = if inv == 46 { 49 } else { 46 };
    let info_alt = message_info_new(alt_inv, 0, 0, 1);
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (_dest, ret_info_alt, mr0_alt, _, _, _) = unsafe { sel4_call(ioport_cap, info_alt, port as usize, 0, 0, 0) };
    let err_alt = message_info_label(ret_info_alt);
    if err_alt == 0 {
        set_iommu_enabled(alt_inv == 49);
        Ok((mr0_alt & 0xFFFF) as u16)
    } else {
        Err(err_alt)
    }
}

/// Write 16-bit port via an X86 IOPort capability.
///
/// # Safety
/// Caller must hold IOPort cap covering `port..=port+1`.
pub unsafe fn sel4_x86_ioport_out16(ioport_cap: usize, port: u16, val: u16) -> Result<(), usize> {
    let inv = inv_ioport_out16();
    let info = message_info_new(inv, 0, 0, 2);
    let (_dest, ret_info, _mr0, _, _, _) =
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe { sel4_call(ioport_cap, info, port as usize, val as usize, 0, 0) };
    if message_info_label(ret_info) == 0 {
        return Ok(());
    }
    let alt_inv = if inv == 49 { 52 } else { 49 };
    let info_alt = message_info_new(alt_inv, 0, 0, 2);
    let (_dest, ret_info_alt, _mr0_alt, _, _, _) =
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe { sel4_call(ioport_cap, info_alt, port as usize, val as usize, 0, 0) };
    let err_alt = message_info_label(ret_info_alt);
    if err_alt == 0 {
        set_iommu_enabled(alt_inv == 52);
        Ok(())
    } else {
        Err(err_alt)
    }
}

/// Read 32-bit port via an X86 IOPort capability.
///
/// # Safety
/// Caller must hold IOPort cap covering `port..=port+3`.
pub unsafe fn sel4_x86_ioport_in32(ioport_cap: usize, port: u16) -> Result<u32, usize> {
    let inv = inv_ioport_in32();
    let info = message_info_new(inv, 0, 0, 1);
    let (_dest, ret_info, mr0, _, _, _) = unsafe { sel4_call(ioport_cap, info, port as usize, 0, 0, 0) };
    if message_info_label(ret_info) == 0 {
        return Ok(mr0 as u32);
    }
    let alt_inv = if inv == 47 { 50 } else { 47 };
    let info_alt = message_info_new(alt_inv, 0, 0, 1);
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (_dest, ret_info_alt, mr0_alt, _, _, _) = unsafe { sel4_call(ioport_cap, info_alt, port as usize, 0, 0, 0) };
    let err_alt = message_info_label(ret_info_alt);
    if err_alt == 0 {
        set_iommu_enabled(alt_inv == 50);
        Ok(mr0_alt as u32)
    } else {
        Err(err_alt)
    }
}

/// Write 32-bit port via an X86 IOPort capability.
///
/// # Safety
/// Caller must hold IOPort cap covering `port..=port+3`.
pub unsafe fn sel4_x86_ioport_out32(ioport_cap: usize, port: u16, val: u32) -> Result<(), usize> {
    let inv = inv_ioport_out32();
    let info = message_info_new(inv, 0, 0, 2);
    let (_dest, ret_info, _mr0, _, _, _) =
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe { sel4_call(ioport_cap, info, port as usize, val as usize, 0, 0) };
    if message_info_label(ret_info) == 0 {
        return Ok(());
    }
    let alt_inv = if inv == 50 { 53 } else { 50 };
    let info_alt = message_info_new(alt_inv, 0, 0, 2);
    let (_dest, ret_info_alt, _mr0_alt, _, _, _) =
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe { sel4_call(ioport_cap, info_alt, port as usize, val as usize, 0, 0) };
    let err_alt = message_info_label(ret_info_alt);
    if err_alt == 0 {
        set_iommu_enabled(alt_inv == 53);
        Ok(())
    } else {
        Err(err_alt)
    }
}

/// Query physical address backing an X86 page capability held in this PD's CNode.
///
/// # Safety
/// `page_cap` must be a valid CPtr to an X86 4K or LargePage capability.
pub unsafe fn sel4_x86_page_get_address(page_cap: usize) -> Result<usize, usize> {
    let inv = inv_page_get_address();
    let info = message_info_new(inv, 0, 0, 0);
    let (_dest, ret_info, mr0, _, _, _) = unsafe { sel4_call(page_cap, info, 0, 0, 0, 0) };
    let label = message_info_label(ret_info);
    if label == 0 {
        Ok(mr0)
    } else {
        Err(label)
    }
}

/// Configure a TCB's CSpace, VSpace, fault endpoint, and IPC buffer frame simultaneously.
///
/// # Safety
/// Caller must hold valid TCB, CNode, PML4, and 4K frame capabilities, with `buffer_vaddr` mapped into `vspace_root`.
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
    // SAFETY: Matches `decodeTCBConfigure` non-MCS argument order (`faultEP`, `cRootData`, `vRootData`, `bufferAddr`).
    let (_dest, ret_info, _mr0, _, _, _) = unsafe {
        sel4_call(
            tcb,
            info,
            fault_ep,
            cspace_root_data,
            vspace_root_data,
            buffer_vaddr,
        )
    };
    let label = message_info_label(ret_info);
    if label == 0 {
        Ok(())
    } else {
        Err(label)
    }
}

/// Perform `seL4_CNode_Mint` on a CNode capability.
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
    let (_dest, ret_info, _mr0, _, _, _) = sel4_call(
        dest_cnode,
        info,
        dest_index,
        dest_depth,
        src_index,
        src_depth,
    );

    let err_label = message_info_label(ret_info);
    if err_label == 0 {
        Ok(())
    } else {
        Err(err_label)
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
    ipc.caps_or_badges[0] = root_cnode;
    ipc.msg[4] = dest_offset;
    ipc.msg[5] = num_objects;

    let info = message_info_new(INVOCATION_UNTYPED_RETYPE, 0, 1, 6);
    let (_dest, ret_info, _mr0, _, _, _) = sel4_call(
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
        Err(err_label)
    }
}

