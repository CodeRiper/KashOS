//! seL4 microkernel system call wrappers for x86_64 ABI.

use crate::bootinfo::IpcBuffer;

/// Invocation label constants from seL4 invocation.h.
pub const INVOCATION_UNTYPED_RETYPE: usize = 1;
pub const INVOCATION_TCB_READ_REGISTERS: usize = 2;
pub const INVOCATION_TCB_WRITE_REGISTERS: usize = 3;
pub const INVOCATION_TCB_CONFIGURE: usize = 5;
pub const INVOCATION_TCB_SET_PRIORITY: usize = 6;
pub const INVOCATION_TCB_SUSPEND: usize = 11;
pub const INVOCATION_TCB_RESUME: usize = 12;
pub const INVOCATION_CNODE_COPY: usize = 20;
pub const INVOCATION_CNODE_MINT: usize = 21;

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

/// Root CNode capability slot indices.
pub const CAP_INIT_THREAD_TCB: usize = 1;
pub const CAP_INIT_THREAD_CNODE: usize = 2;
pub const CAP_INIT_THREAD_VSPACE: usize = 3;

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

#[no_mangle]
static mut SYSCALL_SAVED_RSP: usize = 0;

/// Invoke a capability via seL4_SysCall (-1) per x86_64 seL4 ABI.
///
/// RSP is preserved in SYSCALL_SAVED_RSP across the syscall invocation.
#[inline(always)]
pub unsafe fn sel4_syscall(
    dest: usize,
    info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) -> (usize, usize, usize, usize, usize, usize) {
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

/// Perform `seL4_Untyped_Retype` on an untyped memory capability.
pub unsafe fn sel4_untyped_retype(
    untyped_cap: usize,
    obj_type: usize,
    size_bits: usize,
    root_cnode: usize,
    dest_offset: usize,
    num_objects: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    // Extra capability 0 in IPC buffer is the destination CNode.
    ipc.caps_or_badges[0] = root_cnode;
    // Syscall arguments 4 and 5 are placed in the IPC buffer message registers.
    ipc.msg[4] = dest_offset; // node_offset
    ipc.msg[5] = num_objects; // node_window / num_objects

    // seL4_MessageInfo: label=1, caps_unwrapped=0, extra_caps=1, length=6
    let info = message_info_new(INVOCATION_UNTYPED_RETYPE, 0, 1, 6);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(
        untyped_cap,
        info,
        obj_type,   // MR0: newType
        size_bits,  // MR1: userObjSize
        0,          // MR2: nodeIndex
        0,          // MR3: nodeDepth
    );

    let err_label = message_info_label(ret_info);
    if err_label == 0 {
        Ok(())
    } else {
        Err(mr0)
    }
}

/// Set thread execution priority.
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
        Err(mr0)
    }
}

/// Copy a capability from `src_root[src_index]` into `dest_cnode[dest_index]`.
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

    let info = message_info_new(INVOCATION_CNODE_COPY, 0, 1, 5);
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
        Err(mr0)
    }
}

/// Suspend thread execution.
pub unsafe fn sel4_tcb_suspend(tcb_cap: usize) -> Result<(), usize> {
    let info = message_info_new(INVOCATION_TCB_SUSPEND, 0, 0, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(mr0)
    }
}

/// Resume thread execution.
pub unsafe fn sel4_tcb_resume(tcb_cap: usize) -> Result<(), usize> {
    let info = message_info_new(INVOCATION_TCB_RESUME, 0, 0, 0);
    let (_dest, ret_info, mr0, _mr1, _mr2, _mr3) = sel4_syscall(tcb_cap, info, 0, 0, 0, 0);
    if message_info_label(ret_info) == 0 {
        Ok(())
    } else {
        Err(mr0)
    }
}
