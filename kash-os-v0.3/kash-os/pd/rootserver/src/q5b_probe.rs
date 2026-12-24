//! Q5b real CPL3 Linux personality verification probe (selftest-only).
//! Requires seL4 kernel patch `0005-x86_64-Add-per-thread-seL4_TCBFlag_linuxPersonality-.patch`
//! (`seL4_TCBFlag_linuxPersonality = 0x2` via `TCB_SetFlags = 16`, `TCB_SetTLSBase = 15`).

use crate::bootinfo::IpcBuffer;
use crate::elf_spawn::ROOT_SCRATCH_VADDR;
use crate::syscall::*;

/// Minimal unmodified x86_64 Linux CPL3 stub (zero seL4 awareness, zero `rdx=-1`):
///  1. `SYS_arch_prctl(ARCH_SET_FS=0x1002, tls_addr=0x1002800)`
///  2. `mov rax, qword ptr fs:[0]` -> stores into `rbx` (verifies `%fs:` TLS read!)
///  3. `SYS_write(1, 0x1000080, 10)` -> `"Q5B_HELLO\n"` (tests `rdx=10` with ZERO seL4 collision!)
///  4. `SYS_exit(42)` -> exits cleanly with `rdi=42` (`rbx` carries TLS magic readback!)
static LINUX_Q5B_CODE: &[u8] = &[
    // 0x00: mov eax, 158 (SYS_arch_prctl)
    0xb8, 0x9e, 0x00, 0x00, 0x00,
    // 0x05: mov edi, 0x1002 (ARCH_SET_FS)
    0xbf, 0x02, 0x10, 0x00, 0x00,
    // 0x0a: mov esi, 0x1002800 (TLS page addr inside child stack frame)
    0xbe, 0x00, 0x28, 0x00, 0x01,
    // 0x0f: syscall
    0x0f, 0x05,
    // 0x11: mov rbx, qword ptr fs:[0] (reads 0xCAFEBABE12345678 from %fs:0!)
    0x64, 0x48, 0x8b, 0x1c, 0x25, 0x00, 0x00, 0x00, 0x00,
    // 0x1a: mov eax, 1 (SYS_write)
    0xb8, 0x01, 0x00, 0x00, 0x00,
    // 0x1f: mov edi, 1 (stdout)
    0xbf, 0x01, 0x00, 0x00, 0x00,
    // 0x24: mov esi, 0x1000080 ("Q5B_HELLO\n")
    0xbe, 0x80, 0x00, 0x00, 0x01,
    // 0x29: mov edx, 10 (length — collides with seL4 rdx=-1 without patch 0005!)
    0xba, 0x0a, 0x00, 0x00, 0x00,
    // 0x2e: syscall
    0x0f, 0x05,
    // 0x30: mov eax, 202 (SYS_futex / any Linux syscall with rdx=-1 -> collides with seL4 SysCall without patch 0005!)
    0xb8, 0xca, 0x00, 0x00, 0x00,
    // 0x35: mov rdx, -1 (48 c7 c2 ff ff ff ff)
    0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff,
    // 0x3c: syscall
    0x0f, 0x05,
    // 0x3e: mov eax, 60 (SYS_exit)
    0xb8, 0x3c, 0x00, 0x00, 0x00,
    // 0x43: mov edi, 42
    0xbf, 0x2a, 0x00, 0x00, 0x00,
    // 0x48: syscall
    0x0f, 0x05,
    // 0x4a: pause; jmp -4
    0xf3, 0x90, 0xeb, 0xfc,
];

const TLS_MAGIC: u64 = 0xCAFE_BABE_1234_5678;

/// Run the live Q5b CPL3 Linux-personality probe and return true if all 3 syscalls succeeded.
// SAFETY: Single-threaded rootserver init with valid `untyped_cap`, `dest_slot`, and `ipc`.
pub unsafe fn run_q5b_probe(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> bool {
    let slot_start = *dest_slot;
    let ep = *dest_slot; *dest_slot += 1;
    let cnode = *dest_slot; *dest_slot += 1;
    let tcb = *dest_slot; *dest_slot += 1;
    let pml4 = *dest_slot; *dest_slot += 1;
    let pdpt = *dest_slot; *dest_slot += 1;
    let pd = *dest_slot; *dest_slot += 1;
    let pt = *dest_slot; *dest_slot += 1;
    let code_frame = *dest_slot; *dest_slot += 1;
    let stack_frame = *dest_slot; *dest_slot += 1;

    let alloc_ok = crate::meminfo::alloc_endpoint(ep, ipc).is_ok()
        && crate::meminfo::alloc_cnode_obj(8, cnode, ipc).is_ok()
        && crate::meminfo::alloc_tcb_obj(tcb, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X64_PML4, pml4, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X86_PDPT, pdpt, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_DIR, pd, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc).is_ok()
        && crate::meminfo::alloc_4k(code_frame, crate::meminfo::MemCategory::PdImages, ipc).is_ok()
        && crate::meminfo::alloc_4k(stack_frame, crate::meminfo::MemCategory::KernelObjects, ipc).is_ok();
    if !alloc_ok {
        println!("[q5b] FAIL: object alloc failed");
        let _ = untyped_cap;
        return false;
    }

    let setup_ok = sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, pml4, ipc).is_ok()
        && sel4_x86_pdpt_map(pdpt, pml4, 0x1000000, 0, ipc).is_ok()
        && sel4_x86_page_directory_map(pd, pml4, 0x1000000, 0, ipc).is_ok()
        && sel4_x86_page_table_map(pt, pml4, 0x1000000, 0, ipc).is_ok();
    if !setup_ok {
        println!("[q5b] FAIL: paging setup failed");
        return false;
    }

    // Write Linux stub at 0x00 and "Q5B_HELLO\n" at 0x80 inside code_frame
    if sel4_x86_page_map(code_frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 7, 0, ipc).is_err() {
        return false;
    }
    core::ptr::write_bytes(ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    core::ptr::copy_nonoverlapping(LINUX_Q5B_CODE.as_ptr(), ROOT_SCRATCH_VADDR as *mut u8, LINUX_Q5B_CODE.len());
    let msg = b"Q5B_HELLO\n";
    core::ptr::copy_nonoverlapping(msg.as_ptr(), (ROOT_SCRATCH_VADDR + 0x80) as *mut u8, msg.len());
    let _ = sel4_x86_page_unmap(code_frame);

    // Seed TLS_MAGIC at offset 0x800 of stack_frame (child VA 0x1002800)
    if sel4_x86_page_map(stack_frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 7, 0, ipc).is_err() {
        return false;
    }
    core::ptr::write_bytes(ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    core::ptr::write_unaligned((ROOT_SCRATCH_VADDR + 0x800) as *mut u64, TLS_MAGIC);
    let _ = sel4_x86_page_unmap(stack_frame);

    let _ = sel4_x86_page_map(code_frame, pml4, 0x1000000, 7, 0, ipc);
    let _ = sel4_x86_page_map(stack_frame, pml4, 0x1002000, 7, 0, ipc);
    let _ = sel4_cnode_mint(cnode, 1, 8, CAP_INIT_THREAD_CNODE, ep, 64, 7, 0x5B01, ipc);
    let _ = sel4_tcb_set_space(tcb, 1, cnode, 56, pml4, 0, ipc);
    let _ = sel4_tcb_set_priority(tcb, CAP_INIT_THREAD_TCB, 250, ipc);

    // Enable patch 0005 per-thread Linux personality bit (`seL4_TCBFlag_linuxPersonality = 0x2`)
    let flags_res = sel4_tcb_set_flags(tcb, 0, 0x2, ipc);
    if flags_res.is_err() {
        println!("[q5b] TCB_SetFlags(0x2) rejected err={:?} (kernel patch 0005 absent)", flags_res);
        for s in (slot_start..*dest_slot).rev() {
            let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
        }
        *dest_slot = slot_start;
        return false;
    }

    let mut regs = UserContext::default();
    regs.rip = 0x1000000;
    regs.rsp = 0x1002700;
    regs.rflags = 0x202;
    let _ = sel4_tcb_write_registers(tcb, false, 0, &regs, ipc);
    let _ = sel4_tcb_resume(tcb);

    let mut got_arch_prctl = false;
    let mut got_write_rdx_ok = false;
    let mut got_fs_magic = false;
    let mut got_rdx_neg1_trapped = false;
    let mut got_exit_42 = false;
    let mut got_rsp_ok = true;
    let mut seen_syscalls = 0usize;

    for _step in 0..6 {
        let (_b, info, mr0, mr1, mr2, mr3) = sel4_recv(ep);
        let lbl = message_info_label(info);
        // seL4_Fault_UnknownSyscall == 2; registers layout per SYSCALL_MESSAGE:
        // msg[0]=RAX, [1]=RBX, [2]=RCX, [3]=RDX, [4]=RSI, [5]=RDI, ..., [15]=FaultIP, [16]=SP, [17]=FLAGS
        // On x86_64 seL4 fast-IPC, MR0..MR3 arrive in registers, not ipc.msg[0..4]!
        let mut saved = [0usize; 18];
        for i in 0..18 {
            saved[i] = ipc.msg[i];
        }
        saved[0] = mr0;
        saved[1] = mr1;
        saved[2] = mr2;
        saved[3] = mr3;
        let rax = mr0;
        let rbx = mr1 as u64;
        let rdx = mr3;
        let rsi = saved[4];
        let rdi = saved[5];
        let fip = saved[15];
        let rsp_val = saved[16];
        if rsp_val != 0x1002700 {
            println!("[q5b] RSP mismatch: got=0x{:x} want=0x1002700", rsp_val);
            got_rsp_ok = false;
        }
        seen_syscalls += 1;
        if lbl != 2 {
            println!("[q5b] unexpected fault lbl={} fip=0x{:x} rax={}", lbl, fip, rax);
            break;
        }
        match rax {
            158 => {
                // SYS_arch_prctl(ARCH_SET_FS=0x1002, addr=0x1002800)
                if rdi == 0x1002 && rsi == 0x1002800 {
                    let _ = sel4_tcb_set_tls_base(tcb, rsi, ipc);
                    got_arch_prctl = true;
                }
                // Reply directly to UnknownSyscall fault: advance RIP past `syscall` (2B), return RAX=0
                saved[0] = 0;
                saved[15] = fip + 2;
                for i in 0..18 {
                    ipc.msg[i] = saved[i];
                }
                sel4_reply(message_info_new(0, 0, 0, 18), saved[0], saved[1], saved[2], saved[3]);
            }
            1 => {
                // SYS_write(fd=1, buf=0x1000080, len=10)
                if rdi == 1 && rsi == 0x1000080 && rdx == 10 {
                    got_write_rdx_ok = true;
                }
                if rbx == TLS_MAGIC {
                    got_fs_magic = true;
                }
                saved[0] = 10;
                saved[15] = fip + 2;
                for i in 0..18 {
                    ipc.msg[i] = saved[i];
                }
                sel4_reply(message_info_new(0, 0, 0, 18), saved[0], saved[1], saved[2], saved[3]);
            }
            202 => {
                // Linux syscall with rdx == -1 (0xFFFF_FFFF_FFFF_FFFF) must NOT enter seL4 SysCall!
                if rdx == usize::MAX {
                    got_rdx_neg1_trapped = true;
                }
                saved[0] = 0;
                saved[15] = fip + 2;
                for i in 0..18 {
                    ipc.msg[i] = saved[i];
                }
                sel4_reply(message_info_new(0, 0, 0, 18), saved[0], saved[1], saved[2], saved[3]);
            }
            60 => {
                // SYS_exit(42)
                if rdi == 42 {
                    got_exit_42 = true;
                }
                let _ = sel4_tcb_suspend(tcb);
                break;
            }
            other => {
                println!("[q5b] unexpected linux syscall nr={}", other);
                break;
            }
        }
    }

    let ok = got_arch_prctl && got_write_rdx_ok && got_fs_magic && got_rdx_neg1_trapped && got_exit_42 && got_rsp_ok && seen_syscalls == 4;
    println!(
        "[q5b] linux_personality={} arch_prctl={} write_rdx10={} rdx_neg1_trapped={} fs_tls_magic={} rsp_preserved={} exit42={}",
        if ok { "OK" } else { "FAIL" },
        got_arch_prctl,
        got_write_rdx_ok,
        got_rdx_neg1_trapped,
        got_fs_magic,
        got_rsp_ok,
        got_exit_42
    );

    let _ = sel4_tcb_suspend(tcb);
    for s in (slot_start..*dest_slot).rev() {
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
    }
    *dest_slot = slot_start;
    ok
}
