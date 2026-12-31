//! Real unmodified 64-bit Linux (`vmlinuz-virt` + `busybox-static` `initramfs`) guest VM runner
//! on `seL4 17.0.0` (`CONFIG_VTX=1, CONFIG_X86_64_VTX_64BIT_GUESTS=1, CONFIG_IOMMU=0`).
//!
//! Maps 128 MiB of guest RAM via 64 × 2 MiB `X86LargePage` frames into both `EPT_PML4`
//! (`GPA 0x0000_0000..0x0800_0000`) and rootserver VA (`0x90_0000_0000..0x90_0800_0000`),
//! streams real `VMMPAK1\0` assets (`LBA 220_000`) directly into guest RAM via `storage-pd`,
//! and runs the Linux kernel inside a dedicated pure-integer VMM TCB (zero SSE/XMM -> zero `#NM`).

use crate::bootinfo::IpcBuffer;
use crate::elf_spawn::ROOT_SCRATCH_VADDR;
use crate::syscall::*;
use core::sync::atomic::{AtomicUsize, Ordering};

const RIGHTS_RW: usize = 0x03;

/// Virtual address in rootserver where the 640 MiB guest RAM + 4 MiB efifb is directly mapped.
const GUEST_RAM_VADDR: usize = 0x100_0000_0000; // PML4[2] (1 TiB), completely unused in rootserver
const GUEST_RAM_SIZE_MB: usize = 640;
const GUEST_RAM_PAGES_2M: usize = GUEST_RAM_SIZE_MB / 2; // 320 × 2 MiB
const GUEST_RAM_BYTES: usize = GUEST_RAM_SIZE_MB * 1024 * 1024;
const GUEST_FB_GPA: usize = GUEST_RAM_BYTES; // 640 MiB (4 MiB linear ARGB framebuffer: 1024x768x32)
const GUEST_FB_PAGES_2M: usize = 2; // 4 MiB
const TOTAL_MAP_PAGES_2M: usize = GUEST_RAM_PAGES_2M + GUEST_FB_PAGES_2M; // 322 × 2 MiB
const VIRTIO_BLK_GPA: usize = 0xD000_0000; // 4 KiB virtio-mmio v1 block device (IRQ 5)
const VIRTIO_BLK_SIZE: usize = 0x1000;
const STATUS_DISK_READ: usize = 10;

// Linux x86-64 boot protocol 2.15 physical memory map.
const GPA_GDT: usize = 0x0000_1000;
const GPA_PML4: usize = 0x0000_2000;
const GPA_PDPT: usize = 0x0000_3000;
const GPA_PD: usize = 0x0000_4000;
const GPA_STACK: usize = 0x0000_7FF0;
const GPA_BOOT_PARAMS: usize = 0x0001_0000;
const GPA_CMDLINE: usize = 0x0002_0000;
const GPA_KERNEL_LOAD: usize = 0x0100_0000; // 16 MiB (matches vmlinuz-virt pref_addr)
const GPA_KERNEL_ENTRY64: usize = 0x0100_0200; // XLF_KERNEL_64 legacy 64-bit entry
const GPA_INITRD: usize = 0x0400_0000; // 64 MiB

// Intel SDM Vol. 3C VMCS fields.
const VMX_GUEST_ES_SELECTOR: usize = 0x0800;
const VMX_GUEST_CS_SELECTOR: usize = 0x0802;
const VMX_GUEST_SS_SELECTOR: usize = 0x0804;
const VMX_GUEST_DS_SELECTOR: usize = 0x0806;
const VMX_GUEST_FS_SELECTOR: usize = 0x0808;
const VMX_GUEST_GS_SELECTOR: usize = 0x080A;
const VMX_GUEST_LDTR_SELECTOR: usize = 0x080C;
const VMX_GUEST_TR_SELECTOR: usize = 0x080E;
const VMX_GUEST_EFER: usize = 0x2806;
const VMX_GUEST_INTERRUPTIBILITY: usize = 0x4824;
const VMX_CONTROL_PRIMARY_PROC: usize = 0x4002;
const VMX_CONTROL_ENTRY_CTLS: usize = 0x4012;
const VMX_CONTROL_SECONDARY_PROC: usize = 0x401E;
const VMX_CONTROL_CR0_MASK: usize = 0x6000;
const VMX_CONTROL_CR4_MASK: usize = 0x6002;
const VMX_CONTROL_CR0_SHADOW: usize = 0x6004;
const VMX_CONTROL_CR4_SHADOW: usize = 0x6006;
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
const VMX_GUEST_RFLAGS: usize = 0x6820;
const VMX_GUEST_RSP: usize = 0x681C;
const VMX_GUEST_RIP: usize = 0x681E;

// Intel SDM VM-exit reasons.
const EXIT_INT_WINDOW: usize = 7;
const EXIT_CPUID: usize = 10;
const EXIT_HLT: usize = 12;
const EXIT_INVD: usize = 13;
const EXIT_WBINVD: usize = 54;
const EXIT_CR_ACCESS: usize = 28;
const EXIT_IO: usize = 30;
const EXIT_RDMSR: usize = 31;
const EXIT_WRMSR: usize = 32;
const EXIT_EPT_VIOLATION: usize = 48;
const EXIT_XSETBV: usize = 55;
const SEL4_VMENTER_RESULT_FAULT: usize = 1;

const PPC_INT_WINDOW_EXIT: usize = 1 << 2;
const PPC_HLT_EXIT: usize = 1 << 7;
const PPC_UNCOND_IO_EXIT: usize = 1 << 24;
const PPC_USE_MSR_BITMAP: usize = 1 << 28;
const PPC_ACTIVATE_SECONDARY: usize = 1 << 31;
const SPC_ENABLE_EPT: usize = 1 << 1;
const SPC_UNRESTRICTED_GUEST: usize = 1 << 7;
const SPC_RDTSCP: usize = 1 << 3;
const SPC_INVPCID: usize = 1 << 12;
const ENTRY_IA32E_GUEST: usize = 1 << 9;

// MSR numbers.
const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
const MSR_IA32_MTRRCAP: u32 = 0x0000_00FE;
const MSR_IA32_MISC_ENABLE: u32 = 0x0000_01A0;
const MSR_IA32_PAT: u32 = 0x0000_0277;
const MSR_IA32_MTRR_DEF_TYPE: u32 = 0x0000_02FF;
const MSR_IA32_EFER: u32 = 0xC000_0080;
const MSR_IA32_STAR: u32 = 0xC000_0081;
const MSR_IA32_LSTAR: u32 = 0xC000_0082;
const MSR_IA32_CSTAR: u32 = 0xC000_0083;
const MSR_IA32_FMASK: u32 = 0xC000_0084;

const CON_BUF_CAP: usize = 32 * 1024;
static mut CON_BUF: [u8; CON_BUF_CAP] = [0u8; CON_BUF_CAP];
static CON_LEN: AtomicUsize = AtomicUsize::new(0);
static LAST_ECHO_LEN: AtomicUsize = AtomicUsize::new(0);
static LVMM_DISK_RPC_COUNT: AtomicUsize = AtomicUsize::new(0);
static LVMM_STATUS: AtomicUsize = AtomicUsize::new(0);

static LVMM_DONE_EP: AtomicUsize = AtomicUsize::new(0);
static LVMM_VCPU_CAP: AtomicUsize = AtomicUsize::new(0);
static LVMM_IPC_ADDR: AtomicUsize = AtomicUsize::new(0);
static LVMM_PPC: AtomicUsize = AtomicUsize::new(0);
static LVMM_RIP: AtomicUsize = AtomicUsize::new(0);
static LVMM_EXITS: AtomicUsize = AtomicUsize::new(0);
static LVMM_IO_EXITS: AtomicUsize = AtomicUsize::new(0);
static LVMM_CPUID_EXITS: AtomicUsize = AtomicUsize::new(0);
static LVMM_MSR_EXITS: AtomicUsize = AtomicUsize::new(0);
static LVMM_LAST_REASON: AtomicUsize = AtomicUsize::new(0);
static LVMM_LAST_QUAL: AtomicUsize = AtomicUsize::new(0);
static LVMM_LAST_GPA: AtomicUsize = AtomicUsize::new(0);
static LVMM_DISK_SECTORS: AtomicUsize = AtomicUsize::new(0);
static LVMM_DISK_READS: AtomicUsize = AtomicUsize::new(0);
static LVMM_EPT_EXITS: AtomicUsize = AtomicUsize::new(0);
static LVMM_LAST_RIP: AtomicUsize = AtomicUsize::new(0);
static mut TRACE_REASON: [usize; 16] = [0; 16];
static mut TRACE_RIP: [usize; 16] = [0; 16];
static mut TRACE_QUAL: [usize; 16] = [0; 16];
static mut PORT_STAT: [(u16, u32); 16] = [(0, 0); 16];
static LVMM_HLT_EXITS: AtomicUsize = AtomicUsize::new(0);
static LVMM_IRQ_INJECTED: AtomicUsize = AtomicUsize::new(0);
static LVMM_INTERACTIVE: AtomicUsize = AtomicUsize::new(0);
static LVMM_STOP_REQ: AtomicUsize = AtomicUsize::new(0);
static LVMM_ACTIVE: AtomicUsize = AtomicUsize::new(0);

// Lock-free SPSC ring buffer feeding typed keystrokes & framed XTEST events from ui-pd into guest COM1 RX (`0x3F8`).
const KBD_CAP: usize = 512;
static mut KBD_BUF: [u8; KBD_CAP] = [0u8; KBD_CAP];
static KBD_HEAD: AtomicUsize = AtomicUsize::new(0);
static KBD_TAIL: AtomicUsize = AtomicUsize::new(0);

#[inline(always)]
fn kbd_has_data() -> bool {
    KBD_HEAD.load(Ordering::Acquire) != KBD_TAIL.load(Ordering::Acquire)
}

#[inline(always)]
fn kbd_pop() -> Option<u8> {
    let tail = KBD_TAIL.load(Ordering::Acquire);
    let head = KBD_HEAD.load(Ordering::Acquire);
    if tail == head {
        return None;
    }
    // SAFETY: Single consumer (VMM thread) reads slot before advancing `KBD_TAIL`.
    let b = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(KBD_BUF).cast::<u8>().add(tail % KBD_CAP)) };
    KBD_TAIL.store(tail.wrapping_add(1), Ordering::Release);
    Some(b)
}

/// Enqueue one ASCII byte from `ui-pd` into the interactive Linux guest's COM1 RX ring.
pub fn push_guest_key(ch: u8) {
    if LVMM_ACTIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let head = KBD_HEAD.load(Ordering::Acquire);
    let tail = KBD_TAIL.load(Ordering::Acquire);
    if head.wrapping_sub(tail) >= KBD_CAP {
        return;
    }
    // SAFETY: Single producer (rootserver main loop) writes slot before advancing `KBD_HEAD`.
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(KBD_BUF).cast::<u8>().add(head % KBD_CAP), ch) };
    KBD_HEAD.store(head.wrapping_add(1), Ordering::Release);
}

#[inline]
fn push_guest_bytes(bytes: &[u8]) {
    if LVMM_ACTIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let head = KBD_HEAD.load(Ordering::Acquire);
    let tail = KBD_TAIL.load(Ordering::Acquire);
    if head.wrapping_sub(tail) + bytes.len() > KBD_CAP {
        return;
    }
    for (i, b) in bytes.iter().enumerate() {
        // SAFETY: Single producer (rootserver main loop) reserves full frame before advancing `KBD_HEAD`.
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(KBD_BUF).cast::<u8>().add((head.wrapping_add(i)) % KBD_CAP),
                *b,
            );
        }
    }
    KBD_HEAD.store(head.wrapping_add(bytes.len()), Ordering::Release);
}

/// Forward a pointer motion or button/wheel event into the guest's `kash_xinput` (`[0x1B,'K','M'|'B',...]`).
pub fn push_guest_ptr(btn: u8, down: u8, lx: i16, ly: i16) {
    let xb = (lx as u16).to_le_bytes();
    let yb = (ly as u16).to_le_bytes();
    if btn == 0 {
        push_guest_bytes(&[0x1B, b'K', b'M', xb[0], xb[1], yb[0], yb[1]]);
    } else {
        push_guest_bytes(&[0x1B, b'K', b'B', btn, down, xb[0], xb[1], yb[0], yb[1]]);
    }
}

/// Forward a full X11 keysym into the guest's `kash_xinput` (`[0x1B,'K','X',ks_le32]`).
pub fn push_guest_xkey(keysym: u32) {
    let kb = keysym.to_le_bytes();
    push_guest_bytes(&[0x1B, b'K', b'X', kb[0], kb[1], kb[2], kb[3]]);
}

struct InteractiveVm {
    active: bool,
    slots_reserved: bool,
    frames_allocated: bool,
    app_id: usize,
    ut: usize,
    base: usize,
    vmm_tcb: usize,
    vmm_ipc: usize,
    root_2m_base: usize,
    guest_2m_base: usize,
    ui_fb_caps: [usize; 2],
    disk_ep_tx: usize,
}

static mut INTERACTIVE_VM: InteractiveVm = InteractiveVm {
    active: false,
    slots_reserved: false,
    frames_allocated: false,
    app_id: 0,
    ut: 0,
    base: 0,
    vmm_tcb: 0,
    vmm_ipc: 0,
    root_2m_base: 0,
    guest_2m_base: 0,
    ui_fb_caps: [0; 2],
    disk_ep_tx: 0,
};

/// Thread-private `seL4_SysYield (-7)` so the interactive VMM yields CPU cleanly to `ui-pd`.
// SAFETY: Unprivileged seL4 yield syscall using thread-private stack slot.
#[inline(always)]
unsafe fn lvmm_yield() {
    core::arch::asm!(
        "lea r11, [rip + LVMM_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + LVMM_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -7isize => _,
        out("rcx") _,
        out("r11") _,
        out("rax") _,
        options(nostack),
    );
}

#[no_mangle]
static mut LVMM_SAVED_RSP: usize = 0;

#[repr(align(4096))]
struct AlignedLvmmStack([u8; 65536]);
static mut LVMM_STACK: AlignedLvmmStack = AlignedLvmmStack([0u8; 65536]);

#[inline(always)]
fn ret_err(ret: usize, mr0: usize) -> usize {
    let l = message_info_label(ret);
    if l != 0 { l } else { mr0 }
}

/// Thread-private `seL4_SysVMEnter (-29)` (never touches rootserver's `SYSCALL_SAVED_RSP`).
// SAFETY: Dedicated Linux VMM thread owns its attached X86VCPU and EPT root.
#[inline(always)]
unsafe fn lvmm_vmenter(rip: usize, ppc: usize, int_info: usize) -> (usize, usize, usize, usize, usize) {
    let mut out_info: usize = 3;
    let mut out_mr0: usize = rip;
    let mut out_mr1: usize = ppc;
    let mut out_mr2: usize = int_info;
    let mut out_mr3: usize = 0;
    core::arch::asm!(
        "lea r11, [rip + LVMM_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + LVMM_SAVED_RSP]",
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

/// Thread-private `seL4_SysCall (-1)` for VMM thread (never touches `SYSCALL_SAVED_RSP`).
// SAFETY: Dedicated Linux VMM thread invokes valid VCPU capability.
#[inline(always)]
unsafe fn lvmm_syscall(
    dest: usize,
    info: usize,
    mr0: usize,
    mr1: usize,
    mr2: usize,
    mr3: usize,
) -> (usize, usize, usize, usize, usize) {
    // SAFETY: Dedicated Linux VMM thread owns its attached X86VCPU and EPT root.
    let mut _out_dest: usize = dest;
    let mut out_info: usize = info;
    let mut out_mr0: usize = mr0;
    let mut out_mr1: usize = mr1;
    let mut out_mr2: usize = mr2;
    let mut out_mr3: usize = mr3;
    core::arch::asm!(
        "lea r11, [rip + LVMM_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + LVMM_SAVED_RSP]",
        "mov rsp, [r11]",
        inout("rdx") -1isize => _,
        inout("rdi") _out_dest,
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
    (out_info, out_mr0, out_mr1, out_mr2, out_mr3)
}

/// Thread-private `seL4_SysSend (-3)` for VMM thread.
// SAFETY: Dedicated Linux VMM thread sends on a valid Send endpoint cap.
#[inline(always)]
unsafe fn lvmm_send(dest: usize, info: usize, mr0: usize) {
    core::arch::asm!(
        "lea r11, [rip + LVMM_SAVED_RSP]",
        "mov [r11], rsp",
        "syscall",
        "lea r11, [rip + LVMM_SAVED_RSP]",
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

// SAFETY: Valid VCPU cap; writes VMCS field from VMM thread.
#[inline(always)]
unsafe fn lvmm_write_vmcs(vcpu: usize, field: usize, val: usize) {
    let _ = lvmm_syscall(vcpu, message_info_new(INV_X86_VCPU_WRITE_VMCS_VTX64, 0, 0, 2), field, val, 0, 0);
}

// SAFETY: Valid VCPU cap; writes IA32_{STAR,LSTAR,CSTAR,FMASK} MSRs from VMM thread.
#[inline(always)]
unsafe fn lvmm_write_msr(vcpu: usize, msr: u32, val: u64) {
    let _ = lvmm_syscall(
        vcpu,
        message_info_new(INV_X86_VCPU_WRITE_MSR_VTX64, 0, 0, 2),
        msr as usize,
        val as usize,
        0,
        0,
    );
}

// SAFETY: Valid VCPU cap and mapped VMM IpcBuffer; writes all 15 64-bit GP registers.
#[inline(always)]
unsafe fn lvmm_write_regs(vcpu: usize, regs: &[usize; 15], ipc_addr: usize) {
    let buf = &mut *(ipc_addr as *mut IpcBuffer);
    for i in 4..15 {
        core::ptr::write_volatile(&mut buf.msg[i], regs[i]);
    }
    let _ = lvmm_syscall(
        vcpu,
        message_info_new(INV_X86_VCPU_WRITE_REGS_VTX64, 0, 0, 15),
        regs[0],
        regs[1],
        regs[2],
        regs[3],
    );
}

#[inline(always)]
fn con_push(b: u8, len: &mut usize) {
    if *len < CON_BUF_CAP {
        // SAFETY: Single VMM thread appends before signaling completion EP.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(CON_BUF).cast::<u8>().add(*len), b);
        }
        *len += 1;
        if b == b'\n' {
            CON_LEN.store(*len, Ordering::Release);
        }
    }
}

#[inline(always)]
fn con_contains(len: usize, needle: &[u8]) -> bool {
    if len < needle.len() || needle.is_empty() {
        return false;
    }
    let start = if len > 256 { len - 256 } else { 0 };
    let mut i = start;
    while i + needle.len() <= len {
        let mut ok = true;
        let mut j = 0;
        while j < needle.len() {
            // SAFETY: Single VMM thread reading its own written buffer range.
            let ch = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CON_BUF).cast::<u8>().add(i + j)) };
            if ch != needle[j] {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

/// Host `cpuid` leaf/subleaf query (pure integer, preserves `rbx`).
#[inline(always)]
fn host_cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID is always available on x86_64; rbx preserved via xchg/push-pop.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            lateout("edx") edx,
            options(nostack, nomem),
        );
    }
    (eax, ebx, ecx, edx)
}

#[derive(Clone, Copy)]
struct Pic8259 {
    icw_step: u8,
    icw4_needed: bool,
    base_vec: u8,
    imr: u8,
    irr: u8,
    isr: u8,
    read_isr: bool,
}

impl Pic8259 {
    const fn new(base: u8) -> Self {
        Self { icw_step: 0, icw4_needed: false, base_vec: base, imr: 0xFF, irr: 0, isr: 0, read_isr: false }
    }
    fn write_cmd(&mut self, val: u8) {
        if (val & 0x10) != 0 {
            self.icw_step = 1;
            self.icw4_needed = (val & 0x01) != 0;
            self.isr = 0;
            self.irr = 0;
        } else if (val & 0x18) == 0x08 {
            // OCW3
            if (val & 0x02) != 0 {
                self.read_isr = (val & 0x01) != 0;
            }
        } else if (val & 0xE0) == 0x60 {
            // Specific EOI
            self.isr &= !(1 << (val & 0x07));
        } else if (val & 0xE0) == 0x20 {
            // Non-specific EOI
            if self.isr != 0 {
                let bit = self.isr.trailing_zeros();
                self.isr &= !(1 << bit);
            }
        }
    }
    fn write_data(&mut self, val: u8) {
        match self.icw_step {
            1 => {
                self.base_vec = val & 0xF8;
                self.icw_step = 2;
            }
            2 => {
                self.icw_step = 3;
            }
            3 => {
                self.icw_step = if self.icw4_needed { 4 } else { 0 };
            }
            4 => {
                self.icw_step = 0;
            }
            _ => {
                self.imr = val;
            }
        }
    }
}

/// Thread-private `seL4_SysCall (-1)` IPC to rootserver for secondary disk reads (`drive=1`).
// SAFETY: Dedicated VMM thread calls rootserver on `vmm_ep` (reply-gated).
#[inline(always)]
unsafe fn lvmm_disk_read_rpc(ep: usize, lba: u64, sectors: usize, dst_gpa: usize) -> bool {
    let (_info, r0, _r1, _r2, _r3) = lvmm_syscall(
        ep,
        message_info_new(STATUS_DISK_READ, 0, 0, 3),
        lba as usize,
        sectors,
        dst_gpa,
        0,
    );
    r0 == 0
}

#[inline(always)]
fn x86_reg_to_vcpu_idx(xreg: usize) -> Option<usize> {
    match xreg {
        0 => Some(0),
        1 => Some(2),
        2 => Some(3),
        3 => Some(1),
        4 => None,
        5 => Some(6),
        6 => Some(4),
        7 => Some(5),
        8..=15 => Some(xreg - 1),
        _ => None,
    }
}

/// Walk guest 4-level page tables to decode a single MMIO `mov` at `rip`.
// SAFETY: Bounds-checked reads directly from mapped `GUEST_RAM_VADDR`.
unsafe fn decode_mmio_instr(cr3: usize, rip: usize) -> Option<(bool, Option<usize>, u32, usize, usize)> {
    let mut pa: Option<usize> = None;
    let pml4_pa = cr3 & 0x000F_FFFF_FFFF_F000;
    if pml4_pa + 4096 <= GUEST_RAM_BYTES {
        let pml4e = core::ptr::read_volatile((GUEST_RAM_VADDR + pml4_pa + (((rip >> 39) & 0x1FF) * 8)) as *const u64);
        if (pml4e & 1) != 0 {
            let pdpt_pa = (pml4e as usize) & 0x000F_FFFF_FFFF_F000;
            if pdpt_pa + 4096 <= GUEST_RAM_BYTES {
                let pdpte = core::ptr::read_volatile((GUEST_RAM_VADDR + pdpt_pa + (((rip >> 30) & 0x1FF) * 8)) as *const u64);
                if (pdpte & 1) != 0 {
                    if (pdpte & 0x80) != 0 {
                        pa = Some(((pdpte as usize) & 0x000F_FFFF_C000_0000) | (rip & 0x3FFF_FFFF));
                    } else {
                        let pd_pa = (pdpte as usize) & 0x000F_FFFF_FFFF_F000;
                        if pd_pa + 4096 <= GUEST_RAM_BYTES {
                            let pde = core::ptr::read_volatile((GUEST_RAM_VADDR + pd_pa + (((rip >> 21) & 0x1FF) * 8)) as *const u64);
                            if (pde & 1) != 0 {
                                if (pde & 0x80) != 0 {
                                    pa = Some(((pde as usize) & 0x000F_FFFF_FFE0_0000) | (rip & 0x1F_FFFF));
                                } else {
                                    let pt_pa = (pde as usize) & 0x000F_FFFF_FFFF_F000;
                                    if pt_pa + 4096 <= GUEST_RAM_BYTES {
                                        let pte = core::ptr::read_volatile((GUEST_RAM_VADDR + pt_pa + (((rip >> 12) & 0x1FF) * 8)) as *const u64);
                                        if (pte & 1) != 0 {
                                            pa = Some(((pte as usize) & 0x000F_FFFF_FFFF_F000) | (rip & 0xFFF));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let phys = pa?;
    if phys + 15 > GUEST_RAM_BYTES {
        return None;
    }
    let mut b = [0u8; 15];
    for i in 0..15 {
        b[i] = core::ptr::read_volatile((GUEST_RAM_VADDR + phys + i) as *const u8);
    }
    let mut pos = 0usize;
    let mut op16 = false;
    let mut rex_w = false;
    let mut rex_r = 0usize;
    while pos < 4 {
        let p = b[pos];
        if p == 0x66 { op16 = true; pos += 1; }
        else if (0x40..=0x4F).contains(&p) {
            rex_w = (p & 0x08) != 0;
            rex_r = if (p & 0x04) != 0 { 8 } else { 0 };
            pos += 1;
        } else { break; }
    }
    let op = b[pos];
    pos += 1;
    let mut is_movzx = false;
    let mut zx_sz = 1usize;
    let op2 = if op == 0x0F {
        is_movzx = true;
        let o2 = b[pos];
        pos += 1;
        zx_sz = if o2 == 0xB7 { 2 } else { 1 };
        o2
    } else { op };
    let modrm = b[pos];
    pos += 1;
    let md = (modrm >> 6) & 3;
    let reg = ((modrm >> 3) & 7) as usize | rex_r;
    let rm = (modrm & 7) as usize;
    if md != 3 && rm == 4 { pos += 1; }
    if md == 1 { pos += 1; }
    else if md == 2 { pos += 4; }
    else if md == 0 && rm == 5 { pos += 4; }

    if is_movzx {
        if op2 == 0xB6 || op2 == 0xB7 {
            return Some((false, Some(reg), 0, pos, zx_sz));
        }
        return None;
    }

    match op {
        0x8B => Some((false, Some(reg), 0, pos, if rex_w { 8 } else if op16 { 2 } else { 4 })),
        0x8A => Some((false, Some(reg), 0, pos, 1)),
        0x89 => Some((true, Some(reg), 0, pos, if rex_w { 8 } else if op16 { 2 } else { 4 })),
        0x88 => Some((true, Some(reg), 0, pos, 1)),
        0xC7 => {
            let imm = u32::from_le_bytes([b[pos], b[pos + 1], b[pos + 2], b[pos + 3]]);
            Some((true, None, imm, pos + 4, if op16 { 2 } else { 4 }))
        }
        0xC6 => Some((true, None, b[pos] as u32, pos + 1, 1)),
        _ => None,
    }
}

/// Process legacy VirtIO-MMIO v1 block queue descriptors and return number of 512B sectors read.
// SAFETY: All guest GPA addresses are bounds-checked against `GUEST_RAM_BYTES`.
unsafe fn process_virtio_blk_queue(
    ep: usize,
    vq_pfn: u32,
    vq_num: u32,
    vq_align: u32,
    vq_last_avail: &mut u16,
) -> usize {
    let qbase = (vq_pfn as usize) << 12;
    let qn = vq_num as usize;
    let avail_off = qn * 16;
    let al = if vq_align == 0 { 4096usize } else { vq_align as usize };
    let used_off = (avail_off + 6 + qn * 2 + al - 1) & !(al - 1);
    if vq_pfn == 0 || qn == 0 || qbase + used_off + 4 + qn * 8 > GUEST_RAM_BYTES {
        return 0;
    }
    let mut read_secs = 0usize;
    let avail_idx = core::ptr::read_volatile((GUEST_RAM_VADDR + qbase + avail_off + 2) as *const u16);
    while *vq_last_avail != avail_idx {
        let ring_slot = (*vq_last_avail as usize) % qn;
        let head = core::ptr::read_volatile((GUEST_RAM_VADDR + qbase + avail_off + 4 + ring_slot * 2) as *const u16) as usize;
        let mut d_idx = head;
        let mut req_type = 0u32;
        let mut req_sector = 0u64;
        let mut total_written = 0u32;
        let mut req_ok = true;
        let mut step = 0usize;
        while step < qn && d_idx < qn {
            let dp = GUEST_RAM_VADDR + qbase + d_idx * 16;
            let addr = core::ptr::read_volatile(dp as *const u64) as usize;
            let len = core::ptr::read_volatile((dp + 8) as *const u32) as usize;
            let flags = core::ptr::read_volatile((dp + 12) as *const u16);
            let next = core::ptr::read_volatile((dp + 14) as *const u16) as usize;
            if step == 0 && addr + 16 <= GUEST_RAM_BYTES {
                req_type = core::ptr::read_volatile((GUEST_RAM_VADDR + addr) as *const u32);
                req_sector = core::ptr::read_volatile((GUEST_RAM_VADDR + addr + 8) as *const u64);
                req_ok = req_type == 0;
            } else if (flags & 2) != 0 && len == 1 && (flags & 1) == 0 && addr < GUEST_RAM_BYTES {
                let st_b: u8 = if req_ok { 0 } else { 1 };
                core::ptr::write_volatile((GUEST_RAM_VADDR + addr) as *mut u8, st_b);
                total_written = total_written.wrapping_add(1);
            } else if (flags & 2) != 0 && req_type == 0 && len >= 512 && addr + len <= GUEST_RAM_BYTES {
                let mut left_secs = len / 512;
                let mut cur_gpa = addr;
                while left_secs > 0 {
                    let chunk = left_secs.min(512);
                    if !lvmm_disk_read_rpc(ep, req_sector, chunk, cur_gpa) {
                        req_ok = false;
                        break;
                    }
                    req_sector = req_sector.wrapping_add(chunk as u64);
                    cur_gpa += chunk * 512;
                    total_written = total_written.wrapping_add((chunk * 512) as u32);
                    read_secs += chunk;
                    left_secs -= chunk;
                }
            }
            if (flags & 1) == 0 { break; }
            d_idx = next;
            step += 1;
        }
        let used_idx = core::ptr::read_volatile((GUEST_RAM_VADDR + qbase + used_off + 2) as *const u16);
        let u_slot = (used_idx as usize) % qn;
        let u_ptr = GUEST_RAM_VADDR + qbase + used_off + 4 + u_slot * 8;
        core::ptr::write_volatile(u_ptr as *mut u32, head as u32);
        core::ptr::write_volatile((u_ptr + 4) as *mut u32, total_written);
        core::ptr::write_volatile((GUEST_RAM_VADDR + qbase + used_off + 2) as *mut u16, used_idx.wrapping_add(1));
        *vq_last_avail = vq_last_avail.wrapping_add(1);
    }
    read_secs
}

/// Pure-integer Linux VM exit loop (zero SSE/XMM instructions!).
#[inline(never)]
extern "C" fn linux_vmm_thread_entry() -> ! {
    let ep = LVMM_DONE_EP.load(Ordering::Acquire);
    let vcpu = LVMM_VCPU_CAP.load(Ordering::Acquire);
    let ipc_addr = LVMM_IPC_ADDR.load(Ordering::Acquire);
    let base_ppc = LVMM_PPC.load(Ordering::Acquire);
    let mut rip = LVMM_RIP.load(Ordering::Acquire);
    let mut ppc = base_ppc;
    let mut next_int_info: usize = 0;

    let mut con_len = 0usize;
    let mut exits = 0usize;
    let mut io_exits = 0usize;
    let mut cpuid_exits = 0usize;
    let mut msr_exits = 0usize;
    let mut hlt_exits = 0usize;
    let mut irq_injected = 0usize;
    let mut ept_exits = 0usize;
    let mut disk_reads = 0usize;
    let mut status = 0usize; // 1 = LINUX_GUEST_DONE, 2 = unexpected exit, 3 = notif, 4 = max exits

    let disk_sectors = LVMM_DISK_SECTORS.load(Ordering::Acquire) as u64;
    let mut vq_sel: u32 = 0;
    let mut vq_num: u32 = 0;
    let mut vq_align: u32 = 4096;
    let mut vq_pfn: u32 = 0;
    let mut vq_last_avail: u16 = 0;
    let mut vq_int_status: u32 = 0;
    let mut vq_status: u32 = 0;
    let mut vq_irq_pending: bool = false;

    // Minimal emulated UART 8250 state (COM1 @ 0x3F8..0x3FF).
    let mut com1_ier: u8 = 0;
    let mut com1_lcr: u8 = 0x03;
    let mut com1_mcr: u8 = 0;
    let mut com1_scr: u8 = 0;
    let mut com1_dll: u8 = 1;
    let mut com1_dlm: u8 = 0;
    let mut com1_thre_irq: bool = false;

    // Minimal 8259A PIC + 8254 PIT + port 0x61 + PCI addr latch.
    let mut pic1 = Pic8259::new(0x20);
    let mut pic2 = Pic8259::new(0x28);
    let mut pit_toggle: bool = false;
    let mut pit_count: u16 = 0;
    let mut pit2_latch: u16 = 0;
    let mut pit2_toggle: bool = false;
    let mut pit2_reload: u16 = 0;
    let mut pit2_ticks: u32 = 0;
    let mut port61: u8 = 0;
    let mut pci_addr: u32 = 0;
    let mut efer_shadow: u64 = 0x500;
    let mut pat_shadow: u64 = 0x0007_0406_0007_0406;
    let mut timer_div: usize = 0;
    let mut timer_pending: bool = false;

    let interactive = LVMM_INTERACTIVE.load(Ordering::Acquire) != 0;
    let max_exits: usize = if interactive { usize::MAX } else { 1_500_000 };
    let mut trace_idx = 0usize;
    for _ in 0..max_exits {
        if interactive && LVMM_STOP_REQ.load(Ordering::Acquire) != 0 {
            status = 5;
            break;
        }
        if interactive && (exits & 0x7F) == 0 && exits > 0 {
            // SAFETY: Cooperatively yield every 128 exits so `ui-pd` and pointer stay silky-smooth on 1 core.
            unsafe { lvmm_yield() };
        }
        let int_info = next_int_info;
        next_int_info = 0;
        // SAFETY: Dedicated Linux VMM thread runs X86VCPU.
        let (tag, m0, _m1, _m2, m3) = unsafe { lvmm_vmenter(rip, ppc, int_info) };
        if tag != SEL4_VMENTER_RESULT_FAULT {
            status = 3;
            LVMM_LAST_REASON.store(tag, Ordering::Release);
            break;
        }
        exits += 1;

        // Read exit info + all 15 64-bit guest GP registers directly from VMM IPC buffer.
        // SAFETY: Reads MR4..MR24 directly from this VMM thread's mapped IpcBuffer.
        let (qual, instr_len, gpa, rflags, guest_int, guest_cr3, mut regs) = unsafe {
            let buf = &*(ipc_addr as *const IpcBuffer);
            let mut r = [0usize; 15];
            for i in 0..15 {
                r[i] = core::ptr::read_volatile(&buf.msg[10 + i]);
            }
            (
                core::ptr::read_volatile(&buf.msg[4]),
                core::ptr::read_volatile(&buf.msg[5]),
                core::ptr::read_volatile(&buf.msg[6]),
                core::ptr::read_volatile(&buf.msg[7]),
                core::ptr::read_volatile(&buf.msg[8]),
                core::ptr::read_volatile(&buf.msg[9]),
                r,
            )
        };
        let mut next_rip = m0;
        let mut dirty_regs = false;
        ppc &= !PPC_INT_WINDOW_EXIT;

        timer_div += 1;
        if timer_div >= 1024 {
            timer_div = 0;
            pit_count = pit_count.wrapping_sub(1193);
            if (pic1.imr & 0x01) == 0 && pic1.isr == 0 {
                timer_pending = true;
            }
        }

        match m3 {
            EXIT_IO => {
                io_exits += 1;
                let port = ((qual >> 16) & 0xFFFF) as u16;
                // Record port hit histogram (top 16 unique ports).
                // SAFETY: Single VMM thread updates static stats array.
                unsafe {
                    for s in core::ptr::addr_of_mut!(PORT_STAT).as_mut().unwrap().iter_mut() {
                        if s.1 == 0 || s.0 == port {
                            s.0 = port;
                            s.1 = s.1.wrapping_add(1);
                            break;
                        }
                    }
                }
                let is_in = (qual & (1 << 3)) != 0;
                let size = ((qual & 0x7) + 1) as usize;
                let is_str = (qual & (1 << 4)) != 0;
                if !is_str {
                    if !is_in {
                        let val = regs[0] as u32;
                        match port {
                            0x3F8 => {
                                if (com1_lcr & 0x80) != 0 {
                                    com1_dll = val as u8;
                                } else {
                                    let b = val as u8;
                                    con_push(b, &mut con_len);
                                    if (com1_ier & 0x02) != 0 {
                                        com1_thre_irq = true;
                                    }
                                    if !interactive && b == b'\n' && con_contains(con_len, b"LINUX_GUEST_DONE") {
                                        status = 1;
                                        break;
                                    }
                                }
                            }
                            0x3F9 => {
                                if (com1_lcr & 0x80) != 0 {
                                    com1_dlm = val as u8;
                                } else {
                                    let old = com1_ier;
                                    com1_ier = val as u8;
                                    if (com1_ier & 0x02) != 0 && (old & 0x02) == 0 {
                                        com1_thre_irq = true;
                                    } else if (com1_ier & 0x02) == 0 {
                                        com1_thre_irq = false;
                                    }
                                }
                            }
                            0x3FB => com1_lcr = val as u8,
                            0x3FC => com1_mcr = val as u8,
                            0x3FF => com1_scr = val as u8,
                            0x20 => pic1.write_cmd(val as u8),
                            0x21 => pic1.write_data(val as u8),
                            0xA0 => pic2.write_cmd(val as u8),
                            0xA1 => pic2.write_data(val as u8),
                            0x42 => {
                                if !pit2_toggle {
                                    pit2_reload = (pit2_reload & 0xFF00) | (val as u16 & 0xFF);
                                } else {
                                    pit2_reload = (pit2_reload & 0x00FF) | ((val as u16 & 0xFF) << 8);
                                    pit2_latch = pit2_reload;
                                    pit2_ticks = 0;
                                }
                                pit2_toggle = !pit2_toggle;
                            }
                            0x43 => {
                                let ch = (val >> 6) & 0x3;
                                if ch == 2 {
                                    if (val & 0x30) == 0 {
                                        // Latch command
                                        pit2_toggle = false;
                                    } else {
                                        pit2_toggle = false;
                                    }
                                } else if ch == 0 && (val & 0x30) == 0 {
                                    pit_toggle = false;
                                }
                            }
                            0x61 => {
                                if (val as u8 & 0x01) != 0 && (port61 & 0x01) == 0 {
                                    pit2_ticks = 0;
                                    pit2_latch = pit2_reload;
                                }
                                port61 = (val as u8) & 0x03;
                            }
                            0xCF8 => pci_addr = val,
                            _ => {}
                        }
                    } else {
                        let rval: u32 = match port {
                            0x3F8 => if (com1_lcr & 0x80) != 0 {
                                com1_dll as u32
                            } else if interactive {
                                kbd_pop().unwrap_or(0) as u32
                            } else {
                                0
                            },
                            0x3F9 => if (com1_lcr & 0x80) != 0 { com1_dlm as u32 } else { com1_ier as u32 },
                            0x3FA => {
                                if interactive && kbd_has_data() && (com1_ier & 0x01) != 0 {
                                    0x04 // IIR: Received Data Available
                                } else if com1_thre_irq && (com1_ier & 0x02) != 0 {
                                    com1_thre_irq = false;
                                    0x02 // IIR: THRE interrupt pending
                                } else {
                                    0x01 // IIR: no interrupt pending
                                }
                            }
                            0x3FB => com1_lcr as u32,
                            0x3FC => com1_mcr as u32,
                            0x3FD => 0x60 | (if interactive && kbd_has_data() { 0x01 } else { 0x00 }), // LSR: THRE|TEMT (+DR)
                            0x3FE => 0xB0, // MSR: CTS | DSR | DCD
                            0x3FF => com1_scr as u32,
                            0x2F8..=0x2FF | 0x3E8..=0x3EF | 0x2E8..=0x2EF => 0xFF,
                            0x20 => if pic1.read_isr { pic1.isr as u32 } else { pic1.irr as u32 },
                            0x21 => pic1.imr as u32,
                            0xA0 => if pic2.read_isr { pic2.isr as u32 } else { pic2.irr as u32 },
                            0xA1 => pic2.imr as u32,
                            0x40 => {
                                pit_count = pit_count.wrapping_sub(17);
                                let b = if pit_toggle { pit_count >> 8 } else { pit_count & 0xFF };
                                pit_toggle = !pit_toggle;
                                b as u32
                            }
                            0x42 => {
                                // Advance virtual PIT Ch2 rapidly so quick_pit_calibrate() completes cleanly.
                                pit2_ticks = pit2_ticks.wrapping_add(120);
                                let cur = pit2_latch.saturating_sub(pit2_ticks as u16);
                                let b = if pit2_toggle { cur >> 8 } else { cur & 0xFF };
                                pit2_toggle = !pit2_toggle;
                                b as u32
                            }
                            0x61 => {
                                pit2_ticks = pit2_ticks.wrapping_add(120);
                                let out2 = if pit2_ticks >= pit2_latch as u32 || (port61 & 0x01) == 0 { 0x20 } else { 0x00 };
                                let refresh = if (pit2_ticks & 1) != 0 { 0x10 } else { 0x00 };
                                ((port61 & 0x03) | refresh | out2) as u32
                            }
                            0x71 => 0x00,
                            0x92 => 0x02,
                            0xCF8 => pci_addr,
                            0xCFC..=0xCFF => 0xFFFF_FFFF,
                            _ => if size == 4 { 0xFFFF_FFFF } else { 0xFF },
                        };
                        match size {
                            1 => regs[0] = (regs[0] & !0xFF) | (rval as usize & 0xFF),
                            2 => regs[0] = (regs[0] & !0xFFFF) | (rval as usize & 0xFFFF),
                            _ => regs[0] = rval as usize,
                        }
                        dirty_regs = true;
                    }
                    next_rip = m0.wrapping_add(instr_len);
                } else {
                    // Handle OUTSB/OUTSW/OUTSD on COM1 (`0x3F8`) cleanly if emitted by earlycon.
                    let port = ((qual >> 16) & 0xFFFF) as u16;
                    let is_in = (qual & (1 << 3)) != 0;
                    let rep = (qual & (1 << 5)) != 0;
                    let cnt = if rep { regs[2].min(4096) } else { 1 };
                    let df = (rflags & (1 << 10)) != 0;
                    if !is_in && port == 0x3F8 && size == 1 {
                        let mut ptr = regs[4]; // RSI
                        for _ in 0..cnt {
                            if ptr < GUEST_RAM_BYTES {
                                // SAFETY: Direct rootserver mapping of guest RAM at GUEST_RAM_VADDR.
                                let b = unsafe { core::ptr::read_volatile((GUEST_RAM_VADDR + ptr) as *const u8) };
                                con_push(b, &mut con_len);
                            }
                            ptr = if df { ptr.wrapping_sub(1) } else { ptr.wrapping_add(1) };
                        }
                        regs[4] = ptr;
                        if rep { regs[2] = 0; }
                        dirty_regs = true;
                        if !interactive && con_contains(con_len, b"LINUX_GUEST_DONE") {
                            status = 1;
                            break;
                        }
                    } else if !is_in && rep {
                        regs[2] = 0;
                        dirty_regs = true;
                    }
                    next_rip = m0.wrapping_add(instr_len);
                }
            }
            EXIT_CPUID => {
                cpuid_exits += 1;
                let leaf = regs[0] as u32;
                let sub = regs[2] as u32;
                let (mut eax, mut ebx, mut ecx, mut edx) = host_cpuid(leaf, sub);
                if leaf == 1 {
                    ecx &= !(1 << 3);  // hide MONITOR/MWAIT
                    ecx &= !(1 << 5);  // hide VMX
                    ecx &= !(1 << 21); // hide x2APIC
                    ecx &= !(1 << 17); // hide PCID
                    ecx &= !(1 << 26); // hide XSAVE (avoid guest xsetbv traps)
                    ecx &= !(1 << 27); // hide OSXSAVE
                    ecx &= !(1 << 28); // hide AVX
                    ecx |= 1 << 31;    // hypervisor present
                    edx &= !(1 << 9);  // hide APIC (we boot with nolapic noapic)
                    ebx = (ebx & 0x00FF_FFFF) | (1 << 16); // 1 logical CPU
                } else if leaf == 7 && sub == 0 {
                    ebx &= !(1 << 10); // INVPCID
                    ebx &= !(1 << 16); // AVX512F
                    ecx &= !(1 << 2);  // UMIP
                    ecx &= !(1 << 5);  // hide WAITPKG (TPAUSE/UMWAIT)
                } else if leaf == 0x4000_0000 {
                    eax = 0x4000_0001;
                    ebx = u32::from_le_bytes(*b"Kash");
                    ecx = u32::from_le_bytes(*b"OSVM");
                    edx = u32::from_le_bytes(*b"VTX\0");
                } else if leaf == 0x8000_0001 {
                    ecx &= !(1 << 2);  // hide SVM
                    edx &= !(1 << 27); // hide RDTSCP (matches SPC without ENABLE_RDTSCP)
                }
                regs[0] = eax as usize;
                regs[1] = ebx as usize;
                regs[2] = ecx as usize;
                regs[3] = edx as usize;
                dirty_regs = true;
                next_rip = m0.wrapping_add(instr_len);
            }
            EXIT_RDMSR => {
                msr_exits += 1;
                let msr = regs[2] as u32;
                let val: u64 = match msr {
                    MSR_IA32_EFER => efer_shadow,
                    MSR_IA32_PAT => pat_shadow,
                    MSR_IA32_APIC_BASE => 0x0000_0000, // APIC disabled
                    MSR_IA32_MTRRCAP => 0,
                    MSR_IA32_MTRR_DEF_TYPE => 0xC00, // enabled, WB
                    MSR_IA32_MISC_ENABLE => 0,
                    _ => 0,
                };
                regs[0] = (val & 0xFFFF_FFFF) as usize;
                regs[3] = (val >> 32) as usize;
                dirty_regs = true;
                next_rip = m0.wrapping_add(instr_len);
            }
            EXIT_WRMSR => {
                msr_exits += 1;
                let msr = regs[2] as u32;
                let val = ((regs[3] as u64) << 32) | (regs[0] as u64 & 0xFFFF_FFFF);
                match msr {
                    MSR_IA32_EFER => {
                        efer_shadow = val | 0x500; // keep LME|LMA
                        // SAFETY: Writes VMCS guest EFER.
                        unsafe { lvmm_write_vmcs(vcpu, VMX_GUEST_EFER, efer_shadow as usize) };
                    }
                    MSR_IA32_PAT => pat_shadow = val,
                    MSR_IA32_STAR | MSR_IA32_LSTAR | MSR_IA32_CSTAR | MSR_IA32_FMASK => {
                        // SAFETY: Uses seL4 native syscall MSR switching.
                        unsafe { lvmm_write_msr(vcpu, msr, val) };
                    }
                    _ => {}
                }
                next_rip = m0.wrapping_add(instr_len);
            }
            EXIT_CR_ACCESS => {
                let cr_num = qual & 0xF;
                let acc_type = (qual >> 4) & 0x3; // 0 = MOV to CR
                let gpr = (qual >> 8) & 0xF;
                if acc_type == 0 {
                    let val = match gpr {
                        0 => regs[0], // RAX
                        1 => regs[2], // RCX
                        2 => regs[3], // RDX
                        3 => regs[1], // RBX
                        4 => 0,       // RSP
                        5 => regs[6], // RBP
                        6 => regs[4], // RSI
                        7 => regs[5], // RDI
                        8..=15 => regs[gpr - 1], // R8..R15
                        _ => 0,
                    };
                    // SAFETY: Updates guest CR0/CR4/CR3 shadows cleanly.
                    unsafe {
                        if cr_num == 0 {
                            lvmm_write_vmcs(vcpu, VMX_CONTROL_CR0_SHADOW, val);
                            lvmm_write_vmcs(vcpu, VMX_GUEST_CR0, val | 0x8000_0033);
                        } else if cr_num == 4 {
                            lvmm_write_vmcs(vcpu, VMX_CONTROL_CR4_SHADOW, val);
                            lvmm_write_vmcs(vcpu, VMX_GUEST_CR4, val | 0x0000_2020);
                        } else if cr_num == 3 {
                            lvmm_write_vmcs(vcpu, VMX_GUEST_CR3, val);
                        }
                    }
                }
                next_rip = m0.wrapping_add(instr_len);
            }
            EXIT_INVD | EXIT_WBINVD | EXIT_XSETBV => {
                next_rip = m0.wrapping_add(instr_len);
            }
            EXIT_HLT => {
                hlt_exits += 1;
                next_rip = m0.wrapping_add(instr_len);
                if (pic1.imr & 0x01) == 0 && pic1.isr == 0 {
                    timer_pending = true;
                }
                if interactive {
                    // SAFETY: Yield immediately on guest HLT so desktop compositor gets full CPU.
                    unsafe { lvmm_yield() };
                }
            }
            EXIT_INT_WINDOW => {
                // Guest is now interruptible! Inject pending timer IRQ below.
            }
            EXIT_EPT_VIOLATION => {
                ept_exits += 1;
                if gpa >= VIRTIO_BLK_GPA && gpa < VIRTIO_BLK_GPA + VIRTIO_BLK_SIZE {
                    let off = gpa - VIRTIO_BLK_GPA;
                    // SAFETY: Decodes guest MMIO instruction via guest page tables inside mapped guest RAM.
                    if let Some((is_write, xreg_opt, imm, dlen, sz)) = unsafe { decode_mmio_instr(guest_cr3, m0) } {
                        if !is_write {
                            let val64: u64 = match off {
                                0x000 => 0x7472_6976,
                                0x004 => 1,
                                0x008 => if disk_sectors > 0 { 2 } else { 0 },
                                0x00C => 0x554D_4551,
                                0x010 => 0,
                                0x034 => 128,
                                0x040 => vq_pfn as u64,
                                0x060 => vq_int_status as u64,
                                0x070 => vq_status as u64,
                                0x100..=0x107 => disk_sectors >> ((off - 0x100) * 8),
                                _ => 0,
                            };
                            if let Some(xr) = xreg_opt {
                                if let Some(vi) = x86_reg_to_vcpu_idx(xr) {
                                    regs[vi] = match sz {
                                        1 => val64 as usize & 0xFF,
                                        2 => val64 as usize & 0xFFFF,
                                        8 => val64 as usize,
                                        _ => val64 as usize & 0xFFFF_FFFF,
                                    };
                                    dirty_regs = true;
                                }
                            }
                        } else {
                            let val: u32 = if let Some(xr) = xreg_opt {
                                if let Some(vi) = x86_reg_to_vcpu_idx(xr) { regs[vi] as u32 } else { 0 }
                            } else { imm };
                            match off {
                                0x030 => vq_sel = val,
                                0x038 => if vq_sel == 0 { vq_num = val.min(128); },
                                0x03C => if vq_sel == 0 { vq_align = if val == 0 { 4096 } else { val }; },
                                0x040 => if vq_sel == 0 { vq_pfn = val; vq_last_avail = 0; },
                                0x064 => {
                                    vq_int_status &= !val;
                                    if vq_int_status == 0 { vq_irq_pending = false; }
                                }
                                0x070 => {
                                    vq_status = val;
                                    if val == 0 { vq_pfn = 0; vq_last_avail = 0; vq_int_status = 0; vq_irq_pending = false; }
                                }
                                0x050 => {
                                    if disk_sectors > 0 {
                                        // SAFETY: Processes validated VirtIO vring inside mapped guest RAM.
                                        disk_reads += unsafe {
                                            process_virtio_blk_queue(ep, vq_pfn, vq_num, vq_align, &mut vq_last_avail)
                                        };
                                        vq_int_status |= 1;
                                        vq_irq_pending = true;
                                        if interactive {
                                            // SAFETY: Yield immediately after each virtio-blk RPC so `ui-pd` (prio 228) stays responsive during heavy Firefox ext4 reads.
                                            unsafe { lvmm_yield() };
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        next_rip = m0.wrapping_add(dlen);
                    } else {
                        status = 2;
                        LVMM_LAST_REASON.store(m3, Ordering::Release);
                        LVMM_LAST_QUAL.store(qual, Ordering::Release);
                        LVMM_LAST_GPA.store(gpa, Ordering::Release);
                        LVMM_LAST_RIP.store(m0, Ordering::Release);
                        break;
                    }
                } else {
                    status = 2;
                    LVMM_LAST_REASON.store(m3, Ordering::Release);
                    LVMM_LAST_QUAL.store(qual, Ordering::Release);
                    LVMM_LAST_GPA.store(gpa, Ordering::Release);
                    LVMM_LAST_RIP.store(m0, Ordering::Release);
                    break;
                }
            }
            _ => {
                status = 2;
                LVMM_LAST_REASON.store(m3, Ordering::Release);
                LVMM_LAST_QUAL.store(qual, Ordering::Release);
                LVMM_LAST_GPA.store(gpa, Ordering::Release);
                LVMM_LAST_RIP.store(m0, Ordering::Release);
                break;
            }
        }
        if trace_idx < 16 {
            // SAFETY: Single VMM thread logs first 16 exits to static trace arrays.
            unsafe {
                TRACE_REASON[trace_idx] = m3;
                TRACE_RIP[trace_idx] = m0;
                TRACE_QUAL[trace_idx] = qual;
            }
            trace_idx += 1;
        }
        LVMM_LAST_REASON.store(m3, Ordering::Release);
        LVMM_LAST_QUAL.store(qual, Ordering::Release);
        LVMM_LAST_GPA.store(gpa, Ordering::Release);
        LVMM_LAST_RIP.store(m0, Ordering::Release);

        if dirty_regs {
            // SAFETY: Sync updated GP registers back into VCPU.
            unsafe { lvmm_write_regs(vcpu, &regs, ipc_addr) };
        }
        rip = next_rip;

        // Inject pending VirtIO IRQ5, COM1 IRQ4 (TX/RX), or PIT IRQ0 via 8259A on next VMEnter when IF=1.
        let want_vq = vq_irq_pending && (pic1.imr & 0x20) == 0 && (pic1.isr & 0x20) == 0;
        let want_com1_rx = interactive && kbd_has_data() && (com1_ier & 0x01) != 0 && (pic1.imr & 0x10) == 0 && (pic1.isr & 0x10) == 0;
        let want_com1 = (want_com1_rx || (com1_thre_irq && (com1_ier & 0x02) != 0)) && (pic1.imr & 0x10) == 0 && (pic1.isr & 0x10) == 0;
        let want_pit = timer_pending && (pic1.imr & 0x01) == 0 && (pic1.isr & 0x01) == 0;
        if want_vq || want_com1 || want_pit {
            if (rflags & (1 << 9)) != 0 && (guest_int & 0x3) == 0 {
                if want_vq {
                    let vec = (pic1.base_vec & 0xF8).wrapping_add(5) as usize;
                    pic1.isr |= 0x20;
                    irq_injected += 1;
                    next_int_info = (1usize << 31) | vec;
                } else if want_com1 {
                    let vec = (pic1.base_vec & 0xF8).wrapping_add(4) as usize;
                    pic1.isr |= 0x10;
                    irq_injected += 1;
                    next_int_info = (1usize << 31) | vec;
                } else {
                    let vec = (pic1.base_vec & 0xF8) as usize;
                    pic1.isr |= 0x01;
                    timer_pending = false;
                    irq_injected += 1;
                    next_int_info = (1usize << 31) | vec;
                }
            } else {
                ppc |= PPC_INT_WINDOW_EXIT;
            }
        }
    }

    if status == 0 {
        status = 4;
    }
    LVMM_STATUS.store(status, Ordering::Release);
    CON_LEN.store(con_len, Ordering::Release);
    LVMM_EXITS.store(exits, Ordering::Release);
    LVMM_IO_EXITS.store(io_exits, Ordering::Release);
    LVMM_CPUID_EXITS.store(cpuid_exits, Ordering::Release);
    LVMM_MSR_EXITS.store(msr_exits, Ordering::Release);
    LVMM_HLT_EXITS.store(hlt_exits, Ordering::Release);
    LVMM_IRQ_INJECTED.store(irq_injected, Ordering::Release);
    LVMM_EPT_EXITS.store(ept_exits, Ordering::Release);
    LVMM_DISK_READS.store(disk_reads, Ordering::Release);
    // SAFETY: Wake rootserver once via valid Send EP cap (boot mode only; interactive mode polls stop/disk).
    if !interactive {
        unsafe {
            lvmm_send(ep, message_info_new(status, 0, 0, 1), status);
        }
    }
    loop {
        // SAFETY: Parks finished VMM thread cooperatively via seL4_SysYield (-7).
        unsafe { lvmm_yield() };
    }
}

// SAFETY: Caller supplies valid 2 MiB X86LargePage cap, EPT PML4 cap, and 2 MiB-aligned GPA.
unsafe fn ept_map_2m(frame_cap: usize, ept_pml4: usize, gpa: usize, ipc: &mut IpcBuffer) -> Result<(), usize> {
    ipc.caps_or_badges[0] = ept_pml4;
    let info = message_info_new(INV_X86_PAGE_MAP_EPT_VTX64, 0, 1, 3);
    let (_d, ret, mr0, _, _, _) = sel4_syscall(frame_cap, info, gpa, 0x0F, 0, 0);
    if message_info_label(ret) == 0 {
        Ok(())
    } else {
        Err(ret_err(ret, mr0))
    }
}

/// Boot real unmodified Alpine Linux `6.6.134-0-virt` (`vmlinuz-virt` + `busybox-static` `initramfs`)
/// inside a 128 MiB hardware Intel VT-x/EPT guest cell on `seL4 17.0.0`.
// SAFETY: Single-threaded rootserver after `storage-pd` lazy disk loader is initialized.
pub unsafe fn run_vtx64_linux_boot(dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS VMM-3: Real Linux 6.6 Guest Cell (seL4 VT-x/EPT 64-bit)");
    println!("-----------------------------------------------------------------");

    // 1. Reserve 1 MiB untyped (bits=20) for VCPU/EPT/paging/TCB; allocate 64 x 2 MiB guest RAM via meminfo pool!
    let ut_slot = *dest_slot;
    *dest_slot += 1;
    if crate::meminfo::alloc_untyped(20, ut_slot, ipc).is_err() {
        println!("[linux-vm] SKIP: could not allocate 1 MiB metadata untyped");
        return false;
    }
    let ut = ut_slot;

    let base = *dest_slot;
    let vcpu = base;
    let ept_pml4 = base + 1;
    let ept_pdpt = base + 2;
    let ept_pd = base + 3;
    let root_pdpt = base + 4;
    let root_pd = base + 5;
    let vmm_tcb = base + 6;
    let vmm_ep = base + 7;
    let vmm_ipc = base + 8;
    let guest_2m_base = base + 16; // 130 caps (256 MiB RAM + 4 MiB efifb)
    let root_2m_base = guest_2m_base + TOTAL_MAP_PAGES_2M; // 130 copied caps
    *dest_slot += 16 + TOTAL_MAP_PAGES_2M * 2 + 8;
    crate::app_launcher::bump_dest_slot(*dest_slot);

    let vmm_ipc_va = ROOT_SCRATCH_VADDR + 12 * 4096;

    let res = (|| -> Result<(usize, usize, usize), (&'static str, usize)> {
        // 2. Retype VCPU + EPT tables + rootserver direct-map PDPT/PD + VMM TCB/EP/IPC + 64×2 MiB guest RAM.
        sel4_untyped_retype(ut, OBJ_X86_VCPU_VTX, SEL4_X86_VCPU_BITS, CAP_INIT_THREAD_CNODE, vcpu, 1, ipc)
            .map_err(|e| ("retype VCPU", e))?;
        sel4_untyped_retype(ut, OBJ_X86_EPT_PML4_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pml4, 1, ipc)
            .map_err(|e| ("retype EPT_PML4", e))?;
        sel4_untyped_retype(ut, OBJ_X86_EPT_PDPT_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pdpt, 1, ipc)
            .map_err(|e| ("retype EPT_PDPT", e))?;
        sel4_untyped_retype(ut, OBJ_X86_EPT_PD_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pd, 1, ipc)
            .map_err(|e| ("retype EPT_PD", e))?;
        sel4_untyped_retype(ut, OBJ_X86_PDPT, 0, CAP_INIT_THREAD_CNODE, root_pdpt, 1, ipc)
            .map_err(|e| ("retype root PDPT", e))?;
        sel4_untyped_retype(ut, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, root_pd, 1, ipc)
            .map_err(|e| ("retype root PD", e))?;
        sel4_untyped_retype(ut, OBJ_TCB, 11, CAP_INIT_THREAD_CNODE, vmm_tcb, 1, ipc)
            .map_err(|e| ("retype VMM TCB", e))?;
        sel4_untyped_retype(ut, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, vmm_ep, 1, ipc)
            .map_err(|e| ("retype VMM EP", e))?;
        sel4_untyped_retype(ut, OBJ_X86_4K, 12, CAP_INIT_THREAD_CNODE, vmm_ipc, 1, ipc)
            .map_err(|e| ("retype VMM IPC", e))?;

        sel4_x86_page_map(vmm_ipc, CAP_INIT_THREAD_VSPACE, vmm_ipc_va, RIGHTS_RW, 0, ipc)
            .map_err(|e| ("map VMM IPC", e))?;
        core::ptr::write_bytes(vmm_ipc_va as *mut u8, 0, 4096);

        // Map rootserver PDPT/PD at 0x90_0000_0000 (fresh 512 GiB slot, covers 128 MiB guest RAM).
        sel4_x86_pdpt_map(root_pdpt, CAP_INIT_THREAD_VSPACE, GUEST_RAM_VADDR, 0, ipc)
            .map_err(|e| ("map root PDPT", e))?;
        sel4_x86_page_directory_map(root_pd, CAP_INIT_THREAD_VSPACE, GUEST_RAM_VADDR, 0, ipc)
            .map_err(|e| ("map root PD", e))?;

        // Assign ASID and build EPT PML4 -> PDPT -> PD.
        sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, ept_pml4, ipc)
            .map_err(|e| ("ASIDPoolAssign EPT", e))?;
        ipc.caps_or_badges[0] = ept_pml4;
        let (_d, r1, m1, _, _, _) = sel4_syscall(ept_pdpt, message_info_new(INV_X86_EPT_PDPT_MAP_VTX64, 0, 1, 2), 0, 0, 0, 0);
        if message_info_label(r1) != 0 { return Err(("EPT_PDPT_Map", ret_err(r1, m1))); }
        ipc.caps_or_badges[0] = ept_pml4;
        let (_d, r2, m2, _, _, _) = sel4_syscall(ept_pd, message_info_new(INV_X86_EPT_PD_MAP_VTX64, 0, 1, 2), 0, 0, 0, 0);
        if message_info_label(r2) != 0 { return Err(("EPT_PD_Map", ret_err(r2, m2))); }

        let slave_secs = crate::app_launcher::identify_slave_disk(ipc).unwrap_or(0);
        LVMM_DISK_SECTORS.store(slave_secs as usize, Ordering::Release);
        println!("[linux-vm] secondary disk (drive=1) sectors={} ({} MiB)", slave_secs, slave_secs / 2048);

        for i in 0..TOTAL_MAP_PAGES_2M {
            let gc = guest_2m_base + i;
            let rc = root_2m_base + i;
            let gpa = i * (2 * 1024 * 1024);
            crate::meminfo::alloc_2m(gc, crate::meminfo::MemCategory::PdHeaps, ipc)
                .map_err(|e| ("alloc 2M guest page", e))?;
            sel4_cnode_copy(CAP_INIT_THREAD_CNODE, rc, 64, CAP_INIT_THREAD_CNODE, gc, 64, RIGHTS_RW, ipc)
                .map_err(|e| ("copy 2M guest cap", e))?;
            sel4_x86_page_map(rc, CAP_INIT_THREAD_VSPACE, GUEST_RAM_VADDR + gpa, RIGHTS_RW, 0, ipc)
                .map_err(|e| ("map 2M guest to root", e))?;
            ept_map_2m(gc, ept_pml4, gpa, ipc)
                .map_err(|e| ("map 2M guest to EPT", e))?;
        }
        println!("[linux-vm] mapped {} MiB guest RAM + 4 MiB efifb @ 0x{:x} ({} x 2 MiB EPT pages)", GUEST_RAM_SIZE_MB, GUEST_FB_GPA, TOTAL_MAP_PAGES_2M);

        // Zero low structures + stream real Linux kernel & initramfs from VMMPAK1\0!
        core::ptr::write_bytes(GUEST_RAM_VADDR as *mut u8, 0, 0x10_0000);
        let bz_staging = (GUEST_RAM_VADDR + 0x0500_0000) as *mut u8; // temporary @ 80 MiB
        let bz_len = crate::app_launcher::load_vmm_blob_into_ptr(1, bz_staging, 24 * 1024 * 1024, ipc)
            .ok_or(("load vmlinuz-virt from VMMPAK1", 1))?;
        let initrd_len = crate::app_launcher::load_vmm_blob_into_ptr(2, (GUEST_RAM_VADDR + GPA_INITRD) as *mut u8, 16 * 1024 * 1024, ipc)
            .ok_or(("load initramfs.cpio.gz from VMMPAK1", 2))?;
        println!("[linux-vm] loaded vmlinuz-virt={} B initramfs={} B from VMMPAK1@LBA220000", bz_len, initrd_len);

        // Parse bzImage setup header & copy protected-mode payload to 0x0100_0000.
        let bz = core::slice::from_raw_parts(bz_staging, bz_len);
        let setup_sects = if bz[0x1F1] == 0 { 4usize } else { bz[0x1F1] as usize };
        let payload_off = (setup_sects + 1) * 512;
        if payload_off >= bz_len {
            return Err(("invalid bzImage payload_off", payload_off));
        }
        let payload_len = bz_len - payload_off;
        core::ptr::copy_nonoverlapping(
            bz_staging.add(payload_off),
            (GUEST_RAM_VADDR + GPA_KERNEL_LOAD) as *mut u8,
            payload_len,
        );

        // Build boot_params zero page @ 0x10000 (exact Linux struct screen_info offsets!).
        // Also populate screen_info.orig_video_isVGA=0x70 AND efi_info minimal marker so efifb probes!
        let zp = (GUEST_RAM_VADDR + GPA_BOOT_PARAMS) as *mut u8;
        core::ptr::write_volatile(zp.add(0x00F), 0x70); // orig_video_isVGA = VIDEO_TYPE_EFI
        core::ptr::write_unaligned(zp.add(0x012) as *mut u16, 1024); // lfb_width
        core::ptr::write_unaligned(zp.add(0x014) as *mut u16, 768);  // lfb_height
        core::ptr::write_unaligned(zp.add(0x016) as *mut u16, 32);   // lfb_depth
        core::ptr::write_unaligned(zp.add(0x018) as *mut u32, GUEST_FB_GPA as u32);
        core::ptr::write_unaligned(zp.add(0x01C) as *mut u32, 0x0040_0000);
        core::ptr::write_unaligned(zp.add(0x024) as *mut u16, 4096); // lfb_linelength
        core::ptr::write_volatile(zp.add(0x026), 8);
        core::ptr::write_volatile(zp.add(0x027), 16);
        core::ptr::write_volatile(zp.add(0x028), 8);
        core::ptr::write_volatile(zp.add(0x029), 8);
        core::ptr::write_volatile(zp.add(0x02A), 8);
        core::ptr::write_volatile(zp.add(0x02B), 0);
        core::ptr::write_volatile(zp.add(0x02C), 8);
        core::ptr::write_volatile(zp.add(0x02D), 24);
        core::ptr::write_unaligned(zp.add(0x036) as *mut u16, 0x02); // capabilities (u16)
        core::ptr::write_unaligned(zp.add(0x03E) as *mut u32, 0);    // ext_lfb_base
        core::ptr::copy_nonoverlapping(bz_staging.add(0x1F1), zp.add(0x1F1), 0x290 - 0x1F1);
        core::ptr::write_volatile(zp.add(0x210), 0xFF); // type_of_loader
        core::ptr::write_volatile(zp.add(0x211), 0x81); // LOADED_HIGH | CAN_USE_HEAP
        core::ptr::write_unaligned(zp.add(0x218) as *mut u32, GPA_INITRD as u32);
        core::ptr::write_unaligned(zp.add(0x21C) as *mut u32, initrd_len as u32);
        core::ptr::write_unaligned(zp.add(0x224) as *mut u16, 0xDE00);
        core::ptr::write_unaligned(zp.add(0x228) as *mut u32, GPA_CMDLINE as u32);
        core::ptr::write_volatile(zp.add(0x1E8), 2); // e820_entries = 2
        // e820[0]: 0x0..0x9FC00 RAM
        core::ptr::write_unaligned(zp.add(0x2D0) as *mut u64, 0);
        core::ptr::write_unaligned(zp.add(0x2D8) as *mut u64, 0x9FC00);
        core::ptr::write_unaligned(zp.add(0x2E0) as *mut u32, 1);
        // e820[1]: 0x100000..128 MiB RAM
        core::ptr::write_unaligned(zp.add(0x2E4) as *mut u64, 0x10_0000);
        core::ptr::write_unaligned(zp.add(0x2EC) as *mut u64, (GUEST_RAM_BYTES - 0x10_0000) as u64);
        core::ptr::write_unaligned(zp.add(0x2F4) as *mut u32, 1);
        // Clear bz staging area so guest sees clean zeroed RAM above initrd.
        core::ptr::write_bytes(bz_staging, 0, bz_len);

        // Write kernel cmdline @ 0x20000.
        let cmdline = b"console=ttyS0,115200n8 earlycon=uart,io,0x3f8,115200n8 rdinit=/init noapic nolapic pci=off 8250.nr_uarts=1 tsc=reliable lpj=2000000 mitigations=off nmi_watchdog=0 loglevel=6 virtio_mmio.device=4K@0xD0000000:5\0";
        core::ptr::copy_nonoverlapping(cmdline.as_ptr(), (GUEST_RAM_VADDR + GPA_CMDLINE) as *mut u8, cmdline.len());

        // Write 64-bit guest GDT @ 0x1000 (CS=0x10, DS=0x18, TSS=0x20).
        let gdt = (GUEST_RAM_VADDR + GPA_GDT) as *mut u64;
        core::ptr::write_volatile(gdt.add(0), 0);
        core::ptr::write_volatile(gdt.add(1), 0);
        core::ptr::write_volatile(gdt.add(2), 0x00AF_9A00_0000_FFFF); // 0x10: 64-bit flat CS
        core::ptr::write_volatile(gdt.add(3), 0x00CF_9200_0000_FFFF); // 0x18: flat RW DS
        core::ptr::write_volatile(gdt.add(4), 0x0000_8900_0000_0067); // 0x20: busy 64-bit TSS
        core::ptr::write_volatile(gdt.add(5), 0);

        // Write 64-bit identity page tables covering 0..128 MiB (64 × 2 MiB PS=1).
        let pml4 = (GUEST_RAM_VADDR + GPA_PML4) as *mut u64;
        let pdpt = (GUEST_RAM_VADDR + GPA_PDPT) as *mut u64;
        let pd = (GUEST_RAM_VADDR + GPA_PD) as *mut u64;
        core::ptr::write_volatile(pml4, (GPA_PDPT as u64) | 0x03);
        core::ptr::write_volatile(pdpt, (GPA_PD as u64) | 0x03);
        for i in 0..GUEST_RAM_PAGES_2M {
            core::ptr::write_volatile(pd.add(i), ((i * 0x20_0000) as u64) | 0x0083);
        }

        // Configure dedicated pure-integer VMM TCB, bind EPT root & VCPU.
        sel4_tcb_configure(vmm_tcb, vmm_ep, CAP_INIT_THREAD_CNODE, 0, CAP_INIT_THREAD_VSPACE, 0, vmm_ipc_va, vmm_ipc, ipc)
            .map_err(|e| ("TCBConfigure LVMM", e))?;
        sel4_tcb_set_priority(vmm_tcb, CAP_INIT_THREAD_TCB, 250, ipc)
            .map_err(|e| ("TCBSetPriority LVMM", e))?;
        ipc.caps_or_badges[0] = ept_pml4;
        let (_d, rt, mt, _, _, _) = sel4_syscall(vmm_tcb, message_info_new(INV_TCB_SET_EPT_ROOT_VTX64, 0, 1, 0), 0, 0, 0, 0);
        if message_info_label(rt) != 0 { return Err(("TCBSetEPTRoot", ret_err(rt, mt))); }
        ipc.caps_or_badges[0] = vmm_tcb;
        let (_d, rv, mv, _, _, _) = sel4_syscall(vcpu, message_info_new(INV_X86_VCPU_SET_TCB_VTX64, 0, 1, 0), 0, 0, 0, 0);
        if message_info_label(rv) != 0 { return Err(("X86VCPUSetTCB", ret_err(rv, mv))); }

        let ppc = PPC_HLT_EXIT | PPC_UNCOND_IO_EXIT | PPC_USE_MSR_BITMAP | PPC_ACTIVATE_SECONDARY;
        let spc = SPC_ENABLE_EPT;
        let wr = |f: usize, v: usize| -> Result<(), usize> {
            let (_d, r, m, _, _, _) = sel4_syscall(vcpu, message_info_new(INV_X86_VCPU_WRITE_VMCS_VTX64, 0, 0, 2), f, v, 0, 0);
            if message_info_label(r) == 0 { Ok(()) } else { Err(ret_err(r, m)) }
        };
        wr(VMX_CONTROL_PRIMARY_PROC, ppc).map_err(|e| ("VMCS PPC", e))?;
        wr(VMX_CONTROL_SECONDARY_PROC, spc).map_err(|e| ("VMCS SPC", e))?;
        wr(VMX_CONTROL_ENTRY_CTLS, ENTRY_IA32E_GUEST).map_err(|e| ("VMCS ENTRY", e))?;
        wr(VMX_GUEST_CR0, 0x8000_0033).map_err(|e| ("VMCS CR0", e))?;
        wr(VMX_GUEST_CR3, GPA_PML4).map_err(|e| ("VMCS CR3", e))?;
        wr(VMX_GUEST_CR4, 0x0000_2020).map_err(|e| ("VMCS CR4", e))?;
        wr(VMX_CONTROL_CR4_MASK, 0x0000_2000).map_err(|e| ("VMCS CR4 mask", e))?;
        wr(VMX_CONTROL_CR4_SHADOW, 0x0000_0020).map_err(|e| ("VMCS CR4 shadow", e))?;
        wr(VMX_GUEST_EFER, 0x0000_0500).map_err(|e| ("VMCS EFER", e))?;
        wr(VMX_GUEST_RFLAGS, 0x2).map_err(|e| ("VMCS RFLAGS", e))?;
        wr(VMX_GUEST_RIP, GPA_KERNEL_ENTRY64).map_err(|e| ("VMCS RIP", e))?;
        wr(VMX_GUEST_RSP, GPA_STACK).map_err(|e| ("VMCS RSP", e))?;
        wr(VMX_GUEST_INTERRUPTIBILITY, 0).map_err(|e| ("VMCS INT", e))?;

        // Linux 64-bit boot segment descriptors (CS=0x10, DS/ES/SS/FS/GS=0x18, TR=0x20, LDTR unusable).
        wr(VMX_GUEST_CS_SELECTOR, 0x10).map_err(|e| ("CS sel", e))?;
        wr(VMX_GUEST_CS_BASE, 0).map_err(|e| ("CS base", e))?;
        wr(VMX_GUEST_CS_LIMIT, 0xFFFF_FFFF).map_err(|e| ("CS lim", e))?;
        wr(VMX_GUEST_CS_AR, 0xA09B).map_err(|e| ("CS ar", e))?;
        for &(sf, bf, lf, af) in &[
            (VMX_GUEST_ES_SELECTOR, VMX_GUEST_ES_BASE, VMX_GUEST_ES_LIMIT, VMX_GUEST_ES_AR),
            (VMX_GUEST_SS_SELECTOR, VMX_GUEST_SS_BASE, VMX_GUEST_SS_LIMIT, VMX_GUEST_SS_AR),
            (VMX_GUEST_DS_SELECTOR, VMX_GUEST_DS_BASE, VMX_GUEST_DS_LIMIT, VMX_GUEST_DS_AR),
            (VMX_GUEST_FS_SELECTOR, VMX_GUEST_FS_BASE, VMX_GUEST_FS_LIMIT, VMX_GUEST_FS_AR),
            (VMX_GUEST_GS_SELECTOR, VMX_GUEST_GS_BASE, VMX_GUEST_GS_LIMIT, VMX_GUEST_GS_AR),
        ] {
            wr(sf, 0x18).map_err(|e| ("SEG sel", e))?;
            wr(bf, 0).map_err(|e| ("SEG base", e))?;
            wr(lf, 0xFFFF_FFFF).map_err(|e| ("SEG lim", e))?;
            wr(af, 0xC093).map_err(|e| ("SEG ar", e))?;
        }
        wr(VMX_GUEST_LDTR_SELECTOR, 0).map_err(|e| ("LDTR sel", e))?;
        wr(VMX_GUEST_LDTR_BASE, 0).map_err(|e| ("LDTR base", e))?;
        wr(VMX_GUEST_LDTR_LIMIT, 0).map_err(|e| ("LDTR lim", e))?;
        wr(VMX_GUEST_LDTR_AR, 0x10000).map_err(|e| ("LDTR ar", e))?;
        wr(VMX_GUEST_TR_SELECTOR, 0x20).map_err(|e| ("TR sel", e))?;
        wr(VMX_GUEST_TR_BASE, 0).map_err(|e| ("TR base", e))?;
        wr(VMX_GUEST_TR_LIMIT, 0x67).map_err(|e| ("TR lim", e))?;
        wr(VMX_GUEST_TR_AR, 0x008B).map_err(|e| ("TR ar", e))?;
        wr(VMX_GUEST_GDTR_BASE, GPA_GDT).map_err(|e| ("GDTR base", e))?;
        wr(VMX_GUEST_GDTR_LIMIT, 0x2F).map_err(|e| ("GDTR lim", e))?;
        wr(VMX_GUEST_IDTR_BASE, 0).map_err(|e| ("IDTR base", e))?;
        wr(VMX_GUEST_IDTR_LIMIT, 0).map_err(|e| ("IDTR lim", e))?;

        // Set RSI = GPA_BOOT_PARAMS (0x10000), all other GP regs = 0.
        let mut init_regs = [0usize; 15];
        init_regs[4] = GPA_BOOT_PARAMS; // VCPU_ESI / RSI = 4
        for i in 4..15 {
            ipc.msg[i] = init_regs[i];
        }
        let (_d, rr, mr, _, _, _) = sel4_syscall(
            vcpu,
            message_info_new(INV_X86_VCPU_WRITE_REGS_VTX64, 0, 0, 15),
            init_regs[0],
            init_regs[1],
            init_regs[2],
            init_regs[3],
        );
        if message_info_label(rr) != 0 { return Err(("VCPUWriteRegisters", ret_err(rr, mr))); }

        // Start Linux VMM thread.
        LVMM_INTERACTIVE.store(0, Ordering::Release);
        LVMM_STOP_REQ.store(0, Ordering::Release);
        LVMM_DONE_EP.store(vmm_ep, Ordering::Release);
        LVMM_VCPU_CAP.store(vcpu, Ordering::Release);
        LVMM_IPC_ADDR.store(vmm_ipc_va, Ordering::Release);
        LVMM_PPC.store(ppc, Ordering::Release);
        LVMM_RIP.store(GPA_KERNEL_ENTRY64, Ordering::Release);
        CON_LEN.store(0, Ordering::Release);
        LAST_ECHO_LEN.store(0, Ordering::Release);
        LVMM_DISK_RPC_COUNT.store(0, Ordering::Release);
        LVMM_STATUS.store(0, Ordering::Release);

        let stack_top = ((core::ptr::addr_of!(LVMM_STACK) as usize + 65536 - 16) & !0xF) - 8;
        let mut ctx = UserContext::default();
        ctx.rip = linux_vmm_thread_entry as *const () as usize;
        ctx.rsp = stack_top;
        ctx.rflags = 0x2;
        sel4_tcb_write_registers(vmm_tcb, false, 0, &ctx, ipc)
            .map_err(|e| ("TCBWriteRegisters LVMM", e))?;
        println!("[linux-vm] entering unmodified Linux 6.6.142-0-virt @ RIP=0x{:x} RSI=0x{:x}", GPA_KERNEL_ENTRY64, GPA_BOOT_PARAMS);
        sel4_tcb_resume(vmm_tcb).map_err(|e| ("TCBResume LVMM", e))?;

        let status = loop {
            let (_b, info, mr0, mr1, mr2, _) = sel4_recv(vmm_ep);
            let lbl = message_info_label(info);
            if lbl == STATUS_DISK_READ {
                let lba = mr0 as u64;
                let secs = mr1;
                let dst_gpa = mr2;
                let ok = if secs > 0 && secs <= 512 && dst_gpa + secs * 512 <= GUEST_RAM_BYTES {
                    crate::app_launcher::read_slave_sectors_into(
                        lba, secs, (GUEST_RAM_VADDR + dst_gpa) as *mut u8, ipc,
                    )
                } else {
                    false
                };
                let _ = sel4_reply(message_info_new(0, 0, 0, 1), if ok { 0 } else { 1 }, 0, 0, 0);
            } else {
                break mr0;
            }
        };
        let _ = sel4_tcb_suspend(vmm_tcb);

        let con_len = CON_LEN.load(Ordering::Acquire).min(CON_BUF_CAP);
        println!(
            "[linux-vm] stopped status={} exits={} (io={} cpuid={} msr={} hlt={} irq={} ept={} disk_secs={}) console_bytes={}",
            status,
            LVMM_EXITS.load(Ordering::Acquire),
            LVMM_IO_EXITS.load(Ordering::Acquire),
            LVMM_CPUID_EXITS.load(Ordering::Acquire),
            LVMM_MSR_EXITS.load(Ordering::Acquire),
            LVMM_HLT_EXITS.load(Ordering::Acquire),
            LVMM_IRQ_INJECTED.load(Ordering::Acquire),
            LVMM_EPT_EXITS.load(Ordering::Acquire),
            LVMM_DISK_READS.load(Ordering::Acquire),
            con_len,
        );
        for s in core::ptr::addr_of!(PORT_STAT).as_ref().unwrap().iter() {
            if s.1 > 0 {
                println!("[linux-vm]   port 0x{:03x}: {} hits", s.0, s.1);
            }
        }
        if status != 1 {
            println!(
                "[linux-vm] last exit reason={} qual=0x{:x} rip=0x{:x} gpa=0x{:x}",
                LVMM_LAST_REASON.load(Ordering::Acquire),
                LVMM_LAST_QUAL.load(Ordering::Acquire),
                LVMM_LAST_RIP.load(Ordering::Acquire),
                LVMM_LAST_GPA.load(Ordering::Acquire),
            );
            for i in 0..16 {
                let rr = TRACE_REASON[i];
                if rr == 0 && TRACE_RIP[i] == 0 { break; }
                println!("[linux-vm]   trace[{}] reason={} rip=0x{:x} qual=0x{:x}", i, rr, TRACE_RIP[i], TRACE_QUAL[i]);
            }
        }
        // Print captured Linux guest serial console output cleanly.
        if con_len > 0 {
            let slice = core::slice::from_raw_parts(core::ptr::addr_of!(CON_BUF).cast::<u8>(), con_len);
            let mut line_start = 0usize;
            let mut printed = 0usize;
            for i in 0..=con_len {
                if i == con_len || slice[i] == b'\n' {
                    if i > line_start && (printed < 40 || con_len.saturating_sub(i) < 4096) {
                        let s = core::str::from_utf8(&slice[line_start..i]).unwrap_or("<non-utf8>");
                        println!("[guest] {}", s.trim_end_matches('\r'));
                        printed += 1;
                    }
                    line_start = i + 1;
                }
            }
        }
        Ok((status, con_len, LVMM_EXITS.load(Ordering::Acquire)))
    })();

    // Cleanly release temporary untyped & unmap guest RAM from rootserver.
    for i in 0..TOTAL_MAP_PAGES_2M {
        let _ = sel4_x86_page_unmap(root_2m_base + i);
    }
    let _ = sel4_x86_page_unmap(vmm_ipc);
    let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ut, 64);

    match res {
        Ok((status, con_len, exits)) => {
            if status == 1 {
                println!(
                    "[linux-vm] REAL-PROVEN: unmodified Linux 6.6 + busybox-static booted in seL4 VT-x/EPT! exits={} con={}B",
                    exits, con_len
                );
                true
            } else {
                println!("[linux-vm] partial run status={} exits={} con={}B", status, exits, con_len);
                false
            }
        }
        Err((stage, code)) => {
            println!("[linux-vm] FAILED at {}: code={} (0x{:x})", stage, code, code);
            false
        }
    }
}

/// Echo any new guest COM1 bytes recorded since last flush to host serial log.
pub fn flush_guest_console() {
    let cur = CON_LEN.load(Ordering::Acquire).min(CON_BUF_CAP);
    let mut prev = LAST_ECHO_LEN.load(Ordering::Acquire).min(cur);
    if cur <= prev {
        return;
    }
    // Print in small chunks so serial log stays readable.
    while prev < cur {
        let end = (prev + 120).min(cur);
        let mut line = [0u8; 120];
        let mut n = 0usize;
        while prev < end {
            // SAFETY: Single-threaded rootserver reads bytes published by `CON_LEN` Acquire load.
            let ch = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CON_BUF).cast::<u8>().add(prev)) };
            prev += 1;
            if ch == b'\r' {
                continue;
            }
            if ch == b'\n' {
                break;
            }
            line[n] = if (0x20..=0x7E).contains(&ch) { ch } else { b'.' };
            n += 1;
        }
        if n > 0 {
            if let Ok(s) = core::str::from_utf8(&line[..n]) {
                println!("[lvmm-con] {}", s);
            }
        }
    }
    LAST_ECHO_LEN.store(cur, Ordering::Release);
}

/// Serve a `STATUS_DISK_READ` RPC sent by the interactive Linux VMM thread (badge `BADGE_LVMM_DISK`).
// SAFETY: Bounds-checks guest GPA before writing read sectors into mapped `GUEST_RAM_VADDR`.
pub unsafe fn handle_disk_read_ipc(mr0: usize, mr1: usize, mr2: usize, ipc: &mut IpcBuffer) {
    let lba = mr0 as u64;
    let secs = mr1;
    let dst_gpa = mr2;
    let cnt = LVMM_DISK_RPC_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if cnt == 1 || (cnt & 0x7F) == 0 {
        println!(
            "[lvmm-disk] rpc#{} lba={} secs={} exits={} status={}",
            cnt,
            lba,
            secs,
            LVMM_EXITS.load(Ordering::Relaxed),
            LVMM_STATUS.load(Ordering::Relaxed)
        );
        flush_guest_console();
    }
    let ok = if LVMM_ACTIVE.load(Ordering::Acquire) != 0
        && secs > 0
        && secs <= 512
        && dst_gpa.checked_add(secs * 512).map(|end| end <= GUEST_RAM_BYTES).unwrap_or(false)
    {
        crate::app_launcher::read_slave_sectors_into(
            lba,
            secs,
            (GUEST_RAM_VADDR + dst_gpa) as *mut u8,
            ipc,
        )
    } else {
        false
    };
    let _ = sel4_reply(message_info_new(0, 0, 0, 1), if ok { 0 } else { 1 }, 0, 0, 0);
}

/// Launch the interactive VMM-6 Linux 6.6.142 VM (`app_id`: 1=firefox-esr, 2=lynx) and map
/// its 4 MiB `simpledrm` `/dev/fb0` (1024x768x32) read-only into `ui-pd` at `LINUX_FB_VADDR`.
// SAFETY: Single-threaded rootserver event loop; caller supplies valid `ui_pml4` and EP caps.
pub unsafe fn start_interactive_vm(
    app_id: usize,
    ui_pml4: usize,
    ep_ui_ready: usize,
    ep_ui_root_tx: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> bool {
    if LVMM_ACTIVE.load(Ordering::Acquire) != 0 {
        println!("[linux-vm] interactive VM already running; notifying ui-pd");
        let vm = &*core::ptr::addr_of!(INTERACTIVE_VM);
        if ep_ui_root_tx != 0 {
            let _ = sel4_send(
                ep_ui_root_tx,
                message_info_new(pd_rt::proto::UI_CMD_LINUX_VM_STATE, 0, 0, 4),
                1,
                960,
                720,
                vm.app_id,
            );
        }
        return true;
    }

    // Reserve CNode slots and 640 MiB+4 MiB 2 MiB frames ONCE so reopening Firefox ESR
    // never exhausts rootserver's 4096-slot CNode (fixes the slot #4269 / 0x10AD cap fault!).
    let ivm = &mut *core::ptr::addr_of_mut!(INTERACTIVE_VM);
    if !ivm.slots_reserved {
        let ut_slot = *dest_slot;
        *dest_slot += 1;
        if crate::meminfo::alloc_untyped(20, ut_slot, ipc).is_err() {
            println!("[linux-vm] interactive SKIP: could not allocate 1 MiB metadata untyped");
            return false;
        }
        let base = *dest_slot;
        *dest_slot += 16 + TOTAL_MAP_PAGES_2M * 2 + 8;
        crate::app_launcher::bump_dest_slot(*dest_slot);
        ivm.ut = ut_slot;
        ivm.base = base;
        ivm.guest_2m_base = base + 16;
        ivm.root_2m_base = ivm.guest_2m_base + TOTAL_MAP_PAGES_2M;
        ivm.ui_fb_caps = [base + 9, base + 10];
        ivm.disk_ep_tx = base + 7;
        ivm.vmm_tcb = base + 6;
        ivm.vmm_ipc = base + 8;
        ivm.slots_reserved = true;
    }
    let ut = ivm.ut;
    let base = ivm.base;
    let vcpu = base;
    let ept_pml4 = base + 1;
    let ept_pdpt = base + 2;
    let ept_pd = base + 3;
    let root_pdpt = base + 4;
    let root_pd = base + 5;
    let vmm_tcb = base + 6;
    let disk_ep_tx = base + 7;
    let vmm_ipc = base + 8;
    let ui_fb_cap0 = base + 9;
    let ui_fb_cap1 = base + 10;
    let guest_2m_base = ivm.guest_2m_base;
    let root_2m_base = ivm.root_2m_base;
    let already_alloc = ivm.frames_allocated;

    let vmm_ipc_va = ROOT_SCRATCH_VADDR + 12 * 4096;

    let res = (|| -> Result<(), (&'static str, usize)> {
        sel4_untyped_retype(ut, OBJ_X86_VCPU_VTX, SEL4_X86_VCPU_BITS, CAP_INIT_THREAD_CNODE, vcpu, 1, ipc)
            .map_err(|e| ("retype VCPU", e))?;
        sel4_untyped_retype(ut, OBJ_X86_EPT_PML4_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pml4, 1, ipc)
            .map_err(|e| ("retype EPT_PML4", e))?;
        sel4_untyped_retype(ut, OBJ_X86_EPT_PDPT_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pdpt, 1, ipc)
            .map_err(|e| ("retype EPT_PDPT", e))?;
        sel4_untyped_retype(ut, OBJ_X86_EPT_PD_VTX, SEL4_X86_EPT_BITS, CAP_INIT_THREAD_CNODE, ept_pd, 1, ipc)
            .map_err(|e| ("retype EPT_PD", e))?;
        sel4_untyped_retype(ut, OBJ_X86_PDPT, 0, CAP_INIT_THREAD_CNODE, root_pdpt, 1, ipc)
            .map_err(|e| ("retype root PDPT", e))?;
        sel4_untyped_retype(ut, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, root_pd, 1, ipc)
            .map_err(|e| ("retype root PD", e))?;
        sel4_untyped_retype(ut, OBJ_TCB, 11, CAP_INIT_THREAD_CNODE, vmm_tcb, 1, ipc)
            .map_err(|e| ("retype VMM TCB", e))?;
        sel4_untyped_retype(ut, OBJ_X86_4K, 12, CAP_INIT_THREAD_CNODE, vmm_ipc, 1, ipc)
            .map_err(|e| ("retype VMM IPC", e))?;
        // Mint badged call-only cap (`RIGHTS_CALL_CLIENT = 0x9`, S1) to rootserver's `ep_ui_ready` loop.
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            disk_ep_tx,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_ui_ready,
            64,
            crate::elf_spawn::RIGHTS_CALL_CLIENT,
            pd_rt::proto::BADGE_LVMM_DISK,
            ipc,
        )
        .map_err(|e| ("mint BADGE_LVMM_DISK", e))?;

        sel4_x86_page_map(vmm_ipc, CAP_INIT_THREAD_VSPACE, vmm_ipc_va, RIGHTS_RW, 0, ipc)
            .map_err(|e| ("map VMM IPC", e))?;
        core::ptr::write_bytes(vmm_ipc_va as *mut u8, 0, 4096);
        sel4_x86_pdpt_map(root_pdpt, CAP_INIT_THREAD_VSPACE, GUEST_RAM_VADDR, 0, ipc)
            .map_err(|e| ("map root PDPT", e))?;
        sel4_x86_page_directory_map(root_pd, CAP_INIT_THREAD_VSPACE, GUEST_RAM_VADDR, 0, ipc)
            .map_err(|e| ("map root PD", e))?;
        sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, ept_pml4, ipc)
            .map_err(|e| ("ASIDPoolAssign EPT", e))?;
        ipc.caps_or_badges[0] = ept_pml4;
        let (_d, r1, m1, _, _, _) = sel4_syscall(ept_pdpt, message_info_new(INV_X86_EPT_PDPT_MAP_VTX64, 0, 1, 2), 0, 0, 0, 0);
        if message_info_label(r1) != 0 { return Err(("EPT_PDPT_Map", ret_err(r1, m1))); }
        ipc.caps_or_badges[0] = ept_pml4;
        let (_d, r2, m2, _, _, _) = sel4_syscall(ept_pd, message_info_new(INV_X86_EPT_PD_MAP_VTX64, 0, 1, 2), 0, 0, 0, 0);
        if message_info_label(r2) != 0 { return Err(("EPT_PD_Map", ret_err(r2, m2))); }

        let slave_secs = crate::app_launcher::identify_slave_disk(ipc).unwrap_or(0);
        LVMM_DISK_SECTORS.store(slave_secs as usize, Ordering::Release);

        for i in 0..TOTAL_MAP_PAGES_2M {
            let gc = guest_2m_base + i;
            let rc = root_2m_base + i;
            let gpa = i * (2 * 1024 * 1024);
            if !already_alloc {
                crate::meminfo::alloc_2m(gc, crate::meminfo::MemCategory::PdHeaps, ipc)
                    .map_err(|e| ("alloc 2M guest page", e))?;
            }
            sel4_cnode_copy(CAP_INIT_THREAD_CNODE, rc, 64, CAP_INIT_THREAD_CNODE, gc, 64, RIGHTS_RW, ipc)
                .map_err(|e| ("copy 2M guest cap", e))?;
            sel4_x86_page_map(rc, CAP_INIT_THREAD_VSPACE, GUEST_RAM_VADDR + gpa, RIGHTS_RW, 0, ipc)
                .map_err(|e| ("map 2M guest to root", e))?;
            ept_map_2m(gc, ept_pml4, gpa, ipc)
                .map_err(|e| ("map 2M guest to EPT", e))?;
        }
        ivm.frames_allocated = true;

        // Map guest `simpledrm` `/dev/fb0` (4 MiB) strictly READ-ONLY + NX into `ui-pd`!
        let fb_gc0 = guest_2m_base + GUEST_RAM_PAGES_2M;
        let fb_gc1 = fb_gc0 + 1;
        sel4_cnode_copy(CAP_INIT_THREAD_CNODE, ui_fb_cap0, 64, CAP_INIT_THREAD_CNODE, fb_gc0, 64, crate::elf_spawn::RIGHTS_READ_RECV, ipc)
            .map_err(|e| ("copy fb0 RO cap", e))?;
        sel4_cnode_copy(CAP_INIT_THREAD_CNODE, ui_fb_cap1, 64, CAP_INIT_THREAD_CNODE, fb_gc1, 64, crate::elf_spawn::RIGHTS_READ_RECV, ipc)
            .map_err(|e| ("copy fb1 RO cap", e))?;
        sel4_x86_page_map(ui_fb_cap0, ui_pml4, pd_rt::proto::LINUX_FB_VADDR, crate::elf_spawn::RIGHTS_READ_RECV, crate::elf_spawn::SEL4_X86_EXECUTE_NEVER, ipc)
            .map_err(|e| ("map fb0 to ui-pd", e))?;
        sel4_x86_page_map(ui_fb_cap1, ui_pml4, pd_rt::proto::LINUX_FB_VADDR + 0x20_0000, crate::elf_spawn::RIGHTS_READ_RECV, crate::elf_spawn::SEL4_X86_EXECUTE_NEVER, ipc)
            .map_err(|e| ("map fb1 to ui-pd", e))?;

        // Zero low RAM + guest FB and stream Linux kernel + initramfs from VMMPAK1.
        core::ptr::write_bytes(GUEST_RAM_VADDR as *mut u8, 0, 0x10_0000);
        core::ptr::write_bytes((GUEST_RAM_VADDR + GUEST_FB_GPA) as *mut u8, 0x18, 0x0040_0000);
        let bz_staging = (GUEST_RAM_VADDR + 0x0500_0000) as *mut u8;
        let bz_len = crate::app_launcher::load_vmm_blob_into_ptr(1, bz_staging, 24 * 1024 * 1024, ipc)
            .ok_or(("load vmlinuz-virt", 1))?;
        let initrd_len = crate::app_launcher::load_vmm_blob_into_ptr(2, (GUEST_RAM_VADDR + GPA_INITRD) as *mut u8, 16 * 1024 * 1024, ipc)
            .ok_or(("load initramfs", 2))?;
        let bz = core::slice::from_raw_parts(bz_staging, bz_len);
        let setup_sects = if bz[0x1F1] == 0 { 4usize } else { bz[0x1F1] as usize };
        let payload_off = (setup_sects + 1) * 512;
        core::ptr::copy_nonoverlapping(bz_staging.add(payload_off), (GUEST_RAM_VADDR + GPA_KERNEL_LOAD) as *mut u8, bz_len - payload_off);

        let zp = (GUEST_RAM_VADDR + GPA_BOOT_PARAMS) as *mut u8;
        core::ptr::write_volatile(zp.add(0x00F), 0x70);
        core::ptr::write_unaligned(zp.add(0x012) as *mut u16, 960);
        core::ptr::write_unaligned(zp.add(0x014) as *mut u16, 720);
        core::ptr::write_unaligned(zp.add(0x016) as *mut u16, 32);
        core::ptr::write_unaligned(zp.add(0x018) as *mut u32, GUEST_FB_GPA as u32);
        core::ptr::write_unaligned(zp.add(0x01C) as *mut u32, 0x0040_0000);
        core::ptr::write_unaligned(zp.add(0x024) as *mut u16, 960 * 4);
        core::ptr::write_volatile(zp.add(0x026), 8);
        core::ptr::write_volatile(zp.add(0x027), 16);
        core::ptr::write_volatile(zp.add(0x028), 8);
        core::ptr::write_volatile(zp.add(0x029), 8);
        core::ptr::write_volatile(zp.add(0x02A), 8);
        core::ptr::write_volatile(zp.add(0x02B), 0);
        core::ptr::write_volatile(zp.add(0x02C), 8);
        core::ptr::write_volatile(zp.add(0x02D), 24);
        core::ptr::write_unaligned(zp.add(0x036) as *mut u16, 0x02);
        core::ptr::write_unaligned(zp.add(0x03E) as *mut u32, 0);
        core::ptr::copy_nonoverlapping(bz_staging.add(0x1F1), zp.add(0x1F1), 0x290 - 0x1F1);
        core::ptr::write_volatile(zp.add(0x210), 0xFF);
        core::ptr::write_volatile(zp.add(0x211), 0x81);
        core::ptr::write_unaligned(zp.add(0x218) as *mut u32, GPA_INITRD as u32);
        core::ptr::write_unaligned(zp.add(0x21C) as *mut u32, initrd_len as u32);
        core::ptr::write_unaligned(zp.add(0x224) as *mut u16, 0xDE00);
        core::ptr::write_unaligned(zp.add(0x228) as *mut u32, GPA_CMDLINE as u32);
        core::ptr::write_volatile(zp.add(0x1E8), 2);
        core::ptr::write_unaligned(zp.add(0x2D0) as *mut u64, 0);
        core::ptr::write_unaligned(zp.add(0x2D8) as *mut u64, 0x9FC00);
        core::ptr::write_unaligned(zp.add(0x2E0) as *mut u32, 1);
        core::ptr::write_unaligned(zp.add(0x2E4) as *mut u64, 0x10_0000);
        core::ptr::write_unaligned(zp.add(0x2EC) as *mut u64, (GUEST_RAM_BYTES - 0x10_0000) as u64);
        core::ptr::write_unaligned(zp.add(0x2F4) as *mut u32, 1);
        core::ptr::write_bytes(bz_staging, 0, bz_len);

        let cmdline: &[u8] = if app_id == 2 {
            b"console=ttyS0,115200n8 earlycon=uart,io,0x3f8,115200n8 rdinit=/init noapic nolapic pci=off 8250.nr_uarts=1 tsc=reliable lpj=2000000 mitigations=off nmi_watchdog=0 loglevel=4 virtio_mmio.device=4K@0xD0000000:5 kash_mode=interactive kash_app=lynx\0"
        } else {
            b"console=ttyS0,115200n8 earlycon=uart,io,0x3f8,115200n8 rdinit=/init noapic nolapic pci=off 8250.nr_uarts=1 tsc=reliable lpj=2000000 mitigations=off nmi_watchdog=0 loglevel=4 virtio_mmio.device=4K@0xD0000000:5 kash_mode=interactive kash_app=firefox\0"
        };
        core::ptr::copy_nonoverlapping(cmdline.as_ptr(), (GUEST_RAM_VADDR + GPA_CMDLINE) as *mut u8, cmdline.len());

        let gdt = (GUEST_RAM_VADDR + GPA_GDT) as *mut u64;
        core::ptr::write_volatile(gdt.add(0), 0);
        core::ptr::write_volatile(gdt.add(1), 0);
        core::ptr::write_volatile(gdt.add(2), 0x00AF_9A00_0000_FFFF);
        core::ptr::write_volatile(gdt.add(3), 0x00CF_9200_0000_FFFF);
        core::ptr::write_volatile(gdt.add(4), 0x0000_8900_0000_0067);
        core::ptr::write_volatile(gdt.add(5), 0);

        let pml4 = (GUEST_RAM_VADDR + GPA_PML4) as *mut u64;
        let pdpt = (GUEST_RAM_VADDR + GPA_PDPT) as *mut u64;
        let pd = (GUEST_RAM_VADDR + GPA_PD) as *mut u64;
        core::ptr::write_volatile(pml4, (GPA_PDPT as u64) | 0x03);
        core::ptr::write_volatile(pdpt, (GPA_PD as u64) | 0x03);
        for i in 0..GUEST_RAM_PAGES_2M {
            core::ptr::write_volatile(pd.add(i), ((i * 0x20_0000) as u64) | 0x0083);
        }

        // Priority 220 matches `.kapp` apps (Files/Settings) and stays strictly below `ui-pd` (228)
        // so `ui-pd` always preempts Firefox instantaneously and native apps never starve!
        sel4_tcb_configure(vmm_tcb, disk_ep_tx, CAP_INIT_THREAD_CNODE, 0, CAP_INIT_THREAD_VSPACE, 0, vmm_ipc_va, vmm_ipc, ipc)
            .map_err(|e| ("TCBConfigure LVMM", e))?;
        sel4_tcb_set_priority(vmm_tcb, CAP_INIT_THREAD_TCB, 220, ipc)
            .map_err(|e| ("TCBSetPriority LVMM", e))?;
        ipc.caps_or_badges[0] = ept_pml4;
        let (_d, rt, mt, _, _, _) = sel4_syscall(vmm_tcb, message_info_new(INV_TCB_SET_EPT_ROOT_VTX64, 0, 1, 0), 0, 0, 0, 0);
        if message_info_label(rt) != 0 { return Err(("TCBSetEPTRoot", ret_err(rt, mt))); }
        ipc.caps_or_badges[0] = vmm_tcb;
        let (_d, rv, mv, _, _, _) = sel4_syscall(vcpu, message_info_new(INV_X86_VCPU_SET_TCB_VTX64, 0, 1, 0), 0, 0, 0, 0);
        if message_info_label(rv) != 0 { return Err(("X86VCPUSetTCB", ret_err(rv, mv))); }

        let ppc = PPC_HLT_EXIT | PPC_UNCOND_IO_EXIT | PPC_USE_MSR_BITMAP | PPC_ACTIVATE_SECONDARY;
        let spc = SPC_ENABLE_EPT;
        let wr = |f: usize, v: usize| -> Result<(), usize> {
            let (_d, r, m, _, _, _) = sel4_syscall(vcpu, message_info_new(INV_X86_VCPU_WRITE_VMCS_VTX64, 0, 0, 2), f, v, 0, 0);
            if message_info_label(r) == 0 { Ok(()) } else { Err(ret_err(r, m)) }
        };
        wr(VMX_CONTROL_PRIMARY_PROC, ppc).map_err(|e| ("VMCS PPC", e))?;
        wr(VMX_CONTROL_SECONDARY_PROC, spc).map_err(|e| ("VMCS SPC", e))?;
        wr(VMX_CONTROL_ENTRY_CTLS, ENTRY_IA32E_GUEST).map_err(|e| ("VMCS ENTRY", e))?;
        wr(VMX_GUEST_CR0, 0x8000_0033).map_err(|e| ("VMCS CR0", e))?;
        wr(VMX_GUEST_CR3, GPA_PML4).map_err(|e| ("VMCS CR3", e))?;
        wr(VMX_GUEST_CR4, 0x0000_2020).map_err(|e| ("VMCS CR4", e))?;
        wr(VMX_CONTROL_CR4_MASK, 0x0000_2000).map_err(|e| ("VMCS CR4 mask", e))?;
        wr(VMX_CONTROL_CR4_SHADOW, 0x0000_0020).map_err(|e| ("VMCS CR4 shadow", e))?;
        wr(VMX_GUEST_EFER, 0x0000_0500).map_err(|e| ("VMCS EFER", e))?;
        wr(VMX_GUEST_RFLAGS, 0x2).map_err(|e| ("VMCS RFLAGS", e))?;
        wr(VMX_GUEST_RIP, GPA_KERNEL_ENTRY64).map_err(|e| ("VMCS RIP", e))?;
        wr(VMX_GUEST_RSP, GPA_STACK).map_err(|e| ("VMCS RSP", e))?;
        wr(VMX_GUEST_INTERRUPTIBILITY, 0).map_err(|e| ("VMCS INT", e))?;
        wr(VMX_GUEST_CS_SELECTOR, 0x10).map_err(|e| ("CS sel", e))?;
        wr(VMX_GUEST_CS_BASE, 0).map_err(|e| ("CS base", e))?;
        wr(VMX_GUEST_CS_LIMIT, 0xFFFF_FFFF).map_err(|e| ("CS lim", e))?;
        wr(VMX_GUEST_CS_AR, 0xA09B).map_err(|e| ("CS ar", e))?;
        for &(sf, bf, lf, af) in &[
            (VMX_GUEST_ES_SELECTOR, VMX_GUEST_ES_BASE, VMX_GUEST_ES_LIMIT, VMX_GUEST_ES_AR),
            (VMX_GUEST_SS_SELECTOR, VMX_GUEST_SS_BASE, VMX_GUEST_SS_LIMIT, VMX_GUEST_SS_AR),
            (VMX_GUEST_DS_SELECTOR, VMX_GUEST_DS_BASE, VMX_GUEST_DS_LIMIT, VMX_GUEST_DS_AR),
            (VMX_GUEST_FS_SELECTOR, VMX_GUEST_FS_BASE, VMX_GUEST_FS_LIMIT, VMX_GUEST_FS_AR),
            (VMX_GUEST_GS_SELECTOR, VMX_GUEST_GS_BASE, VMX_GUEST_GS_LIMIT, VMX_GUEST_GS_AR),
        ] {
            wr(sf, 0x18).map_err(|e| ("SEG sel", e))?;
            wr(bf, 0).map_err(|e| ("SEG base", e))?;
            wr(lf, 0xFFFF_FFFF).map_err(|e| ("SEG lim", e))?;
            wr(af, 0xC093).map_err(|e| ("SEG ar", e))?;
        }
        wr(VMX_GUEST_LDTR_SELECTOR, 0).map_err(|e| ("LDTR sel", e))?;
        wr(VMX_GUEST_LDTR_BASE, 0).map_err(|e| ("LDTR base", e))?;
        wr(VMX_GUEST_LDTR_LIMIT, 0).map_err(|e| ("LDTR lim", e))?;
        wr(VMX_GUEST_LDTR_AR, 0x10000).map_err(|e| ("LDTR ar", e))?;
        wr(VMX_GUEST_TR_SELECTOR, 0x20).map_err(|e| ("TR sel", e))?;
        wr(VMX_GUEST_TR_BASE, 0).map_err(|e| ("TR base", e))?;
        wr(VMX_GUEST_TR_LIMIT, 0x67).map_err(|e| ("TR lim", e))?;
        wr(VMX_GUEST_TR_AR, 0x008B).map_err(|e| ("TR ar", e))?;
        wr(VMX_GUEST_GDTR_BASE, GPA_GDT).map_err(|e| ("GDTR base", e))?;
        wr(VMX_GUEST_GDTR_LIMIT, 0x2F).map_err(|e| ("GDTR lim", e))?;
        wr(VMX_GUEST_IDTR_BASE, 0).map_err(|e| ("IDTR base", e))?;
        wr(VMX_GUEST_IDTR_LIMIT, 0).map_err(|e| ("IDTR lim", e))?;
        let mut init_regs = [0usize; 15];
        init_regs[4] = GPA_BOOT_PARAMS;
        for i in 4..15 { ipc.msg[i] = init_regs[i]; }
        let (_d, rr, mr, _, _, _) = sel4_syscall(vcpu, message_info_new(INV_X86_VCPU_WRITE_REGS_VTX64, 0, 0, 15), 0, 0, 0, 0);
        if message_info_label(rr) != 0 { return Err(("VCPUWriteRegisters", ret_err(rr, mr))); }

        KBD_HEAD.store(0, Ordering::Release);
        KBD_TAIL.store(0, Ordering::Release);
        LVMM_INTERACTIVE.store(1, Ordering::Release);
        LVMM_STOP_REQ.store(0, Ordering::Release);
        LVMM_ACTIVE.store(1, Ordering::Release);
        LVMM_DONE_EP.store(disk_ep_tx, Ordering::Release);
        LVMM_VCPU_CAP.store(vcpu, Ordering::Release);
        LVMM_IPC_ADDR.store(vmm_ipc_va, Ordering::Release);
        LVMM_PPC.store(ppc, Ordering::Release);
        LVMM_RIP.store(GPA_KERNEL_ENTRY64, Ordering::Release);
        CON_LEN.store(0, Ordering::Release);
        LAST_ECHO_LEN.store(0, Ordering::Release);
        LVMM_DISK_RPC_COUNT.store(0, Ordering::Release);
        LVMM_STATUS.store(0, Ordering::Release);

        let stack_top = ((core::ptr::addr_of!(LVMM_STACK) as usize + 65536 - 16) & !0xF) - 8;
        let mut ctx = UserContext::default();
        ctx.rip = linux_vmm_thread_entry as *const () as usize;
        ctx.rsp = stack_top;
        ctx.rflags = 0x2;
        sel4_tcb_write_registers(vmm_tcb, false, 0, &ctx, ipc).map_err(|e| ("TCBWriteRegs", e))?;
        sel4_tcb_resume(vmm_tcb).map_err(|e| ("TCBResume", e))?;
        Ok(())
    })();

    if let Err((stage, code)) = res {
        LVMM_ACTIVE.store(0, Ordering::Release);
        let _ = sel4_x86_page_unmap(ui_fb_cap0);
        let _ = sel4_x86_page_unmap(ui_fb_cap1);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ui_fb_cap0, 64);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ui_fb_cap1, 64);
        for i in 0..TOTAL_MAP_PAGES_2M {
            let _ = sel4_x86_page_unmap(root_2m_base + i);
            let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, root_2m_base + i, 64);
        }
        let _ = sel4_x86_page_unmap(vmm_ipc);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, disk_ep_tx, 64);
        let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ut, 64);
        println!("[linux-vm] interactive START FAILED at {}: code={} (0x{:x})", stage, code, code);
        if ep_ui_root_tx != 0 {
            let _ = sel4_send(ep_ui_root_tx, message_info_new(pd_rt::proto::UI_CMD_LINUX_VM_STATE, 0, 0, 4), 0, 0, 0, app_id);
        }
        return false;
    }

    ivm.active = true;
    ivm.app_id = app_id;
    println!(
        "[linux-vm] VMM-8 interactive STARTED app_id={} ({}) fb_ro_va=0x{:x} prio=220 reused_frames={}",
        app_id,
        if app_id == 2 { "lynx" } else { "firefox-esr" },
        pd_rt::proto::LINUX_FB_VADDR,
        already_alloc
    );
    if ep_ui_root_tx != 0 {
        let _ = sel4_send(ep_ui_root_tx, message_info_new(pd_rt::proto::UI_CMD_LINUX_VM_STATE, 0, 0, 4), 1, 960, 720, app_id);
    }
    true
}

/// Suspend and revoke the interactive VMM Linux VM, zeroize guest RAM, and recycle CNode slots.
// SAFETY: Single-threaded rootserver event loop; only touches owned capabilities in `INTERACTIVE_VM`.
pub unsafe fn stop_interactive_vm(ep_ui_root_tx: usize) {
    let vm = &mut *core::ptr::addr_of_mut!(INTERACTIVE_VM);
    if !vm.active {
        return;
    }
    LVMM_STOP_REQ.store(1, Ordering::Release);
    LVMM_ACTIVE.store(0, Ordering::Release);
    let _ = sel4_tcb_suspend(vm.vmm_tcb);
    let _ = sel4_x86_page_unmap(vm.ui_fb_caps[0]);
    let _ = sel4_x86_page_unmap(vm.ui_fb_caps[1]);
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, vm.ui_fb_caps[0], 64);
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, vm.ui_fb_caps[1], 64);
    // Zeroize guest RAM & FB before recycling slots for anti-forensic hygiene.
    core::ptr::write_bytes(GUEST_RAM_VADDR as *mut u8, 0, TOTAL_MAP_PAGES_2M * 2 * 1024 * 1024);
    for i in 0..TOTAL_MAP_PAGES_2M {
        let _ = sel4_x86_page_unmap(vm.guest_2m_base + i);
        let _ = sel4_x86_page_unmap(vm.root_2m_base + i);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, vm.root_2m_base + i, 64);
    }
    let _ = sel4_x86_page_unmap(vm.vmm_ipc);
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, vm.disk_ep_tx, 64);
    let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, vm.ut, 64);
    vm.active = false;
    flush_guest_console();
    println!(
        "[linux-vm] VMM-8 interactive STOPPED & recycled (status={} last_reason={} qual=0x{:x} gpa=0x{:x} rip=0x{:x})",
        LVMM_STATUS.load(Ordering::Relaxed),
        LVMM_LAST_REASON.load(Ordering::Relaxed),
        LVMM_LAST_QUAL.load(Ordering::Relaxed),
        LVMM_LAST_GPA.load(Ordering::Relaxed),
        LVMM_LAST_RIP.load(Ordering::Relaxed),
    );
    if ep_ui_root_tx != 0 {
        let _ = sel4_send(ep_ui_root_tx, message_info_new(pd_rt::proto::UI_CMD_LINUX_VM_STATE, 0, 0, 4), 0, 0, 0, 0);
    }
}
