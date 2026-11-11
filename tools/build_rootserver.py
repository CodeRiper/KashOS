import os
import subprocess
import shutil

ROOTSERVER_C = r'''
typedef unsigned long size_t;

char stack[16384] __attribute__((aligned(4096)));

static void putc_sel4(char c) {
    register long sys asm("rdx") = -9; /* seL4_SysDebugPutChar */
    register long ch asm("rdi") = (unsigned char)c;
    __asm__ volatile(
        "movq %%rsp, %%rbx\n\t"
        "syscall\n\t"
        "movq %%rbx, %%rsp\n\t"
        : "+r"(sys), "+r"(ch)
        :
        : "rcx", "r11", "rbx", "memory"
    );
}

static void puts_sel4(const char *s) {
    while (*s) {
        if (*s == '\n') putc_sel4('\r');
        putc_sel4(*s++);
    }
}

void rootserver_main(void *bootinfo) {
    puts_sel4("\n[ROOTSERVER] Hello from Ring 3 Root Task!\n");
    puts_sel4("[ROOTSERVER] Upstream seL4-17.0.0 microkernel is running.\n");
    puts_sel4("[ROOTSERVER] Protection domain rootserver execution verified.\n");
    while (1) {
        __asm__ volatile ("pause");
    }
}

__asm__(
    ".section .text.entry, \"ax\", @progbits\n"
    ".global _start\n"
    "_start:\n"
    "   lea stack + 16384(%rip), %rsp\n"
    "   call rootserver_main\n"
    "1: pause\n"
    "   jmp 1b\n"
);
'''

LDSCRIPT = r'''
ENTRY(_start)

SECTIONS
{
    . = 0x1000000;

    .text : {
        *(.text.entry)
        *(.text*)
    }

    .rodata : {
        *(.rodata*)
    }

    .data : {
        *(.data*)
    }

    .bss : {
        *(.bss*)
        *(COMMON)
    }
}
'''

def main():
    os.makedirs('build-sel4-test', exist_ok=True)
    c_path = os.path.abspath('build-sel4-test/rootserver.c')
    ld_path = os.path.abspath('build-sel4-test/rootserver.ld')
    out_elf = os.path.abspath('build-sel4-test/rootserver.elf')

    with open(c_path, 'w') as f:
        f.write(ROOTSERVER_C)
    with open(ld_path, 'w') as f:
        f.write(LDSCRIPT)

    clang = r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin\clang.exe'
    cmd = [
        clang,
        '--target=x86_64-unknown-linux-gnu',
        '-fuse-ld=lld',
        '-nostdlib',
        '-static',
        '-fno-pic',
        '-fno-pie',
        '-mcmodel=small',
        f'-T{ld_path}',
        c_path,
        '-o', out_elf
    ]

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print("Clang error:", res.stderr)
        return False

    print(f"SUCCESS: Built {out_elf} ({os.path.getsize(out_elf)} bytes)")
    dest = os.path.abspath(r'esp\EFI\BOOT\rootsrv.elf')
    shutil.copy2(out_elf, dest)
    print(f"Copied to {dest}")
    dest2 = os.path.abspath(r'esp\EFI\BOOT\rootserver.elf')
    shutil.copy2(out_elf, dest2)
    print(f"Copied to {dest2}")
    return True

if __name__ == '__main__':
    main()
