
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
