#define SYS_write 1
#define SYS_exit 60

static long my_syscall3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}

static void my_syscall1(long nr, long a1) {
    __asm__ volatile("syscall" : : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
}

static const char msg[] = "Hello from Linux musl static ELF on KashOS seL4!\n";

void _start(void) {
    my_syscall3(SYS_write, 1, (long)msg, sizeof(msg) - 1);
    my_syscall1(SYS_exit, 0);
}
