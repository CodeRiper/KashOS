#define SYS_write 1
#define SYS_ioctl 16
#define SYS_exit 60

struct winsize {
    unsigned short ws_row;
    unsigned short ws_col;
    unsigned short ws_xpixel;
    unsigned short ws_ypixel;
};

static long my_syscall1(long nr, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static long my_syscall3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}

static const char frame_msg[] = "+---------------------------------------------------+\n| KashOS Linux TTY Window: 80x25 Terminal Surface   |\n+---------------------------------------------------+\n";

void _start(void) {
    struct winsize ws;
    my_syscall3(SYS_ioctl, 1, 0x5413, (long)&ws); // TIOCGWINSZ
    my_syscall3(SYS_write, 1, (long)frame_msg, sizeof(frame_msg) - 1);
    my_syscall1(SYS_exit, 0);
}
