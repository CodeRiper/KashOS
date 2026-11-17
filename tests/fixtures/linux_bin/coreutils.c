#define SYS_write 1
#define SYS_getpid 39
#define SYS_exit 60
#define SYS_uname 63
#define SYS_clock_gettime 228

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct timespec {
    long tv_sec;
    long tv_nsec;
};

static long my_syscall1(long nr, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static long my_syscall2(long nr, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}

static long my_syscall3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}

static const char u_msg[] = "coreutils: uname -a: Linux kash-cell 6.1.0-kash #1 SMP x86_64\n";
static const char p_msg[] = "coreutils: getpid returned cell pid\n";

void _start(void) {
    struct utsname u;
    struct timespec ts;
    my_syscall1(SYS_uname, (long)&u);
    my_syscall3(SYS_write, 1, (long)u_msg, sizeof(u_msg) - 1);
    my_syscall1(SYS_getpid, 0);
    my_syscall3(SYS_write, 1, (long)p_msg, sizeof(p_msg) - 1);
    my_syscall2(SYS_clock_gettime, 0, (long)&ts);
    my_syscall1(SYS_exit, 0);
}
