/* Freestanding multicall static x86_64 ELF implementing L3 BusyBox applets
 * using genuine L2 Linux syscalls (`read`, `write`, `openat`, `lseek`, `close`,
 * `mmap`, `munmap`, `brk`, `futex`, `clock_gettime`, `getrandom`, `uname`,
 * `getcwd`, `getuid`, `getgid`, `set_tid_address`, `exit_group`).
 */

#define SYS_read            0
#define SYS_write           1
#define SYS_close           3
#define SYS_fstat           5
#define SYS_lseek           8
#define SYS_mmap            9
#define SYS_munmap          11
#define SYS_brk             12
#define SYS_exit            60
#define SYS_uname           63
#define SYS_getcwd          79
#define SYS_getuid          102
#define SYS_getgid          104
#define SYS_futex           202
#define SYS_set_tid_address 218
#define SYS_clock_gettime   228
#define SYS_exit_group      231
#define SYS_openat          257
#define SYS_getrandom       318

#define AT_FDCWD   -100
#define O_RDONLY   0
#define O_RDWR     2
#define O_CREAT    0x40
#define O_TRUNC    0x200
#define SEEK_SET   0
#define PROT_READ  1
#define PROT_WRITE 2
#define PROT_EXEC  4
#define MAP_ANON   0x22
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1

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

static long sc1(long nr, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return r;
}

static long sc2(long nr, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}

static long sc3(long nr, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}

static long sc4(long nr, long a1, long a2, long a3, long a4) {
    long r;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}

static long sc6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

static unsigned long c_strlen(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static int c_streq(const char *a, const char *b) {
    unsigned long i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return a[i] == b[i];
}

static void puts_raw(const char *s) {
    sc3(SYS_write, 1, (long)s, (long)c_strlen(s));
}

static void put_u64(unsigned long v) {
    char buf[24];
    int i = 0;
    if (v == 0) {
        sc3(SYS_write, 1, (long)"0", 1);
        return;
    }
    while (v > 0 && i < 23) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int j = 0; j < i / 2; j++) {
        char tmp = buf[j];
        buf[j] = buf[i - 1 - j];
        buf[i - 1 - j] = tmp;
    }
    sc3(SYS_write, 1, (long)buf, i);
}

static const char *base_name(const char *p) {
    const char *last = p;
    for (unsigned long i = 0; p[i]; i++) {
        if (p[i] == '/') last = &p[i + 1];
    }
    return last;
}

static int app_uname(void) {
    struct utsname u;
    if (sc1(SYS_uname, (long)&u) != 0) return 1;
    puts_raw(u.sysname); puts_raw(" ");
    puts_raw(u.nodename); puts_raw(" ");
    puts_raw(u.release); puts_raw(" ");
    puts_raw(u.machine); puts_raw("\n");
    return 0;
}

static int app_id(void) {
    long uid = sc1(SYS_getuid, 0);
    long gid = sc1(SYS_getgid, 0);
    puts_raw("uid="); put_u64((unsigned long)uid);
    puts_raw(" gid="); put_u64((unsigned long)gid);
    puts_raw("\n");
    return 0;
}

static int app_pwd(void) {
    char buf[64];
    long r = sc2(SYS_getcwd, (long)buf, sizeof(buf));
    if (r < 0) return 1;
    puts_raw(buf); puts_raw("\n");
    return 0;
}

static int app_echo(long argc, char **argv, long start) {
    for (long i = start; i < argc; i++) {
        if (i > start) puts_raw(" ");
        puts_raw(argv[i]);
    }
    puts_raw("\n");
    return 0;
}

static int app_cat_or_wc(const char *path, int is_wc, int max_lines) {
    long fd = sc4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
    if (fd < 0) return 1;
    char buf[256];
    long n = sc3(SYS_read, fd, (long)buf, sizeof(buf) - 1);
    sc1(SYS_close, fd);
    if (n < 0) return 1;
    buf[n] = 0;
    if (is_wc) {
        unsigned long lines = 0, words = 0;
        int in_word = 0;
        for (long i = 0; i < n; i++) {
            if (buf[i] == '\n') lines++;
            if (buf[i] == ' ' || buf[i] == '\n' || buf[i] == '\t') {
                in_word = 0;
            } else if (!in_word) {
                in_word = 1;
                words++;
            }
        }
        put_u64(lines); puts_raw(" ");
        put_u64(words); puts_raw(" ");
        put_u64((unsigned long)n); puts_raw("\n");
        return 0;
    }
    if (max_lines > 0) {
        int seen = 0;
        long out_n = 0;
        while (out_n < n) {
            if (buf[out_n] == '\n') {
                seen++;
                if (seen >= max_lines) { out_n++; break; }
            }
            out_n++;
        }
        sc3(SYS_write, 1, (long)buf, out_n);
        return 0;
    }
    sc3(SYS_write, 1, (long)buf, n);
    return 0;
}

static int app_selftest_l2(void) {
    int tid = 0;
    sc1(SYS_set_tid_address, (long)&tid);

    long brk0 = sc1(SYS_brk, 0);
    long brk1 = sc1(SYS_brk, brk0 + 256);
    if (brk1 != brk0 + 256) return 10;

    long wx_bad = sc6(SYS_mmap, 0, 4096, PROT_WRITE | PROT_EXEC, MAP_ANON, -1, 0);
    if (wx_bad != -1) return 11;

    long map_p = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_ANON, -1, 0);
    if (map_p <= 0) return 12;

    unsigned int *ftx = (unsigned int *)map_p;
    *ftx = 42;
    long fw_miss = sc4(SYS_futex, map_p, FUTEX_WAIT, 99, 0);
    if (fw_miss != -11) return 13; /* -EAGAIN */
    long fw_hit = sc4(SYS_futex, map_p, FUTEX_WAIT, 42, 0);
    if (fw_hit != 0) return 14;
    long fw_wake = sc4(SYS_futex, map_p, FUTEX_WAKE, 1, 0);
    if (fw_wake != 1) return 15;

    unsigned long r1 = 0, r2 = 0;
    if (sc3(SYS_getrandom, (long)&r1, 8, 0) != 8) return 16;
    if (sc3(SYS_getrandom, (long)&r2, 8, 0) != 8) return 17;
    if (r1 == 0 || r1 == r2) return 18;

    struct timespec ts;
    if (sc2(SYS_clock_gettime, 0, (long)&ts) != 0 || ts.tv_sec <= 0) return 19;

    /* Real tmpfs openat(O_CREAT) -> write -> lseek -> read + ENOENT/EACCES negative controls */
    if (sc4(SYS_openat, AT_FDCWD, (long)"/nonexistent", O_RDONLY, 0) != -2) return 20;
    if (sc4(SYS_openat, AT_FDCWD, (long)"/vault/secret", O_RDONLY, 0) != -13) return 21;

    long fd = sc4(SYS_openat, AT_FDCWD, (long)"/tmp/bb_test.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 3) return 22;
    static const char sample[] = "busybox l2 line1\nbusybox l2 line2\n";
    if (sc3(SYS_write, fd, (long)sample, sizeof(sample) - 1) != (long)(sizeof(sample) - 1)) return 23;
    sc3(SYS_lseek, fd, 0, SEEK_SET);
    char rbuf[64];
    long rd = sc3(SYS_read, fd, (long)rbuf, sizeof(rbuf));
    sc1(SYS_close, fd);
    if (rd != (long)(sizeof(sample) - 1)) return 24;
    for (long i = 0; i < rd; i++) {
        if (rbuf[i] != sample[i]) return 25;
    }
    sc2(SYS_munmap, map_p, 4096);

    puts_raw("busybox-l2-l3: PASS brk="); put_u64((unsigned long)(brk1 - brk0));
    puts_raw(" ts="); put_u64((unsigned long)ts.tv_sec);
    puts_raw(" rand="); put_u64(r1 & 0xFFFF);
    puts_raw(" wc=");
    app_cat_or_wc("/tmp/bb_test.txt", 1, 0);
    return 0;
}

long bb_main(long argc, char **argv) {
    const char *cmd = (argc > 0) ? base_name(argv[0]) : "busybox";
    long arg_off = 1;
    if (c_streq(cmd, "busybox") && argc >= 2) {
        cmd = argv[1];
        arg_off = 2;
    }
    if (c_streq(cmd, "uname")) return app_uname();
    if (c_streq(cmd, "id")) return app_id();
    if (c_streq(cmd, "pwd")) return app_pwd();
    if (c_streq(cmd, "echo")) return app_echo(argc, argv, arg_off);
    if (c_streq(cmd, "true")) return 0;
    if (c_streq(cmd, "false")) return 1;
    if (c_streq(cmd, "cat")) return app_cat_or_wc((argc > arg_off) ? argv[arg_off] : "/proc/version", 0, 0);
    if (c_streq(cmd, "wc")) return app_cat_or_wc((argc > arg_off) ? argv[arg_off] : "/proc/version", 1, 0);
    if (c_streq(cmd, "head")) return app_cat_or_wc((argc > arg_off) ? argv[arg_off] : "/proc/version", 0, 1);
    if (c_streq(cmd, "selftest") || c_streq(cmd, "busybox")) return app_selftest_l2();
    puts_raw("busybox: unknown applet\n");
    return 127;
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov (%rsp), %rdi\n"
    "  lea 8(%rsp), %rsi\n"
    "  xor %rbp, %rbp\n"
    "  call bb_main\n"
    "  mov %rax, %rdi\n"
    "  mov $231, %rax\n"
    "  syscall\n"
);
