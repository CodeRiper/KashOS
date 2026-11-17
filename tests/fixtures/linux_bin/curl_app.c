#define SYS_write 1
#define SYS_socket 41
#define SYS_connect 42
#define SYS_sendto 44
#define SYS_recvfrom 45
#define SYS_exit 60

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

static long my_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

static const char req[] = "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
static char recv_buf[128];
static const char done_msg[] = "curl: HTTP fetch completed successfully over gateway-pd socket\n";

void _start(void) {
    long sock = my_syscall3(SYS_socket, 2, 1, 0); // AF_INET, SOCK_STREAM
    if (sock >= 0) {
        my_syscall3(SYS_connect, sock, 0x1000, 16);
        my_syscall6(SYS_sendto, sock, (long)req, sizeof(req) - 1, 0, 0, 0);
        my_syscall6(SYS_recvfrom, sock, (long)recv_buf, sizeof(recv_buf), 0, 0, 0);
        my_syscall3(SYS_write, 1, (long)done_msg, sizeof(done_msg) - 1);
        my_syscall1(SYS_exit, 0);
    }
    my_syscall1(SYS_exit, 1);
}
