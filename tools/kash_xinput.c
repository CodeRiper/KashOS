// Minimal zero-dependency X11 + XTEST input injector for KashOS VMM-8.
// Reads framed binary input packets from /dev/ttyS0 (COM1 RX) and injects real
// MotionNotify, ButtonPress/Release (incl. wheel 4/5), and KeyPress/Release events
// straight into Xvfb :0 via the raw X11 UNIX domain socket (/tmp/.X11-unix/X0).
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static int x11_connect(const char *sock_path, uint32_t *out_root, uint8_t *out_min_kc, uint8_t *out_max_kc) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    uint8_t req[12] = {'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (write_exact(fd, req, 12) < 0) { close(fd); return -1; }
    uint8_t hdr[8];
    if (read_exact(fd, hdr, 8) < 0 || hdr[0] != 1) { close(fd); return -1; }
    uint16_t extra_words = (uint16_t)hdr[6] | ((uint16_t)hdr[7] << 8);
    size_t body_len = (size_t)extra_words * 4;
    uint8_t *body = malloc(body_len);
    if (!body || read_exact(fd, body, body_len) < 0) { free(body); close(fd); return -1; }

    *out_min_kc = body[26];
    *out_max_kc = body[27];
    uint16_t vendor_len = (uint16_t)body[16] | ((uint16_t)body[17] << 8);
    uint8_t num_formats = body[21];
    size_t off = 32 + ((vendor_len + 3) & ~3) + (size_t)num_formats * 8;
    if (off + 4 <= body_len) {
        *out_root = (uint32_t)body[off] | ((uint32_t)body[off + 1] << 8)
                  | ((uint32_t)body[off + 2] << 16) | ((uint32_t)body[off + 3] << 24);
    } else {
        *out_root = 0;
    }
    free(body);
    return fd;
}

static uint8_t x11_query_xtest(int fd) {
    // QueryExtension opcode=98, length=4 words (16 bytes), name="XTEST" (5 bytes + 3 pad)
    uint8_t q[16];
    memset(q, 0, sizeof(q));
    q[0] = 98;
    q[2] = 4;
    q[4] = 5;
    memcpy(q + 8, "XTEST", 5);
    if (write_exact(fd, q, 16) < 0) return 0;
    uint8_t rep[32];
    if (read_exact(fd, rep, 32) < 0) return 0;
    if (rep[0] != 1 || rep[8] == 0) return 0;
    return rep[9];
}

typedef struct {
    uint8_t min_kc;
    uint8_t max_kc;
    uint8_t ksy_per_kc;
    uint32_t *map;
    uint8_t shift_kc;
} KeyMap;

static int x11_load_keymap(int fd, uint8_t min_kc, uint8_t max_kc, KeyMap *km) {
    memset(km, 0, sizeof(*km));
    km->min_kc = min_kc;
    km->max_kc = max_kc;
    uint8_t cnt = (uint8_t)(max_kc - min_kc + 1);
    uint8_t req[8] = {101, 0, 2, 0, min_kc, cnt, 0, 0};
    if (write_exact(fd, req, 8) < 0) return -1;
    uint8_t rep[32];
    if (read_exact(fd, rep, 32) < 0 || rep[0] != 1) return -1;
    uint32_t len_words = (uint32_t)rep[4] | ((uint32_t)rep[5] << 8)
                       | ((uint32_t)rep[6] << 16) | ((uint32_t)rep[7] << 24);
    km->ksy_per_kc = rep[1];
    size_t nbytes = (size_t)len_words * 4;
    km->map = malloc(nbytes);
    if (!km->map || read_exact(fd, km->map, nbytes) < 0) {
        free(km->map);
        km->map = NULL;
        return -1;
    }
    km->shift_kc = 50; // default X11 Shift_L
    for (int i = 0; i < (int)cnt; i++) {
        uint32_t ks = km->map[(size_t)i * km->ksy_per_kc];
        if (ks == 0xFFE1) { km->shift_kc = (uint8_t)(min_kc + i); break; }
    }
    return 0;
}

static uint8_t lookup_keysym(const KeyMap *km, uint32_t ks, int *need_shift) {
    *need_shift = 0;
    if (!km->map || km->ksy_per_kc == 0) return 0;
    int cnt = (int)(km->max_kc - km->min_kc + 1);
    for (int col = 0; col < 2 && col < km->ksy_per_kc; col++) {
        for (int i = 0; i < cnt; i++) {
            if (km->map[(size_t)i * km->ksy_per_kc + col] == ks) {
                *need_shift = (col == 1);
                return (uint8_t)(km->min_kc + i);
            }
        }
    }
    return 0;
}

static void xtest_fake(int xfd, uint8_t xtest_op, uint32_t root_wid, uint8_t type, uint8_t detail, int16_t rx, int16_t ry) {
    uint8_t pkt[36];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = xtest_op;
    pkt[1] = 2; // X_XTestFakeInput
    pkt[2] = 9; // 9 * 4 = 36 bytes
    pkt[4] = type;
    pkt[5] = detail;
    pkt[12] = (uint8_t)(root_wid & 0xFF);
    pkt[13] = (uint8_t)((root_wid >> 8) & 0xFF);
    pkt[14] = (uint8_t)((root_wid >> 16) & 0xFF);
    pkt[15] = (uint8_t)((root_wid >> 24) & 0xFF);
    pkt[24] = (uint8_t)((uint16_t)rx & 0xFF);
    pkt[25] = (uint8_t)(((uint16_t)rx >> 8) & 0xFF);
    pkt[26] = (uint8_t)((uint16_t)ry & 0xFF);
    pkt[27] = (uint8_t)(((uint16_t)ry >> 8) & 0xFF);
    (void)write_exact(xfd, pkt, 36);
}

int main(int argc, char **argv) {
    const char *sock = (argc > 1) ? argv[1] : "/mnt/root/tmp/.X11-unix/X0";
    uint32_t root_wid = 0;
    uint8_t min_kc = 8, max_kc = 255;
    int xfd = -1;
    for (int i = 0; i < 30; i++) {
        xfd = x11_connect(sock, &root_wid, &min_kc, &max_kc);
        if (xfd >= 0) break;
        usleep(200000);
    }
    if (xfd < 0) {
        fprintf(stderr, "XINPUT_FAIL: connect %s\n", sock);
        return 1;
    }
    uint8_t xtest_op = x11_query_xtest(xfd);
    if (xtest_op == 0) {
        fprintf(stderr, "XINPUT_FAIL: no XTEST\n");
        close(xfd);
        return 1;
    }
    KeyMap km;
    (void)x11_load_keymap(xfd, min_kc, max_kc, &km);

    int tfd = open("/dev/ttyS0", O_RDONLY | O_NOCTTY);
    if (tfd < 0) {
        fprintf(stderr, "XINPUT_FAIL: open /dev/ttyS0\n");
        close(xfd);
        return 1;
    }
    struct termios tio;
    if (tcgetattr(tfd, &tio) == 0) {
        cfmakeraw(&tio);
        tio.c_cc[VMIN] = 1;
        tio.c_cc[VTIME] = 0;
        (void)tcsetattr(tfd, TCSANOW, &tio);
    }
    fprintf(stderr, "KASH_XINPUT_READY op=%u root=0x%x\n", xtest_op, root_wid);

    uint8_t b;
    while (read_exact(tfd, &b, 1) == 0) {
        if (b != 0x1B) continue;
        uint8_t tag = 0, cmd = 0;
        if (read_exact(tfd, &tag, 1) < 0 || tag != 'K') continue;
        if (read_exact(tfd, &cmd, 1) < 0) break;
        if (cmd == 'M') {
            uint8_t d[4];
            if (read_exact(tfd, d, 4) < 0) break;
            int16_t lx = (int16_t)((uint16_t)d[0] | ((uint16_t)d[1] << 8));
            int16_t ly = (int16_t)((uint16_t)d[2] | ((uint16_t)d[3] << 8));
            xtest_fake(xfd, xtest_op, root_wid, 6, 0, lx, ly); // MotionNotify
        } else if (cmd == 'B') {
            uint8_t d[6];
            if (read_exact(tfd, d, 6) < 0) break;
            uint8_t btn = d[0], down = d[1];
            int16_t lx = (int16_t)((uint16_t)d[2] | ((uint16_t)d[3] << 8));
            int16_t ly = (int16_t)((uint16_t)d[4] | ((uint16_t)d[5] << 8));
            xtest_fake(xfd, xtest_op, root_wid, 6, 0, lx, ly);
            xtest_fake(xfd, xtest_op, root_wid, down ? 4 : 5, btn, lx, ly);
        } else if (cmd == 'X') {
            uint8_t d[4];
            if (read_exact(tfd, d, 4) < 0) break;
            uint32_t ks = (uint32_t)d[0] | ((uint32_t)d[1] << 8)
                        | ((uint32_t)d[2] << 16) | ((uint32_t)d[3] << 24);
            int need_shift = 0;
            uint8_t kc = lookup_keysym(&km, ks, &need_shift);
            if (kc != 0) {
                if (need_shift) xtest_fake(xfd, xtest_op, root_wid, 2, km.shift_kc, 0, 0);
                xtest_fake(xfd, xtest_op, root_wid, 2, kc, 0, 0);
                xtest_fake(xfd, xtest_op, root_wid, 3, kc, 0, 0);
                if (need_shift) xtest_fake(xfd, xtest_op, root_wid, 3, km.shift_kc, 0, 0);
            }
        }
    }
    free(km.map);
    close(tfd);
    close(xfd);
    return 0;
}
