/*
 * libcordon_reseed.so — LD_PRELOAD OpenSSL 3 CSPRNG interposer for Virtax VM forks.
 *
 * Problem:
 *   Virtax's guest kernel (`virtax-reseed`) reseeds the kernel CRNG on every Point fork,
 *   so Linux `getrandom(2)` is always unique across forks. However, OpenSSL 3's userspace
 *   DRBG (used by Node.js `crypto.randomBytes()`, `crypto.randomUUID()`, TLS server randoms,
 *   Python `ssl`, etc.) only reseeds when `getpid()` changes — which NEVER happens on a VM
 *   fork (`pid == 1` in both parent and child).
 *
 * Solution:
 *   Interpose `RAND_bytes`, `RAND_priv_bytes`, `RAND_bytes_ex`, and `RAND_priv_bytes_ex`
 *   to draw directly from Linux `getrandom(2)`. Zero application code changes, zero process
 *   restarts, and 0% fork collisions on unmodified Node.js v20+ runtimes.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>

static int fill_from_getrandom(unsigned char *buf, size_t len) {
    if (len == 0) {
        return 1;
    }
    if (buf == NULL) {
        return 0;
    }
    size_t offset = 0;
    while (offset < len) {
        ssize_t n = getrandom(buf + offset, len - offset, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        offset += (size_t)n;
    }
    return 1;
}

int RAND_bytes(unsigned char *buf, int num) {
    if (num < 0) {
        return 0;
    }
    return fill_from_getrandom(buf, (size_t)num);
}

int RAND_priv_bytes(unsigned char *buf, int num) {
    if (num < 0) {
        return 0;
    }
    return fill_from_getrandom(buf, (size_t)num);
}

int RAND_bytes_ex(void *ctx, unsigned char *buf, size_t num, unsigned int strength) {
    (void)ctx;
    (void)strength;
    return fill_from_getrandom(buf, num);
}

int RAND_priv_bytes_ex(void *ctx, unsigned char *buf, size_t num, unsigned int strength) {
    (void)ctx;
    (void)strength;
    return fill_from_getrandom(buf, num);
}
