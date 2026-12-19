#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

extern int target_main(void);

static unsigned char *g_buf = NULL;
static size_t g_len = 0;
static size_t g_pos = 0;

static uint64_t read_le(size_t n) {
    if (g_buf == NULL || g_pos + n > g_len) {
        _exit(86);
    }
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        v |= ((uint64_t)g_buf[g_pos + i]) << (8 * i);
    }
    g_pos += n;
    return v;
}

unsigned char __VERIFIER_nondet_uchar(void) { return (unsigned char)read_le(1); }
char __VERIFIER_nondet_char(void) { uint8_t v = (uint8_t)read_le(1); char r; memcpy(&r, &v, 1); return r; }
bool __VERIFIER_nondet_bool(void) { return (read_le(1) & 1u) != 0; }
unsigned short __VERIFIER_nondet_ushort(void) { return (unsigned short)read_le(2); }
short __VERIFIER_nondet_short(void) { uint16_t v = (uint16_t)read_le(2); short r; memcpy(&r, &v, 2); return r; }
unsigned int __VERIFIER_nondet_uint(void) { return (unsigned int)read_le(4); }
int __VERIFIER_nondet_int(void) { uint32_t v = (uint32_t)read_le(4); int r; memcpy(&r, &v, 4); return r; }
unsigned long __VERIFIER_nondet_ulong(void) { return (unsigned long)read_le(sizeof(unsigned long)); }
long __VERIFIER_nondet_long(void) { uint64_t v = read_le(sizeof(long)); long r; memcpy(&r, &v, sizeof(long)); return r; }
size_t __VERIFIER_nondet_size_t(void) { return (size_t)read_le(sizeof(size_t)); }
loff_t __VERIFIER_nondet_loff_t(void) { uint64_t v = read_le(sizeof(loff_t)); loff_t r; memcpy(&r, &v, sizeof(loff_t)); return r; }
void *__VERIFIER_nondet_pointer(void) { return (void *)(uintptr_t)read_le(sizeof(void *)); }
float __VERIFIER_nondet_float(void) { uint32_t v = (uint32_t)read_le(4); float r; memcpy(&r, &v, 4); return r; }
double __VERIFIER_nondet_double(void) { uint64_t v = read_le(8); double r; memcpy(&r, &v, 8); return r; }
__attribute__((weak)) void reach_error(void) { abort(); }

__attribute__((noinline)) int aci_run_payload(unsigned char *buf, size_t len) {
    g_buf = buf;
    g_len = len;
    g_pos = 0;
    return target_main();
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int main(void) {
    static unsigned char raw[16384];
    static unsigned char decoded[12288];
    size_t total = 0;
    while (total < sizeof(raw)) {
        ssize_t n = syscall(SYS_read, STDIN_FILENO, raw + total, sizeof(raw) - total);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            _exit(87);
        }
        total += (size_t)n;
    }
    while (total > 0 && (raw[total - 1] == '\n' || raw[total - 1] == '\r')) {
        total--;
    }
    if (total < 4 || (total % 4) != 0) {
        _exit(88);
    }
    size_t out_len = 0;
    for (size_t i = 0; i < total; i += 4) {
        int v0 = b64_val(raw[i]);
        int v1 = b64_val(raw[i + 1]);
        int pad2 = (raw[i + 2] == '=');
        int pad3 = (raw[i + 3] == '=');
        int v2 = pad2 ? 0 : b64_val(raw[i + 2]);
        int v3 = pad3 ? 0 : b64_val(raw[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            _exit(88);
        }
        if ((pad2 && !pad3) || ((pad2 || pad3) && i + 4 != total)) {
            _exit(88);
        }
        uint32_t triple = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) |
                          ((uint32_t)v2 << 6) | (uint32_t)v3;
        decoded[out_len++] = (unsigned char)((triple >> 16) & 0xFF);
        if (!pad2) {
            decoded[out_len++] = (unsigned char)((triple >> 8) & 0xFF);
        }
        if (!pad3) {
            decoded[out_len++] = (unsigned char)(triple & 0xFF);
        }
    }
    if (out_len == 0) {
        _exit(88);
    }
    return aci_run_payload(decoded, out_len);
}
