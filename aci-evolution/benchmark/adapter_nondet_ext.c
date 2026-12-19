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

/* Extended Test-Comp scalar adapter using raw SYS_read to avoid colliding with mock read() in targets. */
static void read_exact(unsigned char *bytes, size_t size) {
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = syscall(SYS_read, STDIN_FILENO, bytes + offset, size - offset);
        if (count == 0) {
            _exit(86);
        }
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            _exit(87);
        }
        offset += (size_t)count;
    }
}

static uint64_t read_le(size_t n) {
    unsigned char b[8] = {0};
    read_exact(b, n);
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        v |= ((uint64_t)b[i]) << (8 * i);
    }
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
