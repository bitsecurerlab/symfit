#include <stddef.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

/* Supported Test-Comp scalar inputs use fixed-width, little-endian wire data. */
static void read_exact(unsigned char *bytes, size_t size) {
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = read(STDIN_FILENO, bytes + offset, size - offset);
        if (count == 0) {
            _exit(86); /* Distinct malformed-input termination; never invent zero. */
        }
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            _exit(87); /* Input read failure. */
        }
        offset += (size_t)count;
    }
}

static uint32_t read_u32le(void) {
    _Static_assert(sizeof(unsigned int) == 4, "adapter requires 32-bit unsigned int");
    unsigned char bytes[4];
    read_exact(bytes, sizeof(bytes));
    return ((uint32_t)bytes[0]) | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static uint16_t read_u16le(void) {
    _Static_assert(sizeof(short) == 2, "adapter requires 16-bit short");
    unsigned char bytes[2];
    read_exact(bytes, sizeof(bytes));
    return (uint16_t)((uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8));
}

unsigned int __VERIFIER_nondet_uint(void) {
    return (unsigned int)read_u32le();
}

int __VERIFIER_nondet_int(void) {
    _Static_assert(sizeof(int) == 4, "adapter requires 32-bit int");
    uint32_t bits = read_u32le();
    int value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

unsigned char __VERIFIER_nondet_uchar(void) {
    unsigned char value;
    read_exact(&value, sizeof(value));
    return value;
}

char __VERIFIER_nondet_char(void) {
    unsigned char bits;
    char value;
    _Static_assert(sizeof(char) == 1, "adapter requires 8-bit char");
    read_exact(&bits, sizeof(bits));
    memcpy(&value, &bits, sizeof(value));
    return value;
}

short __VERIFIER_nondet_short(void) {
    uint16_t bits = read_u16le();
    short value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

