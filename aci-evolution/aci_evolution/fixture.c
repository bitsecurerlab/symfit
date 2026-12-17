#include <stdint.h>
#include <stdio.h>

__attribute__((noinline, used)) void target_marker(void) {
    __asm__ volatile("" ::: "memory");
}

int main(void) {
    uint32_t value = 0;
    if (fread(&value, sizeof(value), 1, stdin) != 1) {
        return 2;
    }
    if (value == UINT32_C(0x51a7c0de)) {
        __asm__ volatile(".global target_hit\n target_hit:\n" ::: "memory");
        target_marker();
    } else {
        __asm__ volatile(".global target_miss\n target_miss:\n" ::: "memory");
        target_marker();
    }
    return 0;
}
