/*
 * Multi-vCPU shadow-memory stress guest for symfit-system-x86_64.
 *
 * A 32-bit multiboot kernel (boot with -kernel).  The BSP starts every AP with
 * INIT-SIPI-SIPI; each CPU (including the BSP) then runs the same workload on
 * its own per-CPU memory block, plus a lock-protected shared page.  The test
 * driver (symfit_smp_taint_test.py) symbolizes the per-CPU source and clear
 * buffers over IA/RPC before the guest starts, waits for the serial marker,
 * pauses, and checks the labels.
 *
 * Per-CPU block (id = APIC ID, NCPU <= 8):
 *   BLOCK(id)        = DATA_BASE + id * 0x10000
 *   SRC   = BLOCK + 0x1000 - 6   (16 bytes, straddles a page boundary)
 *   DST   = BLOCK + 0x3000 - 6   (16 bytes, straddles a page boundary)
 *   CLR   = BLOCK + 0x5000 - 6   (16 bytes, cleared with concrete stores)
 *   COUNT = BLOCK + 0x8000       (iterations completed, concrete)
 * Shared:
 *   LOCK   = SHARED_BASE
 *   SHARED = SHARED_BASE + 0x1000 - 2 + id * 4 ... (straddles for id 0)
 *
 * Build: as --32 --defsym NCPU=4 --defsym ITERS=200 -o g.o smp_taint_guest.S
 *        ld -m elf_i386 -T smp_taint_guest.ld -o g.elf g.o
 */

#ifndef __ASSEMBLER__
#define __ASSEMBLER__
#endif

        .set MB_MAGIC,      0x1BADB002
        .set MB_FLAGS,      0x00000000
        .set DATA_BASE,     0x00400000
        .set SHARED_BASE,   0x00500000
        .set STACK_TOP,     0x00600000
        .set LAPIC,         0xFEE00000
        .set TRAMP_PHYS,    0x00008000
        .set COM1,          0x3F8

        .section .multiboot, "a"
        .align 4
        .long MB_MAGIC
        .long MB_FLAGS
        .long -(MB_MAGIC + MB_FLAGS)

        .text
        .code32
        .globl _start
_start:
        cli
        lgdt    gdt_desc
        ljmp    $0x08, $1f
1:      movw    $0x10, %ax
        movw    %ax, %ds
        movw    %ax, %es
        movw    %ax, %ss
        movw    %ax, %fs
        movw    %ax, %gs
        movl    $STACK_TOP, %esp

        call    serial_init

        /* Copy the real-mode AP trampoline to TRAMP_PHYS. */
        movl    $tramp_start, %esi
        movl    $TRAMP_PHYS, %edi
        movl    $(tramp_end - tramp_start), %ecx
        cld
        rep movsb

        /* Software-enable the local APIC (SVR = 0x1FF). */
        movl    $0x1FF, LAPIC + 0xF0

        /* INIT IPI to all excluding self, then two SIPIs (vector 0x08). */
        movl    $0, LAPIC + 0x310
        movl    $0x000C4500, LAPIC + 0x300
        call    delay
        movl    $0x000C4608, LAPIC + 0x300
        call    delay
        movl    $0x000C4608, LAPIC + 0x300

        /* Wait until every AP has checked in (bounded). */
        movl    $200000000, %ecx
2:      cmpl    $(NCPU - 1), ap_count
        jae     3f
        pause
        loop    2b
3:
        movl    $0, %eax            /* BSP id 0 */
        call    workload

        /* Wait until all CPUs finished. */
4:      cmpl    $NCPU, done_count
        jae     5f
        pause
        jmp     4b
5:
        movl    $msg_done, %esi
        call    serial_puts
        movb    ap_count, %al
        addb    $'0', %al
        call    serial_putc
        movb    $'\n', %al
        call    serial_putc
6:      hlt
        jmp     6b

/* ---- AP 32-bit entry (from the trampoline) ---- */
ap_entry32:
        movw    $0x10, %ax
        movw    %ax, %ds
        movw    %ax, %es
        movw    %ax, %ss
        movw    %ax, %fs
        movw    %ax, %gs
        movl    LAPIC + 0x20, %eax  /* APIC ID in bits 31:24 */
        shrl    $24, %eax
        andl    $7, %eax
        movl    %eax, %edx
        shll    $14, %edx           /* 16 KiB stack per CPU */
        movl    $STACK_TOP, %esp
        subl    %edx, %esp
        lock incl ap_count
        call    workload
7:      cli
        hlt
        jmp     7b

/* ---- Workload: %eax = cpu id ---- */
workload:
        pushl   %ebx
        pushl   %esi
        pushl   %edi
        pushl   %ebp
        movl    %eax, %ebp          /* id */
        movl    %eax, %ebx
        shll    $16, %ebx
        addl    $DATA_BASE, %ebx    /* block base */
        movl    $ITERS, %ecx
        xorl    %edi, %edi          /* accumulator */
wl_loop:
        /* 1. copy SRC -> DST, 4-byte accesses, one of them straddling. */
        movl    0x1000 - 6(%ebx), %eax
        movl    %eax, 0x3000 - 6(%ebx)
        movl    0x1000 - 2(%ebx), %eax      /* cross-page load */
        movl    %eax, 0x3000 - 2(%ebx)      /* cross-page store */
        movl    0x1000 + 2(%ebx), %eax
        movl    %eax, 0x3000 + 2(%ebx)
        movl    0x1000 + 6(%ebx), %eax
        movl    %eax, 0x3000 + 6(%ebx)

        /* 2. symbolic arithmetic on a cross-page load from DST. */
        movl    0x3000 - 2(%ebx), %eax
        addl    %eax, %edi

        /* 3. lock-protected handoff into the shared page (cross-page slot
         *    for cpu 0). */
8:      movl    $1, %eax
        xchgl   %eax, SHARED_BASE
        testl   %eax, %eax
        jz      9f
        pause
        jmp     8b
9:      movl    0x3000 - 6(%ebx), %eax
        movl    %eax, SHARED_BASE + 0x1000 - 2(,%ebp,4)
        movl    SHARED_BASE + 0x1000 - 2(,%ebp,4), %eax
        addl    %eax, %edi
        movl    $0, SHARED_BASE             /* unlock (release) */

        /* 4. concrete clear of CLR (a symbolized buffer), cross-page. */
        movl    $0, 0x5000 - 6(%ebx)
        movl    $0, 0x5000 - 2(%ebx)
        movl    $0, 0x5000 + 2(%ebx)
        movl    $0, 0x5000 + 6(%ebx)

        incl    0x8000(%ebx)                /* concrete progress counter */
        decl    %ecx
        jnz     wl_loop

        movl    %edi, 0x8004(%ebx)          /* keep the accumulator live */
        lock incl done_count
        popl    %ebp
        popl    %edi
        popl    %esi
        popl    %ebx
        ret

/* ---- helpers ---- */
delay:
        pushl   %ecx
        movl    $2000000, %ecx
1:      pause
        loop    1b
        popl    %ecx
        ret

serial_init:
        movw    $COM1 + 1, %dx
        xorb    %al, %al
        outb    %al, %dx
        movw    $COM1 + 3, %dx
        movb    $0x80, %al
        outb    %al, %dx
        movw    $COM1, %dx
        movb    $0x03, %al
        outb    %al, %dx
        movw    $COM1 + 1, %dx
        xorb    %al, %al
        outb    %al, %dx
        movw    $COM1 + 3, %dx
        movb    $0x03, %al
        outb    %al, %dx
        ret

serial_putc:                    /* %al */
        pushl   %edx
        movb    %al, %ah
        movw    $COM1 + 5, %dx
1:      inb     %dx, %al
        testb   $0x20, %al
        jz      1b
        movb    %ah, %al
        movw    $COM1, %dx
        outb    %al, %dx
        popl    %edx
        ret

serial_puts:                    /* %esi */
1:      lodsb
        testb   %al, %al
        jz      2f
        call    serial_putc
        jmp     1b
2:      ret

/* ---- Real-mode AP trampoline, copied to TRAMP_PHYS (CS = 0x0800). ---- */
        .code16
tramp_start:
        cli
        movw    %cs, %ax
        movw    %ax, %ds
        lgdtl   (tgdt_desc - tramp_start)
        movl    %cr0, %eax
        orl     $1, %eax
        movl    %eax, %cr0
        .byte   0x66, 0xEA          /* ljmpl $0x08, $ap_entry32 */
        .long   ap_entry32
        .word   0x08
        .align  8
tgdt:
        .quad   0
        .quad   0x00CF9A000000FFFF
        .quad   0x00CF92000000FFFF
tgdt_desc:
        .word   tgdt_end_marker - tgdt - 1
        .long   TRAMP_PHYS + (tgdt - tramp_start)
tgdt_end_marker = tgdt_desc
tramp_end:
        .code32

        .data
        .align  8
gdt:
        .quad   0
        .quad   0x00CF9A000000FFFF
        .quad   0x00CF92000000FFFF
gdt_desc:
        .word   gdt_desc - gdt - 1
        .long   gdt
        .align  4
ap_count:   .long 0
done_count: .long 0
msg_done:   .asciz "SMP_TAINT_DONE aps="
