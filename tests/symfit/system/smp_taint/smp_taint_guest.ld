ENTRY(_start)
SECTIONS
{
    . = 0x00100000;
    .text : {
        *(.multiboot)
        *(.text)
    }
    .data : { *(.data) *(.rodata*) }
    .bss : { *(.bss) *(COMMON) }
    /DISCARD/ : { *(.note*) *(.comment) *(.eh_frame) }
}
