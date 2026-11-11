/*
 * Linker script for KashOS Ring 3 seL4 Root Task (rootserver.elf).
 * Virtual address 0x1000000 matches seL4 root task mapping.
 */
ENTRY(_start)

SECTIONS
{
    . = 0x1000000;

    .text : {
        *(.text.entry)
        *(.text*)
    }

    .rodata : {
        *(.rodata*)
    }

    .data : {
        *(.data*)
    }

    .bss : {
        *(.bss*)
        *(COMMON)
    }

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
    }
}
