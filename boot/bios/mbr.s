    .code16
    .globl _start
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    sti

    /* Save BIOS drive number */
    movb %dl, (boot_drive)

    /* Read Stage 2 (63 sectors starting at LBA 34, GPT-safe gap before ESP) to 0x0000:0x8000 */
    movw $dap, %si
    movb $0x42, %ah
    movb (boot_drive), %dl
    int $0x13
    jc disk_fail

    /* Pass boot drive in DL to Stage 2 */
    movb (boot_drive), %dl
    ljmp $0x0000, $0x8000

disk_fail:
    movw $msg_disk_err, %si
print_loop:
    lodsb
    testb %al, %al
    jz halt
    movb $0x0e, %ah
    int $0x10
    jmp print_loop

halt:
    hlt
    jmp halt

.align 4
dap:
    .byte 0x10      /* DAP size = 16 bytes */
    .byte 0x00      /* Reserved */
    .word 63        /* Sector count = 63 (31.5 KB) */
    .word 0x8000    /* Buffer offset */
    .word 0x0000    /* Buffer segment */
    .long 34        /* LBA low = 34 (after LBA 0..33 MBR+GPT) */
    .long 0         /* LBA high = 0 */

boot_drive:
    .byte 0x80

msg_disk_err:
    .asciz "KashOS BIOS MBR: Disk Read Error!\r\n"

    .org 510
    .word 0xaa55
