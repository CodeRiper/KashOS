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

    movb %dl, (boot_drive)

    /* Initialize COM1 serial port (0x3F8) */
    movw $0x3F9, %dx
    xorb %al, %al
    outb %al, %dx       /* Disable interrupts */
    movw $0x3FB, %dx
    movb $0x80, %al
    outb %al, %dx       /* Enable DLAB */
    movw $0x3F8, %dx
    movb $0x01, %al
    outb %al, %dx       /* Divisor low: 115200 baud */
    movw $0x3F9, %dx
    xorb %al, %al
    outb %al, %dx       /* Divisor high: 0 */
    movw $0x3FB, %dx
    movb $0x03, %al
    outb %al, %dx       /* 8 bits, no parity, 1 stop bit */

    /* Print serial banner */
    movw $msg_stage2_serial, %si
    call serial_puts

    /* 1. Enable A20 Gate */
    inb $0x92, %al
    orb $0x02, %al
    outb %al, $0x92

    /* 2. Enter Unreal Mode (Flat Real Mode with 4GB limits on FS/GS) */
    cli
    pushw %ds
    lgdt (gdt_unreal_ptr)
    movl %cr0, %eax
    orb $0x01, %al
    movl %eax, %cr0
    jmp 1f
1:
    movw $0x08, %bx
    movw %bx, %fs
    movw %bx, %gs
    andb $0xFE, %al
    movl %eax, %cr0
    jmp 2f
2:
    popw %ds
    sti

    /* 3. Scan ACPI RSDP in 0x000E0000..0x000FFFFF */
    movw $msg_scan_acpi, %si
    call serial_puts

    movl $0x000E0000, %edi
scan_acpi_loop:
    /* Check 8 bytes at FS:EDI for "RSD PTR " */
    movl %fs:(%edi), %eax
    cmpl $0x20445352, %eax      /* "RSD " (little endian) */
    jne next_acpi_probe
    movl %fs:4(%edi), %eax
    cmpl $0x20525450, %eax      /* "PTR " */
    je acpi_found

next_acpi_probe:
    addl $16, %edi
    cmpl $0x00100000, %edi
    jb scan_acpi_loop

    /* ACPI not found */
    movl $0, (acpi_rsdp_paddr)
    movw $msg_acpi_none, %si
    call serial_puts
    jmp done_acpi

acpi_found:
    movl %edi, (acpi_rsdp_paddr)
    movw $msg_acpi_ok, %si
    call serial_puts

done_acpi:
    /* 4. Query INT 15h E820 Memory Map */
    movw $msg_mmap, %si
    call serial_puts

    xorl %ebx, %ebx
    movw $0x6000, %di           /* destination buffer in low RAM */
    xorw %bp, %bp               /* count of entries */
    xorl %ecx, %ecx
    movl $0, (total_ram_kb)

e820_loop:
    /* Store size = 20 at entry start */
    movl $20, (%di)
    addw $4, %di

    movl $0x0000E820, %eax
    movl $0x534D4150, %edx      /* 'SMAP' */
    movl $20, %ecx
    int $0x15
    jc e820_done
    cmpl $0x534D4150, %eax
    jne e820_done

    /* Check if type == 1 (usable memory) */
    cmpl $1, 16(%di)
    jne skip_ram_accum
    /* Accumulate length to total_ram_kb */
    movl 8(%di), %eax           /* length low 32 */
    shrl $10, %eax              /* convert bytes to KB */
    addl %eax, (total_ram_kb)

skip_ram_accum:
    incw %bp
    addw $20, %di               /* advance by 20 bytes payload (total 24 per entry) */
    testl %ebx, %ebx
    jz e820_done
    cmpw $48, %bp               /* max 48 entries */
    jae e820_done
    jmp e820_loop

e820_done:
    movw %bp, (mmap_entry_count)

    /* 5. Load Kernel & Modules from Disk using Disk Loading Table */
    movw $msg_load_disk, %si
    call serial_puts

    movw $disk_table, %si
    movw (%si), %cx             /* number of table entries */
    addw $2, %si

load_entry_loop:
    pushw %cx
    pushw %si

    /* SI points to:
       [0]: LBA start (u32)
       [4]: Sector count (u32)
       [8]: Target physical address (u32)
       [12]: Zero-fill bytes (u32)
    */
    movl (%si), %eax            /* LBA start */
    movl 4(%si), %ecx           /* Total sectors */
    movl 8(%si), %edi           /* Target physical address */
    movl 12(%si), %ebx          /* Zero bytes */

load_chunks:
    testl %ecx, %ecx
    jz entry_zero_fill

    /* Read up to 64 sectors per chunk (32 KB buffer at 0x20000) */
    movl %ecx, %edx
    cmpl $64, %edx
    jbe 1f
    movl $64, %edx
1:
    pushl %eax
    pushl %ecx
    pushl %edx
    pushl %edi
    pushl %ebx

    /* Fill DAP */
    movw $0x0010, (dap_stage2)  /* size=16, res=0 */
    movw %dx, (dap_stage2 + 2)  /* sector count */
    movw $0x0000, (dap_stage2 + 4) /* buffer offset */
    movw $0x2000, (dap_stage2 + 6) /* buffer segment (0x2000:0x0000 = 0x20000) */
    movl %eax, (dap_stage2 + 8) /* LBA low */
    movl $0, (dap_stage2 + 12)  /* LBA high */

    movb $0x42, %ah
    movb (boot_drive), %dl
    movw $dap_stage2, %si
    int $0x13
    jc disk_read_failed

    popl %ebx
    popl %edi
    popl %edx
    popl %ecx
    popl %eax

    /* Copy edx * 512 bytes from 0x20000 to FS:EDI */
    pushl %eax
    pushl %ecx
    movl %edx, %ecx
    shll $7, %ecx               /* edx * 128 dwords = edx * 512 bytes */
    movl $0x20000, %esi

copy_to_phys:
    movl (%esi), %eax
    movl %eax, %fs:(%edi)
    addl $4, %esi
    addl $4, %edi
    decl %ecx
    jnz copy_to_phys

    popl %ecx
    popl %eax

    /* Advance LBA and decrease sector count */
    addl %edx, %eax
    subl %edx, %ecx
    jmp load_chunks

entry_zero_fill:
    /* Zero fill ebx bytes at FS:EDI */
    testl %ebx, %ebx
    jz entry_done
    movl %ebx, %ecx
    shrl $2, %ecx               /* dwords */
    jz entry_done
    xorl %eax, %eax
zero_loop:
    movl %eax, %fs:(%edi)
    addl $4, %edi
    decl %ecx
    jnz zero_loop

entry_done:
    popw %si
    popw %cx
    addw $16, %si               /* next table entry */
    decw %cx
    jnz load_entry_loop

    /* 6. Populate Multiboot 1 Structure at 0x7000 */
    movw $msg_mbi_prep, %si
    call serial_puts

    /* Clear 0x7000..0x7200 */
    movl $0x7000, %edi
    movw $128, %cx
    xorl %eax, %eax
mbi_clear:
    movl %eax, %fs:(%edi)
    addl $4, %edi
    decw %cx
    jnz mbi_clear

    /* Multiboot Flags: MEM(1) | CMDLINE(4) | MODS(8) | MMAP(64) = 0x4D */
    movl $0x7000, %edi
    movl $0x4D, %eax
    movl %eax, %fs:(%edi)

    /* mem_lower: 640 */
    movl $640, %eax
    movl %eax, %fs:4(%edi)

    /* mem_upper: (total_ram_kb - 1024) */
    movl (total_ram_kb), %eax
    subl $1024, %eax
    movl %eax, %fs:8(%edi)

    /* cmdline pointer: 0x7200 */
    movl $0x7200, %eax
    movl %eax, %fs:16(%edi)

    /* Copy cmdline string to 0x7200 */
    movw $cmdline_str, %si
    movl $0x7200, %edi
copy_cmdline:
    lodsb
    movb %al, %fs:(%edi)
    incl %edi
    testb %al, %al
    jnz copy_cmdline

    /* mods_count = 1 if mod1_start_paddr == 0 else 2 */
    movl $1, %eax
    cmpl $0, (mod1_start_paddr)
    je 1f
    movl $2, %eax
1:
    movl $0x7000, %edi
    movl %eax, %fs:20(%edi)

    /* mods_addr = 0x7100 */
    movl $0x7100, %eax
    movl %eax, %fs:24(%edi)

    /* Populate Module 0 (rootserver.elf) at 0x7100 */
    movl $0x7100, %edi
    movl (mod0_start_paddr), %eax
    movl %eax, %fs:(%edi)
    movl (mod0_end_paddr), %eax
    movl %eax, %fs:4(%edi)
    movl $0x7240, %eax          /* string name */
    movl %eax, %fs:8(%edi)
    movl $0, %eax
    movl %eax, %fs:12(%edi)

    /* String "rootserver.elf" at 0x7240 */
    movw $mod0_name_str, %si
    movl $0x7240, %edi
copy_mod0_name:
    lodsb
    movb %al, %fs:(%edi)
    incl %edi
    testb %al, %al
    jnz copy_mod0_name

    cmpl $0, (mod1_start_paddr)
    je skip_mod1

    /* Populate Module 1 (storage.elf) at 0x7110 */
    movl $0x7110, %edi
    movl (mod1_start_paddr), %eax
    movl %eax, %fs:(%edi)
    movl (mod1_end_paddr), %eax
    movl %eax, %fs:4(%edi)
    movl $0x7260, %eax          /* string name */
    movl %eax, %fs:8(%edi)
    movl $0, %eax
    movl %eax, %fs:12(%edi)

    /* String "storage.elf" at 0x7260 */
    movw $mod1_name_str, %si
    movl $0x7260, %edi
copy_mod1_name:
    lodsb
    movb %al, %fs:(%edi)
    incl %edi
    testb %al, %al
    jnz copy_mod1_name
skip_mod1:

    /* mmap_length = count * 24 */
    movw (mmap_entry_count), %ax
    movw $24, %bx
    mulw %bx
    movzwl %ax, %eax
    movl $0x7000, %edi
    movl %eax, %fs:44(%edi)

    /* mmap_addr = 0x6000 */
    movl $0x6000, %eax
    movl %eax, %fs:48(%edi)

    /* config_table = acpi_rsdp_paddr (at offset 0x38 in Multiboot 1) */
    movl (acpi_rsdp_paddr), %eax
    movl %eax, %fs:56(%edi)

    /* 7. Enter 32-bit Protected Mode and Jump to seL4 */
    movw $msg_jump_sel4, %si
    call serial_puts

    cli
    lgdt (gdt32_ptr)
    movl %cr0, %eax
    orb $0x01, %al              /* CR0.PE = 1 */
    movl %eax, %cr0

    /* Far jump into 32-bit protected mode */
    .byte 0x66, 0xEA
    .long prot_entry
    .word 0x08

disk_read_failed:
    movw $msg_disk_err, %si
    call serial_puts
halt_stage2:
    hlt
    jmp halt_stage2

/* Helper: Serial print string (SI) */
serial_puts:
    pushw %ax
    pushw %dx
1:
    lodsb
    testb %al, %al
    jz 2f
    movw $0x3F8, %dx
    outb %al, %dx
    jmp 1b
2:
    popw %dx
    popw %ax
    ret

/* GDT for Unreal Mode */
.align 8
gdt_unreal:
    .quad 0x0000000000000000    /* Null */
    .quad 0x00CF92000000FFFF    /* 4GB Data segment */
gdt_unreal_ptr:
    .word 15
    .long gdt_unreal

/* GDT for 32-bit Protected Mode */
.align 8
gdt32:
    .quad 0x0000000000000000    /* 0x00: Null */
    .quad 0x00CF9A000000FFFF    /* 0x08: 32-bit Code, Base 0, Limit 4GB */
    .quad 0x00CF92000000FFFF    /* 0x10: 32-bit Data, Base 0, Limit 4GB */
gdt32_ptr:
    .word 23
    .long gdt32

/* Global Variables */
boot_drive:         .byte 0x80
mmap_entry_count:   .word 0
total_ram_kb:       .long 0
acpi_rsdp_paddr:    .long 0

/* Kernel Entry Point */
kernel_entry_point: .long 0x001002A3

/* Module Physical Addresses */
mod0_start_paddr:   .long 0x01000000
mod0_end_paddr:     .long 0x01009000
mod1_start_paddr:   .long 0x01100000
mod1_end_paddr:     .long 0x01580000

/* DAP for Disk Reads */
.align 4
dap_stage2:
    .byte 0x10
    .byte 0x00
    .word 0
    .word 0
    .word 0
    .long 0
    .long 0

/* Messages */
msg_stage2_serial:  .asciz "\r\n[BIOS BOOT] KashOS Stage 2 Loader Started (COM1 115200)\r\n"
msg_scan_acpi:      .asciz "[BIOS BOOT] Scanning BIOS memory for ACPI RSDP...\r\n"
msg_acpi_ok:        .asciz "[BIOS BOOT] Found ACPI RSDP in BIOS area!\r\n"
msg_acpi_none:      .asciz "[BIOS BOOT] ACPI RSDP not found in 0xE0000..0xFFFFF\r\n"
msg_mmap:           .asciz "[BIOS BOOT] Querying INT 15h E820 Memory Map...\r\n"
msg_load_disk:      .asciz "[BIOS BOOT] Loading seL4 Kernel & Protection Domains from disk...\r\n"
msg_mbi_prep:       .asciz "[BIOS BOOT] Configuring Multiboot 1 Info structure at 0x7000...\r\n"
msg_jump_sel4:      .asciz "[BIOS BOOT] Switching to 32-bit protected mode and jumping to seL4...\r\n"
msg_disk_err:       .asciz "[BIOS BOOT ERROR] Sector Read Failed!\r\n"

cmdline_str:        .asciz "console=ttyS0 debug_port=0x3f8"
mod0_name_str:      .asciz "rootserver.elf"
mod1_name_str:      .asciz "storage.elf"

/* =========================================================================
   32-BIT PROTECTED MODE ENTRYPOINT
   ========================================================================= */
.code32
prot_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    movl $0x7C00, %esp

    /* Multiboot 1 Calling Convention:
       EAX = 0x2BADB002
       EBX = Pointer to multiboot_info_t (0x7000)
    */
    movl $0x2BADB002, %eax
    movl $0x7000, %ebx
    movl (kernel_entry_point), %esi

    /* Paging MUST be disabled (CR0.PG = 0) */
    movl %cr0, %edx
    andl $0x7FFFFFFF, %edx
    movl %edx, %cr0

    /* Jump directly into seL4 microkernel entry */
    jmp *%esi

/* =========================================================================
   DISK LOADING TABLE (Populated / Updated by create_bios_disk.py)
   ========================================================================= */
.align 4
.globl disk_table
disk_table:
    .word 4                     /* 4 entries */
    /* Entry 0: Kernel Segment 0 */
    .long 64                    /* LBA start */
    .long 2                     /* Sector count */
    .long 0x00100000            /* Target physical address */
    .long 0x00007D00            /* Zero fill bytes (32 KB total) */
    /* Entry 1: Kernel Segment 1 */
    .long 66                    /* LBA start */
    .long 90                    /* Sector count */
    .long 0x001082EF            /* Target physical address */
    .long 0x00600000            /* Zero fill bytes */
    /* Entry 2: Kernel Segment 2 */
    .long 156                   /* LBA start */
    .long 4096                  /* Sector count */
    .long 0x00801050            /* Target physical address */
    .long 0x00210000            /* Zero fill bytes */
    /* Entry 3: Rootserver ELF (Module 0) */
    .long 4252                  /* LBA start */
    .long 70                    /* Sector count */
    .long 0x01000000            /* Target physical address */
    .long 0x00000000            /* Zero fill bytes */
    /* Extra zero slots (Entries 4..7) */
    .space 64, 0
