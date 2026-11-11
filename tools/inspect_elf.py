from elftools.elf.elffile import ELFFile
import os

for path in ['build-sel4-test/kernel.elf', 'build-sel4-test/kernel32.elf', 'esp/EFI/BOOT/cellmgr.elf']:
    if os.path.exists(path):
        print("=" * 50)
        print("Inspecting:", path)
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            print("  Class:", elf.elfclass)
            print("  Machine:", elf.header['e_machine'])
            print("  Entry point:", hex(elf.header['e_entry']))
            for seg in elf.iter_segments():
                if seg['p_type'] == 'PT_LOAD':
                    print(f"  PT_LOAD: paddr={hex(seg['p_paddr'])} vaddr={hex(seg['p_vaddr'])} filesz={hex(seg['p_filesz'])} memsz={hex(seg['p_memsz'])} align={hex(seg['p_align'])}")
