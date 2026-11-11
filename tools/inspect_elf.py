with open('build-sel4-test/rootserver.elf', 'rb') as f:
    data = f.read()

# In rootserver.elf, .text is at offset 0xdf0 with vaddr 0x1df0.
# So vaddr 0x6861 corresponds to offset 0xdf0 + (0x6861 - 0x1df0) = 0x5861.
off = 0xdf0 + (0x6861 - 0x1df0)
print(f'Bytes around 0x6861 (off {hex(off)}):', data[off-10:off+10].hex())
