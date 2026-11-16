#!/usr/bin/env python3
"""Generate initial seed corpora for KashOS fuzz targets."""
import os
import struct

def make_dirs():
    for d in ["kash_abi", "kashfs_header", "kash_wg", "elf", "html"]:
        os.makedirs(f"fuzz/corpus/{d}", exist_ok=True)

def gen_kash_abi():
    # Message layout: [label: u32, len: u8, words: [u64; 4]] -> 37 bytes
    # Seed 1: Ping (OP_PING = 0x0001, len = 0)
    with open("fuzz/corpus/kash_abi/ping.bin", "wb") as f:
        f.write(struct.pack("<IB4Q", 0x0001, 0, 0, 0, 0, 0))

    # Seed 2: Status (OP_STATUS = 0x0002, len = 0)
    with open("fuzz/corpus/kash_abi/status.bin", "wb") as f:
        f.write(struct.pack("<IB4Q", 0x0002, 0, 0, 0, 0, 0))

    # Seed 3: Lifecycle Start cell 1 (OP_LIFECYCLE = 0x0010, len = 2, action = 0, cell = 1)
    with open("fuzz/corpus/kash_abi/lifecycle_start.bin", "wb") as f:
        f.write(struct.pack("<IB4Q", 0x0010, 2, 0, 1, 0, 0))

    # Seed 4: Transfer Clipboard from 1 to 2, size 64 (OP_TRANSFER = 0x0020, len = 4)
    with open("fuzz/corpus/kash_abi/transfer.bin", "wb") as f:
        f.write(struct.pack("<IB4Q", 0x0020, 4, 1, 2, 0, 64))

    # Seed 5: Response Ack (RESP_ACK = 0x8000, len = 0)
    with open("fuzz/corpus/kash_abi/resp_ack.bin", "wb") as f:
        f.write(struct.pack("<IB4Q", 0x8000, 0, 0, 0, 0, 0))

def gen_kashfs_header():
    # 4096-byte header: 32 B salt + 8 * 72 B slots + padding
    # Seed 1: Synthetic 4096-byte header with random salt and patterned slots
    h1 = bytearray(4096)
    for i in range(32):
        h1[i] = (i * 7 + 0x5A) & 0xFF
    # Slot 0: 24 B nonce + 32 B body + 16 B tag
    for i in range(32, 32 + 72):
        h1[i] = (i * 13 + 0x3C) & 0xFF
    with open("fuzz/corpus/kashfs_header/header_slot0.bin", "wb") as f:
        f.write(h1)

    # Seed 2: Header with duress slot populated (slot 7 = 32 + 7 * 72 = 536..608)
    h2 = bytearray(4096)
    for i in range(536, 608):
        h2[i] = (i ^ 0xAA) & 0xFF
    with open("fuzz/corpus/kashfs_header/header_duress.bin", "wb") as f:
        f.write(h2)

def gen_kash_wg():
    # Seed 1: Type 1 Handshake Initiation (148 bytes)
    # [type: u8, reserved: 3B, sender_idx: u32, eph_pub: 32B, static_enc: 48B, timestamp_enc: 28B, mac1: 16B, mac2: 16B]
    t1 = bytearray(148)
    t1[0] = 1 # MSG_HANDSHAKE_INIT
    struct.pack_into("<I", t1, 4, 0x01020304)
    for i in range(8, 40):
        t1[i] = (i * 5) & 0xFF
    with open("fuzz/corpus/kash_wg/type1_init.bin", "wb") as f:
        f.write(t1)

    # Seed 2: Type 2 Handshake Response (92 bytes)
    t2 = bytearray(92)
    t2[0] = 2 # MSG_HANDSHAKE_RESP
    struct.pack_into("<II", t2, 4, 0x0A0B0C0D, 0x01020304)
    with open("fuzz/corpus/kash_wg/type2_resp.bin", "wb") as f:
        f.write(t2)

    # Seed 3: Type 4 Transport packet (16 bytes header + 32 bytes data + 16 bytes tag = 64 bytes)
    t4 = bytearray(64)
    t4[0] = 4 # MSG_TRANSPORT_DATA
    struct.pack_into("<IQ", t4, 4, 0x01020304, 1) # receiver_idx, counter
    for i in range(16, 64):
        t4[i] = (i ^ 0x55) & 0xFF
    with open("fuzz/corpus/kash_wg/type4_data.bin", "wb") as f:
        f.write(t4)

def gen_elf():
    # Seed 1: Minimal ELF64 header with 1 PT_LOAD
    # Ehdr: 64 bytes, Phdr: 56 bytes
    ehdr = bytearray(120)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2 # ELFCLASS64
    ehdr[5] = 1 # ELFDATA2LSB
    ehdr[6] = 1 # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
                     2,   # ET_EXEC
                     62,  # EM_X86_64
                     1,   # EV_CURRENT
                     0x00400000, # e_entry
                     64,         # e_phoff
                     0,          # e_shoff
                     0,          # e_flags
                     64,         # e_ehsize
                     56,         # e_phentsize
                     1,          # e_phnum
                     0, 0, 0)
    # Phdr 0: PT_LOAD (type=1, flags=5 (R+X), offset=0, vaddr=0x00400000, paddr=0, filesz=120, memsz=4096, align=4096)
    struct.pack_into("<IIQQQQQQ", ehdr, 64,
                     1, 5, 0, 0x00400000, 0, 120, 4096, 4096)
    with open("fuzz/corpus/elf/minimal_elf64.bin", "wb") as f:
        f.write(ehdr)

    # Seed 2: Multiboot 1 header (16 bytes)
    # magic=0x1BADB002, flags=0x00000003, checksum=-(magic+flags)
    magic = 0x1BADB002
    flags = 0x00000003
    checksum = (-(magic + flags)) & 0xFFFFFFFF
    mb1 = struct.pack("<III", magic, flags, checksum)
    with open("fuzz/corpus/elf/multiboot1.bin", "wb") as f:
        f.write(mb1)

    # Seed 3: Multiboot 2 header
    # magic=0xE85250D6, arch=0, total_len=24, checksum=-(magic+arch+total_len), end_tag(type=0, size=8)
    mb2_magic = 0xE85250D6
    arch = 0
    total_len = 24
    mb2_csum = (-(mb2_magic + arch + total_len)) & 0xFFFFFFFF
    mb2 = struct.pack("<IIIIHHII", mb2_magic, arch, total_len, mb2_csum, 0, 0, 8, 0)
    with open("fuzz/corpus/elf/multiboot2.bin", "wb") as f:
        f.write(mb2)

def gen_html():
    # Seed 1: Basic HTML with paragraph and formatting
    html1 = b"<html><head><title>Test</title></head><body><h1>Heading</h1><p>Hello &amp; welcome to <b>KashOS</b>!</p></body></html>"
    with open("fuzz/corpus/html/basic.html", "wb") as f:
        f.write(html1)

    # Seed 2: Table and forms
    html2 = b"<html><body><form action='/submit' method='post'><input type='text' name='q'><input type='submit'></form><table><tr><td>A</td><td>B</td></tr></table></body></html>"
    with open("fuzz/corpus/html/table_form.html", "wb") as f:
        f.write(html2)

    # Seed 3: Tiny 1x1 24bpp BMP image
    # BM header: 14 B, DIB header: 40 B, 1 pixel (BGR): 3 B + 1 B pad
    bmp = bytearray(58)
    bmp[0:2] = b"BM"
    struct.pack_into("<IHHI", bmp, 2, 58, 0, 0, 54) # total_size, reserved, offset
    struct.pack_into("<IiiHHIIiiII", bmp, 14, 40, 1, 1, 1, 24, 0, 4, 2835, 2835, 0, 0)
    bmp[54:57] = b"\xFF\x00\x00" # Blue pixel
    with open("fuzz/corpus/html/pixel.bmp", "wb") as f:
        f.write(bmp)

if __name__ == "__main__":
    make_dirs()
    gen_kash_abi()
    gen_kashfs_header()
    gen_kash_wg()
    gen_elf()
    gen_html()
    print("Generated all seed corpora successfully.")
