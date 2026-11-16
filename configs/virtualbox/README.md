# KashOS on Oracle VirtualBox

## Configuration & Launch Instructions

KashOS v0.3 has been tested and verified under Oracle VirtualBox 7.x (`7.2.22r175245`).

### Prerequisites
- Oracle VirtualBox 7.0+
- `kashos-uefi.vdi` (or converted from `kashos-uefi.img` using `VBoxManage convertfromraw kashos-uefi.img kashos-uefi.vdi --format VDI`)

### Recommended VM Settings
- **Firmware:** EFI (64-bit)
- **Chipset:** PIIX3 or ICH9
- **CPUs:** 2 vCPUs (PAE/NX enabled, VT-x/AMD-V enabled)
- **RAM:** 2048 MB (min 512 MB)
- **Storage Controller:** SATA (Intel AHCI)
  - Port 0: `kashos-uefi.vdi`
- **Network:** Intel PRO/1000 MT Desktop (82540EM) or PCnet-FAST III
- **Serial Port (COM1):**
  - Port Number: COM1 (`0x3F8`, IRQ 4)
  - Port Mode: Raw File (e.g. `evidence/p12/vbox_serial.log`)
- **Display:** VMSVGA, 128 MB VRAM

### Headless Execution via CLI
```bash
# Register VM if needed
VBoxManage registervm "configs/virtualbox/KashOS-v0.3.vbox"

# Start headless
VBoxManage startvm "KashOS-v0.3" --type headless

# Take a screenshot
VBoxManage controlvm "KashOS-v0.3" screenshotpng "evidence/p12/vbox_desktop.png"

# Power off
VBoxManage controlvm "KashOS-v0.3" poweroff
```
