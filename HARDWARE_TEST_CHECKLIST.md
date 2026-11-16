# KashOS Real-Hardware Field Verification Checklist & Runbook

This checklist guides testing KashOS on physical x86_64 hardware (including 2008–2015 era PCs and modern machines).  
Follow every step, record observed serial and display output, and log observations into the template below.

---

## 1. Preparation Protocol

1. **Verify Target Hardware Specifications:**
   - Architecture: 64-bit x86_64 CPU (Intel Core 2 Duo, Nehalem, Haswell, Skylake, AMD K10, Zen).
   - System RAM: Minimum 512 MiB (recommended 2 GiB+).
   - Boot Mode: Legacy BIOS (CSM) or UEFI (Secure Boot optional).
   - Storage: SATA HDD/SSD (AHCI or IDE mode), NVMe SSD, or USB storage drive.
   - Input: PS/2 Keyboard or USB Keyboard (BIOS Legacy Emulation enabled).
   - Video: VGA/VBE legacy framebuffer or UEFI GOP display.

2. **Flash USB Installer:**
   - **Linux / macOS:** `sudo ./tools/make_usb.sh kashos-usb.img /dev/sdX` (or `kashos-uefi.img`)
   - **Windows:** `.\tools\make_usb.ps1 -ImagePath kashos-usb.img -DiskNumber <N>` (or `kashos-uefi.img`)

---

## 2. Boot & Hardware Diagnostic Log Template

Copy and fill this template for each tested physical machine:

```markdown
### Hardware Test Run Log
- **Date & Time:** 2026-11-11
- **Tester / Principal:** _________________________
- **Machine Model:** _______________________________ (e.g. ThinkPad T420, Dell OptiPlex 790)
- **CPU Details:** _________________________________ (e.g. Intel Core i5-2520M, 2 cores, 2.50 GHz)
- **RAM Capacity:** ________________________________ (e.g. 4096 MiB DDR3)
- **Storage Controller:** __________________________ (e.g. Intel 6 Series AHCI SATA)
- **Disk Model & Size:** ___________________________ (e.g. Crucial CT250MX500SSD1 250 GB)
- **Network Interface:** ___________________________ (e.g. Intel 82579LM Gigabit Ethernet)
- **Firmware Mode:** [ ] UEFI 64-bit   [ ] Legacy BIOS / CSM
- **Secure Boot:**   [ ] Enabled       [ ] Disabled

#### Phase Verification Checklist
1. [ ] **Bootloader Handoff:**
   - UEFI loader exits boot services cleanly.
   - Paging disabled, 32-bit handoff registers match multiboot specification.
   - No early triple faults or reboot loops.

2. [ ] **Kernel Boot & Banner:**
   - seL4 17.0.0 microkernel initializes CPU cores and physical memory regions.
   - Emission: `Booting all finished, dropped to user space`.

3. [ ] **Hardware Probe & Assurance Tier:**
   - Observed probe line: `[hwprobe] cpu=... nx=... smep=...`
   - Observed assurance tier: `[tier] ...` (e.g. `Tier 1: DMA unprotected | Software entropy | Native cells`).
   - Tier matches machine capability truthfully (no false claims).

4. [ ] **Storage & Partitioning:**
   - Primary ATA/AHCI block device detected with exact capacity.
   - GPT primary and backup headers written and verified by readback.
   - KashFS formatted with Argon2id salt and keyslots.

5. [ ] **Input & Compositor Display:**
   - PS/2 or USB keyboard events register and echo in terminal.
   - Framebuffer renders trusted cell borders (Personal=green, Work=blue).

6. [ ] **Network & Privacy Gateway:**
   - Physical NIC detected on PCI bus.
   - Randomized MAC address assigned at boot.
   - Egress routed exclusively through WireGuard gateway tunnel.

7. [ ] **Reboot & Persistence:**
   - Machine powers off or warm reboots cleanly without corruption.
   - Unlock with passphrase succeeds; `/personal/test.txt` persists and reads back identical data.

#### Notes & Discrepancies
- Any unexpected errors or register dumps:
```
