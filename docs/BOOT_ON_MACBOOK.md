# Booting KashOS on Apple MacBook Pro (Mid-2012 & Retina)

This document provides exact instructions for flashing and booting KashOS (`dist/kashos.iso` or `dist/kashos.img`) on Apple hardware, specifically targeting the **MacBook Pro (13-inch and 15-inch, Mid-2012, MacBookPro9,1 / MacBookPro9,2)** and modern UEFI laptops.

> [!NOTE]
> **Status: REAL-UNPROVEN (Hardware Verification Pending)**
> The UEFI bootloader, partition layout, FAT32 ESP structure, and seL4 microkernel staging have been verified under QEMU OVMF and SeaBIOS. Direct physical execution on a real Mid-2012 MacBook Pro remains `REAL-UNPROVEN` until a physical hardware dump is generated via `kash-hwreport`.

---

## 1. Hardware Architecture (MacBook Pro Mid-2012)

- **CPU**: Intel Core i5-3210M or Core i7-3520M / i7-3615QM (Ivy Bridge, x86_64).
- **Firmware**: Apple EFI 1.10 / UEFI 2.x firmware.
  - **Secure Boot**: Absent (Apple Macs prior to T2 security chips do not enforce Microsoft UEFI CA Secure Boot).
  - **TPM**: Absent (No discrete or firmware TPM2 chip). KashOS falls back to its Software Root of Trust with Argon2id-derived secrets.
  - **IOMMU (VT-d)**: Ivy Bridge mobile chipset contains Intel VT-d, but Apple EFI firmware does not always expose complete ACPI DMAR tables. KashOS defaults to software bounce buffers for safe DMA containment.
- **Internal Storage**: SATA III (6 Gbps) AHCI controller (`pci:8086:1e03`).
- **Input Devices**:
  - Internal keyboard and trackpad attach via internal USB 2.0 hub (`pci:8086:1e2d`).
  - Broadcom BCM5974 multi-touch trackpad protocol over USB HID.
- **Graphics**: Intel HD Graphics 4000 (Ivy Bridge integrated GPU).
  - Apple EFI GOP (Graphics Output Protocol) provides standard 1280x800 (13") or 1440x900 (15") linear framebuffer at boot.

---

## 2. Writing the USB Drive

The deliverable `dist/kashos.img` (or `dist/kashos.iso`) contains a hybrid MBR and GUID Partition Table (GPT) with an EFI System Partition (`/EFI/BOOT/BOOTX64.EFI`) formatted as FAT32, readable by Apple's EFI boot manager.

### On macOS
1. Insert a USB drive (>= 1 GB).
2. Identify the disk identifier:
   ```bash
   diskutil list
   ```
   *(Identify `/dev/diskN`, e.g., `/dev/disk2`. Ensure you do NOT target your internal drive!)*
3. Unmount the drive:
   ```bash
   diskutil unmountDisk /dev/diskN
   ```
4. Write the raw image using `dd`:
   ```bash
   sudo dd if=dist/kashos.img of=/dev/rdiskN bs=4m status=progress
   diskutil eject /dev/diskN
   ```

### On Linux
1. Identify the USB drive:
   ```bash
   lsblk
   ```
2. Write with `dd`:
   ```bash
   sudo dd if=dist/kashos.img of=/dev/sdX bs=4M status=progress conv=fsync
   ```

### On Windows
Use Rufus (in `DD Image` mode) or BalenaEtcher, or write via PowerShell using raw physical disk access.

---

## 3. Booting on the MacBook Pro

1. Insert the prepared KashOS USB flash drive into the USB port.
2. Power on the MacBook while immediately holding down the **Option (⌥ / Alt)** key.
3. Keep holding Option until the Apple Startup Manager appears.
4. You will see an orange drive icon labeled **"EFI Boot"**.
5. Select **"EFI Boot"** and press **Enter** (or double-click).
6. **Boot Sequence**:
   - Apple EFI executes `\EFI\BOOT\BOOTX64.EFI`.
   - KashOS UEFI staged bootloader initializes the GOP framebuffer (1280x800).
   - Bootloader loads `KERNEL.ELF` and `ROOTSERVER.ELF`.
   - Bootloader constructs 4-level PML4 page tables and Multiboot 1 info structure.
   - Bootloader calls `ExitBootServices()` and jumps to seL4 in 32-bit protected mode.
   - seL4 kernel initializes SMP, paging, interrupts, and launches the Ring 3 Root Server.
   - Root Server spawns all 12 isolated Protection Domains.
   - `kash-ui` compositor launches the desktop and displays the lock / boot screen.

---

## 4. Live vs. Install Mode

KashOS boots into **LIVE Mode** by default:
- **Zero Disk Writes**: The internal hard drive is never mounted without explicit user authorization.
- **RAM-Only Execution**: All mutable filesystems (cells) operate in encrypted RAM zones.
- **Guided Hardware Installer**: To install KashOS onto the internal drive, open the Terminal and type `installer`, or click the "Install KashOS" icon in the dock. The installer requires the user to type the exact model and size of the target disk to prevent accidental overwrites.
