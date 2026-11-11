# KashOS on VMware Workstation / ESXi

## Launch Instructions

1. **Convert Raw Disk Image to VMDK:**
   ```bash
   qemu-img convert -f raw -O vmdk kashos-uefi.img kashos-uefi.vmdk
   ```

2. **Open in VMware:**
   - Place `kashos.vmx` and `kashos-uefi.vmdk` in the same directory.
   - In VMware Workstation, select **File -> Open** and choose `kashos.vmx`.
   - Ensure firmware is set to **EFI (64-bit)** in Virtual Machine Settings -> Options -> Advanced.

3. **Serial Console:**
   - Serial port COM1 is configured to output to `kashos-serial.log` in the VM directory.
   - You can tail this file during boot to inspect seL4 microkernel and root task diagnostics.
