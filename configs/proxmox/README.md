# KashOS on Proxmox VE (KVM / QEMU)

## Deployment Instructions

1. **Import Disk Image to Proxmox Storage:**
   Upload `kashos-uefi.img` to the Proxmox node and import it into VM 100:
   ```bash
   qm importdisk 100 kashos-uefi.img local-lvm --format raw
   ```

2. **Configure VM Settings:**
   - In the Proxmox VE web UI:
     - **OS:** Type: Linux / Other.
     - **System:** Machine: `q35`, BIOS: `OVMF (UEFI)`, SCSI Controller: `VirtIO SCSI single`.
     - **Disks:** Attach the imported raw disk as `scsi0`. Add EFI disk.
     - **CPU:** 2 vCPUs, Type: `host`.
     - **Memory:** 2048 MiB.
     - **Network:** Model: `Intel E1000` or `VirtIO (paravirtualized)`.

3. **Start VM & Console:**
   ```bash
   qm start 100
   qm terminal 100
   ```
