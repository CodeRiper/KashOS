# KashOS Part D Real Drivers Implementation & Empirical Verification Report

## 1. Executive Summary
In Part D, KashOS eliminates all remaining hardware fallbacks and mock storage/network abstractions by implementing three bare-metal microkernel device drivers directly within unprivileged Protection Domains (PDs) on top of the seL4 microkernel:

1. **AHCI SATA Driver (`storage_pd::ahci`):** Direct Advanced Host Controller Interface (AHCI 1.3) engine operating via memory-mapped I/O (MMIO ABAR) and contiguous Physical Region Descriptor Tables (PRDT).
2. **VirtIO-Blk Driver (`storage_pd::virtio`):** Paravirtualized block device driver utilizing split virtqueues (Descriptor Table, Available Ring, Used Ring) over legacy PCI I/O ports.
3. **Realtek RTL8139 Fast Ethernet Driver (`net_pd::rtl8139`):** Realtek RTL8139 NIC driver with ring-buffered RX DMA and quad-descriptor TX FIFO over PCI I/O ports.

All drivers run in unprivileged user-mode domains with zero kernel driver code, verified empirically in QEMU runs with serial telemetry and framebuffer screenshots captured in `evidence/pd/`.

---

## 2. Driver Architecture & Implementation Details

### 2.1 AHCI SATA Controller (`storage_pd::ahci`)
- **PCI Class:** Mass Storage Controller (Class `0x01`, Subclass `0x06`, ProgIF `0x01`).
- **Capability Grants:** Rootserver detects AHCI controller via PCI configuration space (`0xCF8..=0xCFF`), retrieves BAR5 (ABAR), allocates physical frames, maps MMIO registers to `0x30000000` via `sel4_page_map`, and passes memory capability to `storage-pd`.
- **Command Engine:**
  - HBA Port 0 reset and interrupt clear.
  - Command List (32 entries of 32 bytes) and Received FIS (256 bytes) placed in seL4 contiguous DMA pool.
  - Command FIS 0x27 (Host to Device) construction for ATA commands:
    - IDENTIFY DEVICE (`0xEC`): Retrieves drive model, serial, and sector count (262,144 sectors = 128 MB).
    - READ DMA EXT (`0x25`): Multi-sector 48-bit LBA read into PRDT buffers.
    - WRITE DMA EXT (`0x35`): Multi-sector 48-bit LBA write from PRDT buffers.
- **Fail-Closed Fallback:** If AHCI HBA is absent, `storage-pd` falls back to ATA PIO (`0x1F0..=0x1F7`) as measured Tier 1 safe mode.

### 2.2 VirtIO-Blk Paravirtualized Storage (`storage_pd::virtio`)
- **PCI Identity:** Vendor `0x1AF4`, Device `0x1001` (Legacy VirtIO Block Device).
- **Capability Grants:** Rootserver grants I/O port capabilities (`0x6000..=0x603F`) to `storage-pd`.
- **Virtqueue Setup:**
  - Standard split virtqueue with 256 descriptors:
    - Descriptor Table at offset 0 (4,096 bytes).
    - Available Ring at offset 4,096 (518 bytes).
    - Used Ring aligned to 4,096-byte boundary at offset 8,192 (2,054 bytes).
    - Request Header + Data Buffer + Status byte at offsets 12,288 and 16,384.
  - PFN (Page Frame Number) programmed into `VIRTIO_PCI_QUEUE_PFN`.
- **Request Processing:**
  - Chained 3-descriptor requests: Header (`VIRTIO_BLK_T_IN` or `VIRTIO_BLK_T_OUT`) -> Data Buffer -> Status Byte.
  - Notifies host via `VIRTIO_PCI_QUEUE_NOTIFY`. Synchronously waits for used ring index advance.

### 2.3 Realtek RTL8139 Fast Ethernet (`net_pd::rtl8139`)
- **PCI Identity:** Vendor `0x10EC`, Device `0x8139`.
- **Capability Grants:** Rootserver grants I/O port capabilities (`0x6000..=0x60FF`) to `net-pd`.
- **Hardware Initialization:**
  - Power-on via `CONFIG1 = 0x00`.
  - Software reset via `CR = CR_RST` with completion polling.
  - MAC address read from IDR0..IDR5 registers.
  - RX Ring Buffer: Contiguous 8 KiB physical buffer registered via `RBSTART`. Receiver enabled with `RCR = AAP | APM | AM | AB | WRAP`.
  - TX Queues: 4 hardware transmit descriptor registers (`TSAD0..3` / `TSD0..3`) with round-robin dispatch.
- **Network Stack Integration:**
  - Operates under unified `NetDriver` interface in `net-pd`.
  - Real UDP broadcast DHCP DISCOVER/REQUEST sequence resulting in valid DHCP ACK (`10.0.2.15`).
  - ARP request and response resolution (`10.0.2.2 -> 52:55:0a:00:02:02`).

---

## 3. Capability Grant & Fault Recovery Lifecycle

1. **Rootserver Hardware Discovery:**
   - Rootserver sweeps PCI buses 0..7 via Configuration Mechanism #1 (`0xCF8/0xCFC`).
   - Identifies Mass Storage (Class 0x01) and Network (Class 0x02) controllers.
   - Enables Bus Master bit (Command Register bit 2) to allow DMA.
2. **Atomic Physical DMA Retype:**
   - Rootserver retypes physical memory for DMA pools in a single atomic invocation (`sel4_untyped_retype`), ensuring 100% physically contiguous memory frames for DMA ring buffers without fragmentation.
3. **Fault Recovery without Re-Discovery:**
   - In the event of a driver crash (e.g. injected `#DE` divide-by-zero or hardware fault), Rootserver catches the exception in the supervisor loop.
   - For I/O port drivers (VirtIO-Blk, RTL8139), Rootserver restarts the domain with the exact same capability slot assignments without re-scanning PCI.
   - For MMIO drivers (AHCI), Rootserver scrubs the shared memory frames, re-maps the MMIO page, and restarts the domain cleanly (generation count incremented).

---

## 4. Unsupported Controller Justification

Per KashOS Zero-Simulation and Honesty Rules (G1, G2, G5), devices without verified native drivers are documented honestly as UNSUPPORTED rather than faked:

1. **NVMe Storage (`NVME_STATUS.md`):**
   - Requires complex multi-queue MSI-X dynamic vector routing not exposed in the standard unverified x86_64 seL4 microkernel configuration.
   - Documented in `evidence/pd/NVME_STATUS.md`.
2. **Native USB xHCI / EHCI (`USB_STATUS.md`):**
   - Native xHCI stack omitted in favor of standard UEFI/BIOS firmware legacy USB emulation.
   - Keyboard and mouse function natively via real PS/2 I/O capabilities (`0x60..=0x64`) in `input-pd`.
   - Documented in `evidence/pd/USB_STATUS.md`.

---

## 5. Empirical Verification Evidence

All 3 drivers verified via `tests/pd_drivers_test.py`:
- AHCI: `evidence/pd/ahci_serial.log`, `evidence/pd/ahci_desktop.png`
- VirtIO-Blk: `evidence/pd/virtio_serial.log`, `evidence/pd/virtio_desktop.png`
- RTL8139: `evidence/pd/rtl8139_serial.log`, `evidence/pd/rtl8139_desktop.png`
