# KashOS Threat Model: Physical Attacks & Law-Enforcement Seizure

**Document Version:** 1.0.0 (Round 4 Architecture)  
**Classification:** Evidence-Based Systems Engineering  
**Scope:** Physical-device possession, forensic extraction, DMA hardware attacks, and compelled disclosure.

---

## 1. Executive Summary & Core Principle

KashOS operates on the principle of **provable capability containment and cryptographic amnesia**. When a device leaves the physical control of its operator, the operating system's software defenses must guarantee that no confidential user data, metadata, filenames, directory structures, or persistent keys can be extracted without the authorized cryptographic factors.

However, operating systems execute on physical silicon governed by physics and hardware design. Software defenses have fundamental limits:
> **Hard Limit:** Software cannot prevent hardware-level observation or modification that occurs outside or below the CPU's execution boundaries (e.g., hardware bus sniffers, hardware keyloggers installed prior to boot, or firmware implants executing in System Management Mode or Intel ME/AMD PSP).

The table below delineates what KashOS mathematically and architecturally protects against versus what is physical/hardware reality.

---

## 2. Threat Scenarios & Defenses

### 2.1 Border Seizure & Temporary Custody (Powered-Off)
- **Attacker Profile:** Customs, border agents, or forensic investigators with physical possession of the machine in a powered-off state.
- **Capabilities:** Full disk bit-stream imaging, partition analysis, offline GPU-cluster password cracking, flash memory desoldering (chip-off forensics).
- **KashOS Defenses:**
  - **Raw Disk Indistinguishability (C1):** The entire storage medium (excluding the minimal UEFI ESP loader partition) consists of pseudo-random blocks indistinguishable from high-entropy uniform random data (chi-square $p > 0.05$). No plaintext volume signatures ("KashOS", "LUKS", or "KASHFS") exist.
  - **Tier-Calibrated Argon2id KDF (C2):** Derives Volume Key Encryption Keys (KEK) using memory-hard Argon2id ($m=65536\text{ KiB}, t=3, p=1$ on $\ge 512\text{ MB}$ systems). High memory hardness severely penalizes ASIC and GPU offline brute-force parallelization.
  - **Header Randomization (C4):** Header key slots are encrypted and padded with high-entropy bytes. An investigator imaging the disk cannot determine how many key slots are populated or whether a duress or hidden volume slot exists.
  - **Cold Disk Bound:** Without the passphrase or physical keyfile, the raw disk ciphertext has a 256-bit symmetric security margin (Grover-resistant margin).

### 2.2 Powered-On Seizure & Rapid Extraction
- **Attacker Profile:** Law enforcement executing an on-site raid while the machine is booted, unlocked, and actively operating.
- **Capabilities:** Immediate mouse jiggling, USB forensic collection devices (e.g., Cellebrite Digital Collector, GrayKey, live RAM imager), rapid freeze spray for cold-boot extraction, or immediate live triage.
- **KashOS Defenses:**
  - **Panic Hotkey Chord (B1):** Global hotkey (PS/2 `F12` or user-configured chord) triggers synchronous, high-priority zeroization within milliseconds.
  - **Synchronous Crypto-Erase:** Zeroizes master volume keys in `kashfs-pd`, scrubs KEKs, and wipes shared passphrase buffers with memory fences (`core::sync::atomic::compiler_fence(Ordering::SeqCst)`), rendering all active open files immediately unreadable.
  - **RAM Scrubbing (A2/M11):** Multi-pass overwriting of physical RAM at measured throughput (min $246.0\text{ MB/s}$, median $307.0\text{ MB/s}$ on Haswell TCG).
  - **Peripheral Default-Deny (E2):** Unknown USB devices plugged in during an incident trigger immediate lock or panic depending on user policy in Settings.

### 2.3 Cold-Boot Attacks & Memory Remanence
- **Attacker Profile:** Physical attacker with rapid physical access who cuts power and chills DRAM chips using inverted compressed gas or liquid nitrogen, attempting to read decay patterns (Halderman et al., USENIX Security 2008).
- **Hardware Reality:** DRAM capacitors decay exponentially over seconds to minutes when cooled below $0^\circ\text{C}$. Residual charges retain state that specialized imaging tools can reconstruct.
- **KashOS Defenses & Mitigations:**
  - **Immediate Screen Lock Zeroization:** When the screen locks or display sleeps, `kashfs-pd` immediately zeroizes session keys and active zone keys. Unlocking requires full Argon2id re-derivation.
  - **No S3 Suspend-to-RAM:** KashOS does not implement vulnerable ACPI S3 sleep states that leave keys unencrypted in live DRAM.
  - **Shutdown Scrubbing:** Clean shutdowns actively overwrite all free and allocated memory frames before issuing ACPI/IOPort poweroff.
  - **Limitation:** A sudden power cut (yanking the battery) while unlocked before the user hits the panic key leaves DRAM susceptible to immediate cryogenic chilling.

### 2.4 Malicious Peripherals & DMA Attacks (Thunderbolt / PCIe)
- **Attacker Profile:** Attacker inserting high-speed DMA peripherals (Thunderbolt docks, PCI expansion cards, FireWire, FPGA emulators like Thunderclap).
- **KashOS Defenses:**
  - **Intel VT-d / AMD-Vi Hardware Remapping:** Master `seL4_X86_IOSpace` isolates device memory access. PCI devices cannot initiate DMA to arbitrary physical memory without an explicit `seL4_X86_IOPageTable` mapping.
  - **Negative Fault Enforcement:** Unauthorized DMA to unmapped IOVAs triggers hardware page faults:
    `evidence/pa/iommu_serial.log:766: IOMMU: DMA read page fault from 0x10... on address 0x0:922c000 with reason code 0x2`.
  - **Unprivileged Driver Compartmentalization:** Drivers (`storage-pd`, `net-pd`, `usb-pd`) run in separate Ring 3 protection domains holding zero ambient authority. A compromised driver cannot access other domains' memory even if it subverts its own device.

### 2.5 Malicious USB (BadUSB & Rubber Ducky)
- **Attacker Profile:** Attacker inserting a reprogrammed USB flash drive that presents itself as an HID keyboard to inject automated keystrokes at superhuman speeds (Nohl & Lell, Black Hat 2014).
- **KashOS Defenses:**
  - **Dedicated `usb-pd`:** All USB host controllers (xHCI/EHCI) are owned exclusively by an unprivileged USB protection domain.
  - **Default-Deny Interface Policy (E2):** All newly attached USB devices are blocked until explicit user authorization.
  - **Interface Splitting (E4):** Composite devices presenting both storage and HID keyboard interfaces are decoupled; the HID interface is held in quarantine.
  - **Typing Rate / Entropy Heuristic (E4):** Keystrokes injected faster than physiological human thresholds ($>25\text{ characters/sec}$) from newly registered devices trigger a rubber-ducky alert and revoke input authorization.

### 2.6 Evil-Maid Attacks (Tampered Bootloader / Firmware)
- **Attacker Profile:** Attacker with brief unattended physical access to the device (e.g., hotel room, intercepted luggage) who modifies the unencrypted UEFI bootloader, kernel, or firmware (Rutkowska, 2009).
- **KashOS Defenses:**
  - **Measured Boot & Software Root of Trust (B7):** The bootloader computes SHA-256 hashes of `BOOTX64.EFI`, `kernel.elf`, and `rootserver.elf`. It derives a short, human-pronounceable dictionary word fingerprint (e.g., "ORCHID-FALCON-SUMMIT") sealed under the user's passphrase.
  - **Tamper Detection:** If the bootloader or kernel binary is altered by a single byte, the derived word fingerprint changes dramatically, alerting the user prior to entering their sensitive volume passphrase.
  - **Hardware TPM2 PCR Anchoring:** When a TPM 2.0 chip is detected, the boot sequence measures the components into PCR 0 and PCR 7, sealing the KEK against firmware alterations.
  - **Hardware Limit:** An attacker who installs a physical hardware interposer between the keyboard and motherboard (hardware keylogger) cannot be detected by software.

### 2.7 Compelled Disclosure & Coercion (Rubber-Hose Cryptanalysis)
- **Attacker Profile:** Adversary using legal compulsion, subpoena, or physical coercion to force the user to disclose their decryption passphrase.
- **KashOS Defenses:**
  - **Duress Passphrase Slot (B2 / Slot 7):** Entering the dedicated duress passphrase unlocks a believable minimal decoy environment or silently zeroizes the real master header slots while displaying an authentic-looking unlock failure.
  - **Hidden Volume (C7):** A secondary encrypted volume embedded within the free space of the outer volume, protected by an independent passphrase. The outer volume contains believable decoy data.
  - **Deniability Limit:** Plausible deniability is bounded by statistical analysis. If the adversary has prior knowledge of the drive's total capacity and previous file sizes, or captures the device in an unlocked state, deniability is void.

---

## 3. Comprehensive Attacker Model Matrix (Rule C10)

| Attacker Profile | Attacker Assets & Capabilities | What KashOS Protects | What KashOS CANNOT Protect |
| :--- | :--- | :--- | :--- |
| **A1: Disk-Only Offline** | Imaged bit-stream of disk/SSD; unlimited offline compute; GPU clusters. | All file contents, filenames, metadata, directory hierarchy, system logs, active applications, cell partitions. | Total drive size; rough estimate of storage utilization if TRIM was enabled prior to seizure. |
| **A2: Cold-Boot Physical** | Physical machine seizure immediately after power-off; freeze spray / liquid nitrogen; DRAM reader. | Keys zeroized on shutdown, reboot, or screen lock; memory scrubbed during clean shutdown; no S3 sleep state. | Uncontrolled power-cut while device is active and unlocked if attacker chills DRAM within seconds of pull. |
| **A3: Live DMA Insertion** | Thunderbolt / PCIe expansion card / external cable inserted into running machine. | Intel VT-d / AMD-Vi blocks all unauthorized DMA transfers; unprivileged driver sandbox prevents lateral movement. | Unprotected architectures lacking IOMMU or running with IOMMU disabled (`KernelIOMMU=OFF`). |
| **A4: Evil-Maid Firmware** | Physical access to machine before boot; modifies SPI flash / UEFI NVRAM / boot files. | Pre-boot software root-of-trust fingerprint warns user; TPM2 PCR sealing refuses to release KEK. | Hardware-level keylogger implanted directly inside the laptop chassis; modified CPU/motherboard hardware. |
| **A5: Compelled Disclosure** | Adversary legally or physically compels user to disclose passphrase. | Duress slot unlocks minimal decoy environment; hidden volume provides plausible deniability. | Rubber-hose physical coercion if the adversary knows or suspects the existence of a secondary volume. |
| **A6: Compromised Cell/App** | Malware or hostile payload executing inside a user application (e.g., untrusted cell). | seL4 capability boundary prevents reading other cells' files, RAM, or keystrokes; no ambient raw disk access. | Data within the compromised cell's own assigned quota and storage zone. |

---

## 4. Software Boundaries: What Software CAN and CANNOT Stop

### What KashOS Provably Enforces (In-Scope):
1. **Mathematical Confidentiality:** 256-bit symmetric cipher keys (XChaCha20-Poly1305, AES-256) ensure offline cryptanalysis is computationally infeasible.
2. **Strict Capability Isolation:** An unprivileged driver or application domain cannot forge capabilities, access unmapped memory, or execute unauthorized DMA.
3. **Memory Amnesia:** Explicit volatile zeroization and pipeline fences ensure secrets do not linger in accessible RAM across domain destruction or panic lock.
4. **Anti-Forensic Storage:** Ephemeral RAM-only logging by default; zero plaintext timestamps, journals, or crash dumps on disk.

### Explicit Physical Limits (Out-of-Scope Hardware Realities):
1. **Ring -2 / Ring -3 Execution:** Code executing inside System Management Mode (SMM) or dedicated platform controllers (Intel Management Engine / AMD Platform Security Processor) has unrestricted physical memory access that bypasses the OS CPU kernel.
2. **Hardware Keyloggers:** Hardware spliced between the keyboard matrix and the motherboard controller captures raw physical scancodes before the operating system or seL4 IRQ handler executes.
3. **DRAM Silicon Physics:** Liquid nitrogen chilling extends charge retention in DRAM capacitors. Software memory zeroization requires CPU execution; a sudden battery disconnect halts CPU execution before zeroization code can run.
4. **Coercion Value:** Mathematical security cannot replace physical safety. Plausible deniability reduces coercion value but cannot guarantee safety against adversaries who reject plausible explanations.
