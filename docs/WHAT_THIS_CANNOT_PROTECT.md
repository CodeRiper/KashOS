# What KashOS Cannot Protect Against

**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
**Label:** `research-grade, unaudited`

KashOS does **not** claim to be "unbreakable", "military grade", "cannot be hacked", or "forensic-proof".
Its allowed claim is: *resists the specific attacks in `tests/attack_lab/`, listed with results; known limits listed below.*

## Known Limits

1. **Unlocked machine seizure** — While the desktop is unlocked, decryption keys and plaintext app buffers live in RAM so the OS can run.
2. **Coerced passphrase** — Cryptography cannot prevent an adversary from compelling the owner to reveal a passphrase (even with duress PIN options, which carry legal risks documented at setup).
3. **Disk clones made before a wipe** — Handover wipe (`C1`) and installer sanitization (`A2`) cannot affect snapshots, backups, or copies taken before the wipe ran.
4. **SSD / NVMe / eMMC wear-leveling** — Flash controllers can retain retired physical blocks invisible to logical writes. Only key destruction (crypto-erase) protects against recovering erased data; controller-reported Sanitize success is treated as a *claim* unless verified.
5. **Firmware / SPI / Intel ME implants** — Code running in UEFI firmware, SPI flash, CPU microcode, or Intel Management Engine sits below seL4.
6. **Hardware keyloggers & physical taps** — Inline USB/PS/2 interceptors or camera/shoulder-surfing capture input outside the kernel boundary.
7. **Cold-boot / DRAM remanence** — Wiping keys on lock, panic, and shutdown *reduces* exposure window; physical DRAM freezing can still capture live keys prior to lock/power-off.
8. **Hosts without IOMMU / VT-d / TPM** — Example: Intel Core i5-3210M (MacBook Pro mid-2012) has **no VT-d, no TPM, no TXT**. On machines without VT-d, DMA protection is software-only (PCIe Bus-Master-Enable clearing on lock where supported); external Thunderbolt/PCIe DMA while unlocked is not hardware-isolated.
9. **Hypervisor / VM hosts** — Inside QEMU or VirtualBox, the host OS can read guest RAM, disk images, and snapshots containing live keys and plaintext.
10. **Offline full-disk rollback without a trusted hardware counter** — Without a TPM2 NV counter, an attacker with offline disk snapshots can roll back the entire disk together with its HMAC throttle sector (`LBA 2040`). The storage epoch 4-word fingerprint surfaces mismatch to an observant user, but cannot block it without trusted hardware.
11. **Access-pattern & size leakage** — Power-of-two metadata padding and random padding chunks reduce leakage, but do not hide coarse storage activity or timing from a repeated-snapshot adversary.
12. **No formal proof on x86_64 & no independent audit** — Local patches (`seL4-patches/0001..0004`), debug build, and lack of third-party cryptography/kernel audit mean KashOS is **research-grade, unaudited**.
