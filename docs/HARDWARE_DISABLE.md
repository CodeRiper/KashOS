# Firmware-Level Hardware Disable Instructions (Per Machine)

KashOS software hardware gates (`refmon-pd` + `rootserver` supervisor) revoke driver capabilities (`CNode_Delete`) and suspend driver PDs (`usb-pd`, `net-pd`, `gateway-pd`), rendering state as `Off (capability revoked)` when software controls the device. Because software cannot override physical controller presence inside PCI/firmware, high-assurance users should additionally disable unused hardware in firmware/hardware:

## 1. Apple MacBook Pro Mid-2012 (MacBookPro9,2 / 10,1)
- **Wi-Fi / Bluetooth (Broadcom BCM4331)**: Hardware disconnect on M.2/AirPort card or EFI variable mask; physical removal leaves Intel 82574L / USB-Ethernet undisturbed.
- **FaceTime HD Camera & Microphone**: Physically connected on internal USB bus (`EHCI` root hub). Software USB policy (`system/usb_allowlist.toml`) refuses non-allowlisted Video/Audio classes by default; full hardware cut requires physical LVDS camera cable disconnect or `HW_GATE_USB = Off`.

## 2. Lenovo ThinkPad (UEFI / Coreboot)
- Enter UEFI Setup (`F1` at boot) → **Security → I/O Port Access**:
  - Set `Integrated Camera`, `Microphone`, `Wireless LAN`, `Bluetooth`, and `USB UEFI BIOS Support` to **Disabled**.
- Coreboot / Heads systems: Remove proprietary Wi-Fi/BT M.2 card and lock ME (`hap` bit + `me_cleaner`).

## 3. QEMU & Oracle VirtualBox Test Hosts
- **Disable USB entirely**: Omit `-device qemu-xhci` / `--usbxhci=off --usbehci=off --usb=off`.
- **Disable NIC**: Pass `-nic none` (QEMU) or `--nic1=none` (VirtualBox).
- **Inspect Hardware Gate**: Open Settings → `Network NIC/Gateway` and `USB Host & Airlock` toggles to verify immediate capability revocation (`seL4_InvalidCapability`) and driver TCB suspension.
