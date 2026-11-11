# Driver space

Version 0.2, 26 October 2026. Code: `crates/kash-driver`. Tag legend as in ARCHITECTURE.md:
**[fact]** from a source, **[design]** my proposal, **[assumption]** unconfirmed.

## 1. Why drivers get their own rules

Drivers are the largest and buggiest part of an operating system, and a device that does DMA
can read and write memory without asking the CPU. If a driver is compromised, the question
is how much it can reach. In Kash the answer must be: **only its own device**.

* **[fact]** The seL4 device-driver framework (sDDF) follows the same idea. Drivers are
  single-threaded protection domains. They talk to clients through bounded, lock-free queues
  in shared memory. A *virtualiser* (not the driver) shares one device between clients, so a
  driver never has to trust or know its clients.
* **[fact]** MINIX 3 showed that a microkernel can restart failed drivers automatically with
  a "reincarnation server" and keep the system running. Kash's supervisor does the same,
  with extra rules (wipe, back-off, quarantine).
* **[fact]** The Thunderclap research found that even with an IOMMU turned on, operating
  systems often put sensitive data in the same memory regions that peripherals can reach, and
  malicious devices could exploit that. **An enabled IOMMU is necessary, not sufficient.**
  That is why Kash uses a dedicated DMA pool that never holds cell RAM or key material.
* **[fact]** seL4 has IOMMU (VT-d) and Arm SMMU support, but those configurations are
  outside the verified set, and Microkit 2.3.0 added x86-64 IOMMU configuration. Check the
  support for your board before you depend on it.
* **[fact]** The sDDF design says hot-plug is out of its scope. USB hot-plug in Kash is
  therefore our own design (section 6).

## 2. What a driver may have

A driver (`DriverSpec`) is given exactly these things, and nothing else:

| Resource | Rule |
|----------|------|
| Registers | page-aligned MMIO regions of **its own device**, mapped as device memory. No other driver may overlap them (D2). |
| Interrupts | its own IRQs, shared with nobody (D3). |
| DMA | **one window** of a dedicated DMA pool, only if the device really does DMA (D4). Behind an IOMMU (D5). |
| Peers | only the service in front of its class: a network driver talks to the network virtualiser, a block driver to the block virtualiser (D6). There is no role for a cell, the vault or the crypt service, so such a channel cannot even be written down. |
| Resources | a fixed RAM size and CPU share, counted together with the cells (D9, D10). |
| Restart policy | how often it may crash before it is quarantined (D9). |

It has no file system, no network, no timer except through the timer service, and no way to
create anything. Everything is fixed in the build, like the rest of a Microkit system.

## 3. The rules D1 to D10

They are checked by `SystemSpec::validate` before the system builds. See the table at the
top of `crates/kash-driver/src/validate.rs`. In short:

1. **D1** unique IDs and names, at most 24 drivers.
2. **D2** MMIO is page-aligned, non-empty, does not wrap, and **no two drivers share a
   page**. Real boards sometimes put two devices in one 4 KiB page. Then the hardware cannot
   separate them, and this rule makes you notice. (The QEMU `virt` machine's virtIO slots are
   an example: several slots share one page, so on QEMU the virtIO drivers cannot be
   isolated from each other. That is fine for development but not for a claim of isolation.)
3. **D3** interrupts are exclusive.
4. **D4** every DMA device has exactly one window inside the pool, and windows never
   overlap. Devices that do not do DMA (serial, timer, input) get none.
5. **D5** no IOMMU means a Linux driver VM can **never** get a DMA device. A native driver
   can only get one if the integrator sets `accept_dma_risk` on purpose.
6. **D6** the topology above.
7. **D7** USB, Wi-Fi, Bluetooth and GPU run as Linux driver VMs (there is no native stack).
   The VM cell exists in the cell policy, is a `DriverVm`, holds the matching hardware
   grant, and serves one driver. Every raw-hardware grant in the cell policy has a driver.
8. **D8** no debug interface in a release build.
9. **D9** sane RAM, CPU and restart numbers. A Linux driver VM's RAM and CPU come from its
   cell, so its driver entry says 0 (no double counting).
10. **D10** cells plus native drivers never commit more CPU than the machine has.

The test file also runs a property test: 40,000 random driver sets are generated, and
whatever the validator accepts is re-checked by independent code for overlap, DMA windows,
IRQs and peers.

## 4. When a driver crashes (`Supervisor`)

```
 Stopped -> Starting -> Running --fault--> Halting -> Backoff --(wiped, delay over)--> Starting
                                              |
                                              +-- too many faults --> Quarantined
```

* **Wipe before restart.** After a halt the driver's memory and DMA window are zeroed, its
  IOMMU context and the device are reset. Only then can it start again. A compromised driver
  cannot leave anything behind for its next life.
* **Back-off.** The delay is `backoff_ms`, doubled for every recent fault (up to 64 times).
  Crash loops cannot be used as a denial of service or a probing tool.
* **Quarantine.** More than `max_restarts` faults inside `window_ms`: the driver stays down.
  Only a human, through the trusted UI, can clear it (and only after the wipe).
* **Clock tricks.** A clock that goes backwards makes old faults count as recent.

The supervisor PD is the *parent* of the driver PDs in the system file, because only a parent
can stop and restart a child in Microkit. **[assumption]** Check how the Microkit version you
use handles a child's memory on restart: the wipe step must really happen.

## 5. Linux driver VMs (USB, Wi-Fi, GPU)

They are the weakest components on purpose: a whole Linux kernel with a driver stack inside a
VM that owns one piece of hardware.

* They are `DriverVm` cells, `Untrusted`, with **no storage**, and may only make `Rpc` calls
  to `System` cells (cell-policy rule R7).
* They must sit behind an IOMMU (D5).
* **Wi-Fi:** the `netvm` sees only traffic that is already inside VPN or Tor, plus the
  metadata of the outer connection. Put the VPN or Tor gateway in a separate cell on the
  other side of the network virtualiser.
* **USB:** the `usbvm` owns the controller. Devices reach a cell only through the USB broker
  and a user approval (section 6). Mass-storage devices are best attached to a disposable
  cell first.
* **GPU:** start with software rendering (no GPU in cells). A GPU driver VM can come later.

## 6. USB port policy (`kash-driver::usb`)

Modelled on GrapheneOS's USB-C port control, adapted to desktops.

| Mode | New data connections |
|------|----------------------|
| `Off` | never |
| `ChargeOnly` | never (power only) |
| `WhenUnlocked` (**default**) | only while the session is unlocked |
| `Always` | any time, but still subject to approval; on a locked screen only devices already approved |

* **Before first unlock** only keyboards and hubs are accepted, so you can type the
  passphrase, and nothing else.
* Every new device that is not a hub needs **approval** in the trusted UI, remembered per
  device fingerprint (vendor, product, serial and a hash of its descriptors, so a device
  cannot copy someone else's IDs). A device that merely *claims* to be a keyboard gets no
  free pass once you are unlocked.
* A lock does not disconnect devices that are already attached (like on GrapheneOS), but no
  new ones are accepted.

## 7. How a `DriverSpec` becomes a Microkit system

A future generator should read the policy and write the system description. Until then, keep
them in step by hand, and let a test fail when they differ.

| `DriverSpec` | System description |
|--------------|--------------------|
| `mmio` | a device memory region for each block, mapped uncached, read-write, into that driver's PD only |
| `irqs` | an `<irq>` entry in that PD only |
| `dma` | a window in the DMA pool plus the IOMMU (or SMMU) context of that device |
| `peers` | one `<channel>` per role, and no other |
| `restart` | the supervisor PD as the parent of the driver PD |
| `Mode::LinuxVm(cell)` | the VMM PD that owns the VM `cell`, with the device passed through |

## 8. Writing a driver: a checklist

1. No heap. Fixed buffers only.
2. **Device-controlled data is hostile.** Descriptors, lengths and indices that come from the
   device, or from shared memory the device can write, are copied once and then checked.
   Never check and then use the original (a race, "time of check to time of use").
3. Rings carry **offsets**, never pointers.
4. Register access goes through one tiny, reviewed module. That module is the only place
   that may need `unsafe`.
5. A driver does not panic on bad input. It resets the device and reports a fault.
6. The driver must be safe to kill and restart at any moment. It keeps no state that the
   system needs.
7. A reset hook for the device (so a restart starts from known hardware state).
8. Fuzz the code that parses device data.
