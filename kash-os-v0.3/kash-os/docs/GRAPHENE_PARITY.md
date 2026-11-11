# Kash and GrapheneOS: a feature-by-feature map

Version 0.2, 26 October 2026.

## 1. Why this is a map and not a clone

You asked for an exact clone of GrapheneOS. That is not possible, and it is better to say so
now than to find out later:

* **GrapheneOS is Android plus specific phone hardware.** The project supports Google Pixel
  phones only, because it needs their hardware security features: a secure element, verified
  boot with the owner's own keys, and long firmware support. Kash runs on seL4 with Debian
  applications in VMs. It has no Android framework, no phone modem and no Pixel secure
  element.
* **Many GrapheneOS protections live in Android's own code** (its permission system, its
  application spawning, its C library). Kash has different building blocks, so the same
  *goal* has to be reached a different way.

What Kash can do is take each GrapheneOS idea, ask "what is the goal?", and build the Kash
version. This document lists every feature I found, what Kash does about it, and how far that
is done.

Status tags: **[code]** = logic is written and has tests in this repository (it has *not*
been compiled yet, see README); **[design]** = described in the docs, not built;
**[hw]** = needs hardware support that varies by machine; **[n/a]** = does not apply.

Facts about GrapheneOS below come from its features page and from 2026 guides about it
(see section 5). Where I am working from general knowledge I say so.

---

## 2. The map

| # | GrapheneOS feature | The goal | Kash version | Status |
|---|--------------------|----------|--------------|--------|
| 1 | **Network permission** per app | An app without it sees no network at all | `Permission::Network`. The sandbox is built **without** `--share-net`, so the app gets an empty network namespace. The cell also has its own firewall profile and route. | [code] `kash-perm`, `kash-sandbox` |
| 2 | **Sensors permission** | Motion sensors only for apps the user allows | `Permission::Motion`, served by a mediated sensor service that stops sending when revoked | [code] broker, [design] service |
| 3 | **Camera and microphone** permissions with indicators | The user always sees when they are on | `Permission::Camera`/`Microphone`. `Broker::active_indicators` feeds the trusted UI, which draws the indicator. A guest cannot draw over the compositor. | [code] + [design] |
| 4 | **Storage Scopes** | An app only sees the files the user picked | `StorageScope`: the sandbox mounts that one directory, nothing else. Whole home directories and hidden folders (`.ssh`, `.gnupg`) are refused. | [code] |
| 5 | **Contact Scopes** | Same for contacts | No contacts framework on a desktop. The same pattern applies to an address-book service. | [n/a] now |
| 6 | **hardened_malloc** | Memory-corruption bugs are harder to exploit | The same allocator runs on Debian guests (it supports glibc and musl, arm64 and x86-64). Trusted Kash crates use no heap at all. | [design] |
| 7 | **Exec-based app spawning** | Every app start gets a fresh address-space layout | Linux gives every `exec` a fresh layout, and the launcher `exec`s each app. Avoid pre-forking app servers. Native PDs in a static Microkit system have a fixed layout. | [design] partly [n/a] |
| 8 | **Larger address space** for stronger ASLR | More random bits | Use 48-bit virtual addresses (4-level page tables) in guests. hardened_malloc needs this anyway. | [design] |
| 9 | **Verified boot and hardware attestation** | Prove the device runs the expected software | Measured boot into a TPM 2.0 or DICE chain, plus an attestation protocol to a second device | [design] [hw] |
| 10 | **Secure element** enforces unlock throttling | Guess limits cannot be bypassed in software | `kash-lock` throttles in software. The counter must live in tamper-resistant storage (TPM NV counter or secure element) to be strong. | [code] + [hw] |
| 11 | **Auto-reboot** (default 18 hours, 10 minutes to 72 hours) | Return to "before first unlock", keys out of memory | `Config::auto_reboot_ms`, same default and limits. Fires once, never in BFU. RAM must be zeroed early in the next boot, before USB or any DMA device is enabled. | [code] + [design] |
| 12 | **Duress PIN** | One secret that wipes the device at once | `Lock::duress`. It works in every state, even while throttled, and never resets the counter. | [code] |
| 13 | **Failed-attempt limits** | Make guessing slow, then stop it | `begin_attempt`/`finish_attempt`: free attempts, doubling delays, optional wipe. The counter goes up before the check. | [code] |
| 14 | **PIN scrambling** | Shoulder-surfing and smudge defence | Only useful on touchscreens. A trusted-UI feature. | [design] / [n/a] on keyboards |
| 15 | **USB-C port control** (default: charging only when locked, except before first unlock) | Block USB attacks on a locked device | `UsbPolicy`: `Off`, `ChargeOnly`, `WhenUnlocked`, `Always`. Before first unlock only keyboards and hubs. Every new device needs approval. | [code] |
| 16 | **Per-app sandbox** (SELinux domain, seccomp) | A hacked app cannot reach other apps | Linux apps: bubblewrap namespaces, seccomp, AppArmor or Landlock. Native apps: their own protection domain, capabilities only. Both sit inside a VM cell. | [code] renderer, [design] rest |
| 17 | **User profiles** with separate encryption | Separate lives on one device | Cells with their own volumes and keys | [code] policy, [design] keys |
| 18 | **Hardened kernel** | Fewer kernel exploits | Debian guest kernel: `guest/kernel-hardening.fragment`. The host kernel is seL4, a different design. | [done] guest |
| 19 | **Memory tagging (MTE)** | Hardware catches many memory bugs | Only on Arm CPUs that have it, and only if seL4 and the VMM pass it to guests. I could not confirm that support. | [hw] unknown |
| 20 | **No debug interfaces** in release | Smaller attack surface | Driver rule D8: no debug interface in a release build | [code] |
| 21 | **Clipboard protection** | No silent clipboard theft | Gesture-gated transfers (v0.1) and `Permission::ClipboardRead` | [code] |
| 22 | **Lockdown** | Instantly lock down | `Lock::lock_now`: locks, takes back session grants, clears the clipboard, blocks new USB | [code] |
| 23 | **Update system with rollback protection** | No downgrade attacks | A/B signed images with a rollback counter | [design] |
| 24 | **Hardened browser** (Vanadium) | Safer web | A hardened browser in its own cell with a Tor or VPN route | [design] |
| 25 | **Sandboxed Google Play** | Run Google's apps without trust | No equivalent. Use a disposable cell. | [n/a] |
| 26 | **No telemetry** | Privacy by default | Kash has none, and no system component talks to the network except the updater | [design] |

*Idea, not planned:* an "Android cell" (AOSP in a virtIO VM) could run Android apps behind
Kash's cell boundary. It would not get Pixel hardware features. I have not researched it.

---

## 3. Where Kash is stronger by design, and where GrapheneOS is stronger

**Kash can be stronger because:**

* The kernel is tiny and, for some configurations, formally verified. Android relies on a
  large Linux kernel.
* **Drivers run in user space**, one per protection domain, confined by an IOMMU. In
  Android most drivers live inside the kernel.
* A cell is a **VM boundary**, which is a stronger wall than an app sandbox inside one
  kernel. Apps get both.
* Authority is explicit. There is no "allow all" value in the policy, and 11 rules are
  checked before the system builds.

**GrapheneOS is stronger because:**

* It has years of real-world use, audits and fixes, and a dedicated team.
* It uses the Pixel's hardware security (secure element, verified boot, memory tagging).
* It runs on a phone with working modem, camera, GPU and updates.
* Kash's VM layer (libvmm) is young, and parts of it are outside the formal proofs
  (see ARCHITECTURE.md section 2).

So the honest goal is: **a different design with a smaller trusted base for laptops and
desktops, held to the same standard of evidence**. Not "more secure than GrapheneOS".

---

## 4. Lessons from other projects that copied these features

Other projects added a "duress PIN" and "auto-wipe" after GrapheneOS. Their release notes
show mistakes that Kash avoids on purpose. Each of these has a test in `kash-lock`:

* The failure counter must be **saved before the check**, or cutting the power buys free
  guesses.
* **Duress must not reset the failure counter**, or it becomes a way to brute-force the real
  secret. In Kash, duress ends in a wipe, so there is no counter left to reset.
* A **lockout must survive a reboot**. Kash applies the delay again from boot time.
* **Clock tricks**: changing the time must not shorten a lockout or postpone a lock. Kash
  treats a clock that goes backwards as "locked for ever" and reboots.
* The real passphrase and the duress passphrase **must differ** (the vault checks this when
  you set them).

---

## 5. Sources

* GrapheneOS features: <https://grapheneos.org/features>
* GrapheneOS secure allocator: <https://github.com/GrapheneOS/hardened_malloc> and the 2025
  analysis at <https://www.synacktiv.com/en/publications/exploring-grapheneos-secure-allocator-hardened-malloc>
* Auto-reboot defaults and range, and port-control defaults (2026 hardening guide):
  <https://privacygear.nl/en/guides/grapheneos-hardening-guide/>
* Duress PIN announcement: <https://x.com/GrapheneOS/status/1797273954119282884>
* Why Pixel only (2026 guide): <https://pasqualepillitteri.it/en/news/9516/grapheneos-complete-guide-2026>
* Lessons from copies of the duress and auto-wipe features: release notes of other apps,
  for example <https://github.com/aeonBTC/IbisWallet/releases/tag/v4.7.0-beta>
* Thunderclap (why an enabled IOMMU is not enough): <https://thunderclap.io/>
