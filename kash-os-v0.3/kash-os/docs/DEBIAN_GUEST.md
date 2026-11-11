# Debian guest: image and hardening recipe

The guest kernel and userland are **assumed attackable from inside**. The VM boundary is the
real protection, but hardening the guest makes exploits harder and reduces what a compromised
cell can do before it is wiped.

*Commands below are a starting point. I could not run them where I wrote this; adjust them
to your Debian release and architecture (`amd64` or `arm64`).*

## 1. Minimal root filesystem

```sh
sudo mmdebstrap --variant=minbase --arch=arm64 \
  --include=systemd,systemd-sysv,apparmor,ca-certificates,dbus,less \
  trixie rootfs.tar http://deb.debian.org/debian
```

* Add your applications later, inside a **template cell**, not in every cell.
* No SSH server. No root password. Create one unprivileged user.
* Mount `/` read-only; give `/tmp`, `/var/tmp` and `/run` as `tmpfs`; put `/home` on the
  cell's private encrypted volume.

## 2. Kernel

* Build from a current stable kernel with `guest/kernel-hardening.fragment` merged in.
  Check the result with the `kernel-hardening-checker` tool.
* Boot with the parameters in `guest/kernel-cmdline.txt`.
* Install `guest/sysctl-99-kash.conf` as `/etc/sysctl.d/99-kash.conf`.
* The only devices: virtIO block, net, console, input, GPU, sound. No PCI pass-through.

## 3. Userland

* AppArmor enabled with profiles for the browser and other exposed apps.
* Disable core dumps. Disable `systemd` services you do not use.
* Browsers keep their own sandbox (they need user namespaces).
* Updates only through the template cell, from signed repositories. App cells do not run
  `apt` against the internet.

## 3b. App sandboxing and hardened memory (new in v0.2)

Full design in `APP_SANDBOX.md`. The packages and settings:

```sh
apt install bubblewrap apparmor apparmor-utils xdg-desktop-portal flatpak
```

* **hardened_malloc.** Build it from <https://github.com/GrapheneOS/hardened_malloc>
  (a Debian package exists in the Kicksecure repository, built for amd64 only as far as I
  could see). Put the library path in `/etc/ld.so.preload` so every program uses it. It needs
  `vm.max_map_count` raised (done in `guest/sysctl-99-kash.conf`) and a 48-bit address space.
  Test every app you ship with it: some programs have their own allocator and may clash.
* **Landlock.** `CONFIG_SECURITY_LANDLOCK=y` is in `guest/kernel-hardening.fragment`. Network
  rules need Linux 6.7 or newer.
* **User namespaces stay on** in the guest: bubblewrap and browsers need them. App sandboxes
  turn them off again for everything except browsers.
* **Wayland, not X11.** Use a compositor with the security-context protocol, or run each old
  X11 program in its own rootless Xwayland.

## 4. The in-guest agent (later)

Clipboard, file and URL transfer needs a very small agent inside the guest. Design it as a
tiny Rust program that talks over **one dedicated virtIO console** to the host and only
speaks the `kash-abi` messages. It never gets more rights than the policy gives the cell,
and the host never trusts anything it says about who it is: identity is the channel.

## 5. What to check each release

* `kernel-hardening-checker` score did not drop.
* No new devices appeared in `lspci` / `/sys/bus`.
* `ss -tulpn` shows nothing listening that you did not intend.
