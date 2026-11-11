# Apps, sandboxes and permissions

Version 0.2, 26 October 2026. Code: `crates/kash-perm` (model and broker) and
`crates/kash-sandbox` (bubblewrap renderer). Tags: **[fact]** from a source, **[design]** my
proposal, **[assumption]** unconfirmed.

## 1. The goal

Run **Linux applications (all of Debian) and native Rust applications**, and sandbox **every
one of them**, so that a hacked app cannot reach other apps, other cells, your files, your
network or your sensors, unless you said yes.

## 2. The layers

```
 L0  Hardware (IOMMU, VT-x/EL2)   +   seL4 + Microkit (capabilities, static system)
 L1  CELL = one VM (Debian inside)            <- the strong wall, enforced by the kernel
 L2  APP SANDBOX inside the cell              <- namespaces + private mounts (bubblewrap)
 L3  syscall filter (seccomp)                 <- blocks dangerous system calls
 L4  Landlock / AppArmor                      <- a second, independent file and socket filter
 L5  Trusted UI + permission broker           <- the human decides; indicators the app cannot hide
 Native apps: their own protection domain, capabilities only (no L2 to L4 needed)
```

* If an app is hacked, it first has to get out of **L2 to L4** (a Linux kernel bug) and then
  out of **L1** (a VMM or seL4 bug). Both together are far harder than either alone.
* A cell can hold many apps. Because Microkit allows at most 63 protection domains, you
  cannot give every app its own VM on a normal machine (see ARCHITECTURE.md section 3.3).
  For a few high-risk apps you can still choose "one cell per app".

## 3. The permission rule

```
 effective permissions  =  what the app declared (its manifest)
                        ∩  what the user granted right now
                        ∩  what the cell's policy allows (the ceiling)
```

* **Default deny.** Every permission starts denied.
* **Only the trusted UI changes grants.** An app that tries gets `NotPermitted` (and a log
  entry).
* **The user cannot widen a cell.** A permission above the cell's ceiling cannot be granted
  by anyone. (Example: an app in the disposable cell can never get a microphone, because
  hostile cells have no sensor grants: policy rule R11.)
* **Grant levels:** `Denied`, `Ask`, `Session` (until the screen locks), `Always`.
* **Locking** (`Broker::end_session`) turns `Session` grants back into `Ask` and cuts off
  anything running under them.
* **Indicators.** `Broker::active_indicators` lists every sensor in use. The trusted UI draws
  them. The app and its cell cannot hide or fake them.
* **A log without content:** who asked, for what, and what was decided.

## 4. What each permission does inside the sandbox

| Permission | In the sandbox | When it is revoked while the app runs |
|------------|----------------|---------------------------------------|
| `Network` | the app gets the network only with `--share-net`. Without it the app sees an empty network namespace: no interface, no `localhost` service outside. DNS and certificates are mounted only with it. | the launcher restarts the app without it (the same thing Android does when you revoke a permission) |
| `Storage(scope)` | exactly one directory is bind-mounted, read-only or read-write. Nothing else of the file system exists. | the app is restarted without the mount |
| `Microphone`, `Camera`, `Motion` | data comes from the sensor service through a portal, never from a device node (`/dev` is minimal) | the sensor service stops the stream **at once** (`PermOrder::Cut`) |
| `Audio` | playback through the mixer socket | cut at the mixer |
| `ClipboardRead` | reading the clipboard through the portal | cut at the portal |
| `Background` | permission to keep running when not in the foreground | the app is stopped |

## 5. The manifest

```rust
AppManifest {
    id: AppId(1), name: "mail", kind: AppKind::Linux, cell: PERSONAL,
    requests: &[Permission::Network, Permission::Storage(ScopeId(0))],
    scopes: &[StorageScope { volume: V_PERSONAL, write: true, path: "/home/user/Mail" }],
    sandbox: SandboxProfile {
        display: DisplayMode::Wayland, seccomp: SeccompProfile::Desktop,
        nested_userns: false, ro_mounts: &["/usr/share/fonts"], env: &[("LANG", "C.UTF-8")],
    },
}
```

What `validate_apps` refuses (each rule has a test):

* a Linux app outside a `Vm` cell, or a native app outside a `Service` cell;
* a request above the cell's ceiling, a duplicate request, a storage permission for a scope
  that does not exist;
* a scope that is a **whole home directory**, a **hidden** folder (`.ssh`, `.gnupg`,
  `.mozilla`), or in a system place (`/etc`, `/proc`, `/dev`, `/run`, `/var/run`, `/root`,
  the X11 socket directory, container sockets);
* extra read-only mounts of whole system trees;
* environment variables like `LD_PRELOAD`, `DISPLAY`, `SSH_AUTH_SOCK`,
  `DBUS_SESSION_BUS_ADDRESS`, `PATH` and `HOME` (the launcher controls those).

The sandbox profile has **no switch** to turn off namespaces, capability dropping or
`no_new_privs`. Those are always on.

## 6. How a Linux app is started

1. The user starts the app in the trusted UI. (An app cannot start itself from another cell.)
2. The in-guest launcher asks the host broker for `effective(app)`.
3. `kash_sandbox::render_bwrap` builds the command line from the manifest **and** that
   result. A permission that is not granted does not appear in the line.
4. The launcher loads the compiled seccomp filter named in the profile, sets
   `no_new_privs`, applies a Landlock ruleset, and `exec`s `bwrap`.
5. When the broker later says `Cut`, the launcher restarts the app (or the sensor service
   stops its stream, for sensors).

`render_bwrap` checks the manifest again before it writes anything. The last line of defence
does not trust the one before it. Its test runs **all 2,048 permission combinations for every
example app** and checks, for each, that: the isolation flags are present; no device or
"bind everything" option appears; `--share-net` appears if and only if `Network` is granted;
a read-write bind exists only for a granted read-write scope; no read-only bind points
anywhere unexpected; an ungranted scope never appears; and the environment contains only the
expected names.

## 7. Debian specifics

### The bubblewrap options used **[fact]**

`--unshare-all` (user, IPC, PID, network, UTS and cgroup namespaces), `--share-net` (only to
give the network back), `--die-with-parent`, `--new-session` (stops the sandbox from
injecting input into your terminal), `--cap-drop ALL`, `--clearenv`, `--ro-bind`,
`--bind`, `--tmpfs`, `--proc`, `--dev`, `--seccomp FD`. `--disable-userns` needs bubblewrap
0.8 or newer **[assumption]**: check `bwrap --help`, and where it is missing rely on the
seccomp filter to block `CLONE_NEWUSER`.

### Seccomp **[design]**

Three compiled filters named in the profile: `Strict`, `Desktop`, `Browser`. Start from a
deny-list like Flatpak's and Docker's defaults. Block at least: `ptrace`,
`process_vm_readv/writev`, `perf_event_open`, `bpf`, `userfaultfd`, `kexec_load`, the module
loading calls, `mount`/`umount2`/`pivot_root`, `keyctl` and friends, `io_uring_*`,
`open_by_handle_at`, `reboot`, `swapon/swapoff`, `acct`, and (except for `Browser`)
`unshare` and `clone` with `CLONE_NEW*` flags.

### Landlock **[fact]**

A Linux security module that lets an unprivileged process restrict itself. File-system
rules exist since its first version; **network rules (TCP bind and connect) need Linux 6.7
or newer (ABI 4)**, and restricting abstract Unix sockets and signals needs ABI 6. Use it as
a second wall under bubblewrap, with the same paths as the mounts.

### hardened_malloc on Debian **[fact]**

The allocator from GrapheneOS works on glibc and musl Linux. Install it so that every
program uses it, through `/etc/ld.so.preload` (or `LD_PRELOAD` for one program). Notes from
its README: raise `vm.max_map_count` (for example to 1048576; already in
`guest/sysctl-99-kash.conf`), use 48-bit address space (4-level page tables) on arm64, it
does not support 32-bit, and `LD_PRELOAD` is ignored by setuid programs. AppArmor profiles
may need an entry so a program may read the library. A Debian package exists in the
Kicksecure repository, but I saw it built for amd64 only, so build it yourself for arm64.

### Flatpak **[design]**

For graphical apps you can use Flatpak (bubblewrap plus portals) instead of hand-made
profiles, and set its overrides from the manifest. The rules in sections 3 and 4 still apply:
default deny, the trusted UI decides.

### Display **[design]**

* **Wayland only.** Use a compositor that supports the security-context protocol
  (`wp_security_context_v1`) **[assumption: check your compositor]**, so each sandboxed app
  gets its own restricted socket and cannot take screenshots or inject input.
* **No shared X11.** Any X11 client can read every other client's keystrokes and windows.
  The profile type has no such option. Old X11 programs get a private, rootless Xwayland
  (`DisplayMode::IsolatedXwayland`) with its own socket.
* The *trusted UI* is outside the guest. The guest compositor only draws inside its cell's
  window, so it can never fake the labels, colours or indicators of the real UI.

### Desktop services **[design]**

Use `xdg-desktop-portal` for the file chooser, camera, screenshots and so on, with a Kash
backend that asks the host's trusted UI. Do not give apps the session D-Bus or the SSH or GPG
agent sockets.

## 8. Native apps

A native Rust app is its own protection domain. Its sandbox is **what the system description
gives it**: its memory, its channels, nothing else. It uses the same `AppManifest` and the
same broker, so the same toggles (network, sensors, storage scopes) apply. The service that
delivers the data enforces them.

## 9. What the app sandbox does **not** protect against

* A **Linux kernel exploit** inside the cell. That is what the cell (L1) is for.
* A **VMM or seL4 bug** (see ARCHITECTURE.md section 2). Not even a perfect sandbox helps.
* **Data you give the app.** If you grant a folder, the app can read or change it.
* **Side channels** between apps on the same CPU core.
* **Social engineering.** A prompt that says "allow the microphone to continue" still needs
  a human to say no.

## 10. Adding an app: a checklist

1. Which cell? Put it in the least-trusted cell that can run it.
2. Request the fewest permissions. No network unless it needs one.
3. Scopes: the narrowest folder. Never a home directory, never a hidden folder.
4. Pick the strictest seccomp profile that works (`Strict` before `Desktop`).
5. No `nested_userns` unless it is a browser.
6. Run `cargo test -p kash-perm`. The reference app list and your list must pass
   `validate_apps`.
