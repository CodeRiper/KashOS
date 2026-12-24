# KashOS Application Support Matrix (`G-APP-SUPPORT-DOC`)

**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`

| Application Class | Status / Support | Execution Path | Current Reality |
|---|---|---|---|
| Native KashOS apps (`.kapp` v2, Ed25519-signed) | **Supported** | Isolated `app_host` PDs (shared RO fonts, private 2 MiB surface, per-app caps) | `REAL-PROVEN` (9/9 apps: Terminal, Files, Settings 33 panes, Browser, Notes, Calculator, Photos, Activity Monitor, About) |
| Linux static CLI programs (tiny test subset) | **Experimental** | `kash-linux-abi` software interpreter (`engine.rs`) | Runs static `hello`/tiny syscall proofs only; cannot run Python/Node/git |
| Linux native CPL3 ELF (musl/glibc dynamic, Python, git) | **`NOT-WORKING` (measured Q5)** | Native CPL3 requires x86-64 decoder + FS-base MSR + `ld-linux` loader | `tools/q5_linux_native_probe.py`: `libc.so.6` has `429` syscalls, `12` false-positive `0f 05` bytes, `4,533` `%fs:` TLS ops; `seL4` `rdx=-1` collides with Linux `arg3` (`pd_rt/src/syscall.rs:256`) |
| Debian `.deb` ingestion & `.kapp` v2 capsule packaging | **`REAL-PROVEN` (parser/policy only)** | `kash-deb` Rust crate (`#![forbid(unsafe_code)]`, clippy clean) | `G-DEB-PARSE`: 16-case malicious corpus, `amd64`/`all` arch gate, tar safety, offline `Packages` resolver, crypto-erase uninstall, 13 default-DENY perms; Files DMG-style UI + dynamic glibc execution remain open |
| Linux GUI / `.deb` apps (GTK/Qt, NetSurf, Firefox ESR) | **`NOT-RUN(owner-hardware)`** | Isolated Linux VM cell (VT-x + EPT) + Qubes-style GUI bridge + per-permission prompt | Windows Hyper-V/VBS NEM disables nested VT-x; owner hardware test required (`tools/linux_cell_hw_test.sh`) |
| Native KashOS Browser (HTTP) | **Partial** | Isolated `browser_app` + `gateway_pd` (`net:host` prompt) | HTTP subset; JS `UNSUPPORTED` |
| Native KashOS Browser (HTTPS / TLS 1.3) | **`REAL-UNPROVEN` (core Q9)** | `kash-tls` (`#![forbid(unsafe_code)]`) record/downgrade/SAN/Ed25519/HSTS core | `evidence/q9/result.json` passes unit tests + clippy + 7 positive controls; live X25519/RSA `rustls` socket integration pending offline crate vendoring |
| First-party `.kapp` SDK cores (Archive, Editor, PDF) | **`REAL-UNPROVEN` (core Q13)** | `kash-archive`, `kash-editor`, `kash-pdf` (`#![forbid(unsafe_code)]`) | `evidence/q13/result.json` passes unit tests + clippy + 7 positive controls; `.kapp` GUI packaging wiring pending |
| Windows `.exe` / PE binaries | **`UNSUPPORTED`** | Out of scope | Do not promise |
| Android `.apk` / Dalvik / ART | **`UNSUPPORTED`** | Out of scope | Do not promise |
| DRM video (Widevine/PlayReady), anti-cheat games | **`UNSUPPORTED`** | Out of scope | Do not promise |
| NVIDIA/CUDA & GPU-accelerated 3D games | **`UNSUPPORTED`** | GOP framebuffer only | Do not promise |
