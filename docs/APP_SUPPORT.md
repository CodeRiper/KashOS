# KashOS Application Support Matrix (`G-APP-SUPPORT-DOC`)

**Kernel notice:** `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`

| Application Class | Status / Support | Execution Path | Current Reality |
|---|---|---|---|
| Native KashOS apps (`.kapp` v2, Ed25519-signed) | **Supported** | Isolated `app_host` PDs (shared RO fonts, private 2 MiB surface, per-app caps) | `REAL-PROVEN` (9/9 apps: Terminal, Files, Settings 33 panes, Browser, Notes, Calculator, Photos, Activity Monitor, About) |
| Linux static CLI programs (tiny test subset) | **Experimental** | `kash-linux-abi` software interpreter (`engine.rs`) | Runs static `hello`/tiny syscall proofs only; cannot run Python/Node/git |
| Linux native CPL3 ELF (static musl + dynamic glibc `/bin/true`) | **`REAL-PROVEN` (`Q5b`/`Q6` feature-gated)** | Patched `seL4 17.0.0` (`0001..0005`) Linux personality (`q6-linux` feature, OFF in default/64M/80M builds) | `evidence/q6/result.json`: unmodified WSL `hello_static.elf` (`rc=0`, 2 syscalls) AND unmodified Debian dynamic glibc `/bin/true` + `ld-linux-x86-64.so.2` + `libc.so.6` (`rc=0`, 25 syscalls, `tls_set=true`) ran live at CPL3. Multi-threaded `clone`/`futex`, signals, and full zone/gateway FD forwarding remain pending |
| Debian `.deb` ingestion & `.kapp` v2 capsule packaging | **`REAL-PROVEN` (`Q7`)** | `kash-deb` Rust crate (`#![forbid(unsafe_code)]`, clippy clean) + `kash-ui-core` install/uninstall UI | `G-DEB-PARSE` + `G-DEB-UI-FLOW`: 16-case malicious corpus, `amd64`/`all` arch gate, tar safety, offline `Packages` resolver, crypto-erase uninstall, 13 default-DENY perms |
| Linux GUI / `.deb` apps (GTK/Qt, NetSurf, Firefox ESR) | **`NOT-RUN(owner-hardware)`** | Isolated Linux VM cell (VT-x + EPT) + Qubes-style GUI bridge + per-permission prompt | Windows Hyper-V/VBS NEM disables nested VT-x; owner hardware test required (`tools/linux_cell_hw_test.sh`) |
| Native KashOS Browser (HTTP) | **Partial** | Isolated `browser_app` + `gateway_pd` (`net:host` prompt) | HTTP subset; JS `UNSUPPORTED` |
| Native KashOS Browser (HTTPS / TLS 1.3) | **`REAL-UNPROVEN` (`Q9`; `G-TLS13-LOOPBACK` `REAL-PROVEN`)** | `kash-tls` (`#![no_std] #![forbid(unsafe_code)]`) pure-Rust RFC 8446 TLS 1.3 client (`TLS_CHACHA20_POLY1305_SHA256`, `X25519`, Ed25519 X.509v3) + HSTS | `evidence/q9/result.json`: 5/5 unit tests + live TCP loopback handshake & encrypted HTTP/1.1 `GET /hello` -> `200 OK` against OpenSSL 3.5.7 + 5 live positive controls + clippy `-D warnings`; RSA/ECDSA web PKI chains and in-guest port-443 browser socket bridging remain pending |
| First-party `.kapp` apps (Archive, Editor, PDF) | **`REAL-PROVEN` (`Q13` packaging)** | `kash-archive`, `kash-editor`, `kash-pdf` (`#![forbid(unsafe_code)]`) -> signed `.kapp` v2 bundles | `evidence/q13/result.json`: `archive_app.kapp` (`9,918 B`), `editor_app.kapp` (`16,821 B`), `pdf_app.kapp` (`14,369 B`) compiled, stripped, Ed25519-signed, `verify_rc=0`, `tamper_rc=1` |
| Windows `.exe` / PE binaries | **`UNSUPPORTED`** | Out of scope | Do not promise |
| Android `.apk` / Dalvik / ART | **`UNSUPPORTED`** | Out of scope | Do not promise |
| DRM video (Widevine/PlayReady), anti-cheat games | **`UNSUPPORTED`** | Out of scope | Do not promise |
| NVIDIA/CUDA & GPU-accelerated 3D games | **`UNSUPPORTED`** | GOP framebuffer only | Do not promise |
