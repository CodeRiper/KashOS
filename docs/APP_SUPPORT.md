# KashOS Application Support Matrix (`G-APP-SUPPORT-DOC`)

**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`

| Application Class | Status / Support | Execution Path | Current Reality |
|---|---|---|---|
| Native KashOS apps (`.kapp` v2, Ed25519-signed) | **Supported** | Isolated `app_host` PDs (shared RO fonts, private 2 MiB surface, per-app caps) | `REAL-PROVEN` (9/9 apps: Terminal, Files, Settings 33 panes, Browser, Notes, Calculator, Photos, Activity Monitor, About) |
| Linux static CLI programs (tiny test subset) | **Experimental** | `kash-linux-abi` software interpreter (`engine.rs`) | Runs static `hello`/tiny syscall proofs only; cannot run Python/Node/git |
| Linux native CPL3 ELF (musl/glibc dynamic, Python, git) | **Decision Pending / `NOT-WORKING`** | Requires binary `syscall` rewriting or guest-ring supervisor (R17-1a) | Not yet proven natively on seL4 x86_64 |
| Linux GUI / `.deb` apps (GTK/Qt, Firefox ESR, LibreOffice) | **Target via VM cell (`NOT-RUN`)** | Isolated Linux VM cell (VT-x + EPT) + Qubes-style GUI bridge + per-permission prompt | Host lacks nested VT-x; owner hardware test required (`tools/linux_cell_hw_test.sh`) |
| Native KashOS Browser (HTTP) | **Partial** | Isolated `browser_app` + `gateway_pd` (`net:host` prompt) | HTTP subset; JS `UNSUPPORTED` |
| Native KashOS Browser (HTTPS / TLS 1.3) | **`NOT-WORKING` (planned R17-4)** | Separate `tls_pd` with `rustls` (pinned CA store) | Not yet integrated into `browser_app` |
| Windows `.exe` / PE binaries | **`UNSUPPORTED`** | Out of scope | Do not promise |
| Android `.apk` / Dalvik / ART | **`UNSUPPORTED`** | Out of scope | Do not promise |
| DRM video (Widevine/PlayReady), anti-cheat games | **`UNSUPPORTED`** | Out of scope | Do not promise |
| NVIDIA/CUDA & GPU-accelerated 3D games | **`UNSUPPORTED`** | GOP framebuffer only | Do not promise |
