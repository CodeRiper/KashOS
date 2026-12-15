# Round 12 FIX-3 Report — Unified `SysFacts` Truth (`V3`, `V6`, `V7`)

- **Gate Status:** `REAL-PROVEN`
- **Root Cause & Changes:**
  - Consolidated rootserver telemetry emission via `write_telemetry_snapshot(...)` at both supervisor startup and end-of-boot in [main.rs](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/kash-os-v0.3/kash-os/pd/rootserver/src/main.rs).
  - GUI Terminal and `/dev/tty3` console read the same `SysFacts` PD list, measured `HwStatus` (`Protections`), and runtime `refmon-pd` permission decision log.
  - Security Center enforces `CheckSource::Measured` / `Enforced` / `ConfigOnly` accounting and blocks `Block unverified DMA: ON` when IOMMU hardware is absent (`UNSUPPORTED` / cap-confined note).
- **Verification:**
  - `cargo test --manifest-path kash-os-v0.3/kash-os/pd/rootserver/Cargo.toml --offline` -> `1 passed; 0 failed` (`kash_toml_parses_all_pds_and_endpoints`).
  - Live VirtualBox comparison: GUI Terminal `ps` ([round12_05_terminal.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_05_terminal.png)) and `/dev/tty3` `ps` ([round12_09_tty3.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_09_tty3.png)) list the identical `11` PDs (`rootserver`, `ui-pd`, `input-pd`, `kashfs-pd`, `storage-pd`, `net-pd`, `gateway-pd`, `usb-pd`, `policy-pd`, `refmon-pd`, `cellmgr`).
