#!/usr/bin/env python3
"""S10 gate: Truthful queue statuses, honest .deb install action, and non-deceptive driver catalog."""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
QUEUE = ROOT / "STATE/queue.json"
FILES_RS = ROOT / "kash-ui/kash-ui/crates/kash-ui-core/src/apps/files.rs"
REGISTRY_RS = ROOT / "kash-ui/kash-ui/crates/kash-ui-core/src/registry.rs"


def main() -> int:
    findings = []

    q = {item["id"]: item for item in json.loads(QUEUE.read_text(encoding="utf-8"))}
    if q.get("Q3", {}).get("status") == "REAL-PROVEN":
        findings.append("STATE/queue.json: Q3 (80 MiB desktop 2/8) is still marked REAL-PROVEN instead of NOT-WORKING")
    if q.get("Q7", {}).get("status") == "REAL-PROVEN":
        findings.append("STATE/queue.json: Q7 (.deb install + 13-perm enforcement) is still marked REAL-PROVEN instead of REAL-UNPROVEN")

    files_txt = FILES_RS.read_text(encoding="utf-8")
    if 'install_deb_capsule(app_name, "0.1.0", 0, "Local package"' in files_txt:
        findings.append("apps/files.rs: .deb install button still calls fake stub install_deb_capsule(..., \"0.1.0\", 0, \"Local package\")")
    if "not supported yet" not in files_txt.lower():
        findings.append("apps/files.rs: .deb install action does not honestly report 'not supported yet'")

    reg_txt = REGISTRY_RS.read_text(encoding="utf-8")
    for drv in ["kash-bt.kdrv", "kash-hda.kdrv", "rtl8821-wifi.kdrv"]:
        line = next((l for l in reg_txt.splitlines() if f'"{drv}"' in l), "")
        if line and "catalog only" not in line.lower():
            findings.append(f"registry.rs: nonexistent driver {drv} is not marked 'Catalog only'")

    if findings:
        print(f"S10 FAIL ({len(findings)} finding(s)):")
        for f in findings:
            print(f"  - {f}")
        return 1

    print("S10 PASS: Q3=NOT-WORKING, Q7=REAL-UNPROVEN, .deb install honest, nonexistent drivers labeled 'Catalog only'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
