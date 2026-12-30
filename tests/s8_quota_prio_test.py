#!/usr/bin/env python3
"""S8 gate: Enforce signed mem_quota_kib & cpu_share; apps run strictly below ui-pd priority."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP_LAUNCHER = ROOT / "kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs"
UI_RS = ROOT / "kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs"


def main() -> int:
    findings = []
    launcher = APP_LAUNCHER.read_text(encoding="utf-8")
    ui = UI_RS.read_text(encoding="utf-8")

    # Determine ui-pd priority
    m_ui = re.search(r'name:\s*"ui-pd"[\s\S]*?priority:\s*(\d+)', ui)
    if not m_ui:
        findings.append("Could not locate ui-pd priority in ui.rs")
        ui_prio = 228
    else:
        ui_prio = int(m_ui.group(1))

    # 1. APP_PRIORITY must be strictly below ui-pd priority
    m_app = re.search(r"const\s+APP_PRIORITY\s*:\s*usize\s*=\s*(\d+)", launcher)
    if not m_app:
        findings.append("APP_PRIORITY constant missing in app_launcher.rs")
    else:
        app_prio = int(m_app.group(1))
        if app_prio >= ui_prio:
            findings.append(
                f"app_launcher.rs: APP_PRIORITY={app_prio} >= ui-pd priority={ui_prio} (must be strictly lower)"
            )

    # 2. Signed mem_quota_kib must be read and enforced against untyped size
    if "verified.manifest.mem_quota_kib" not in launcher:
        findings.append(
            "app_launcher.rs: verified.manifest.mem_quota_kib is never read or enforced"
        )
    elif "quota" not in launcher.lower() or "want_ut_kib" not in launcher:
        findings.append(
            "app_launcher.rs: mem_quota_kib is referenced but not checked against requested untyped KiB"
        )

    # 3. Signed cpu_share must be read and mapped to priority strictly < ui-pd
    if "verified.manifest.cpu_share" not in launcher:
        findings.append(
            "app_launcher.rs: verified.manifest.cpu_share is never read or enforced"
        )
    elif "effective_app_priority" not in launcher:
        findings.append(
            "app_launcher.rs: cpu_share is referenced but not mapped via effective_app_priority"
        )

    # 4. SpawnConfig must use effective priority, not a hardcoded constant >= ui_prio
    if "priority: APP_PRIORITY" in launcher:
        findings.append(
            "app_launcher.rs: SpawnConfig still passes hardcoded priority: APP_PRIORITY instead of effective_prio"
        )

    if findings:
        print(f"S8 FAIL ({len(findings)} finding(s)):")
        for f in findings:
            print(f"  - {f}")
        return 1

    print(
        f"S8 PASS: ui-pd prio={ui_prio}, APP_PRIORITY<{ui_prio}, mem_quota_kib & cpu_share enforced in app_launcher.rs"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
