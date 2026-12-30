#!/usr/bin/env python3
"""
Builds and signs all KashOS standalone `.kapp` v2 sandboxed application bundles:
1. Compiles host `tools/kapp_tool` signer (offline release).
2. Compiles `apps_pd` release binaries for `x86_64-unknown-none`.
3. Strips each ELF with `llvm-strip --strip-all`.
4. Signs each `.kapp` using `tools/kapp_dev.seed` (verified against `KAPP_ROOT_PUBKEY`).
5. Outputs `dist/apps/*.kapp` + updates `kash-os-v0.3/kash-os/pd/rootserver/src/kapp_bundles.rs`.
"""

import os
import subprocess
import sys

APPS = [
    ("terminal_app", "app_host", "com.kashos.terminal", "0.3.0", "0x1000000", 8192, 100, "kashfs:own_zone,sys:facts", ""),
    ("files_app", "app_host", "com.kashos.files", "0.3.0", "0x1000000", 8192, 100, "kashfs:own_zone", "storage_picker"),
    ("settings_app", "app_host", "com.kashos.settings", "0.3.0", "0x1000000", 8192, 100, "sys:facts", ""),
    ("browser_app", "app_host", "com.kashos.browser", "0.3.0", "0x1000000", 8192, 100, "", "net:host,storage_picker"),
    ("notes_app", "app_host", "com.kashos.notes", "0.3.0", "0x1000000", 8192, 100, "kashfs:own_zone", ""),
    ("calculator_app", "app_host", "com.kashos.calculator", "0.3.0", "0x1000000", 8192, 100, "", ""),
    ("photos_app", "app_host", "com.kashos.photos", "0.3.0", "0x1000000", 8192, 100, "kashfs:own_zone", "camera,storage_picker"),
    ("monitor_app", "app_host", "com.kashos.monitor", "0.3.0", "0x1000000", 8192, 100, "sys:facts", ""),
    ("about_app", "app_host", "com.kashos.about", "0.3.0", "0x1000000", 8192, 100, "sys:facts", ""),
    ("hostile_app", "apps_pd", "com.kashos.hostile", "0.3.0", "0x1000000", 4096, 100, "", "net:host"),
]


def main(selftest: bool = False) -> bool:
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    sys.path.insert(0, os.path.join(root_dir, "tools"))
    from kash_env import strip_elf
    kapp_tool_dir = os.path.join(root_dir, "tools", "kapp_tool")
    kapp_tool_exe = os.path.join(
        kapp_tool_dir, "target", "release", "kapp-tool.exe" if os.name == "nt" else "kapp-tool"
    )
    seed_env = os.environ.get("KASH_SIGNING_SEED")
    seed_path = os.path.abspath(seed_env if seed_env else os.path.join(os.path.expanduser("~"), ".kashos", "kapp_release.seed"))
    if os.path.commonpath([root_dir, seed_path]) == root_dir:
        print(f"ERROR (S2): signing seed MUST live outside workspace: {seed_path}")
        return False
    if not os.path.isfile(seed_path):
        print(f"ERROR (S2): missing offline signing seed: {seed_path}")
        return False

    res_t = subprocess.run(
        ["cargo", "build", "--release", "--offline"],
        cwd=kapp_tool_dir,
        capture_output=True,
        text=True,
    )
    if res_t.returncode != 0:
        print("ERROR building kapp-tool:", res_t.stdout, res_t.stderr)
        return False

    pd_dir = os.path.join(root_dir, "kash-os-v0.3", "kash-os", "pd")
    rel_dir = os.path.join(pd_dir, "target", "x86_64-unknown-none", "release")

    for pkg, bin_filter in [("app_host", None), ("apps_pd", "hostile_app")]:
        build_args = [
            "cargo",
            "build",
            "--release",
            "--target",
            "x86_64-unknown-none",
            "--offline",
            "-p",
            pkg,
        ]
        if bin_filter:
            build_args.extend(["--bin", bin_filter])
        if selftest:
            build_args.extend(["--features", f"{pkg}/selftest"])
        else:
            build_args.append("--no-default-features")

        res_apps = subprocess.run(build_args, cwd=pd_dir, capture_output=True, text=True)
        if res_apps.returncode != 0:
            print(f"ERROR building {pkg}:", res_apps.stdout, res_apps.stderr)
            return False

    dist_apps = os.path.join(root_dir, "dist", "apps")
    os.makedirs(dist_apps, exist_ok=True)

    total_kapp_bytes = 0
    for bin_name, _pkg, app_id, ver, entry, quota, cpu, req_csv, opt_csv in APPS:
        src = os.path.join(rel_dir, bin_name)
        stripped = os.path.join(rel_dir, f"{bin_name}.stripped")
        res_s = strip_elf(src, stripped)
        if res_s.returncode != 0:
            print(f"ERROR stripping {bin_name}:", res_s.stderr)
            return False

        out_kapp = os.path.join(dist_apps, f"{bin_name}.kapp")
        res_p = subprocess.run(
            [
                kapp_tool_exe,
                "pack",
                seed_path,
                app_id,
                ver,
                entry,
                str(quota),
                str(cpu),
                req_csv,
                opt_csv,
                stripped,
                out_kapp,
            ],
            capture_output=True,
            text=True,
        )
        if res_p.returncode != 0:
            print(f"ERROR packing {bin_name}:", res_p.stdout, res_p.stderr)
            return False

        res_v = subprocess.run([kapp_tool_exe, "verify", out_kapp], capture_output=True, text=True)
        if res_v.returncode != 0:
            print(f"ERROR verifying {out_kapp}:", res_v.stdout, res_v.stderr)
            return False

        sz_elf = os.path.getsize(stripped)
        sz_kapp = os.path.getsize(out_kapp)
        if bin_name != "hostile_app":
            total_kapp_bytes += sz_kapp
        print(f"  {bin_name:16s} stripped={sz_elf:7d} B  kapp={sz_kapp:7d} B  [{app_id}]")

    bundles_rs = os.path.join(pd_dir, "rootserver", "src", "kapp_bundles.rs")
    code = """//! Auto-generated by `tools/build_kapps.py` — do not edit manually.
//! Contains signed `.kapp` v2 bundles (`elf_sha256` + Ed25519 signature verified at launch).
//! When `lazy-kapp` feature is enabled (Q3 low-RAM desktop), the 9 system `.kapp` bundles
//! are NOT embedded in `rootserver.elf` (-2.97 MiB) and are read lazily from `KAPPPAK1`
//! at LBA 200,000 via `storage-pd` on click, then SHA-256 + Ed25519 verified before launch.

use kash_app_abi::AppIdKind;

#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_TERMINAL: &[u8] = include_bytes!("../../../../../dist/apps/terminal_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_FILES: &[u8] = include_bytes!("../../../../../dist/apps/files_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_SETTINGS: &[u8] = include_bytes!("../../../../../dist/apps/settings_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_BROWSER: &[u8] = include_bytes!("../../../../../dist/apps/browser_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_NOTES: &[u8] = include_bytes!("../../../../../dist/apps/notes_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_CALCULATOR: &[u8] = include_bytes!("../../../../../dist/apps/calculator_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_PHOTOS: &[u8] = include_bytes!("../../../../../dist/apps/photos_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_MONITOR: &[u8] = include_bytes!("../../../../../dist/apps/monitor_app.kapp");
#[cfg(not(feature = "lazy-kapp"))]
pub static KAPP_ABOUT: &[u8] = include_bytes!("../../../../../dist/apps/about_app.kapp");

#[cfg(feature = "selftest")]
pub static KAPP_HOSTILE: &[u8] = include_bytes!("../../../../../dist/apps/hostile_app.kapp");

/// Look up the embedded signed `.kapp` package for a system UI app (empty slice in `lazy-kapp`).
pub fn bundle_for_app(kind: AppIdKind) -> &'static [u8] {
    #[cfg(feature = "lazy-kapp")]
    {
        let _ = kind;
        &[]
    }
    #[cfg(not(feature = "lazy-kapp"))]
    match kind {
        AppIdKind::Terminal => KAPP_TERMINAL,
        AppIdKind::Files => KAPP_FILES,
        AppIdKind::Settings => KAPP_SETTINGS,
        AppIdKind::Browser => KAPP_BROWSER,
        AppIdKind::Notes => KAPP_NOTES,
        AppIdKind::Calculator => KAPP_CALCULATOR,
        AppIdKind::Photos => KAPP_PHOTOS,
        AppIdKind::ActivityMonitor => KAPP_MONITOR,
        AppIdKind::About => KAPP_ABOUT,
    }
}
"""
    with open(bundles_rs, "w", encoding="utf-8") as f:
        f.write(code)
    print(f"Total 9 release .kapp bundles: {total_kapp_bytes} B -> {bundles_rs}")
    return True


if __name__ == "__main__":
    ok = main(selftest=("--selftest" in sys.argv))
    if not ok:
        sys.exit(1)
