#!/usr/bin/env python3
"""Repack AI_REPORT/ into strictly <=25 MB split zips (Rule R8) using clean source_full.zip."""
import hashlib
import os
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "AI_REPORT")
MAX_ZIP_BYTES = 24 * 1024 * 1024


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main():
    # 1. Clean source_full.zip: authored source, configs, patches, scripts, docs (exclude evidence blobs & build dirs)
    src_zip = os.path.join(OUT, "02_SOURCE", "source_full.zip")
    excl_dirs = {
        "target", ".git", "node_modules", "AI_REPORT", "seL4-17.0.0",
        "__pycache__", "REPORT_PACKAGE", "tmp", "esp", "dist", "evidence",
        "ui_baseline", "reports",
    }
    excl_exts = {".img", ".vdi", ".iso", ".zip", ".mp4", ".avi", ".elf", ".deb", ".pdf", ".efi", ".obj", ".o", ".log", ".pcap"}
    rows = []
    with zipfile.ZipFile(src_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=False) as zf:
        for dp, ds, fs in os.walk(ROOT):
            ds[:] = sorted([d for d in ds if d not in excl_dirs and not d.startswith("build-sel4-")])
            for fn in sorted(fs):
                if os.path.splitext(fn)[1].lower() in excl_exts:
                    continue
                ap = os.path.join(dp, fn)
                rel = os.path.relpath(ap, ROOT).replace("\\", "/")
                if os.path.getsize(ap) > 2 * 1024 * 1024:
                    continue
                rows.append(f"{rel}\t{os.path.getsize(ap)}\t{sha256_file(ap)}")
                zf.write(ap, rel)
    with open(os.path.join(OUT, "02_SOURCE", "source_full.zip.sha256"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{sha256_file(src_zip)}  source_full.zip\n")
    with open(os.path.join(OUT, "02_SOURCE", "SOURCE_TREE.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(rows) + "\n")
    print(f"source_full.zip: {os.path.getsize(src_zip)/1048576:.2f} MB ({len(rows)} files)")

    # 2. Remove old AI_REPORT_*.zip
    for fn in os.listdir(ROOT):
        if fn.startswith("AI_REPORT_") and fn.endswith(".zip"):
            os.remove(os.path.join(ROOT, fn))

    # 3. Collect all files under AI_REPORT/
    all_f = []
    for dp, ds, fs in os.walk(OUT):
        ds.sort()
        for fn in sorted(fs):
            ap = os.path.join(dp, fn)
            rel = os.path.relpath(ap, OUT).replace("\\", "/")
            if rel == "MANIFEST.sha256":
                continue
            all_f.append((rel, ap, os.path.getsize(ap)))

    core = [x for x in all_f if not (x[0] == "02_SOURCE/source_full.zip" or x[2] > 3 * 1024 * 1024)]
    big = [x for x in all_f if x[0] == "02_SOURCE/source_full.zip" or x[2] > 3 * 1024 * 1024]

    man = []
    idx = 1
    big_name = f"AI_REPORT_BIG_{idx:02d}.zip"
    zf = zipfile.ZipFile(os.path.join(ROOT, big_name), "w", zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=False)
    for rel, ap, sz in big:
        if os.path.getsize(os.path.join(ROOT, big_name)) > MAX_ZIP_BYTES:
            zf.close()
            idx += 1
            big_name = f"AI_REPORT_BIG_{idx:02d}.zip"
            zf = zipfile.ZipFile(os.path.join(ROOT, big_name), "w", zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=False)
        zf.write(ap, rel)
        man.append((sha256_file(ap), sz, big_name, rel))
    zf.close()

    with zipfile.ZipFile(os.path.join(ROOT, "AI_REPORT_core.zip"), "w", zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=False) as zf:
        for rel, ap, sz in core:
            zf.write(ap, rel)
            man.append((sha256_file(ap), sz, "AI_REPORT_core.zip", rel))
        mt = "\n".join(f"{h}  {sz}  {zn}  {rel}" for h, sz, zn, rel in sorted(man, key=lambda x: x[3])) + "\n"
        with open(os.path.join(OUT, "MANIFEST.sha256"), "w", encoding="utf-8", newline="\n") as f:
            f.write(mt)
        zf.write(os.path.join(OUT, "MANIFEST.sha256"), "MANIFEST.sha256")

    for fn in sorted(os.listdir(ROOT)):
        if fn.startswith("AI_REPORT_") and fn.endswith(".zip"):
            zp = os.path.join(ROOT, fn)
            print(f"ZIP: {fn} ({os.path.getsize(zp)/1048576:.2f} MB) sha256={sha256_file(zp)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
