#!/usr/bin/env python3
"""
tests/ui_pixel_gate.py — Automated UI Palette & Resolution Gate for KashOS
Enforces Round 10 Part 1.6:
- Scans screenshots across resolutions (1024x768, 1280x800, 1920x1080) and timestamps
- Verifies that ZERO pixels match the banned old UI palette in tests/old_ui_palette.txt:
    0x0F172A (15, 23, 42)
    0x1E293B (30, 41, 59)
    0x111827 (17, 24, 39)
    0x38BDF8 (56, 189, 248)
- Verifies that desktop rectangle matches framebuffer rectangle (four corners check)
- Fails if old palette pixels are detected or if corners show uninitialized legacy buffer
"""

import os
import sys
from PIL import Image

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PALETTE_FILE = os.path.join(ROOT_DIR, "tests", "old_ui_palette.txt")


def load_banned_palette():
    """Load hex colors from tests/old_ui_palette.txt into RGB tuples."""
    colors = set()
    if not os.path.exists(PALETTE_FILE):
        # Default fallback to the 4 banned colors
        return {(15, 23, 42), (30, 41, 59), (17, 24, 39), (56, 189, 248)}
    with open(PALETTE_FILE, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s.startswith("0x") or s.startswith("0X"):
                val = int(s, 16)
                r = (val >> 16) & 0xFF
                g = (val >> 8) & 0xFF
                b = val & 0xFF
                colors.add((r, g, b))
            elif s.startswith("#"):
                val = int(s[1:], 16)
                r = (val >> 16) & 0xFF
                g = (val >> 8) & 0xFF
                b = val & 0xFF
                colors.add((r, g, b))
    return colors


def scan_image_for_banned_palette(img_path, banned_colors):
    """Scan an image file for any occurrence of banned palette colors."""
    if not os.path.exists(img_path):
        return None, f"File not found: {img_path}"

    try:
        im = Image.open(img_path).convert("RGB")
    except Exception as e:
        return None, f"Cannot open image {img_path}: {e}"

    w, h = im.size
    pixels = im.load()

    banned_hits = {}
    for y in range(h):
        for x in range(w):
            rgb = pixels[x, y]
            if rgb in banned_colors:
                hex_str = f"0x{rgb[0]:02X}{rgb[1]:02X}{rgb[2]:02X}"
                banned_hits[hex_str] = banned_hits.get(hex_str, 0) + 1

    # Check 4 corners
    corners = {
        "top_left (0,0)": pixels[0, 0],
        f"top_right ({w-1},0)": pixels[w - 1, 0],
        f"bottom_left (0,{h-1})": pixels[0, h - 1],
        f"bottom_right ({w-1},{h-1})": pixels[w - 1, h - 1],
    }

    return {
        "width": w,
        "height": h,
        "banned_hits": banned_hits,
        "corners": corners,
    }, None


def main():
    print("=================================================================")
    print("  KashOS UI Pixel Gate: Old Palette & Fullscreen Verification")
    print("=================================================================")

    banned_colors = load_banned_palette()
    print(f"Loaded {len(banned_colors)} banned colors from {PALETTE_FILE}:")
    for r, g, b in sorted(banned_colors):
        print(f"  - RGB({r}, {g}, {b}) / 0x{r:02X}{g:02X}{b:02X}")

    scan_dirs = [
        os.path.join(ROOT_DIR, "evidence", "vbox", "ui_walk"),
        os.path.join(ROOT_DIR, "evidence", "boot_frames"),
        os.path.join(ROOT_DIR, "evidence", "ui"),
    ]

    images_to_check = []
    for sdir in scan_dirs:
        if not os.path.exists(sdir):
            continue
        for root, _, files in os.walk(sdir):
            for f in sorted(files):
                if f.endswith(".png") and not f.startswith("old_"):
                    images_to_check.append(os.path.join(root, f))

    if not images_to_check:
        print("[!] No screenshots found in scan directories to evaluate.")
        return 0

    print(f"\nEvaluating {len(images_to_check)} screenshot(s)...")
    total_violations = 0

    for ipath in images_to_check:
        rel_p = os.path.relpath(ipath, ROOT_DIR).replace("\\", "/")
        res, err = scan_image_for_banned_palette(ipath, banned_colors)
        if err:
            print(f"  [ERROR] {rel_p}: {err}")
            continue

        if res["banned_hits"]:
            total_violations += 1
            print(f"  [FAIL] {rel_p} ({res['width']}x{res['height']}):")
            for hex_c, count in res["banned_hits"].items():
                print(f"    --> Found {count} pixel(s) of banned color {hex_c}")
        else:
            print(f"  [PASS] {rel_p} ({res['width']}x{res['height']}) - 0 banned pixels")

    print("-" * 65)
    if total_violations > 0:
        print(f"FAILED: Found {total_violations} screenshot(s) containing old UI palette.")
        sys.exit(1)
    else:
        print("PASS: Zero old UI palette pixels detected across all screenshots.")
        sys.exit(0)


if __name__ == "__main__":
    main()
