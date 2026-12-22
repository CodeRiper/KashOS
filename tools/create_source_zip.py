import argparse
import os
import zipfile


def create_source_zip(full=False):
    root_dir = os.path.abspath(".")
    zip_path = os.path.abspath("source.zip")

    if full:
        excluded_dirs = {
            "target",
            "node_modules",
            "venv",
            ".gemini",
            "__pycache__",
            ".idea",
            ".vscode",
        }
        excluded_exts = {".vdi", ".img", ".iso", ".zip"}

        print(f"Creating FULL {zip_path} from {root_dir}...")
        total_files = 0
        total_uncompressed_bytes = 0

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=False) as zf:
            for root, dirs, files in os.walk(root_dir):
                dirs[:] = [d for d in dirs if d not in excluded_dirs]
                for file in sorted(files):
                    ext = os.path.splitext(file)[1].lower()
                    if ext == ".png":
                        lower_root = root.lower()
                        if "evidence" not in lower_root and "testdata" not in lower_root and "assets" not in lower_root:
                            continue
                    elif ext in excluded_exts:
                        continue

                    abs_file = os.path.join(root, file)
                    if os.path.abspath(abs_file) == zip_path:
                        continue
                    rel_file = os.path.relpath(abs_file, root_dir)
                    total_uncompressed_bytes += os.path.getsize(abs_file)
                    total_files += 1
                    zf.write(abs_file, rel_file)
    else:
        # AI code-analysis mode: smallest universal DEFLATE zip preserving 100% of
        # authored KashOS code, patches, tests, tools, configs, docs, and key evidence.
        excluded_dirs = {
            "target",
            "node_modules",
            ".git",
            "venv",
            ".gemini",
            "__pycache__",
            ".idea",
            ".vscode",
            "esp",
            "build",
            "out",
            "REPORT_PACKAGE",
        }
        # Exact duplicates or superseded historical phase logs excluded to minimize tokens/bytes
        excluded_rel_files = {
            "KASH-ARCHITECTURE.md",
            "KASH-STORAGE.md",
            "KASH_UI_INTEGRATION_PROMPT (1).md",
            "kash-ui (2)/kash-ui/KASH_UI_INTEGRATION_PROMPT.md",
            "tests/test_q35_serial.log",
            "tests/qemu_milestone_a_debug.log",
            "tests/qemu_debug.log",
            "tests/qemu_bios_debug.log",
            "tests/uefi_debug.log",
            "seL4-manual-17.0.0.pdf",
            "KashOS_Technical_Audit_Report.pdf",
            "kashos_technical_audit.html",
        }
        excluded_prefixes = (
            "prompt_round",
            "round12_prompt",
            "round13_prompt",
            "temp_crop",
            "test_screen",
            "vbox_",
            "test_",
            "qemu_",
        )
        keep_serial_logs = {
            "tests/qemu_serial.log",
            "tests/qemu_bios_serial.log",
        }
        code_exts = {
            ".rs",
            ".ttf",
            ".otf",
            ".toml",
            ".lock",
            ".py",
            ".md",
            ".txt",
            ".s",
            ".ld",
            ".patch",
            ".json",
            ".ps1",
            ".bat",
            ".sh",
            ".conf",
            ".vmx",
            ".yml",
            ".yaml",
            ".fragment",
            ".system",
            ".c",
            ".h",
            ".html",
            ".log",
            ".pcap",
            ".png",
            ".sha256",
            ".pdf",
        }
        sel4_keep_rel = {
            "seL4-17.0.0/src/arch/x86/kernel/boot_sys.c",
        }

        print(f"Creating minimal AI-ready {zip_path} from {root_dir}...")
        total_files = 0
        total_uncompressed_bytes = 0

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=False) as zf:
            for root, dirs, files in os.walk(root_dir):
                rel_root = os.path.relpath(root, root_dir).replace(os.sep, "/")
                if rel_root == ".":
                    dirs[:] = [d for d in dirs if d not in excluded_dirs and not d.startswith("build-sel4-")]
                elif rel_root == "seL4-17.0.0" or rel_root.startswith("seL4-17.0.0/"):
                    dirs[:] = [
                        d
                        for d in dirs
                        if any(k.startswith(f"{rel_root}/{d}/") for k in sel4_keep_rel)
                    ]
                else:
                    dirs[:] = [d for d in dirs if d not in excluded_dirs and not d.startswith("build-sel4-")]

                for file in sorted(files):
                    abs_file = os.path.join(root, file)
                    if os.path.abspath(abs_file) == zip_path:
                        continue
                    rel_file = os.path.relpath(abs_file, root_dir)
                    rel_norm = rel_file.replace(os.sep, "/")

                    if rel_root == "." and (file.endswith(".log") or file.endswith(".ppm")):
                        continue
                    if rel_norm in excluded_rel_files or (rel_root == "." and any(file.startswith(p) for p in excluded_prefixes)):
                        continue
                    if rel_norm.startswith("seL4-17.0.0/") and rel_norm not in sel4_keep_rel:
                        continue
                    ext = os.path.splitext(file)[1].lower()
                    if ext in {".img", ".iso", ".vdi", ".bin", ".ppm", ".webm", ".mp4"}:
                        continue
                    if rel_norm.startswith("evidence/p12/matrix/") and rel_norm.endswith("_debug.log"):
                        continue
                    if ext == ".png" and rel_norm.startswith("evidence/"):
                        keep_r13_png = (
                            rel_norm.startswith("evidence/r13_")
                            or rel_norm.startswith("evidence/video/r13_")
                            or rel_norm.startswith("evidence/ui/scale_")
                            or rel_norm.startswith("evidence/H-")
                        )
                        if not keep_r13_png:
                            continue
                    include = False
                    if rel_norm in keep_serial_logs:
                        include = True
                    elif rel_norm.startswith("evidence/"):
                        include = True
                    elif ext in code_exts or file == ".gitignore":
                        include = True

                    if not include:
                        continue

                    size = os.path.getsize(abs_file)
                    total_uncompressed_bytes += size
                    total_files += 1
                    zf.write(abs_file, rel_file)

    zip_size = os.path.getsize(zip_path)
    print(f"SUCCESS: Created source.zip with {total_files} files.")
    print(
        f"Uncompressed: {total_uncompressed_bytes / (1024 * 1024):.2f} MB "
        f"({total_uncompressed_bytes / 1024:.1f} KB), "
        f"Compressed: {zip_size / (1024 * 1024):.2f} MB ({zip_size / 1024:.1f} KB)"
    )
    print(f"Path: {zip_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Package KashOS source.zip")
    parser.add_argument(
        "--full",
        action="store_true",
        help="Include .git history, build artifacts, and binary evidence instead of minimal AI code bundle",
    )
    args = parser.parse_args()
    create_source_zip(full=args.full)
