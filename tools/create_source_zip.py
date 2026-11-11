import os
import zipfile

def create_source_zip():
    root_dir = os.path.abspath(".")
    zip_path = os.path.abspath("source.zip")

    # Exclusions
    excluded_dirs = {
        "target",
        "node_modules",
        ".git",
        "venv",
        ".gemini",
        "__pycache__",
        ".idea",
        ".vscode"
    }
    excluded_exts = {
        ".vdi",
        ".img",
        ".iso",
        ".png",
        ".zip",
        ".lock"
    }

    print(f"Creating {zip_path} from {root_dir}...")
    total_files = 0
    total_uncompressed_bytes = 0

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(root_dir):
            # Filter directories in place
            dirs[:] = [d for d in dirs if d not in excluded_dirs and not d.startswith(".")]

            for file in files:
                ext = os.path.splitext(file)[1].lower()
                # Do not exclude PNG fixtures in testdata (needed for cargo test)
                if ext == ".png" and "testdata" in root.lower():
                    pass
                elif ext in excluded_exts:
                    continue
                if file.startswith("."):
                    continue

                abs_file = os.path.join(root, file)
                rel_file = os.path.relpath(abs_file, root_dir)

                # Skip if it is the zip file itself
                if os.path.abspath(abs_file) == zip_path:
                    continue

                size = os.path.getsize(abs_file)
                total_uncompressed_bytes += size
                total_files += 1
                zf.write(abs_file, rel_file)

    zip_size = os.path.getsize(zip_path)
    print(f"SUCCESS: Created source.zip with {total_files} files.")
    print(f"Uncompressed: {total_uncompressed_bytes / (1024*1024):.2f} MB, Compressed: {zip_size / (1024*1024):.2f} MB")
    print(f"Path: {zip_path}")

if __name__ == "__main__":
    create_source_zip()
