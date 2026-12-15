import os
import subprocess
import time
import sys

def main():
    log_file = "test_96m_v16.log"
    if os.path.exists(log_file):
        os.remove(log_file)

    qemu_cmd = [
        r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe",
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", r"if=pflash,format=raw,readonly=on,file=C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd",
        "-drive", r"file=C:\Users\Akash.J\Documents\Os Kash Try\kashos-uefi.img,format=raw,if=ide",
        "-m", "96",
        "-vga", "std",
        "-display", "none",
        "-serial", f"file:{log_file}",
        "-no-reboot",
    ]

    print(f"Launching QEMU with -m 96, logging to {log_file}...")
    proc = subprocess.Popen(qemu_cmd)

    target_marker = "KashOS Root Task operational. Dropping to event dispatch."
    timeout = 50
    start = time.time()
    found = False

    while time.time() - start < timeout:
        if os.path.exists(log_file):
            try:
                with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                    if target_marker in txt:
                        print(f"Target marker reached in {time.time() - start:.1f}s!")
                        found = True
                        # Allow 2 more seconds for post-init opsec/hotkey logs
                        time.sleep(2)
                        break
            except Exception:
                pass
        if proc.poll() is not None:
            print("QEMU process exited early.")
            break
        time.sleep(0.5)

    try:
        proc.kill()
        proc.wait(timeout=5)
    except Exception:
        pass

    if not found:
        print(f"WARNING: Target marker not found within {timeout}s.")
    
    # Check log contents
    if os.path.exists(log_file):
        with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        print(f"Log generated: {len(lines)} lines.")
        # Filter and show milestones
        milestones = [l.strip() for l in lines if "MILESTONE" in l or "leak-test" in l or "[m10]" in l or "[p4" in l]
        print("\n--- Key Milestone Highlights ---")
        for m in milestones:
            print(m)
    else:
        print("ERROR: Log file not found!")
        sys.exit(1)

if __name__ == "__main__":
    main()
