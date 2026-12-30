#!/usr/bin/env python3
"""S2 Signing Key Hygiene Gate: fail if any private signing seed/key/pem exists
inside the workspace tree or if the offline signing seed bytes appear in any file."""
from pathlib import Path
import os
import sys

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "target", "node_modules", "__pycache__"}
FORBIDDEN_EXTS = {".seed", ".key", ".pem"}

def main() -> int:
    bad: list[str] = []
    seed_path_env = os.environ.get("KASH_SIGNING_SEED")
    seed_path = Path(seed_path_env) if seed_path_env else (Path.home() / ".kashos" / "kapp_release.seed")
    seed_bytes = seed_path.read_bytes() if seed_path.exists() and seed_path.stat().st_size == 32 else None

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        dp = Path(dirpath)
        for fn in filenames:
            p = dp / fn
            if p.suffix.lower() in FORBIDDEN_EXTS:
                bad.append(f"forbidden secret file in workspace: {p.relative_to(ROOT)}")
                continue
            if seed_bytes is not None:
                try:
                    if p.stat().st_size <= 32 * 1024 * 1024:
                        data = p.read_bytes()
                        if seed_bytes in data:
                            bad.append(f"raw offline signing seed bytes found in: {p.relative_to(ROOT)}")
                except OSError:
                    pass

    if bad:
        print(f"S2-NO-PRIVATE-KEY: FAIL ({len(bad)} finding(s)):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S2-NO-PRIVATE-KEY: PASS (0 *.seed/*.key/*.pem files and 0 raw seed bytes in workspace)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
