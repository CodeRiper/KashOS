#!/usr/bin/env python3
"""
audit_unsafe.py - Per-block `unsafe` auditor and `UNSAFE.md` ledger generator.

Scans `kash-os-v0.3/kash-os/pd/` (excluding `target/`) for every `unsafe` block,
`unsafe fn`, and `unsafe impl`, extracts its local `// SAFETY:` or `/// # Safety`
rationale, generates `UNSAFE.md` with exact `file:line` entries, and verifies
that `UNSAFE.md` matches the live source tree with zero undocumented entries.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

PD_ROOT = pathlib.Path("kash-os-v0.3/kash-os/pd")
LEDGER_PATH = pathlib.Path("UNSAFE.md")


def classify_kind(line: str) -> str:
    s = line.strip()
    if re.search(r"\bunsafe\s+(?:extern\s+\S+\s+)?fn\b", s):
        return "unsafe fn"
    if re.search(r"\bunsafe\s+impl\b", s):
        return "unsafe impl"
    return "unsafe block"


def extract_safety_rationale(lines: list[str], idx0: int) -> str | None:
    """Return local `SAFETY:` or `# Safety` text within 5 lines before `idx0`, or same line."""
    # Check same line inline comment first, then preceding 5 lines.
    if "SAFETY:" in lines[idx0]:
        return lines[idx0].split("SAFETY:", 1)[1].strip()
    lo = max(0, idx0 - 6)
    collected: list[str] = []
    found_safety = False
    for j in range(idx0 - 1, lo - 1, -1):
        st = lines[j].strip()
        if "SAFETY:" in st:
            reason = st.split("SAFETY:", 1)[1].strip()
            collected.insert(0, reason)
            found_safety = True
            break
        if "# Safety" in st:
            found_safety = True
            break
    if not found_safety:
        return None
    if collected and collected[0]:
        return " ".join(collected)
    # If `/// # Safety` header was used, grab the following doc line if present.
    for j in range(idx0 - 1, lo - 1, -1):
        st = lines[j].strip()
        if st.startswith("///") and "# Safety" not in st:
            txt = st.lstrip("/ ").strip()
            if txt:
                return txt
    return "Safety invariants documented in preceding doc comment."


def scan_pd_unsafe(repo_root: pathlib.Path = pathlib.Path(".")) -> tuple[list[dict], list[dict]]:
    pd_root = repo_root / PD_ROOT
    entries: list[dict] = []
    undocumented: list[dict] = []

    for p in sorted(pd_root.rglob("*.rs")):
        if "target" in p.parts:
            continue
        rel = p.relative_to(repo_root).as_posix()
        lines = p.read_text(encoding="utf-8").splitlines()
        for idx0, ln in enumerate(lines):
            s = ln.strip()
            if s.startswith("//") or s.startswith("*"):
                continue
            if not re.search(r"\bunsafe\b", s):
                continue
            # Ignore `unsafe` mentioned solely inside a trailing `//` comment on a safe line.
            code_part = re.split(r"//", s, maxsplit=1)[0]
            if not re.search(r"\bunsafe\b", code_part):
                continue
            lineno = idx0 + 1
            kind = classify_kind(code_part)
            rationale = extract_safety_rationale(lines, idx0)
            if not rationale:
                undocumented.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "kind": kind,
                        "snippet": s[:100],
                    }
                )
            else:
                entries.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "kind": kind,
                        "rationale": rationale.replace("|", "\\|"),
                    }
                )
    return entries, undocumented


def render_ledger(entries: list[dict]) -> str:
    n_blk = sum(1 for e in entries if e["kind"] == "unsafe block")
    n_fn = sum(1 for e in entries if e["kind"] == "unsafe fn")
    n_impl = sum(1 for e in entries if e["kind"] == "unsafe impl")

    by_file: dict[str, list[dict]] = {}
    for e in entries:
        by_file.setdefault(e["file"], []).append(e)

    out: list[str] = [
        "# KashOS Per-Block `unsafe` Audit Ledger (`UNSAFE.md`)",
        "",
        "Generated and verified by `tools/audit_unsafe.py` and enforced by `tools/no_fake_check.py` (`UNSAFE-DOC-AUDIT`).",
        "Every `unsafe` block, `unsafe fn`, and `unsafe impl` in `kash-os-v0.3/kash-os/pd/` requires BOTH a local `// SAFETY:` (or `/// # Safety`) comment in source AND an exact `file:line` entry below.",
        "",
        f"- **Total audited entries:** {len(entries)} (`{n_blk}` blocks, `{n_fn}` unsafe fns, `{n_impl}` unsafe impls)",
        f"- **Files with `unsafe`:** {len(by_file)}",
        f"- **Undocumented `unsafe` entries:** 0",
        "",
        "## Per-File Summary",
        "",
        "| File | Blocks | Unsafe Fns | Unsafe Impls | Total |",
        "|---|---:|---:|---:|---:|",
    ]
    for f, items in sorted(by_file.items()):
        fb = sum(1 for x in items if x["kind"] == "unsafe block")
        ff = sum(1 for x in items if x["kind"] == "unsafe fn")
        fi = sum(1 for x in items if x["kind"] == "unsafe impl")
        out.append(f"| `{f}` | {fb} | {ff} | {fi} | {len(items)} |")

    out.extend(
        [
            "",
            "## Per-Block / Per-Item Ledger (`file:line`)",
            "",
            "| Location | Kind | Safety Invariant |",
            "|---|---|---|",
        ]
    )
    for e in entries:
        out.append(f"| `{e['file']}:{e['line']}` | {e['kind']} | {e['rationale']} |")
    out.append("")
    return "\n".join(out)


def parse_ledger_locations(ledger_text: str) -> set[tuple[str, int]]:
    locs: set[tuple[str, int]] = set()
    for m in re.finditer(r"^\|\s*`([^`:\n]+):(\d+)`\s*\|", ledger_text, flags=re.M):
        locs.add((m.group(1), int(m.group(2))))
    return locs


def verify_ledger(repo_root: pathlib.Path = pathlib.Path(".")) -> tuple[list[dict], list[dict]]:
    """Return `(entries, errors)` where each error is `{file, line, reason, content}`."""
    entries, undoc = scan_pd_unsafe(repo_root)
    errors: list[dict] = []
    for u in undoc:
        errors.append(
            {
                "file": u["file"],
                "line": u["line"],
                "content": u["snippet"],
                "reason": "UNSAFE-DOC-AUDIT: missing local // SAFETY: or /// # Safety comment",
            }
        )
    ledger_file = repo_root / LEDGER_PATH
    if not ledger_file.exists():
        errors.append(
            {
                "file": LEDGER_PATH.as_posix(),
                "line": 1,
                "content": "UNSAFE.md missing",
                "reason": "UNSAFE-DOC-AUDIT: UNSAFE.md ledger file does not exist",
            }
        )
        return entries, errors

    recorded = parse_ledger_locations(ledger_file.read_text(encoding="utf-8"))
    live = {(e["file"], e["line"]) for e in entries}
    missing = sorted(live - recorded)
    stale = sorted(recorded - live)
    for f, ln in missing:
        errors.append(
            {
                "file": f,
                "line": ln,
                "content": f"{f}:{ln}",
                "reason": "UNSAFE-DOC-AUDIT: unsafe entry missing from UNSAFE.md (re-run python tools/audit_unsafe.py --write)",
            }
        )
    for f, ln in stale:
        errors.append(
            {
                "file": LEDGER_PATH.as_posix(),
                "line": 1,
                "content": f"{f}:{ln}",
                "reason": f"UNSAFE-DOC-AUDIT: stale entry {f}:{ln} in UNSAFE.md no longer exists in source",
            }
        )
    return entries, errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Regenerate UNSAFE.md from live source")
    ap.add_argument("--check", action="store_true", help="Verify UNSAFE.md and local SAFETY comments")
    args = ap.parse_args()

    repo = pathlib.Path(".")
    entries, undoc = scan_pd_unsafe(repo)
    if args.write:
        if undoc:
            for u in undoc[:20]:
                print(f"UNDOCUMENTED {u['file']}:{u['line']} ({u['kind']}): {u['snippet']}", file=sys.stderr)
            print(f"FAIL: {len(undoc)} undocumented unsafe entries", file=sys.stderr)
            return 1
        (repo / LEDGER_PATH).write_text(render_ledger(entries), encoding="utf-8")
        print(f"Wrote {LEDGER_PATH} with {len(entries)} audited unsafe entries (0 undocumented).")
        return 0

    entries, errors = verify_ledger(repo)
    if errors:
        for e in errors[:20]:
            print(f"FAIL {e['file']}:{e['line']}: {e['reason']}", file=sys.stderr)
        print(f"UNSAFE-DOC-AUDIT: {len(errors)} error(s) across {len(entries)} entries.", file=sys.stderr)
        return 1
    print(f"UNSAFE-DOC-AUDIT: PASS ({len(entries)} entries verified, 0 undocumented, UNSAFE.md exact match).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
