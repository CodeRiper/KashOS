#!/usr/bin/env python3
"""
tools/verify_claims.py — Cryptographic & Programmatic Claims Ledger Verifier
Validates every claim in claims.json against real on-disk evidence files,
checks JSON paths / regex captures / thresholds, checks positive controls,
enforces evidence freshness against covered source files, and generates CLAIMS.md.

Fails (exit 1) if:
- Any cited evidence file or positive control file is missing
- Any regex or json_path fails to match
- Any matched value violates expect / capture_min / capture_max / pc_expect
- Any evidence file is older than the code files it covers
- Any claim is missing a positive_control specification
"""

import argparse
import glob
import json
import os
import re
import sys
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALLOWED_STATUSES = {"REAL-PROVEN", "REAL-UNPROVEN", "NOT-RUN", "NOT-WORKING", "UNSUPPORTED"}


def resolve_json_path(data, json_path):
    cur = data
    for part in json_path.split("."):
        if isinstance(cur, list):
            try:
                idx = int(part)
                cur = cur[idx]
            except (ValueError, IndexError) as exc:
                raise KeyError(f"Invalid list index '{part}' in json_path '{json_path}'") from exc
        elif isinstance(cur, dict):
            if part not in cur:
                raise KeyError(f"Key '{part}' not found in json_path '{json_path}'")
            cur = cur[part]
        else:
            raise KeyError(f"Cannot traverse into non-container at '{part}' in '{json_path}'")
    return cur


def find_json_line(raw_text, json_path, val):
    leaf = json_path.split(".")[-1]
    val_repr = json.dumps(val) if not isinstance(val, str) else f'"{val}"'
    lines = raw_text.splitlines()
    # Try matching both leaf key and value on the same line first
    key_pat = re.compile(rf'"{re.escape(leaf)}"\s*:')
    for idx, line in enumerate(lines, 1):
        if key_pat.search(line) and (str(val) in line or val_repr in line):
            return idx, line.strip()
    # Otherwise match the leaf key alone
    for idx, line in enumerate(lines, 1):
        if key_pat.search(line):
            return idx, line.strip()
    return 1, (lines[0].strip() if lines else "")


def check_expect(val, expect, label="expect"):
    if expect is None:
        return True, ""
    if not isinstance(expect, dict):
        return (val == expect), f"{label}: expected {expect!r}, got {val!r}"
    for op, target in expect.items():
        if op == "lt":
            if not (float(val) < float(target)):
                return False, f"{label}: {val} !< {target}"
        elif op == "le":
            if not (float(val) <= float(target)):
                return False, f"{label}: {val} !<= {target}"
        elif op == "gt":
            if not (float(val) > float(target)):
                return False, f"{label}: {val} !> {target}"
        elif op == "ge":
            if not (float(val) >= float(target)):
                return False, f"{label}: {val} !>= {target}"
        elif op == "eq":
            if val != target:
                return False, f"{label}: {val!r} != {target!r}"
        elif op == "ne":
            if val == target:
                return False, f"{label}: {val!r} == {target!r} (forbidden)"
        elif op == "in":
            if val not in target:
                return False, f"{label}: {val!r} not in {target!r}"
        elif op == "contains":
            if str(target) not in str(val):
                return False, f"{label}: {target!r} not in {val!r}"
        elif op == "regex":
            if not re.search(target, str(val)):
                return False, f"{label}: {val!r} does not match /{target}/"
        else:
            return False, f"{label}: unknown operator '{op}'"
    return True, ""


def expand_code_paths(root_dir, code_specs):
    files = []
    for spec in code_specs or []:
        abs_spec = os.path.join(root_dir, spec.replace("/", os.sep))
        if any(ch in spec for ch in "*?["):
            for p in glob.glob(abs_spec, recursive=True):
                if os.path.isfile(p):
                    files.append(p)
        elif os.path.isdir(abs_spec):
            for dp, _, fnames in os.walk(abs_spec):
                for fn in fnames:
                    files.append(os.path.join(dp, fn))
        elif os.path.isfile(abs_spec):
            files.append(abs_spec)
        else:
            files.append(abs_spec)  # missing path will be caught or skipped cleanly
    return files


def verify_target(root_dir, spec):
    """Evaluate a claim or positive_control dict with file + (json_path | regex)."""
    rel_file = spec["file"]
    abs_file = os.path.join(root_dir, rel_file.replace("/", os.sep))
    if not os.path.exists(abs_file):
        raise AssertionError(f"missing file '{rel_file}'")

    with open(abs_file, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read()

    if "json_path" in spec and spec["json_path"]:
        data = json.loads(raw)
        val = resolve_json_path(data, spec["json_path"])
        line_no, snippet = find_json_line(raw, spec["json_path"], val)
    elif "regex" in spec and spec["regex"]:
        pat = re.compile(spec["regex"])
        matched = None
        line_no = 0
        snippet = ""
        for idx, line in enumerate(raw.splitlines(), 1):
            m = pat.search(line)
            if m:
                matched = m
                line_no = idx
                snippet = line.strip()
                break
        if matched is None:
            raise AssertionError(f"regex /{spec['regex']}/ not found in '{rel_file}'")
        val = matched.group(1) if matched.groups() else matched.group(0)
    else:
        raise AssertionError("entry must specify 'json_path' or 'regex'")

    if "capture_min" in spec:
        if float(val) < float(spec["capture_min"]):
            raise AssertionError(f"capture {val} < capture_min {spec['capture_min']} in '{rel_file}:{line_no}'")
    if "capture_max" in spec:
        if float(val) > float(spec["capture_max"]):
            raise AssertionError(f"capture {val} > capture_max {spec['capture_max']} in '{rel_file}:{line_no}'")
    if "expect" in spec:
        ok, msg = check_expect(val, spec["expect"], label="expect")
        if not ok:
            raise AssertionError(f"{msg} in '{rel_file}:{line_no}'")

    return rel_file.replace("\\", "/"), line_no, snippet, val, os.path.getmtime(abs_file)


def verify_positive_control(root_dir, claim):
    pc = claim.get("positive_control")
    if not pc:
        raise AssertionError("missing mandatory 'positive_control'")

    if isinstance(pc, str):
        if "#" not in pc:
            raise AssertionError(f"positive_control string must be 'file#json_path', got {pc!r}")
        pc_file, pc_jpath = pc.split("#", 1)
        pc_spec = {
            "file": pc_file,
            "json_path": pc_jpath,
        }
        if "pc_expect" in claim:
            pc_spec["expect"] = claim["pc_expect"]
        rel, lno, snip, val, _ = verify_target(root_dir, pc_spec)
        return f"`{rel}:{lno}` -> `{pc_jpath}={val}`"
    elif isinstance(pc, dict):
        rel, lno, snip, val, _ = verify_target(root_dir, pc)
        desc = pc.get("label")
        if desc:
            return f"{desc} (`{rel}:{lno}`)"
        return f"`{rel}:{lno}` (`{snip[:70]}`)"
    else:
        raise AssertionError(f"unsupported positive_control type: {type(pc).__name__}")


def verify_all(root_dir, claims_path, allow_stale=False):
    if not os.path.exists(claims_path):
        raise FileNotFoundError(f"Claims manifest not found: {claims_path}")
    with open(claims_path, "r", encoding="utf-8") as f:
        loaded = json.load(f)
    claims = loaded["claims"] if isinstance(loaded, dict) and "claims" in loaded else loaded
    if not isinstance(claims, list) or not claims:
        raise ValueError("claims.json must contain a non-empty list of claim objects")

    results = []
    errors = []
    seen_ids = set()

    for c in claims:
        cid = c.get("id", "<unknown>")
        if cid in seen_ids:
            errors.append(f"{cid}: duplicate claim id")
            continue
        seen_ids.add(cid)

        status = c.get("status", "")
        if status not in ALLOWED_STATUSES:
            errors.append(f"{cid}: invalid status {status!r} (allowed: {sorted(ALLOWED_STATUSES)})")
            continue

        try:
            rel_file, lno, snippet, val, ev_mtime = verify_target(root_dir, c)
            pc_summary = verify_positive_control(root_dir, c)

            # Freshness check vs covered code files
            code_specs = c.get("code", [])
            for code_f in expand_code_paths(root_dir, code_specs):
                if not os.path.exists(code_f):
                    raise AssertionError(f"covered code path missing: {os.path.relpath(code_f, root_dir)}")
                c_mtime = os.path.getmtime(code_f)
                if not allow_stale and ev_mtime + 0.5 < c_mtime:
                    rel_code = os.path.relpath(code_f, root_dir).replace("\\", "/")
                    ev_iso = datetime.fromtimestamp(ev_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    c_iso = datetime.fromtimestamp(c_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    raise AssertionError(
                        f"stale evidence '{rel_file}' ({ev_iso}) is older than covered code '{rel_code}' ({c_iso})"
                    )

            raw_title = c.get("title", cid)
            rendered_title = raw_title.replace("{val}", str(val))
            # R15-1 G-CLAIMS-TRUTH: Reject hardcoded numeric claim in title that contradicts captured `val`.
            try:
                num_val = float(str(val).strip())
                pat_src = f"{c.get('regex', '')} {c.get('json_path', '')}".lower()
                for m in re.finditer(r"\b(\d+(?:\.\d+)?)\s*(MB/s|corpus cases|KB/s|KiB|MiB)\b", raw_title):
                    unit = m.group(2).lower()
                    if (unit == "mb/s" and "mb_s" in pat_src) or (unit == "corpus cases" and "fuzz" in pat_src):
                        title_num = float(m.group(1))
                        if abs(title_num - num_val) > 1e-6:
                            raise AssertionError(
                                f"title/evidence number mismatch: title says '{m.group(0)}' but evidence '{rel_file}:{lno}' captured '{val}'"
                            )
            except ValueError:
                pass

            results.append({
                "id": cid,
                "title": rendered_title,
                "status": status,
                "cite": f"{rel_file}:{lno}",
                "snippet": snippet,
                "val": val,
                "pc_summary": pc_summary,
            })
        except Exception as exc:
            errors.append(f"{cid} ({c.get('title', '')}): {exc}")

    return results, errors


def escape_md(text):
    return str(text).replace("|", "\\|").replace("`", "'")


def render_claims_md(results):
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    lines = [
        "<!-- AUTO-GENERATED BY tools/verify_claims.py FROM claims.json — DO NOT HAND-EDIT -->",
        "# KashOS Master Claims & Evidence Verification Ledger (`CLAIMS.md`)",
        "",
        f"- **Generated:** `{now_iso}` from `claims.json` via `tools/verify_claims.py`",
        "- **Microkernel Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`",
        "- **Label:** `research-grade, unaudited` (until independent crypto/seL4 review & user bare-metal runs)",
        f"- **Verified Summary:** `{len(results)}` claims checked (`" + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) + "`)",
        "",
        "| Claim ID | Subsystem / Claim | Status | Citation (`file:line`) | Matched Evidence Line (Verbatim) | Verified Positive Control |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| **{r['id']}** | {escape_md(r['title'])} | `{r['status']}` | `{r['cite']}` | `{escape_md(r['snippet'][:110])}` | {r['pc_summary'].replace('|', '\\|')} |"
        )
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Verify claims.json and regenerate CLAIMS.md")
    ap.add_argument("--claims", default=os.path.join(ROOT_DIR, "claims.json"), help="Path to claims.json")
    ap.add_argument("--out", default=os.path.join(ROOT_DIR, "CLAIMS.md"), help="Output CLAIMS.md path")
    ap.add_argument("--root", default=ROOT_DIR, help="Repository root directory")
    ap.add_argument("--dry-run", action="store_true", help="Verify only; do not write CLAIMS.md")
    ap.add_argument("--allow-stale", action="store_true", help="Skip mtime freshness check (debug only)")
    args = ap.parse_args()

    results, errors = verify_all(args.root, args.claims, allow_stale=args.allow_stale)
    if errors:
        print(f"FAILED: verify_claims.py detected {len(errors)} claim verification error(s):")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)

    md_text = render_claims_md(results)
    if not args.dry_run:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(md_text)
        print(f"OK: Verified {len(results)}/{len(results)} claims and generated {os.path.relpath(args.out, args.root)}.")
    else:
        print(f"OK: Verified {len(results)}/{len(results)} claims (dry-run).")
    sys.exit(0)


if __name__ == "__main__":
    main()
