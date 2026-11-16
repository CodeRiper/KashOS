#!/usr/bin/env python3
"""
Generates a compliant CycloneDX 1.4 SBOM (Software Bill of Materials) JSON
from all workspace Cargo.lock files for KashOS Phase P11 Assurance.
"""

import json
import os
import re
import uuid
from datetime import datetime, timezone

def parse_cargo_lock(lock_path):
    packages = []
    if not os.path.exists(lock_path):
        return packages

    with open(lock_path, "r", encoding="utf-8") as f:
        content = f.read()

    blocks = content.split("[[package]]")
    for block in blocks[1:]:
        name_m = re.search(r'name\s*=\s*"([^"]+)"', block)
        ver_m = re.search(r'version\s*=\s*"([^"]+)"', block)
        src_m = re.search(r'source\s*=\s*"([^"]+)"', block)
        csum_m = re.search(r'checksum\s*=\s*"([^"]+)"', block)

        if name_m and ver_m:
            name = name_m.group(1)
            version = ver_m.group(1)
            source = src_m.group(1) if src_m else "workspace"
            checksum = csum_m.group(1) if csum_m else None
            packages.append({
                "name": name,
                "version": version,
                "source": source,
                "checksum": checksum,
            })
    return packages

def generate_cyclonedx_sbom(lock_files, out_path):
    all_pkgs = {}
    for lf in lock_files:
        for pkg in parse_cargo_lock(lf):
            key = (pkg["name"], pkg["version"])
            if key not in all_pkgs:
                all_pkgs[key] = pkg
            elif pkg["checksum"] and not all_pkgs[key]["checksum"]:
                all_pkgs[key]["checksum"] = pkg["checksum"]

    components = []
    for (name, version), pkg in sorted(all_pkgs.items()):
        is_workspace = (pkg["source"] == "workspace")
        comp = {
            "type": "application" if is_workspace and name.startswith("kash") else "library",
            "name": name,
            "version": version,
            "purl": f"pkg:cargo/{name}@{version}",
            "scope": "required",
        }
        if pkg["checksum"]:
            comp["hashes"] = [
                {
                    "alg": "SHA-256",
                    "content": pkg["checksum"]
                }
            ]
        if is_workspace:
            comp["supplier"] = {
                "name": "KashOS Authors",
                "url": ["https://kashos.org"]
            }
        components.append(comp)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "KashOS",
                    "name": "kash-sbom-generator",
                    "version": "0.3.0"
                }
            ],
            "component": {
                "type": "operating-system",
                "name": "KashOS",
                "version": "0.3.0",
                "description": "High-assurance seL4-based compartmentalized personal operating system",
                "licenses": [
                    {
                        "license": {
                            "id": "Apache-2.0"
                        }
                    }
                ]
            }
        },
        "components": components
    }

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)

    print(f"Generated CycloneDX 1.4 SBOM with {len(components)} components at: {out_path}")
    return len(components)

if __name__ == "__main__":
    locks = [
        "kash-os-v0.3/kash-os/Cargo.lock",
        "kash-os-v0.3/kash-os/pd/Cargo.lock",
        "kash-ui/kash-ui/Cargo.lock",
        "fuzz/Cargo.lock",
    ]
    generate_cyclonedx_sbom(locks, "evidence/p11/SBOM.json")
