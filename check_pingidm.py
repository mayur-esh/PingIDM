#!/usr/bin/env python3
"""Read-only exposure check for PingIDM CVE-2026-80325 and CVE-2026-80326 (pentestit.com, 14 December 2026).

Reads <IDM home>/conf/access.json and the version in the openidm-system jar name. Changes nothing,
sends nothing. If your deployment keeps configuration in the repository instead of conf/, read the live
rules too: GET /openidm/config/access as an administrator, save the JSON, and pass it with --access.

  python3 check_pingidm.py /path/to/openidm
  python3 check_pingidm.py /path/to/openidm --access saved-config-access.json
Exit code: 0 nothing found, 1 exposure found, 2 could not read the files.
"""
import argparse
import json
import re
import sys
from pathlib import Path

FIXED = {(8, 1): (8, 1, 2), (8, 0): (8, 0, 3), (7, 5): (7, 5, 4)}  # Ping SECADV202607
WIDE_ROLES = ("internal/role/openidm-authorized", "internal/role/platform-provisioning")


def split(value):
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


def version(home: Path):
    for jar in sorted(home.glob("openidm-system-*.jar")) + sorted((home / "bundle").glob("openidm-system-*.jar")):
        m = re.search(r"openidm-system-(\d+)\.(\d+)\.(\d+)", jar.name)
        if m:
            return tuple(int(x) for x in m.groups())
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("home", type=Path, help="IDM home folder (the one that holds conf/ and bundle/)")
    ap.add_argument("--access", type=Path, help="access rules JSON to read instead of conf/access.json")
    a = ap.parse_args()
    path = a.access or a.home / "conf" / "access.json"
    try:
        rules = json.loads(path.read_text(encoding="utf-8")).get("configs")
        if not isinstance(rules, list):
            raise ValueError("no 'configs' list")
    except (OSError, ValueError) as e:
        print(f"ERROR cannot read access rules from {path}: {e}")
        return 2
    exposed = False
    for r in rules:
        pattern, roles, methods = str(r.get("pattern", "")), split(r.get("roles")), split(r.get("methods"))
        if (pattern.startswith("policy") and not pattern.startswith("policy/managed/")
                and any(x in roles for x in WIDE_ROLES) and ({"action", "*"} & set(methods))):
            exposed = True
            print(f"EXPOSED CVE-2026-80325: rule pattern '{pattern}' gives {roles} methods {methods}. "
                  "Replace it with the policy/managed/* rules from Ping SECADV202607.")
        if (pattern == "workflow/processdefinition/*" and "internal/role/openidm-authorized" in roles
                and "*" in methods):
            print("NOTE: workflow/processdefinition/* gives openidm-authorized methods '*'; "
                  "PingIDM 8.1.2 ships methods 'read'. Not tied to either CVE by Ping.")
    v = version(a.home)
    if v is None:
        print("UNKNOWN version: no openidm-system-<version>.jar found; check CVE-2026-80326 by hand.")
    else:
        fixed = FIXED.get(v[:2])
        vs = ".".join(map(str, v))
        if fixed and v >= fixed:
            print(f"OK CVE-2026-80326: version {vs} is at or above {'.'.join(map(str, fixed))}.")
        elif fixed or v < (8, 1, 0):
            exposed = True
            print(f"EXPOSED CVE-2026-80326: version {vs} is below the fixed maintenance release "
                  "(8.1.2, 8.0.3 or 7.5.4). Ping has no hotfix.")
        else:
            print(f"UNKNOWN CVE-2026-80326: version {vs} is not named in Ping SECADV202607; ask Ping.")
    if not exposed:
        print("Nothing found for CVE-2026-80325 or CVE-2026-80326 in these files.")
    return 1 if exposed else 0


if __name__ == "__main__":
    sys.exit(main())
