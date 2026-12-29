#!/usr/bin/env python3
"""Read-only hunt for CVE-2026-80326 in the PingIDM activity audit (pentestit.com, 14 December 2026).

Flags activity events where a user changed their own managed/user object and a field that the user
schema marks userEditable false (or does not mark at all) changed between before and after.
Reads files only. The activity audit stores before and after only for audited objects; if your
activity topic is filtered or watchedFields is set, coverage drops.

  python3 hunt_selfpatch.py --activity audit/activity.audit.json --managed conf/managed.json
"""
import argparse
import json
import sys

SYSTEM_FIELDS = {"_rev", "_meta", "lastChanged", "effectiveRoles", "effectiveAssignments", "effectiveGroups",
                 "passwordLastChangedTime", "passwordExpirationTime", "lastSync", "consentedMappings"}


def editable(managed_path):
    with open(managed_path, encoding="utf-8") as f:
        managed = json.load(f)
    for obj in managed.get("objects", []):
        if obj.get("name") == "user":
            props = obj.get("schema", {}).get("properties", {})
            return {k for k, v in props.items() if isinstance(v, dict) and v.get("userEditable") is True}
    raise ValueError("no managed object named user in " + managed_path)


def as_obj(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--activity", required=True)
    ap.add_argument("--managed", required=True)
    a = ap.parse_args()
    try:
        allowed = editable(a.managed)
        source = open(a.activity, encoding="utf-8")
    except (OSError, ValueError) as e:
        sys.exit(f"cannot read input: {e}")
    hits = 0
    with source:
        for n, line in enumerate(source, 1):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            obj_id, user = str(e.get("objectId", "")), str(e.get("userId", ""))
            if str(e.get("operation", "")).upper() not in ("PATCH", "UPDATE") or not obj_id.startswith("managed/user/"):
                continue
            if obj_id.rsplit("/", 1)[-1] != user:
                continue
            before, after = as_obj(e.get("before")), as_obj(e.get("after"))
            changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)} - SYSTEM_FIELDS
            protected = sorted(changed - allowed)
            if protected:
                hits += 1
                print(json.dumps({"line": n, "timestamp": e.get("timestamp"), "userId": user,
                                  "objectId": obj_id, "operation": e.get("operation"),
                                  "protected_fields_changed": protected, "transactionId": e.get("transactionId")}))
    print(f"{hits} self-change event(s) touched fields the user may not edit", file=sys.stderr)


if __name__ == "__main__":
    main()
