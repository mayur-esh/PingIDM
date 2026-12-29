#!/bin/sh
# Read-only PingIDM check for CVE-2026-80325 and CVE-2026-80326 (pentestit.com, 14 December 2026).
# Usage: sh check_pingidm.sh /path/to/openidm   Needs jq. Reads two places, changes nothing.
IDM="${1:?usage: sh check_pingidm.sh /path/to/openidm}"
ACCESS="$IDM/conf/access.json"
[ -r "$ACCESS" ] || { echo "cannot read $ACCESS (configuration may live in the repository; export it)"; exit 2; }
echo "Version (fixed: 8.1.2, 8.0.3, 7.5.4; no other line has a fixed release):"
ls "$IDM"/bundle/openidm-system-*.jar 2>/dev/null | sed 's/.*openidm-system-//; s/\.jar$//'
echo "Wide policy rules (any line here means CVE-2026-80325 exposure):"
jq -r '.configs[] | select(.pattern == "policy/*") | "  policy/* -> \(.roles) methods=\(.methods) actions=\(.actions)"' "$ACCESS"
echo "Workflow definition rule (8.1.2 ships methods=read):"
jq -r '.configs[] | select(.pattern == "workflow/processdefinition/*") | "  \(.roles) methods=\(.methods)"' "$ACCESS"
