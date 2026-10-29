#!/bin/sh
# FORGE Linux privesc discovery wrapper. Text-only: linpeas itself is uploaded by
# the task and is never bundled in the repository. The wrapper verifies the
# optional pinned checksum, runs linpeas read-only, and prints only the lines the
# Linux privesc parser consumes, bounded to 64 KiB.
set -u
bundle="${LINPEAS_PATH:-/tmp/forge/linpeas.sh}"
command -v timeout >/dev/null 2>&1 || { echo "timeout=absent"; exit 3; }
[ -r "$bundle" ] || { echo "linpeas=absent path=$bundle"; exit 4; }
if [ -n "${LINPEAS_SHA256:-}" ]; then
  actual=$(sha256sum "$bundle" | awk '{print $1}')
  [ "$actual" = "$LINPEAS_SHA256" ] || { echo "linpeas=checksum_mismatch"; exit 5; }
fi
out=$(mktemp 2>/dev/null) || { echo "mktemp=failed"; exit 6; }
timeout 240 sh "$bundle" -a -q >"$out" 2>/dev/null || echo "linpeas_exit=$?"
echo "linpeas_output_sha256=$(sha256sum "$out" | awk '{print $1}')"
echo "linpeas_output_bytes=$(wc -c <"$out" | tr -d ' ')"
grep -Ei 'linux version|kernel|sudo version|^-[rwxs-]{9}|cap_[a-z_]+|nopasswd|/etc/cron|/etc/crontab|writable|privileged|docker\.sock|hostpath|\.dockerenv|kubepods|cap_sys_admin' "$out" | head -c 65536
rm -f "$out"
