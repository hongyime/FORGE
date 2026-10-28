#!/usr/bin/env bash
# Fail when an agent-behaviour file changed without the owner updating the
# protected manifest in a separate commit. There is deliberately no override.
set -euo pipefail
cd "$(dirname "$0")/.."
manifest="policy/protected-files.sha256"
fail=0

while read -r expected path; do
  case "$expected" in
    "#"*|"") continue ;;
  esac
  if [ "$expected" = "ABSENT" ]; then
    if [ -e "$path" ]; then
      echo "protected: $path must not exist (manifest says ABSENT)" >&2
      fail=1
    fi
    continue
  fi
  if [ ! -f "$path" ]; then
    echo "protected: $path is missing (manifest has a hash)" >&2
    fail=1
    continue
  fi
  # Hash the staged blob, not the working file: a CRLF checkout on Windows would
  # otherwise produce a different hash for identical committed content.
  actual=$(git show ":$path" 2>/dev/null | sha256sum | awk '{print $1}')
  if [ "$actual" != "$expected" ]; then
    echo "protected: $path changed (expected $expected, got $actual)" >&2
    fail=1
  fi
done < "$manifest"

if [ -d .agents ]; then
  while IFS= read -r f; do
    if ! grep -q "  ${f#./}$" "$manifest"; then
      echo "protected: new agent file $f is not in the manifest" >&2
      fail=1
    fi
  done < <(find .agents -name '*.md' -type f 2>/dev/null)
fi

if [ "$fail" -ne 0 ]; then
  echo "policy check failed: agent-behaviour files are protected. Owner must update policy/protected-files.sha256 in a reviewed commit." >&2
fi
exit "$fail"
