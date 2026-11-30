#!/usr/bin/env bash
set -euo pipefail

policy=${1:?usage: check-mutation-policy.sh POLICY RESULT PACKAGE}
result=${2:?usage: check-mutation-policy.sh POLICY RESULT PACKAGE}
pkg=${3:?usage: check-mutation-policy.sh POLICY RESULT PACKAGE}

test -f "$policy" && test -f "$result"
actual=$(jq -er '.mutations_coverage' "$result")
minimum=$(jq -er --arg pkg "$pkg" '.packages[$pkg].minimum // .legacy_default_minimum' "$policy")

awk -v actual="$actual" -v minimum="$minimum" -v pkg="$pkg" 'BEGIN {
  if (actual + 0 < minimum + 0) {
    printf "mutation policy failed for %s: %.4f%% < %.4f%%\n", pkg, actual, minimum > "/dev/stderr"
    exit 1
  }
  printf "mutation policy passed for %s: %.4f%% >= %.4f%%\n", pkg, actual, minimum
}'
