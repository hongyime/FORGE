#!/usr/bin/env bash
set -euo pipefail

policy=${1:?usage: run-mutation-policy.sh POLICY OUTPUT_DIRECTORY}
output_dir=${2:?usage: run-mutation-policy.sh POLICY OUTPUT_DIRECTORY}

command -v gremlins >/dev/null
command -v jq >/dev/null
test -f "$policy"
mkdir -p "$output_dir"

while IFS= read -r pkg; do
  dir=${pkg#forge/}
  result="$output_dir/${dir//\//_}.json"
  gremlins unleash "./$dir" --silent --workers "${MUTATION_WORKERS:-1}" \
    --test-cpu "${MUTATION_TEST_CPU:-1}" --output "$result"
  "$(dirname "$0")/check-mutation-policy.sh" "$policy" "$result" "$pkg"
done < <(jq -r '.packages | keys[]' "$policy")
