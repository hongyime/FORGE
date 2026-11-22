#!/usr/bin/env bash
# Retain the live image, all container references, and three rollback image IDs.
set -euo pipefail

dry_run=0
threshold=""
for arg in "$@"; do
	case "$arg" in
		--dry-run) dry_run=1 ;;
		--if-root-used-at-least=*) threshold=${arg#*=} ;;
		*) echo "usage: $0 [--dry-run] [--if-root-used-at-least=PERCENT]" >&2; exit 2 ;;
	esac
done
if [[ -n $threshold ]]; then
	[[ $threshold =~ ^[0-9]{1,3}$ ]] && (( threshold >= 1 && threshold <= 100 )) || { echo "invalid disk threshold" >&2; exit 2; }
	used=$(df -P / | awk 'NR==2 {gsub(/%/, "", $5); print $5}')
	(( used >= threshold )) || exit 0
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing required command: $1" >&2; exit 1; }; }
need docker
docker inspect --format '{{.Image}}' forge-forge-1 >/dev/null 2>&1 || { echo "REFUSED: live forge-forge-1 is not inspectable" >&2; exit 1; }

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
image_id() { docker image inspect --format '{{.Id}}' "$1"; }

{
	docker inspect --format '{{.Image}}' forge-forge-1
	image_id forge:local
	if ids=$(docker ps -aq); [[ -n $ids ]]; then docker inspect --format '{{.Image}}' $ids; fi
} | sort -u >"$tmp"

mapfile -t rollback_tags < <(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep '^forge:rollback-' || true)
if ((${#rollback_tags[@]})); then
	mapfile -t rollback_ids < <(for tag in "${rollback_tags[@]}"; do echo "$(docker image inspect --format '{{.Created}}' "$tag") $(image_id "$tag")"; done | sort -r | head -n 3 | awk '{print $2}')
	for id in "${rollback_ids[@]}"; do echo "$id"; done >>"$tmp"
fi
sort -u -o "$tmp" "$tmp"

mapfile -t candidates < <(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -E '^forge:(combined-final-v|rollback-)' || true)
for tag in "${candidates[@]}"; do
	id=$(image_id "$tag")
	if grep -Fxq "$id" "$tmp"; then
		echo "KEEP $tag ($id)"
		continue
	fi
	if [[ $dry_run -eq 1 ]]; then
		echo "PRUNE $tag ($id)"
		continue
	fi
	if docker inspect --format '{{.Image}}' forge-forge-1 | grep -Fxq "$id" || docker ps -aq | xargs -r docker inspect --format '{{.Image}}' | grep -Fxq "$id"; then
		echo "REFUSED: protected image $tag" >&2
		continue
	fi
	docker image rm "$tag"
done

if [[ $dry_run -eq 0 ]]; then
	docker image prune -f
	docker buildx prune -f --max-used-space 30gb
fi
