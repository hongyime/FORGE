#!/bin/sh
# One-shot post-verdict deploy (installed by cron for 2026-12-16 13:30 +08,
# after the P0 window4 close-out harvest at 04:47Z). Exists so nobody has
# to remember: it fast-forwards main, requires the harvested verdict
# draft, runs the tunnel-aware deploy (GeoIP binary activates), verifies
# the deployed version matches HEAD, records the result, and removes its
# own cron line. Any failure leaves the running stack untouched (the
# deploy script rolls back its own failed adoption) and is logged loudly
# in the result file for human follow-up.
#
# Usage: scripts/post-verdict-deploy.sh [dry]
set -u

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"
export PATH="$HOME/.local/share/fnm/node-versions/v26.11.1/installation/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
dry=${1:-}
result=.omo/qa/run-contract/post-verdict-deploy-result.md
draft=.omo/qa/run-contract/verdict-draft-window4.md
mkdir -p .omo/qa/run-contract

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) post-verdict-deploy: $*"; }

if [ "$dry" = "dry" ]; then
	echo "DRY RUN: would fast-forward main, require $draft, run ./scripts/deploy-compose.sh, verify version == HEAD, write $result, remove cron line"
	[ -f "$draft" ] && echo "prereq: verdict draft PRESENT" || echo "prereq: verdict draft MISSING (real run would abort)"
	git status --short | head -5
	exit 0
fi

# Fast-forward only: never merge/rebase surprises unattended, never deploy dirty.
if [ -n "$(git status --porcelain)" ]; then
	log "FAIL dirty working tree; refusing to deploy" | tee -a "$result"
	exit 1
fi
git fetch origin main >/dev/null 2>&1 || true
if ! git merge --ff-only origin/main >/dev/null 2>&1; then
	log "FAIL cannot fast-forward to origin/main" | tee -a "$result"
	exit 1
fi

if [ ! -f "$draft" ]; then
	log "FAIL verdict draft $draft missing (close-out cron did not run?)" | tee -a "$result"
	exit 1
fi

log "deploying HEAD $(git rev-parse --short HEAD) via tunnel-aware deploy-compose.sh"
if ./scripts/deploy-compose.sh > .omo/qa/run-contract/post-verdict-deploy.log 2>&1; then
	deploy_rc=0
else
	deploy_rc=$?
fi

expected=$(git rev-parse HEAD)
actual=$(docker exec forge-forge-1 curl -fsS --max-time 10 http://127.0.0.1:8787/api/health 2>/dev/null | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
{
	echo "# Post-verdict deploy result"
	echo ""
	echo "- when (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "- deploy_exit: $deploy_rc"
	echo "- expected_head: $expected"
	echo "- deployed_version: ${actual:-unknown}"
	echo "- verdict_draft: $draft"
	if [ "$deploy_rc" = "0" ] && [ "$actual" = "$expected" ]; then
		echo "- result: PASS (GeoIP binary live; tunnel-aware deploy kept forge in tunnel netns)"
	else
		echo "- result: CHECK_MANUALLY (see post-verdict-deploy.log; deploy script rollback may have restored previous image)"
	fi
} > "$result"

crontab -l 2>/dev/null | grep -v 'post-verdict-deploy' | crontab - || true
log "done; result in $result (cron line self-removed)"
