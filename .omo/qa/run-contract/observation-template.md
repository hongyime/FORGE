# Run-contract 24-hour observation record (O2/P0)

Copy this template for each observation window. Missing fields keep the
status at `unknown — Needs Seam`; never convert missing data to a percentage.

## Window

- window_start (UTC):
- window_end (UTC):
- build_sha:
- inside_compose_network_probe_command: `FORGE_DEPLOY_BEARER_TOKEN=... scripts/observe-run-contract.sh 86400 300`
- sample_interval_s:
- source:

## Samples

- expected_jobs: kev-recipe-sync, gtfobins-sync, lolbas-sync, nuclei-watch
- N (samples):
- pass:
- fail:
- skip:
- last_successes:
- scheduler_lag:
- environmental_exclusions:

## Denominators (from /api/system/run-metrics, trailing window)

- sync_counts:
- sync_success (promoted|no_op):
- sync_failures (quarantined|failed):
- sync_skipped (reported separately):
- phase_counts:
- phase_completed / accepted attempts:
- incomplete (running) attempts:

## Verdict

- status: unknown — Needs Seam | observed
- healthy_observed / observed_window:
- notes:
