# P0 observation checkpoint-001 (window restart after self-heal deploy)

- Previous window 2026-12-14T13:24:12Z aborted after 10/10 ok samples
  (samples-window1-aborted.log) to deploy self-healing builds; evidence
  retained, not counted toward the verdict.
- window_start (UTC): 2026-12-14T14:10:42Z
- window_end (UTC): 2026-12-15T14:10:42Z
- build_sha (deployed binary, /api/health): 418dd6dd6204af26a8bb073a9c99b80ef2d5741a
- Changes deployed at restart: streaming fetch retry + caller-bounded
  timeout (feedsources.Fetch), cron runner in-interval retry cap 3 with
  2m/4m backoff (failed:<ts>:<attempts> state), quiet-host-inventory
  recipe, targeted SUID stat (no recursive find / in generated recipes),
  Linux watcher signatures (mdatp/auditd/osqueryd/wazuh-agentd).
- Denominator note: retry attempts each write a sync_runs terminal row;
  P1 at close must report attempt rows AND per-interval best outcome so
  intra-hour retries do not inflate failures.

## Sample 1 (new window)

- health=ok run_metrics=ok pass=1 fail=0 skip=0
