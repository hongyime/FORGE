# P0 observation checkpoint-006 (GeoIP refresh + auto close-out installed)

- GeoIP databases auto-refresh monthly: user cron `17 3 1 * *` runs
  scripts/refresh-geoip.sh (atomic .tmp replace, >1MB guard, previous copy
  kept on failure). Verified live run (City 50,444,817 bytes,
  ASN 9,078,927 bytes). No forge restart needed for data refresh.
- Window close-out automated so the verdict does not depend on anyone
  remembering: one-shot user cron at 2026-12-16 12:47 +08 (= 04:47Z,
  5 min after window_end 04:42:21Z) runs scripts/close-p0-window.sh:
  harvests observer logs to samples-window4-final.log, computes
  exact-window P1/P2 denominators via PostgreSQL, writes
  verdict-draft-window4.md, removes the observer container, and removes
  its own cron line. Dry-run mode verified mid-window (draft to /tmp,
  container/cron untouched). Reviewer still owns the final verdict +
  commit; the draft is evidence input, not the verdict itself.
- Early window4 signal at dry run (~133 samples): all feeds 11/11
  terminal successes (gtfobins self-heal retries working; was 6/10
  pre-fix), attempts 1576 completed / 8 running. Not the verdict —
  window still running until 2026-12-16T04:42:21Z.
