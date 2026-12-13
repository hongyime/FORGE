# T-07 deadlock trace (F-09)

Date: 2026-12-13. Base: 06749368.

## rejected.log writers (server/feed.go)
- `recordFeedRejection` (:301) writes `target<TAB>kind<TAB>reason` for
  feed-class drops (invalid, mega-domain class events separate).
- Mega-domain rows (:613) and threat-intel rows (:623): fixed reason strings.
- Intake-result append (:704): previously wrote raw `intakeTargetResult.Error`.

## intakeTargetResult.Error producers (server/intake.go)
- :230 plausibility reason codes (safe, allowlisted downstream).
- :236, :276, :297, :310, :337, :342 raw `err.Error()` from intake/task
  creation paths — these CAN carry database text (including SQLSTATE 40P01
  text) into the feed rejection append. This is the traced path by which raw
  DB text could reach rejected.log.

## Disposition
- Feed append now passes every error through `sanitizeFeedRejectionReason`
  (server/feed.go): known safe target reason codes are preserved, everything
  else collapses to `intake_error`. Unit test maps a synthetic 40P01 string
  to `intake_error` and proves no SQLSTATE text survives.
- No retry code added: the exact 40P01-producing transaction was not
  reproduced against disposable PostgreSQL in this pass, and per plan a retry
  requires (a) reproduced SQLSTATE 40P01 from a named writer and (b) wrapping
  the complete transaction (PostgreSQL serialization-failure guidance:
  retry the whole transaction, detect `*pgconn.PgError.Code == "40P01"`,
  never match on text). Sanitization plus this trace is the acceptance.
- Note: intake.go still returns raw errors in API responses to authenticated
  callers; that surface is unchanged by this ticket (feed log boundary only).
