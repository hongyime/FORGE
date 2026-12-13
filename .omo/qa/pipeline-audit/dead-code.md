# T-11 dead campaign claim path (F-13) + T-15 constants

Date: 2026-12-13. Base: 06749368 (`perf(campaign): single-pass claim query...`).

Pre-deletion search:
`rg -n 'claimCampaignWork|campaignLeaseHeartbeat|campaignWorkItem|scanCampaignWork'`
matched only server/campaign_scheduler.go (definitions) and tests
(campaign_work_items_test.go, campaign_synthetic_test.go). No production
caller: the feed path admits directly via `campaignAdmitTarget`.

Deleted:
- `claimCampaignWork`, `campaignLeaseHeartbeat`, `campaignWorkItem`,
  `scanCampaignWork`, `campaignWorkColumns` (server/campaign_scheduler.go).
- Claim/heartbeat-only tests; synthetic test keeps admit+rank+tier
  distribution assertions, reaper test keeps status assertions.
- `campaignMaxActiveDef`, `campaignMemReserveDefaultMB` and the
  outcome-guard assertion treating the former as a production default (T-15).

Retained: `campaignAdmitTarget`, activation, terminal release (incl. the new
error release), `reapExpiredCampaignWork`.

Post-change: `rg` returns no removed symbol in server/ or db/.
