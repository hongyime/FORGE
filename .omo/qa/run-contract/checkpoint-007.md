# P0 checkpoint-007 (post-verdict deploy automated)

- Operator concern: forgetting tomorrow's deploy. Automated instead:
  one-shot user cron 2026-12-16 13:30 +08 (05:30Z) runs
  scripts/post-verdict-deploy.sh (dry-run verified):
  fast-forward main only -> require verdict-draft-window4.md (from the
  04:47Z close-out cron) -> tunnel-aware deploy-compose.sh (GeoIP binary
  activates; deploy script's own rollback protects failed adoption) ->
  verify deployed /api/health version == HEAD -> write
  post-verdict-deploy-result.md -> self-remove cron line.
  Any failure (dirty tree, missing draft, deploy error, version
  mismatch) logs CHECK_MANUALLY and leaves the running stack as-is.
- Full automation chain for window4 end:
  04:42:21Z observer ends -> 04:47Z close cron harvests + drafts verdict
  -> 05:30Z deploy cron deploys + verifies -> human reviews the two
  result files and commits the final verdict. No step depends on memory.
- Reminder for the reviewer: verdict draft is evidence input, not the
  verdict; final PASS/unknown call + STATE entry remain human/agent work.
