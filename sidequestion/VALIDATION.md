# `/btw` validation record

Date: 2026-09-10. This validation used an isolated PostgreSQL test database and
data directory. Real-model credentials were injected only into that isolated
environment, never committed, and did not change the product default model.

## Engineering checks

The automated suite covered the following and passed:

- Deep copying structured messages and tool arguments; snapshots exclude partial
  streams and are not overwritten by summary or compaction requests.
- Selected provider-pool identity, tool-pair preservation, 20-pair replay,
  budget reduction, and overflow handling.
- Main and side-question concurrency, independent cancellation, no side-question
  tool execution, streaming/non-streaming behavior, and usage on failure.
- Persistence, paging, idempotency, restart recovery, clear/late-write races,
  parent deletion, and version comparisons.
- MainAgent/Worker archives and restoration across v1, v2, and v3; all parent
  interfaces, authorization, resource ownership, logical Worker deletion, and
  global/per-parent concurrency limits.
- Snapshot persistence before admission, cache invalidation when a profile is
  deleted or changed, archive drain behavior, cancellation usage, and restored
  Worker runtime checkpoints.

Reproduce against a disposable database only:

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

At the recorded baseline, two unrelated server tests could fail during temporary
directory cleanup with `directory not empty`; the same failures reproduced on
the unmodified baseline. This validation did not weaken their assertions or
count that historical issue as a pass. Next.js may warn about multiple lockfiles
while still producing every page successfully.

## Browser checks

An isolated local Go service and Next.js development server were inspected at
desktop and 390x844 layouts. Checks covered submitting `/btw` during normal
chat, follow-up questions, cancellation, panel close/reopen, refresh recovery,
the narrow-screen drawer, clearing history, separation between MainAgent and
Worker histories, and concurrent Worker activity. Browser errors, warnings, and
horizontal overflow were checked. Controlled local fixtures were used for timing
tests instead of depending on model output speed.

## Real-model evidence and limits

The original validation exercised a locally discovered compatible model endpoint
with read-only public-page evidence. Side questions answered from the persisted
snapshot, refused requests to execute tools, did not alter the main transcript,
and retained history after service restart. A non-streaming request returned and
persisted provider usage.

Streaming usage is provider-dependent: an endpoint can return no usage frame,
which is recorded as zero and must not be interpreted as zero cost. Fixture and
non-streaming usage are persisted when supplied. A model-quality review was used
only as supplemental evidence; concurrency, zero tool execution, and transcript
isolation are enforced by deterministic engineering tests.
