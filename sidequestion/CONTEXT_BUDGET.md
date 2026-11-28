# Side-question context budget

Updated 2026-09-11. Earlier versions treated request JSON character count as a
token count and inherited the main task's 32K output reservation. That rejected
normal side questions when HTML, JavaScript, or tool results were large.

## Design comparison

Grok CLI independently cancels side questions, uses a bounded output when the
provider supports it, and sends no tools. Its main-session compaction estimates
tokens, preserves recent content, updates a rolling summary, and respects turn
boundaries. OpenCode estimates the full request, reserves output headroom,
combines recent content with a rolling summary, and sends tool-free summary
requests. Its overflow recovery runs only before assistant output starts and
does not recursively retry the same recovery path.

FORGE adopts independent output budgeting, recent context plus a rolling
summary, and bounded recovery. It preserves norma structured messages and
tool-call/result pairs, does not copy Grok's text-snippet method, and does not
record OpenCode-style compaction events in the main FORGE transcript.

## Budget and execution rules

- Messages are estimated from UTF-8 content blocks using norma's method plus a
  4/3 margin. System prompt, tool schemas, and envelope overhead are included.
  This estimate is not a model's exact token count.
- Side-question output defaults to at most 8,192 tokens and never exceeds an
  explicit main setting. `FORGE_BTW_MAX_OUTPUT_TOKENS` accepts 256 through
  32,768 without changing the product default model or main-task parameters.
- Input budget is context window minus output reservation and safety margin. An
  unknown window uses the platform 200K default. Safety margin is 5% of the
  window, clamped to 128 through 8,192 tokens.
- At most 20 successful question/answer pairs are loaded in ordinal order. Raw
  history has at most one quarter of input budget and never more than 16K
  tokens. Older pairs enter a rolling summary with source and context time.
- If the main snapshot is still too large, only old copied messages are
  summarized; up to 8K tokens of recent content remain. Tool calls and results
  are never split. An overlarge group is summarized as a whole.
- Summary input is safely split to remaining UTF-8 budget. Summary output is
  capped at 2,048 tokens. Empty, truncated, tool-calling, or over-budget
  summaries are not cached. A request has at most 12 summary calls under the
  same 120-second deadline.
- On the first context-overflow response before text or a tool call, the service
  may reduce input and retry once. It stops if the estimate did not shrink.
  Other model errors and partially streamed responses never invoke recovery.
- All provider-reported usage, including summaries, failed attempts, and
  cancellation-time usage, accumulates on the request. Missing provider usage
  is recorded as zero rather than an estimate presented as actual use.

## Persistence and UI

`side_question_sessions.memory` stores the old-history summary, covered ordinal,
and main-context summaries keyed by snapshot identity.
`side_question_requests.context_info` stores preparation stage, replayed-pair
count, summary usage, and budget estimates.

Summaries are written only while the original request is running and its clear
version still matches. Clear removes the cache and blocks late writes. A new
snapshot never reuses the prior snapshot's summary. Summary fields are archived
with task archive v3; missing fields in old v3 archives become empty objects,
and v1/v2 archives remain compatible.

POST accepts a request first; preparation and compaction run in the background
without holding an admission lock or database transaction. SSE and history show
preparation, history trimming, copy compaction, and response stages. Compaction
failure becomes the request's terminal failure. The frontend preserves the failed
question draft and reports errors without hiding the composer.

## Validation record

Automated coverage includes 19/20/21/50-pair replay, preservation of old
conclusions beyond 20 pairs, restart cache reuse, long non-English and code
contexts, budget splitting, tool-pair preservation, snapshot immutability,
cache invalidation, summary failures/cancellation/truncation, bounded overflow
recovery, PostgreSQL paging/restart/archive restoration, and shared concurrency.

Relevant commands use an isolated test database:

```sh
go test -race ./sidequestion ./db ./server -run 'TestSide|TestCheckpoint|TestSnapshot|TestBuildRequest|TestService|TestMainSide|TestTaskArchive' -count=1
go build ./cmd/forge
npx tsc --noEmit
npm run build -- --webpack
```

Production frontend builds are made in an isolated copy so they do not overwrite
the active preview. Private worker snapshots are replayed locally and read-only;
they are not sent to external models for validation.
