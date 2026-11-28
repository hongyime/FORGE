# FORGE `/btw` Side Questions

Side questions are independent, short model requests made from normal chat, a
task MainAgent, or a Worker started by the current task. Enter `/btw question`
in the main composer to submit one. Enter `/btw` without text, or use the Side
Questions button, to open its history. The desktop UI uses a resizable sidebar;
the mobile UI uses a drawer.

Responses use a snapshot of the requesting agent context taken when the request
is submitted. The UI supports streaming, follow-up questions, cancellation, and
clearing history. Closing the panel, refreshing the page, or losing an SSE
connection does not cancel a model request. Cancel affects only the running side
question. Clear cancels requests and deletes their history, but keeps the parent
context snapshot.

## Implementation

The implementation uses Go, norma v0.3.7, Next.js, and existing Markdown,
ResizablePanel, Drawer, and AlertDialog components. It does not modify norma or
add a dependency. Planner sessions, inherited Workers, and promoted tool
subtasks are outside this feature.

```mermaid
flowchart LR
    A[Main agent QueryDeps] --> B[Actual provider binding]
    B --> C[Immutable structured snapshot]
    B --> D[Normal main-agent tool loop]
    C --> E[(Latest PostgreSQL snapshot)]
    E --> F[Snapshot plus recent successful side questions]
    F --> G[SideQuestionService provider request]
    G --> H[(Independent history and usage)]
    H --> I[Streaming SSE response and panel]
```

- `capture.go` marks only main-loop provider calls. The provider decorator
  records the selected model after routing; compaction and summary requests do
  not overwrite a snapshot.
- Snapshots are published when a request starts, when a model completes, and
  when execution reaches a terminal state. Partial output is never published.
  Tool-call pairs remain intact through norma `MessagesForAPI`.
- A snapshot is a deep JSON copy of structured messages, system prompt, tools,
  and generation parameters. Model inference never holds a snapshot lock or a
  database transaction.
- `SideQuestionService` makes one provider request. It can summarize old
  side-question history first, and retries once with reduced context only when
  the original request overflowed before producing text or tool calls. It does
  not create an agent session or attach to the main transcript, activity stream,
  task graph, or model failover chain. Returned tool calls have no execution
  path; tools are retained only for structured-context compatibility.
- There is one running request per parent session, at most four per process, and
  a 120-second request timeout. Cancellation uses a context independent of the
  parent request lifecycle.

## Persistence and recovery

`db/schema.sql` creates `side_question_sessions` and
`side_question_requests`. The first stores the parent resource, latest snapshot,
run/version state, and clear version. The second stores question, accumulated
response, status, model, snapshot timestamp, usage, event ordinal, and page
ordinal.

Snapshots are merged per parent session and persisted at most every 250 ms. A
database `(run_id, version)` comparison prevents an older write from replacing a
newer snapshot. Responses are persisted at most every 250 ms while streaming and
immediately at terminal state, with bounded database retries. At startup,
previously `running` requests become `interrupted`; persisted partial response
and usage remain, and the request is not restarted.

Clearing increments a clear version, deletes requests, and prevents late
callbacks from being written again. Deleting a parent uses foreign-key cascades.
Archiving blocks new requests, waits for the main flow to stop, cancels side
questions, and waits for persistence. Archive format v3 remains compatible with
v1 and v2 archives that lack side-question tables.

History is paged by ordinal with at most 20 requests per page. Model input can
include the 20 most recent successful question/answer pairs within the token
budget; older history is maintained as a rolling summary. When context exceeds
budget, only the old side-question copy is summarized, preserving recent
structured tool calls and results. See [CONTEXT_BUDGET.md](CONTEXT_BUDGET.md).

## HTTP contract

Supported parents are `/api/conversations/{id}`, `/api/tasks/{id}/chat`, and
`/api/tasks/{id}/intents/{iid}`.

`GET {parent}/side-questions?before={ordinal}` returns newest-first `items`, a
running `current` request, snapshot metadata, and `next_cursor`. `POST` accepts
`{ "question": "...", "client_request_id": "UUID" }`; a new request returns
202, while an identical idempotent request returns 200. `DELETE` cancels and
clears the parent history. `GET /api/side-questions/{requestID}/events` streams
accumulated request objects as `snapshot` SSE events and emits `cleared` after a
clear. `POST /api/side-questions/{requestID}/cancel` explicitly cancels a
request.

Questions are limited to 4,000 characters. Missing snapshots, changed model
configuration, a busy parent session, and idempotency conflicts return 409. The
global concurrency limit returns 429. Every SSE connection starts with the full
accumulated state, so clients do not depend on earlier text fragments.

## Validation and references

Automated checks, real-model validation, and known limits are recorded in
[VALIDATION.md](VALIDATION.md). The independent-request approach was informed by
the pinned Grok CLI side-question implementation and OpenCode execution
isolation; FORGE uses norma structured messages rather than rebuilding context
from frontend logs.
