# Business-logic testing for FORGE -- research (todo 39)

Date: 2026-11-01. Scope: recorded-flow replay, per-app state machines and OSS
fit. Research only; nothing built or vendored.

## Existing FORGE insertion points

- Recording proxy + replayable traffic: `traffic/` (proxy) and the evidence
  bindings written by `db/finding_traffic.go` / `evidence/store.go`.
- Deterministic tool pattern: `server/authz_diff.go`, `server/http_posture.go`
  (bounded replay, canary guard, facts/findings with `llm_calls=0`).
- Phase ladder: `typedLadderRunner` in `server/typed_goal.go`; phase runners
  `runTypedEnumerate/runTypedVuln/runTypedExploit/runTypedPost`.
- Recipe runner: `agent/recipes` + invocation in `server/recipe_layer.go`;
  packs under `skills/*-recipes/recipes/`.
- Credential pairs: masked credential facts (`server/credfacts.go`).

## Techniques assessed (>=3)

1. **Recorded-flow replay with bounded mutations.**
   Replay a recorded request sequence from `traffic`/evidence bindings and
   mutate only bounded, type-stable fields (numeric +/-1, enum swap, string
   truncation), comparing status/body/side-effect summaries. Insertion point:
   PhaseExploit, deterministic executor -- a worker-bound tool sibling of
   `authz_diff` (`flow_replay`) driven by a `business-logic-recipes` recipe.
   Safety: reuse `authz_diff`'s safe-method boundary (GET/HEAD/OPTIONS only)
   and canary guard; mutations never touch state-changing methods.
2. **Per-application state-machine scaffolding.**
   Derive an ordered state graph from recorded flows (list -> detail -> action)
   and walk it with preconditions satisfied by prior steps. Insertion point:
   PhaseEnumerate for graph extraction (fact-only) and PhaseExploit to execute
   the ordered walk; recipe pack `business-logic-recipes`, matched by
   `Set.MatchBest` on endpoint/service facts.
3. **Identifier/ownership sequence checks.**
   Extend the existing two-identity replay (`authz_diff`) to ordered ID walks
   (item N vs item N+1) and workflow-step skipping (call step 3 without step 2).
   Insertion point: PhaseExploit via `runTypedExploit` selecting an extended
   `authz-differential` recipe; findings recorded with
   `decision_source=recipe`.
4. **Negative/abuse-rate invariants** (coupon double-spend, quantity underflow)
   as deterministic assertions over two recorded calls. Same PhaseExploit
   insertion via recipe steps; no LLM until the final verdict handoff.

## OSS tool fit

- **schemathesis** (MIT): OpenAPI property-based fuzzing; output Python/JUnit.
  Fits as an external CLI wrapper in a recipe step if the target exposes an
  OpenAPI document; no vendoring, not adopted in this wave.
- **RESTler** (MIT): stateful REST fuzzing from OpenAPI; heavier .NET runtime,
  packaging cost high.
- **mitmproxy replay**: already conceptually covered by FORGE's recording
  proxy; no new dependency needed.

No OSS tool is adopted now; FORGE's own bounded replay primitives are the
better fit because they already carry guard/canary/pacing.

## Follow-up plan

1. Ship `business-logic-recipes` (2 recipes: state-machine walk, bounded
   mutation replay) over the existing recipe runner -- **S** (1 week).
2. Add a worker-bound `flow_replay` tool reusing `authz_diff`'s safe-method and
   canary discipline, with evidence bindings as input -- **M** (2-3 weeks).
3. Only then evaluate an OpenAPI-driven adapter (schemathesis) behind an argv
   wrapper -- **M/L**, requires pinned binary packaging.

Decision: research GO (worth a follow-up), build deferred.
