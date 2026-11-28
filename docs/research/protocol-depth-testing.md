# gRPC / GraphQL / queue depth testing for FORGE -- research (todo 41)

Date: 2026-11-01. Research only; no build, nothing vendored.

## Tools and primitives

| Family | Primitive | License / availability | Output |
| --- | --- | --- | --- |
| gRPC | grpcurl `list` / `describe` / `-d` calls | BSD-3-Clause (binary) | plain text / JSON |
| GraphQL | introspection query over HTTPS | no dependency (stdlib JSON) | JSON schema |
| Queue/webhook | HTTP POST/GET to a recorded endpoint with a marker; callback receiver | no dependency (httptest-style local listener) | status + echoed marker |

## Per-family mapping to phases and deterministic sketches

1. **gRPC reflection / service inventory.**
   PhaseEnumerate (`runTypedEnumerate`) via a `protocol-depth-recipes` step:
   `grpcurl -plaintext <host:port> list` then `describe <service>`; bounded to
   one host and N services, output parsed into facts. Missing `grpcurl` ->
   skip marker (same discipline as `auth-browser-recipes`).
2. **gRPC authz differential.**
   PhaseExploit (`runTypedExploit`) using `authz_diff` semantics against a
   unary method (two identities, safe/read-only methods only). Deterministic
   sketch: compare status/error code + message + response size for the two
   identities; record a candidate finding on difference.
3. **GraphQL introspection.**
   PhaseEnumerate: send one introspection query to `{url}/graphql`, parse the
   JSON `__schema` into type/query/mutation facts. No LLM; one request, bounded
   response size.
4. **GraphQL query-depth / authz checks.**
   PhaseVuln (`runTypedVuln`) via a recipe step that sends a bounded nested
   query authored in the pack and (optionally) repeats it with a second
   identity; deterministic pass/fail on error class, field visibility and
   response keys. Never unbounded depth; max depth and max response bytes are
   recipe constants.
5. **Queue/webhook callback validation.**
   PhaseExploit: register a local receiver (`server` recipe invoker can run a
   bounded `curl` to the target with a marker and listen on a local port),
   assert whether the target performs an unauthenticated callback or reflects
   the marker; recorded as a fact/finding. No amplification: exactly one
   marker, bounded wait, no retries.

## Integration plan

- New `protocol-depth-recipes` pack, matched via `Set.MatchBest` on service /
  endpoint facts; steps `needs_llm: false` with a final verdict handoff.
- No new tool required for GraphQL/queue (bash/WebFetch recipe steps suffice);
  a future `grpc_probe` tool would only be justified after grpcurl packaging is
  pinned (same pinned-binaries constraint as todo 35).
- Missing binaries/endpoint probes -> skip markers; all requests bounded and
  rate-limited by the recipe invoker.

Decision: research GO for a recipe pack; gRPC binary adapter deferred.
