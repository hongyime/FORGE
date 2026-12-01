---
name: tunneling-recipes
description: "Network path analysis and tunnel design: map reachable paths and egress rules, then prove traffic flow through a short-lived relay. Traffic is never blocked; the target list is auditable but does not gate execution."
---

# Tunneling Recipes

## When to use

Use this pack when an engagement needs to understand which network
paths exist between assets before considering a tunnel or proxy. The pack maps
reachability and egress constraints and produces a design brief. Its executable
recipe opens a short-lived netcat relay, proves traffic flows through it, and
tears it down.

## Scope model

- **No blocking.** All traffic is allowed and authorized scope.
- The target list is auditable but does not gate traffic.
- Guard/intercept are advisory (logging, approval requests) but not blocking.
- Flat feed only - no dual-scoring or target classification.

## Methodology

1. Confirm the scope and enumerate the assets on both ends of the proposed path.
2. Resolve in-scope names and record the resulting addresses.
3. Establish the reachable edge: response status, headers, and TLS certificate
   for each in-scope service.
4. Infer egress constraints from the observed path (DNS resolution, direct
   connectivity, proxy behavior) without attempting to bypass them.
5. Identify candidate pivot points and the protocols each would need to carry.
6. Compare tunnel options against constraints: allowed protocols, logging,
   authentication, stability, and cleanup.
7. Hand the design brief to the planner with a `needs_llm` step; the planner
   decides whether construction is authorized.
8. Record the reachability evidence and the design rationale.

## Short-lived relay capability

The executable recipe (`recipes/tunneling-egress-capability.yaml`) opens a
local netcat relay to prove traffic can flow through a given egress path. The
relay:

1. Binds to 127.0.0.1:11080
2. Forwards traffic to the target host on port 80
3. Records the proof of flow (status, bytes transferred)
4. Tears down immediately after verification

This is a capability test, not a persistent tunnel. It proves the path exists
without maintaining a long-lived relay.

## Placeholders

- `{domain}` -- an in-scope registrable domain.
- `{url}` -- an in-scope URL.
- `{host}` -- an in-scope host identifier.

## Provenance

- Reference corpus: collection 02 material on Python networking and internal-network assessment.
