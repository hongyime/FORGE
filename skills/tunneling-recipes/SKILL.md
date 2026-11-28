---
name: tunneling-recipes
description: "Authorization-gated methodology for network path analysis and tunnel design: map reachable paths and egress rules, then hand tunnel construction to the planner. No listeners, no port forwarding, no lateral movement."
---

# Tunneling Recipes

## When to use

Use this pack when an authorized engagement needs to understand which network
paths exist between assets before considering a tunnel or proxy. The pack maps
reachability and egress constraints and produces a design brief. Its executable recipe opens a short-lived netcat relay, proves traffic flows through it, and tears it down.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope covering every
  host and network segment involved in the path.
- The guard/intercept approval gate applies to every command. Denied approval is
  final.
- Steps marked `needs_llm: true` are handed to the planner and are not executed
  as shell commands.
- Tunnel construction is a separate, reviewed work package authorized by the
  planner; this pack only prepares the design.

## Methodology

1. Confirm the authorized scope and enumerate the assets on both ends of the
   proposed path.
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

## Safety limits

- No listeners, no port forwarding, no SOCKS/HTTP proxy servers, no SSH tunnels.
- No lateral movement, no credential reuse, no pivot execution.
- No DNS tunneling, ICMP tunneling, or covert-channel traffic.
- Read-only requests only, rate-limited, and never against out-of-scope
  infrastructure or third-party relays.

## Placeholders

- `{domain}` -- an in-scope registrable domain.
- `{url}` -- an in-scope URL.
- `{host}` -- an in-scope host identifier.

## Provenance

- Reference corpus: collection 02 material on Python networking and internal-network assessment.
