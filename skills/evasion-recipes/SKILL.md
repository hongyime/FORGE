---
name: evasion-recipes
description: "Authorization-gated methodology for evasion testing: fingerprint WAF/CDN/AV layers, identify what actually blocks a request, and hand bypass strategy to the planner instead of executing it."
---

# Evasion Recipes

## When to use

Use this pack when an authorized engagement needs to understand the detection
layer in front of a target before any bypass decision is made: which WAF or CDN
answers, which headers and status codes it emits, and which request class it
rejects. The pack produces a detection baseline and a strategy hand-off. It
its executable recipe sends real header, path-normalization and method-override probes.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope (written rules of
  engagement naming in-scope hosts, URLs, and allowed test types). Never touch an
  asset that is not in that scope.
- The guard/intercept approval gate applies to every command. Each step is
  reviewed before execution and a denied approval is final.
- Steps marked `needs_llm: true` are handed to the planner for a decision and are
  not executed as shell commands by this recipe.
- If scope, ownership, or intent is ambiguous, stop and ask the operator.

## Methodology

1. Confirm scope in writing and record the in-scope host list for this run.
2. Resolve the registrable domain and note every IP the target answers from.
3. Send one benign `GET`/`HEAD` request and capture the status line, server and
   edge headers, cookies, and redirect chain.
4. Compare responses for a normal path, a missing path, and a syntactically
   unusual but harmless path to see where filtering starts.
5. Classify the edge stack (CDN, reverse proxy, WAF vendor hints) from headers,
   error pages, and TLS metadata only.
6. Map the detection surface to the request fields the stack inspects
   (method, path, query, headers, body, encoding).
7. Hand the classification to the planner with a `needs_llm` step; the planner
   decides whether a bypass attempt is authorized and which technique fits.
8. Record the baseline evidence (headers, status codes, timestamps) so a later
   change can be attributed to a specific technique.

## Safety limits

- Baseline requests are read-only. The executable recipe repeats the request with spoofed source headers, path normalization and method override under the guard.
- Keep request volume minimal and rate-limited; this is fingerprinting, not
  load testing.
- Never probe out-of-scope infrastructure, third-party CDN control planes, or
  shared edge nodes belonging to other customers.
- Do not modify, disable, or evade security tooling on any host. Evasion here
  means understanding detection, not tampering with it.

## Placeholders

- `{domain}` -- an in-scope registrable domain.
- `{url}` -- an in-scope URL on that domain.

## Provenance

- `references/02 SRC2/25-深聊waf那些事儿(一).pdf`
- `references/02 SRC2/Web应用漏洞侦测与防御:揭秘鲜为人知的攻击手段和防御技术_迷你书.pdf`
- `references/03 SRC4/南开大学某系统的渗透测试.doc`
- `references/03 SRC4/腾讯相册bypass-xss.docx`
- `references/05 SRC/XSS/bypass-xss.pdf`
