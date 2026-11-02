# evasion-fingerprint-and-ui-consistency - Work Plan

## TL;DR (For humans)
You asked (session ses_e6a4c4d1, msgs 12-13): the skipped work "full evasion-grade anti-fingerprinting beyond the existing stack" plus UI "consistency + new surfaces" — "what we have now feels like patchwork... plan it out." This is that plan. It is a plan only; nothing here is built yet.

What we actually have today (verified in code):
- **Header realism** — `server/httprealism.go` injects a *static* desktop-Chrome User-Agent and a fixed header order into tool commands (curl/httpx). One hard-coded profile (`Chrome/141` on `Windows NT 10.0`).
- **Evasion recipes** — `skills/evasion-recipes` + `skills/evasion-edr-recipes` *detect* the WAF/CDN layer and hand bypass strategy to the planner. The one executable probe (`evasion-ua-rotation-probe.yaml`) is `curl`-based: baseline, header spoof, path-normalization, method-override.
- **Browser capture** — `server/evidence_capture.go` drives a *vanilla* Playwright chromium (`playwright open --browser chromium`) with no stealth: it leaks `navigator.webdriver=true`, default canvas/WebGL hashes, and the HeadlessChrome automation signature.

Why it reads as patchwork: the realism is **header-only**. Every request still ships libcurl's or Go's TLS ClientHello (JA3/JA4) and HTTP/2 SETTINGS fingerprint, which do not match the Chrome UA we claim — a trivial `UA says Chrome / TLS says curl` mismatch that any modern WAF (Cloudflare, Akamai) flags instantly. The browser leaks automation. The profile never rotates. So the "evasion" is cosmetic at the one layer defenders actually fingerprint.

This plan closes the gap in layers, lowest-risk first, each independently shippable:
- **L1 — Profile model**: turn the single static `HTTPProfile` into a coherent, rotatable *persona* (UA + client-hints + header order + TLS target + accept-language) so every layer below agrees with the UA we advertise.
- **L2 — TLS/HTTP fingerprint parity**: route tool HTTP through a client that impersonates a real Chrome ClientHello (JA3/JA4 + HTTP/2 SETTINGS), so the TLS layer matches the header layer.
- **L3 — Browser stealth**: launch the capture browser with automation signals masked (webdriver, canvas/WebGL noise, consistent navigator surface) matching the active persona.
- **L4 — Coordinated rotation & telemetry**: one persona per task (or per burst), rotated on a schedule, recorded in evidence so a run is reproducible and a defender sees a consistent-but-changing identity, not a static tell.
- **UI**: a consistency pass (shared card/label/toggle patterns across System surfaces) plus the two "new surfaces" the backend already exposes but the UI under-renders (CLI-adapter readiness, evasion/persona status), not a redesign.

What this plan will NOT do: it will not weaponize evasion (the guard/scope/ROE gates and `needs_llm` planner hand-off stay); it will not add a browser-automation framework beyond the Playwright CLI already shipped; it will not rewrite the app or touch campaign semantics; no Python in the toolchain.

## Scope boundary (authorization — unchanged)
Every layer here is governed by the existing gates: target must be in scope (AGENTS.md Targets / ROE), guard/intercept approval applies per command, `needs_llm: true` bypass decisions go to the planner, never auto-executed. Anti-fingerprinting here means **blending in as a normal browser against an authorized target**, not defeating detection to reach unauthorized assets. The scope list stays the only traffic boundary.

## Observed gaps (evidence from code, this session)
1. **UA/TLS mismatch** — `httprealism.go:48` advertises `Chrome/141` but the request is sent by curl/httpx/nuclei/ffuf, each with its own TLS ClientHello and HTTP/2 SETTINGS. JA3/JA4 says "not Chrome." This is the single highest-signal tell and the existing stack does nothing about it.
2. **Static persona** — one hard-coded profile (`DefaultHTTPProfile`), never rotated. Repeated requests across tasks share the identical UA + header order, so a defender correlating logs sees one actor. `evasion-ua-rotation-probe.yaml` rotates the UA for *one probe* only, not across the engagement.
3. **Browser automation leaks** — `evidence_capture.go:128` runs `playwright open --browser chromium` with defaults: `navigator.webdriver` true, `HeadlessChrome` token, default WebGL vendor/renderer, no persona alignment with the HTTP layer. Any JS fingerprint script flags it.
4. **No fingerprint evidence** — a run records screenshots/HTML but not "which persona, which JA3, which client-hints were presented," so an evasion run is not reproducible and the operator cannot audit what identity FORGE wore.
5. **UI under-renders backend truth** — the CLI-adapter readiness the backend now computes (fixed this session, commit 931ad838) and any persona/evasion state have no clean, consistent surface; the settings cards each re-implement the toggle/label pattern (the LLM-budget card this session had to hoist a nested ternary — a symptom of per-card ad-hoc code).

## Must have
1. Every HTTP request's TLS + HTTP/2 fingerprint is consistent with the User-Agent it advertises (no UA/TLS mismatch) against authorized targets.
2. A task presents one coherent persona across all its tool traffic and its browser capture; personas rotate across tasks/bursts.
3. The capture browser does not leak `navigator.webdriver` or the headless automation signature and presents a navigator/canvas/WebGL surface consistent with the persona.
4. Each run records the persona + JA3/JA4 + client-hints it used, in evidence, reproducibly.
5. All new behaviour stays behind the scope/guard/ROE gates and the `needs_llm` planner hand-off; nothing auto-bypasses.
6. UI: System surfaces share one toggle/label/card pattern; CLI-adapter readiness and persona/evasion status render consistently; no page redesign.

## Must NOT have
- No defeating detection to reach assets outside the scope list.
- No new browser-automation stack beyond the shipped Playwright CLI.
- No Python added to the toolchain.
- No change to campaign scheduling, phase ladder, or guard/intercept semantics.
- No app-wide visual redesign; consistency + the two named surfaces only.

## L1 — Persona model (foundation; low risk, no network behaviour change)

### L1-1. Generalize `HTTPProfile` into a rotatable persona
- Extend `server/httprealism.go`: a `Persona` is `{UA, SecCHUA headers (client-hints), AcceptLanguage, header order, platform, TLSTarget enum}`. Keep `DefaultHTTPProfile()` returning the current Chrome/141 persona as persona index 0 (no behaviour change until a rotator selects another).
- Add a small curated persona set (3-5 real, current stable builds: Chrome/Win, Chrome/macOS, Firefox/Win, Safari/macOS) — each internally consistent (UA, Sec-CH-UA, platform, and the TLSTarget it implies all agree).
- Acceptance: `DefaultHTTPProfile()` is byte-identical to today; a new `PersonaByIndex(i)`/`RandomPersona(seed)` returns a consistent set; a test asserts every persona's UA platform matches its Sec-CH-UA-Platform and its TLSTarget (no internal mismatch).
- References: `server/httprealism.go:37-72` (`HTTPProfile`, `DefaultHTTPProfile`), `:86-134` (`ApplyToCommand`, `flagsFor`).
- Commit: `feat(realism): persona set with consistent UA/client-hints/TLS target`.

### L1-2. Persona selection per task, recorded in evidence
- The engine picks one persona per task (seeded by task id so it is stable across resume) and threads it to every `ApplyToCommand` call site; record `{persona_index, ua, accept_language}` as a task fact / evidence line.
- Acceptance: two tasks get (with high probability) different personas; the same task resumed keeps its persona; evidence shows which persona was used; `llm_calls=0`.
- References: `ApplyToCommand` call sites (grep `ApplyToCommand(` in `server/`), task-fact recording pattern (`recordConfirmedNuclei` / `emitActivity`).
- Commit: `feat(realism): one persona per task, recorded in evidence`.

## L2 — TLS / HTTP-2 fingerprint parity (the core gap; medium risk)

### L2-1. Impersonating HTTP client for FORGE-origin requests
- For HTTP that FORGE itself issues (not the external tools), use a TLS client that presents a Chrome-matching ClientHello and HTTP/2 SETTINGS (uTLS-style in Go, or route through a local impersonating proxy). The client's impersonation target is driven by the active persona's `TLSTarget`.
- Scope this to FORGE-origin probes first (e.g. the evasion/recon HTTP in `server/*recon*`, `bannercve`, `egressprobe`) where we control the client; external Go tools (nuclei/ffuf) are L2-2.
- Acceptance: a test (or live capture against a JA3-echo endpoint on an authorized target / local fixture) shows the presented JA3/JA4 matches the Chrome target, not Go-default; persona switch changes the fingerprint accordingly.
- References: `server/httprealism.go` (persona source), FORGE-origin `http.Client`/`RoundTrip` sites (grep `http.Transport` / `http.Client` in `server/`, excluding tests).
- Commit: `feat(realism): Chrome-matching TLS/HTTP2 fingerprint for FORGE requests`.
- Shortcut candidate: `shortcut: FORGE-origin only, external tools in L2-2` if the client swap is large.

### L2-2. Fingerprint parity for external CLI tools (curl/httpx)
- Where a tool supports it, route through the impersonating path: curl via `--ciphers`/HTTP2 settings or the `curl-impersonate` binary when present (discovered like other CLIs, commit 931ad838 pattern); httpx/nuclei through the local impersonating proxy from L2-1. Record which tools got parity and which fell back to header-only (honest downgrade, not a silent gap).
- Acceptance: for each supported tool, the emitted fingerprint matches the persona; unsupported tools log a recorded `fingerprint: header-only (tool X cannot impersonate)` downgrade fact rather than pretending.
- References: `httprealism.go:120 flagsFor` (per-tool flag logic), `evasion-ua-rotation-probe.yaml` (curl probe shape), CLI discovery from commit 931ad838.
- Commit: `feat(realism): route external tool HTTP through impersonating path with honest fallback`.

## L3 — Browser stealth (medium risk; isolated to capture path)

### L3-1. Harden the Playwright capture launch
- In `server/evidence_capture.go`, pass the active persona to the browser: set UA + Accept-Language on the context, add init script to mask `navigator.webdriver`, align `navigator.platform`/`userAgentData`, and add minimal canvas/WebGL noise consistent across the page. Prefer Playwright's native context options + `addInitScript` over a third-party stealth plugin (no new dependency).
- Acceptance: a capture against a local fingerprint fixture shows `navigator.webdriver` absent/false, no `HeadlessChrome` token, and UA/platform matching the task persona; screenshot+HTML capture still works (existing retry path intact).
- References: `server/evidence_capture.go:116-150` (`captureWebEvidence`, the `open`/`screenshot`/`eval` sequence), persona from L1.
- Commit: `feat(capture): persona-aligned browser stealth for evidence capture`.

## L4 — Coordinated rotation & telemetry (low risk; ties it together)

### L4-1. Persona rotation policy + evidence ledger
- Rotate persona per task by default; optional per-burst rotation driven by the existing campaign scheduler jitter hooks. Record persona + JA3/JA4 + client-hints per task in the autopilot telemetry (`autopilot_events.details_json`, hashed where needed) so a run is auditable and reproducible.
- Acceptance: telemetry shows the persona/fingerprint per task; rotation is observable across tasks; no secrets in logs; `GET` system telemetry surfaces current persona without leaking internals.
- References: `server/campaign_scheduler.go` (jitter/burst hooks, from autonomous-hunt todo 23-24), `db/schema.sql` `autopilot_events`, `server/autopilot/autopilot.go` event append.
- Commit: `feat(realism): persona rotation policy with telemetry`.

## UI — consistency pass + the two under-rendered surfaces (low risk; frontend only)

### UI-1. Shared settings-card primitives
- Extract the repeated `Card > CardHeader(icon+title+desc) > CardContent(Label + Switch)` pattern on `web/src/app/(main)/system/settings/page.tsx` into a small `SettingToggleCard` / `SettingInputCard` component so each setting is declared, not hand-assembled. This is what made the LLM-budget card need a hoisted ternary this session.
- Acceptance: the settings page renders identically (snapshot/visual), line count drops, `npm run check` passes with no per-card lint workarounds; vitest covers the shared component.
- References: `web/src/app/(main)/system/settings/page.tsx` (8+ near-duplicate cards), `web/src/components/ui/card.tsx`, `switch.tsx`.
- Commit: `refactor(ui): shared setting-card primitives for System settings`.

### UI-2. CLI-adapter readiness surface
- Render the adapter readiness the backend now computes (commit 931ad838) on the System → LLM / providers surface: per-adapter installed/logged-in/ready state instead of the "CLI discovery unavailable / Unknown" placeholder the user screenshotted (msg 12). Reuse the shared card pattern from UI-1.
- Acceptance: with agy + codex installed, the UI shows them ready and the absent ones (anthropic key, etc.) grayed with the real reason; matches the backend readiness payload; vitest covers the ready/unknown/unavailable states.
- References: the CLI-discovery backend from commit 931ad838, `web/src/app/(main)/system/llm/` components, `web/src/lib/types.ts`.
- Commit: `feat(ui): render real CLI-adapter readiness`.

### UI-3. Persona / evasion status surface
- A read-only card (System) showing the active persona and last fingerprint presented (from L4 telemetry) so the operator can see what identity FORGE is wearing. Depends on L4-1.
- Acceptance: card shows persona + fingerprint for the current/last task; empty-state when no run yet; no secrets; vitest covers populated + empty states.
- References: L4-1 telemetry endpoint, shared card from UI-1.
- Commit: `feat(ui): persona/evasion status card`.

## Dependency order (waves)
- **Wave A (foundation):** L1-1 → L1-2, UI-1 (UI-1 is independent, run in parallel).
- **Wave B (core):** L2-1 → L2-2; L3-1 (parallel with L2, both consume L1 personas).
- **Wave C (integration):** L4-1 (needs L1-L3); UI-2 (needs 931ad838, independent of L2-L4 — can run in Wave A if desired).
- **Wave D (surface):** UI-3 (needs L4-1).
- Live verification is Wave C/D only, against an authorized target with VPN up (live-QA preflight), never during development.

## Success criteria (maps Must-have → todos)
1. UA/TLS parity → L2-1, L2-2 (JA3/JA4 match test + honest-fallback fact).
2. Coherent + rotating persona → L1-1, L1-2, L4-1.
3. No browser automation leak → L3-1.
4. Reproducible fingerprint evidence → L1-2, L4-1.
5. Gates intact → every layer's QA includes a "scope/guard refusal is a recorded no-op" negative test; no `needs_llm` bypass auto-executes.
6. UI consistency + named surfaces → UI-1, UI-2, UI-3.

## Open questions for the operator (decide before Wave B)
1. **Impersonation mechanism for L2:** uTLS in-process (Go, no binary) vs. a bundled `curl-impersonate` binary vs. a local impersonating proxy all tools route through. The proxy is the cleanest single chokepoint (covers Go tools too) but adds a hop; uTLS is dependency-light but only covers FORGE-origin Go requests. Recommend: local impersonating proxy as the chokepoint, uTLS for FORGE-origin, header-only honest fallback elsewhere.
2. **Persona breadth:** 3-5 curated real personas (recommended — maintainable, each verified consistent) vs. a larger generated pool (higher variety, higher drift/maintenance risk).
3. **Rotation granularity:** per-task (recommended default) vs. per-burst vs. per-request (per-request breaks session coherence against stateful targets — not recommended).

## Estimated effort
~11 todos across 4 backend layers + 3 UI items. L2 (TLS parity) is the one genuinely hard piece (the impersonation mechanism choice drives it); everything else is incremental on existing code. Each todo is independently shippable and leaves the stack working if the plan is paused.
