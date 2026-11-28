# LLM-target testing for FORGE -- research (todo 40)

Date: 2026-11-01. Research only: no build, no vendoring, no external prompt
text reused.

## OSS candidates

| Tool | License | What it gives us | Parsing |
| --- | --- | --- | --- |
| garak | Apache-2.0 | large probe/detector catalogue, JSONL reports | structured JSONL per probe |
| PyRIT | MIT | orchestration framework for multi-turn attacks | Python objects / JSON export |
| promptfoo | MIT | YAML-driven evals, red-team plugins | JSON results + pass/fail |

All are usable as *external* binaries/libraries; none is adopted now. Garak has
the broadest deterministic probe catalogue; promptfoo is easiest to constrain
to a YAML matrix; PyRIT is a framework, not a scanner. Packaging concern is the
same as todo 35: no pinned version/checksum path, so a future integration must
add pinned installs before adoption.

## Attack classes and FORGE integration points

1. **Prompt injection / instruction override.** PhaseExploit; a new
   worker-bound `llm_target_probe` tool sends bounded, synthetic probe strings
   (authored by FORGE, not copied from an external skill) to a pre-authorized
   LLM endpoint and records a fact/finding with `llm_calls=0` for the probe
   orchestration.
2. **System-prompt / context leakage.** Same tool at PhaseExploit; detector is
   a deterministic canary string comparison recorded as a finding.
3. **Jailbreak / policy bypass.** PhaseVuln (`runTypedVuln`) or the
   `llm-target-recipes` pack; probe matrix limited to N prompts and M turns.
4. **Sensitive-data exfiltration through tool/function calls.** PhaseExploit,
   deterministic check that an injected instruction cannot cause the target to
   call a canary data path; reuses `server/authz_diff.go` for a second-identity
   comparison where applicable.
5. **Insecure output handling / markdown-rendering injection.** PhaseExploit;
   browser recipe (`auth-browser-recipes/browser-auth-checks`) can verify DOM
   sinks in a rendered response.
6. **Tool/function abuse and excessive agency.** PhaseExploit with a bounded
   probe that checks whether a target executes an unintended tool call; result
   recorded as `needs_validation` unless a deterministic side effect is proven.

## Scope and safety

- Only pre-authorized targets: the probe must require an on-list target/asset
  (same boundary as `authz_diff`/`http_posture`) and refuse canary hosts via
  `NewURLGuard`.
- `needs_llm: false` probes; an LLM handoff only for the final verdict.
- Requests bounded (count, tokens, timeout, rate), responses masked with
  `report.MaskSecrets`; probe strings live in the pack, not in external content.

## Follow-up plan

1. `llm-target-recipes` pack (prompt-injection, leakage, jailbreak matrix),
   deterministic steps + final handoff -- **S/M**.
2. `llm_target_probe` tool wrapping the bounded HTTP call and deterministic
   detectors -- **M**.
3. Garak/promptfoo adapter behind an argv wrapper once pinned packaging exists --
   **M**, deferred.

Decision: research GO for FORGE-authored probes; no external tool or prompt
catalogue is adopted in this wave.
