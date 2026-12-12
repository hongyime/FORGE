# Diagnosis: Live CLI planner turns hang

Date: 2026-11-09 | Repo: /home/bryan/Projects/forge | Status: CONFIRMED

## Symptom Contract

- Expected: a planner request should invoke an admitted CLI, receive one bounded
  response, and return control to the pool so the next provider or worker can
  proceed.
- Observed: the live container accumulated many `codex exec` and `copilot`
  children. Planner logs showed failover into `cli-codex` and `cli-copilot`, but
  no successful CLI completion or durable tool activity followed.
- Scope: live Docker deployment; adapter unit tests still pass because their fake
  executable accepts the synthetic argv.
- Repro: inspect the Forge container after planner traffic; active children
  include `copilot -p  --model default` and Codex processes running for more than
  a minute. A direct Codex probe also remained running while reporting a model
  refresh timeout.

## Evidence

1. Live logs show HTTP 402/401 failures failing over to `cli-codex` and
   `cli-copilot`, but no subsequent provider success -- source:
   `/tmp/1794235642248-copilot-tool-output-1675509-b964847d-4ec2-46f1-918c-b822e497b9e5.txt:4-160`.
2. The container process table contains numerous long-lived Copilot children
   invoked as `copilot -p  --model default`, and Codex children running for
   roughly 90 seconds -- source: `docker exec forge-forge-1 ps -eo pid,etime,cmd`.
3. The adapter specification defines Copilot as `TurnArgs: []string{"-p", ""}`
   with `PromptStdin`, so the real command receives an empty `-p` argument
   instead of the planner prompt -- source: `agent/cli/spec.go:49`.
4. `turnArgv` only appends the prompt for `PromptPositional` and `PromptFlag`;
   `PromptStdin` leaves the placeholder empty and separately writes stdin --
   source: `agent/cli/spec.go:283-300`, `agent/cli/textcli.go:133-143`.
5. The runner waits for process exit and has no ordinary per-turn deadline;
   cancellation is the only normal teardown path -- source:
   `agent/cli/runner.go:109-203`.
6. A direct Codex probe emitted `failed to refresh available models: request
   timed out` and remained running beyond the command wait, confirming that the
   live provider can also block on CLI/network behavior rather than returning a
   classified failure.

## Root Cause

The real Copilot adapter's prompt contract is misconfigured: `-p` is a prompt
flag, but Forge marks it as stdin-driven while passing an empty flag value.
The fake adapter tests do not expose this because the fake process reads stdin
regardless of the real CLI semantics. In addition, the CLI runner relies on the
caller to provide cancellation and therefore allows a stalled CLI turn to
consume a worker indefinitely.

## Why It Was Not Obvious

The pool failover logs prove that routing changed, and the adapter tests verify
argv shape only against a permissive fake process. That made the system appear
to reach the CLI fallback while the real command was not receiving the prompt
in the supported form.

## Fix Options

| Option | Changes | Risk | Recommendation |
|---|---|---|---|
| Correct real adapter prompt mode and add a bounded turn deadline | Use the documented prompt flag for Copilot (and other flag-based adapters), and fail stalled turns explicitly | Low; preserves provider failover | Recommended |
| Disable CLI planner fallback | Removes the hanging path but violates the required live CLI fallback behavior | High; deterministic planner still stalls | Reject |
| Increase worker concurrency/timeouts | Masks the malformed invocation and increases process/resource pressure | High | Reject |

## Verification Plan

Run focused adapter tests, build the binary, deploy only after the mandatory
live-QA preflight, verify the container has no accumulating CLI children, and
prove one bounded CLI completion reaches the planner/tool bridge. Confirm VPN,
Tailscale, and RDP remain unchanged.

## Recurrence Guard

Add real-command contract coverage for prompt-flag adapters and a regression
test proving a canceled/deadline-exceeded CLI turn terminates its process tree.
