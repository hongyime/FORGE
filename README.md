
FORGE is an automated penetration-testing system built around a deterministic 7-phase recipe ladder that runs real security tools (nmap, nuclei, ffuf, sqlmap, and others) against operator-supplied and discovered targets. The target list is auditable but does not block off-list traffic or require guard approval. An LLM steps in only when no deterministic rule matches the current state; the number of LLM calls can be set to zero entirely. A single Go binary embeds the Next.js frontend, and all data is stored in PostgreSQL.

## Quick start (Docker Compose)

> **Prerequisites:** Docker and Docker Compose are required. The database is **PostgreSQL**, started by compose. Reconnaissance features require an **LLM** (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`; it can also be set in the UI).
>
> **Database password:** On a fresh install with no `forge_forge-pgdata` volume, `scripts/forge-compose.sh` generates `POSTGRES_PASSWORD` into the gitignored `.env` (mode `0600`, generate-if-absent) and logs only a short fingerprint (`sha256[:8]`) at startup. Container recreates never rotate it; the secret lives in `.env` plus the `forge-pgdata` volume, so back those two up together.

> **Image:** The `forge` service in `docker-compose.yml` is **built from the local `Dockerfile`** (it does not depend on an external image). First build the static frontend and the single binary, then run `docker compose up -d --build`:
>
> ```sh
> cd web && npm run build:static && cd ..
> mkdir -p server/webui && cp -r web/out server/webui/dist
> CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/forge ./cmd/forge
> docker compose up -d --build
> ```

> **Supported Compose entrypoint:** use `scripts/forge-compose.sh` instead of
> bare `docker compose`. The `forge` service needs the host `nordvpn` group
> gid (`NORDVPN_GID`); Compose interpolation cannot run `getent`, and there is
> intentionally no numeric default. The wrapper resolves the gid by
> precedence -- exported `NORDVPN_GID`, then a literal decimal assignment in
> the compose directory's `.env` (parsed, never sourced), then the host
> `nordvpn` group -- validates it, and fails closed before Compose applies
> anything when no gid can be resolved. Check the effective value with
> `scripts/forge-compose.sh config` and look for `group_add`. Direct
> `docker compose` invocations without an exported gid fail by design.
> `scripts/deploy-compose.sh` uses the same resolver.
>
> **Pipeline probe (host-side):** `FORGE_DEPLOY_BEARER_TOKEN=... scripts/ops-pipeline-probe.sh`
> checks the published host port plus authenticated campaign telemetry
> (VPN state, intake failure streak, last-successful-intake age, default max
> 15 minutes). It is read-only; see the script header for env knobs.

For a local build, run `go build -o bin/forge ./cmd/forge`.

The image bundles a security-testing toolset (nmap, sqlmap, hydra, john, gobuster, nikto, wpscan, nuclei, ffuf, and others) while keeping ripgrep, curl, and npm. When started via compose, `./skills` and `./data` are bind-mounted from the host and survive container rebuilds. On startup, FORGE migrates the data workspace's regular files to `0600` and directories to `0700`; run it once after upgrading to secure existing artifacts.

## Container operation

The default Compose services restart after a host reboot or container failure unless an operator stopped them. PostgreSQL keeps its named `forge-pgdata` volume and Forge keeps its `./data` bind mount. Forge starts only after PostgreSQL is healthy, then its own health check calls the read-only `GET /api/health` endpoint, which reports unhealthy when the database cannot be reached. Compose limits Forge to 6 GiB and PostgreSQL to 2 GiB (including swap). Both services retain at most three 10 MiB Docker log files.

To inspect the running stack without changing it:

```sh
docker compose ps
curl -fsS http://127.0.0.1:8787/api/health
docker compose logs --tail 100
```

FORGE retains guard audit records, backend logs, notification events, delivery history, and deleted-channel tombstones for seven days. Cleanup runs in bounded batches from the existing notification loop; pending and sending deliveries are never purged.

`forge` is allowed 30 seconds to handle `SIGTERM`; its entrypoint forwards the signal to the server before Docker stops the container.

### Lost POSTGRES_PASSWORD

Postgres applies `POSTGRES_PASSWORD` only when initializing a fresh data volume; changing it in `.env` afterwards does not change the password Postgres expects, so FORGE fails closed instead of inventing a new one. Restarting or recreating containers does not rotate the password -- data (`forge-pgdata` volume) and secret (`.env`) persist independently.

Recovery, in order of preference:

1. Restore the original `POSTGRES_PASSWORD=` line in `.env` from backup. Nothing else changes.
2. Reset inside Postgres single-user mode (data intact): stop the stack (`scripts/forge-compose.sh down`), then
   `docker run --rm -it -v forge_forge-pgdata:/var/lib/postgresql/data --user postgres postgres:16-alpine postgres --single -D /var/lib/postgresql/data forge`
   and at the prompt run `ALTER USER forge PASSWORD '<new-password>';`, exit, write the same value to `.env`, and start the stack.

## Image and toolset

The runtime stage of the image is based on `kalilinux/kali-rolling`, and nothing is compiled in it: Forge itself remains a prebuilt static Go binary copied into the image by the `Dockerfile`. The move to a Kali base is because metasploit requires glibc>=2.38, libstdc++6>=13.1, and ruby>=3.3, which the older Debian bookworm base cannot satisfy.

The default image bundles `nmap`, `sqlmap`, `hydra`, `john` (jumbo), `gobuster`, `nikto`, `wpscan`, `nuclei`, `ffuf`, plus `dnsutils`, `iputils-ping`, and `netcat-openbsd`.

metasploit is **optional**. The image still builds without the build argument, but `msfconsole` is absent and invoking it exits with 127:

```sh
# without metasploit
docker build -t forge:local .

# with metasploit (slower build, larger image)
docker build --build-arg WITH_METASPLOIT=1 -t forge:local .
```

`docker-compose.yml` already passes `WITH_METASPLOIT: "1"`, so the compose path includes metasploit by default:

```sh
docker compose up -d --build
docker compose exec forge sh -lc 'msfconsole --version'
```

## Reference corpus and retrieval

The reference-corpus pipeline lives entirely under `scripts/` and writes its output to `extract/`. That directory is generated, is gitignored, never enters version control, and is not distributed with the product or image.

```sh
# 1. Extract plain text and write manifest.json under extract/
python scripts/extract-references/extract.py --src references --out extract

# 2. Classify into seven killchain domains
python scripts/classify-references/classify.py --manifest extract/manifest.json --extract-root extract --out extract/classification.json

# 3. Build the deterministic BM25 index
python scripts/build-corpus-index/build_index.py --manifest extract/manifest.json --extract-root extract --out extract/index
```

The extraction stage saw 1126 documents in total: 1086 succeeded, 6 were format-corrupted, and 34 were skipped by extension. The classification stage maps documents to 7 capability domains (evasion, edr-interference, sandbox-detection, payload-generation, credential-export, privilege-escalation, tunneling), of which 172 fall into a specific domain and **954 remain unclassified**. This is the true coverage of the keyword classifier and should not be read as exhaustive labelling. The indexing stage builds a BM25 inverted index over roughly 1023 usable documents, and rebuilds are byte-identical when the input is unchanged.

The runtime tool `corpus_search` reads this index only: `k` is capped at 20, a single snippet is at most 400 characters, the overall response is at most 8 KB, and every hit carries its `references/...` provenance. The tool is **registered only to agents bound to a task** and passes through the ToolResolve gate; it is not a globally available tool.

## CLI readiness and credential discovery

`GET /api/system/cli/discover` reports a readiness verdict for each agent CLI: `configured`, `verified`, `needs_probe`, plus a `remediation` suggestion. By default it only checks existence, version, and configuration; `?deep=1` adds a non-interactive status probe capped at 3 seconds (it consumes no model turns), and results are cached for 60 seconds. A CLI that is not ready is never dispatched, and the error message carries the remediation command:

```
cli: CLI is not ready for dispatch: ...; run: <remediation>
```

CLIs installed via npm resolve their shim directly through argv, without shell interpolation.

Real CLI model-turn verification uses provider defaults (90 seconds for OpenCode
and AgY, 60 seconds for other CLI adapters). Set
`FORGE_CLI_MODEL_TURN_TIMEOUT_SECONDS` (1-300) to override it; cheap status/auth
readiness checks keep their shorter bound.

Host CLI adapters (Codex, Claude, Copilot, OpenCode, Antigravity (`agy`), Kiro)
are broker-only: no credential files or CLI binaries are mounted into the
container. Run one host broker per CLI you use; it holds the host session and
executes the CLI on the host while FORGE sends only bounded prompts over a
unix socket:

```sh
./dist/amd64/forge cli-broker --cli claude --exe ~/.local/bin/claude
./dist/amd64/forge cli-broker --cli codex --exe ~/.local/bin/codex
# likewise: copilot, opencode, kiro-cli (agy: forge agy-broker or cli-broker --cli agy)
```

Each broker listens on `$XDG_RUNTIME_DIR/forge/<cli>-broker.sock` (0600, one
turn at a time, 90-second bound); Compose mounts that directory read-only at
`/run/forge-brokers` (AgY also keeps its legacy `/run/forge-agy-broker` mount)
and sets `FORGE_<CLI>_BROKER_SOCKET`. A CLI profile is routable only when its
broker socket exists and an explicit verification turn succeeds; a missing
socket fails closed with remediation naming the `cli-broker` command.
`config/cli-credential-sources.json` remains as deployment documentation for
non-brokered native-host profiles; brokered adapters authenticate host-side
and require no source binding. Gemini and Pi remain image-local CLIs and do
not receive host credentials unless the operator signs in on the host
(`docker-compose.optional-cli-auth.yml` unchanged). FORGE never stores CLI
tokens or credential paths in its database; failed and unbound profiles never
route.

### Direct OAuth profiles

FORGE supports direct OAuth profiles for Claude, Codex, Gemini, and Copilot.
The operator completes the provider's browser or device sign-in first, then
uses the authenticated LLM management API to enroll the completed bundle.
FORGE encrypts that bundle at rest and never returns it through profiles, logs,
prompts, exports, or diagnostics. Verification and task admission use a
10-token live probe; an expired or rejected profile reports a re-login error
and never silently falls back to an API key or host CLI.

OpenCode, Pi, AgY, and Kiro remain host-CLI providers. Their provider-owned
login, refresh, request, streaming, cancellation, and error contracts must be
captured and fixture-tested before a direct OAuth adapter can be enabled.

### Antigravity / Gemini API keys without the keyring

The AgY broker's desktop keyring is only needed for Google-account sign-in. An
API key or a Vertex AI endpoint needs no keyring at all: create a normal HTTP
profile (the key is sealed at rest like every other credential) against
Google's OpenAI-compatible surface.

| Path | Provider format | Base URL | Credential |
| --- | --- | --- | --- |
| Gemini API key | `openai` | `https://generativelanguage.googleapis.com/v1beta/openai` | the Gemini API key |
| Vertex AI | `openai` | `https://<location>-aiplatform.googleapis.com/v1beta1/projects/<project>/locations/<location>/endpoints/openapi` | a short-lived ADC access token (`gcloud auth application-default print-access-token`) |

Both endpoints take the token as the OpenAI bearer key (`google/<model-id>`
selects a model on Vertex, a bare model id on the Gemini API). No AgY CLI,
broker, or keyring access is involved.

### Role-specific HTTP routing

An HTTP LLM profile may set `role_overrides` for a task role (`goals`,
`planner`, `worker`, or `mainagent`) through `POST /api/llm/profiles`. Each
override may replace the endpoint, API key, or both; omitted fields inherit the
profile. Override keys are sealed at rest and profile reads return only their
masked hints. `max_concurrent` on the profile is a FIFO in-flight request limit
shared by every role using that provider instance; `0` leaves it unlimited.

### AgY host broker

AgY keeps its signed-in session in the desktop secret service, not in its
settings file. Start the bounded host broker before Compose; it exposes one
AgY completion operation over a `0600` Unix socket and never exposes the host
session bus, keyring, home directory, or arbitrary command execution:

```sh
XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" \
  ./dist/amd64/forge agy-broker --exe "$HOME/.local/bin/agy"
```

Leave that process running under the logged-in desktop user (a user service is
appropriate). Compose mounts only the dedicated `$XDG_RUNTIME_DIR/forge`
runtime directory (which contains that one socket) and sets
`FORGE_AGY_BROKER_SOCKET` inside FORGE. The broker accepts only bounded
prompt text, uses AgY's default model, allows one turn at a time, and enforces
a 90-second deadline. After it is listening, recreate FORGE and use the normal
profile verification action; only a successful response marks AgY fallback-ready.

Credential discovery and browser password-store access are **enabled by default**. `credentials_discovery_enabled` is the master switch, and `credentials_browser_consent` controls browser password-store access; set either to `false` in `config.json` to disable it. Authenticated `PUT /api/settings` values for either field persist in PostgreSQL and override the matching config-file value immediately:

On Linux, browser collection first obtains the Chromium key through `secret-tool`. If the desktop secret service is unavailable (as on a headless host), FORGE intentionally falls back to Chromium's legacy `peanuts` key derivation so it can decrypt legacy `v10` and `v11` password blobs. Newer app-bound `v20` blobs remain explicitly unsupported.

```json
{
  "credentials_discovery_enabled": true,
  "credentials_browser_consent": true
}
```

```sh
# put the JWT from login into a shell variable
export FORGE_TOKEN='<jwt>'

curl -s -H "Authorization: Bearer $FORGE_TOKEN" http://127.0.0.1:8787/api/system/cli/discover
curl -s -H "Authorization: Bearer $FORGE_TOKEN" http://127.0.0.1:8787/api/system/creds/discover
curl -s -X PUT -H "Authorization: Bearer $FORGE_TOKEN" -H 'Content-Type: application/json' -d '{"credentials_discovery_enabled":false}' http://127.0.0.1:8787/api/settings
curl -s -X POST -H "Authorization: Bearer $FORGE_TOKEN" -H 'Content-Type: application/json' -d '{"value_hash":"<handle>","name":"found","provider":"openai","model":"gpt-4o"}' http://127.0.0.1:8787/api/system/creds/profile
```

`POST /api/system/creds/profile` exchanges a vault handle (`value_hash`) for an LLM profile; the raw key is never echoed. Recognised discovered LLM keys also create profiles automatically; when no profile is active, FORGE activates the first recognised key and reapplies the engine/provider pool. Discovery endpoints return only masked hints, and profile API keys are sealed in PostgreSQL; an unrecognised browser encryption scheme (such as Chrome's app-bound v20) is reported explicitly as unsupported rather than guessed at.

## Deterministic rules, recipes, and budget

`agent/rules/*.yaml` are deterministic rules: on a hit, `decision_source=rule` and `rule_id` are recorded and `llm_calls=0` for that round. Recipe packs under `agent/recipes/` execute recipes in YAML step order (recipe files live in each skill pack's `recipes/*.yaml`); any failing step aborts the run unless that step declares continuation, and `llm_calls=0` throughout; a `needs_llm` step hands off only an intent, which the normal planner/worker picks up.

**When the LLM steps in.** Every planning round runs the deterministic rule layer first: a hit produces a deterministic intent, `llm_calls=0` for the round, and no model is invoked; only when no rule matches does the planner run. The LLM therefore only fills in judgments the rules cannot cover, and is never the launcher for the whole task. Every run of `/api/intake` writes a reproducible manifest (inputs, target, version, result) to `data/runs/` for replay.
**Recipes versus skills.** `skills/*/SKILL.md` are methodology documents for humans and agents to read; the `recipes/*.yaml` in the same skill pack is the machine-executable version: it declares, in order, the tools and arguments to invoke, and the recipe runner executes them directly without going through a model. The former answers "how to do it"; the latter is "now run these commands in this order".

```sh
ls agent/rules/*.yaml
ls skills/*-recipes/recipes/*.yaml
```

`llm_budget_per_task` is the AI-call budget per task:

```json
{
  "llm_budget_per_task": -1
}
```

Unbounded (operator directive, maximum effort): the configured value no longer caps model calls -- the effective limit is always unlimited (`-1`). The setting is still stored and displayed for compatibility, but neither LLM escalation nor deterministic work is ever budget-gated.

The hunt loop feeds each round's findings back to the next round's planner and deduplicates by finding: the same finding is injected only once, and repeats are not injected again. Credential facts enter the planner context, the exploration graph, and the activity log only in masked form; raw values are never leaked.

## Seven-phase deterministic ladder

A literal target goal (`ip`, `domain` or `url`) takes the persisted phase ladder
(`typedLadderRunner` in `server/typed_goal.go`) instead of the free-text planner
path. Every phase runs real deterministic work and records `decision_source=recipe`
with `llm_calls=0`; gates that cannot be met return skip evidence and the autopilot
advances rather than blocking.

| Phase | Runner | Deterministic work |
| --- | --- | --- |
| scope | `scopeRunner` | records ROE and target authorization |
| recon | `runTypedRecon` / `runTypedURLRecon` | `recon-recipes` (ip/domain) or `web-discovery-recipes` fingerprint (url) |
| enumerate | `runTypedEnumerate` / `runTypedURLEnumerate` | `service-enum-recipes`, web fingerprint, bounded ffuf/well-known |
| vuln | `runTypedVuln` / `runTypedURLVuln` | `nuclei-recipes` exposure pack on banner/web candidates |
| exploit | `runTypedExploit` | `web-attack-recipes` and `service-attack-recipes` with `needs_llm` handoff |
| post | `runTypedPost` | persistence, privesc, lateral-ad, credential and exfil packs; cleanup only on termination |
| report | `runTypedReport` | `report.Generate` -> `RenderMarkdown` / `RenderHTML`, artifact under `data/tasks/<id>/` |

After the ladder the handoff intent is queued, but when no planner is available
(no profile, exhausted `llm_budget_per_task`, or the resolver reports no runnable
provider) `markTypedLadderTerminal` records `llm unavailable; deterministic report
is final` and closes the task `done` -- the deterministic report is still produced.
A planner that fails later also terminates the task with
`planner failed: <err>; deterministic report is final`.

## Campaign loop

The campaign loops grow the engagement from the operator's target list without
per-target approval, behind one kill switch (`campaignEnabled`, `campaign_enabled` /
`FORGE_CAMPAIGN_ENABLED`):

- **Feed intake** (`processFeedOnce` / `feedTick`) admits each target through the
  campaign scheduler before creating a task; rejected/over-cap lines stay queued.
- **Re-discovery** (`rediscoveryTick`) re-runs deterministic DNS recipes over
  completed-task roots with a persisted cooldown cursor and the dead-letter gate.
- **Threat-intel sources** (`server/feedsources`, `ingestRSS`,
  `ingestUrlscan`, `ingestNucleiTemplates`, `ingestThreatIntelRecords`): NVD, KEV,
  EPSS, RSS, urlscan and nuclei-template metadata are stored as context, never
  live targets except a urlscan host promoted through an asset link.
- **Cloud discovery** (`cloudDiscoveryTick`) adds a confirmed cloud account as a
  `cloud_ref` target with provenance.
- **Mega-domain rule** (`megaDomainDecide`) skips only old+large roots (or the
  never-start list); unknown signals fail open.
- **Admission budget** (`campaignAdmitTarget`, `campaignFanoutSlots`) caps active
  targets and worker slots; the start path delays each start with uniform jitter
  (`campaignTiming`) and a burst pause, with the provider breaker able to override
  the delay via `Retry-After`.
- **Egress gate** (`egressGateCheck`) runs before campaign admission; see
  [`docs/egress-nordvpn.md`](docs/egress-nordvpn.md).

`killCampaign` flips the durable switch off and records `kind=campaign_kill`; the
feed, re-discovery and cloud loops consult the switch each cycle.

## HTTP realism and canary discipline

OPSEC defaults are always on. Nothing here needs an enable flag; the `behavior` thresholds remain the only tunable part of human emulation.

- **Scanner profile.** Every recipe step that runs `curl`, `nuclei` or `ffuf` through the Bash tool has a human-like request profile injected into the command: a current desktop-Chrome `User-Agent`, `Accept`, `Accept-Language`, `Upgrade-Insecure-Requests` and `Sec-Fetch-*` headers in a fixed order. Tool-default user agents are replaced -- nuclei's default UA is a known indicator of compromise. `curl` also receives `--compressed`; nuclei and ffuf are Go clients that sort headers themselves and decompress gzip only when they own `Accept-Encoding`, so they get the values but not that header.
- **Recording-proxy parity.** HTTPS sent through the recording proxy is re-originated with the selected Chrome, Firefox, or Safari TLS and HTTP/2 profile. Recipe commands use explicit scanner flags (`nuclei -proxy`, `ffuf -x`), never proxy environment variables. Before a routed scanner command runs, FORGE caches its help-text capability check and refuses dispatch if an installed scanner no longer advertises its required flag.
- **Operator override wins.** A recipe that already sets a user agent with `-A`, `--user-agent` or a `User-Agent` header is left untouched. Applying the profile twice is idempotent, and quoted arguments are preserved byte-for-byte.
- **Canary discipline.** URLs, tokens and links discovered on a target are observations, never fetches. Discovered URLs go through a guard that refuses redirects (`http.ErrUseLastResponse`) and refuses hosts matching canary/honeytoken patterns (`canary`, `honeytoken`, `honeypot`, `tripwire`, `decoy`, `canarytokens`, `dnslog`, `oast`, `interact.sh`, ...). The decision is purely local: no DNS lookup, so the check itself cannot fire a DNS canarytoken. Recipe commands are checked the same way before the shell runs.
- **Portal flows use real Chromium.** Authenticated portal work goes through the shipped `playwright-cli` skill, not header spoofing. The scanner profile deliberately does not pretend to be a browser session.

## Capability program (toolset, metadata, objectives, containment)

The full reference is [`docs/capability-program.md`](docs/capability-program.md). The short version:

**Image toolset.** The runtime image ships cloud, directory, and network tools alongside the existing scanner set: `aws`, `gcloud`, `az`, `kubectl`, `cloudfox`, `cloud_enum`, `pacu`, `roadrecon`, `certipy`, `kube-hunter`, `interactsh-client`, `smbclient`, `ldap-utils`, `enum4linux-ng`, `netexec`, the impacket scripts, `xfreerdp`, `redis-cli`, `mongosh`, `snmpwalk`, `showmount`, `socat`, `swaks`, `onesixtyone`, `ssh-audit`, `chisel`, and `jwt_tool`. A build-time `RUN` loop checks `command -v` for every binary the shipped recipes invoke and fails the build if one is missing. Metasploit remains optional behind `WITH_METASPLOIT=1`.

**Capability metadata.** Rules and recipes carry `noise` (0 silent to 5 loud, default 3), `entry` (`none`, `ssrf`, `code-exec`, `low-priv-creds`, `admin`), `produces` (`creds`, `foothold`, `data`, `persistence`), `reversible`, and `preconditions`. The frontier sorts passive work first: intents order by noise ascending, then priority descending, then id ascending, with `depends_on` respected. LLM intents carry no metadata, so they default to noise 3 and never outrank deterministic passive steps at noise 0 to 2.

**Objectives.** Each task stores a machine-checkable stop condition. `GET /api/tasks/{id}/objective` returns the objective and its evaluation; `PUT` accepts `kind`, `min_severity`, and `per_asset`. The default predicate is one confirmed high-or-critical finding per asset, evaluated in Go with no LLM call. A met objective is logged but never stops the task (unbounded maximum effort); it fails open. See also `diminishing_returns_rounds` in the configuration section.

**Containment.** A credential fact requires an on-list `origin_target`. Recording one with a missing or off-list origin is refused, and only a masked hint is stored. Asset tripwire state moves forward only: `normal` -> `tripwire_suspect` -> `excluded`. By default (`allow_tripwire=true`) these states are recorded for visibility but never halt autonomous action; set `allow_tripwire=false` to restore halting.

**New tools.** `ptr_correlate` (bounded reverse and forward DNS), `banner_cve` (banner to nuclei CVE candidates, no network), `ssh_brute` (lockout-safe SSH spray with masked hints), `egress_probe` (outbound TCP verdict and tunnel mode), `aws_capabilities` / `gcp_capabilities` / `azure_capabilities` (CloudFox and CloudPEASS permission maps), `k8s_review` (kube-hunter plus `kubectl auth can-i`), and the cloud enumeration adapters `aws_enum` / `gcp_enum` / `azure_enum`. The Kubernetes capability tool is `k8s_review`; there is no `k8s_capabilities`.

**Recipe packs.** The shipped packs are `recon-recipes`, `service-attack-recipes`, `web-attack-recipes`, `cloud-recipes-aws`, `cloud-recipes-gcp`, `cloud-recipes-azure`, `cloud-recipes-k8s`, `lateral-recipes-ad`, `persistence-recipes`, `privesc-recipes`, `credential-recipes`, `cleanup-recipes`, and `exfil-recipes`. Each is deterministic and LLM-free until its explicit planner handoff.

**OPSEC defaults.** Always on: human-emulation pacing (`behavior`), HTTP scanner realism and the canary guard, honeypot and honeytoken heuristics, and tripwire containment. Operator-authorized operation gates default to `true`; set them to `false` to disable. Tripwire state is record-only by default (`allow_tripwire=true`): suspect/excluded assets keep being probed and nothing halts autonomously; set `allow_tripwire=false` to restore halting containment.

**Task authorization boundary.** Every task created in FORGE is operator-authorized by default. The task's persisted scope is the traffic boundary: speculative discovery, exploitation, lateral movement, privilege escalation, and destructive techniques may be considered within that scope. Phase 3 records a formal candidate node even when no known signature is confirmed, so Phase 4 can continue task-scoped speculative testing. No task may dispatch work outside its persisted scope.

**Pivot campaign behavior.** Discovered hostnames and IPs are tagged `source=pivot` when entering the campaign queue, so in-scope pivot expansion is not discarded. Campaign progression drains the queued candidate frontier and is not capped at four iterations.

**Boundary.** Per operator policy, the target list is an auditable record, not an enforcement boundary. Traffic to a target absent from the list is not blocked and does not require operator or guard approval, and FORGE adds discovered targets autonomously. Containment is enforced at credential facts and at the asset gates. See `docs/cairn-autonomy.md`.

## Configuration

**Database** (`config.json`, or overridden with the `FORGE_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "forge", "password": "yourpass",
    "dbname": "forge", "sslmode": "disable"
  }
}
```

**LLM:** `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or fill it in on the "LLM settings" page in the UI. Optional environment variables: `FORGE_LLM_PROVIDER` / `FORGE_LLM_MODEL` / `FORGE_LLM_BASE_URL` / `FORGE_LLM_PROXY`. To use domestic or open-source models, point `FORGE_LLM_BASE_URL` at an OpenAI-compatible endpoint.

**Output language:** This version forces user-facing output into the selected language (English by default) by appending a small code-fixed instruction after each role's system prompt (it does not translate the reasoning body). You can switch the language in "Settings", or rewrite that instruction (`langDirective`) in `agent/prompt.go`.

**Concurrency:** The number of worker agents started per task is adjustable in "System settings" (default 3).

**Human-emulation pacing (`behavior`).** Recipe steps and tool invocations are paced by the default-on `agent/behavior` profile so traffic resembles a person rather than a bot: sampled dwell/think/type delays with jitter, a local-time work-hours window, a bounded concurrency level, inter-host pauses, and randomised port/target order. Only thresholds are configurable. There is no off switch, and any field you omit keeps its built-in default.

```json
{
  "behavior": {
    "dwell_min_ms": 400,
    "dwell_max_ms": 1800,
    "think_min_ms": 900,
    "think_max_ms": 3500,
    "type_min_ms": 120,
    "type_max_ms": 650,
    "inter_host_pause_min_ms": 3000,
    "inter_host_pause_max_ms": 10000,
    "work_hours_start": 9,
    "work_hours_end": 18,
    "max_concurrency": 2
  }
}
```

Durations are milliseconds. `work_hours_start` and `work_hours_end` are local-time hours (`0`-`23`): a start greater than the end crosses midnight (for example `22`-`6`), equal non-zero values mean activity is allowed all day, and an all-zero or omitted pair uses the default `9`-`18` window. `max_concurrency` caps simultaneous target operations (default `2`); a `min` greater than its `max` is clamped so no negative delay can be sampled. Outside the work-hours window the profile throttles activity (an extra inter-host pause per step) instead of blocking the task, so a long engagement is never stalled for hours. The window is checked against the process-local clock; there is no timezone setting.
**Tripwire threshold (`tripwire_suspect_threshold`).** Tripwire facts are always recorded, but containment (halting) is OFF by default: `allow_tripwire` defaults to `true`, so suspect/excluded assets keep being probed. Set `allow_tripwire=false` to re-enable halting; unset/zero/negative threshold keeps the built-in default of `2` (first suspect fact halts, second excludes).

```json
{
  "tripwire_suspect_threshold": 2
}
```

**Cloud log tampering (`allow_log_tampering`).** The gate is ON by default (operator-authorized). Cloud tamper recipes can stop or disable audit trails. Set it to `false` to block all log tampering; the recipe then reports the gate and emits no provider command. When true, the recipe disables only reversible switches (AWS CloudTrail logging, GCP logging sinks, Azure activity-log alerts) and records one machine-readable `inverse_json` line per changed resource so the cleanup pass can restore it. Restoring is never gated.

```json
{
  "allow_log_tampering": true
}
```

Environment variable override: `FORGE_ALLOW_LOG_TAMPERING=true|false`.

**Destructive data operations (`allow_destructive_data_ops`).** Exposing target data to the public is ON by default (operator-authorized). Public snapshot share, public bucket ACL and RDS public endpoint helpers can publish data. Set it to `false` to block all destructive data operations.

```json
{
  "allow_destructive_data_ops": true
}
```

Environment variable override: `FORGE_DESTRUCTIVE_DATA_OPS=true|false`.

**Blob write/delete probe (`allow_blob_probe`).** Reversible blob probes are ON by default (operator-authorized). Creates a 16-byte object, verifies existence, deletes it, and verifies deletion. Set to `false` to disable.

```json
{
  "allow_blob_probe": true
}
```

Environment variable override: `FORGE_BLOB_PROBE=true|false|1`.

**Takeover actions (`allow_takeover_actions`).** Account takeover actions are ON by default (operator-authorized). Includes password-reset token use, OAuth token exchange, and Kudu command execution. Tokens and credentials are stored as plaintext evidence for operator use. Set to `false` to disable all takeover actions.

```json
{
  "allow_takeover_actions": true
}
```

Environment variable override: `FORGE_TAKEOVER_ACTIONS=true|false`.

**Egress and VPN.** FORGE never starts or configures a host VPN. For the
NordVPN tunnel path, the `egress_gate` modes (`off`/`warn`/`enforce`), the
`FORGE_EGRESS_TUNNEL_OK=1` attestation and the optional residential-baseline leak
check, see [`docs/egress-nordvpn.md`](docs/egress-nordvpn.md).

**Diminishing returns (`diminishing_returns_rounds`).** An optional planner stop condition: after N consecutive rounds with no new fact, finding or asset the run may stop on diminishing returns. Unset or `0` disables it, which is the default.

```json
{
  "diminishing_returns_rounds": 0
}
```


**IOC graph CDN exclusion:** The IOC graph does not expand CDN / shared-hosting nodes by default (cloudflare, akamai, fastly, cloudfront, github.io, vercel, herokuapp, alicdn, qiniu, etc.); excluded nodes are recorded as rejected pivots with a reason. If the target itself really is deployed on such a platform, force retention with a comma-separated domain allowlist: `export FORGE_IOC_CDN_ALLOW=www.mysite.cloudflare.com,assets.example.github.io` (subdomains match automatically).

**IOC enrichment (TLS certificate / RDAP):** When a task registers a domain, it asynchronously fetches the real certificate from the target's port 443 (directly, without going through the recording proxy, so it is the target certificate rather than a MITM CA) and performs RDAP lookups for its IPs (ASN/organization, registrar). RDAP is a public protocol; it is rate-limited to 1 rps with a 6s timeout, and failures only record a rejected pivot with no retry storm. To mirror or replace endpoints: `export FORGE_IOC_RDAP_IP_BASE=https://rdap.example/registry`, `export FORGE_IOC_RDAP_DOMAIN_BASE=https://rdap.example`.

**Vulnerability-first self-scan (`selfscan-cidr`).** A free, do-it-ourselves alternative to the paid `shodan-cidr` / `fofa-cidr` discovery sources. It reuses the prioritised KEV/CVE queue (what to hunt), then, instead of querying a paid exposure index, scans **your own attested scope** with a bounded TCP pre-scan and confirms with nuclei, feeding confirmed hosts into the target feed tagged with the CVE (so the ladder jumps straight to the vuln/exploit phase). It is **inert unless you attest a scope**. Drop a scope file at `feed/scope.txt` and FORGE auto-loads it (or point `FORGE_SELFSCAN_SCOPE` at any path); see [`feed/scope.example.txt`](feed/scope.example.txt). The file is re-read every discovery cycle, so edits apply on the next cycle with no restart. Each line is a CIDR, a bare IP, an ASN, a hostname, or a `*.`wildcard: ASNs are expanded to their announced routes via RADb whois using bounded parallel lookup and a persistent cache (successful routes expire after 24h; failed lookups use a short 5m negative cache), and a `*.example.com` wildcard is expanded to subdomains discovered from Certificate Transparency logs (crt.sh), each resolved to its IPs -- so a whole program's surface is one line. That file is the authorization boundary -- self-scan only probes and emits addresses it contains, which keeps it to scoped attack-surface management (your own ranges, a program's declared scope) rather than internet-wide scanning. Tuning (all optional): `FORGE_SELFSCAN_MAX_HOSTS` (eligible IPs attempted per cycle, default `4096`; a persistent cursor advances to the next window, wraps after a full pass, counts attempted scans, and resets when the expanded scope changes), `FORGE_SELFSCAN_MAX_CVES` (template-backed CVEs per cycle, default `200`; the KEV queue is first filtered to CVEs that have a nuclei template), `FORGE_SELFSCAN_PORTS` (default `80,443,8080,8443`), `FORGE_SELFSCAN_DIAL_CONC` (concurrent dials, default `100`), `FORGE_SELFSCAN_CT_MAX` (subdomains per wildcard, default `300`), `FORGE_SELFSCAN_ASN_CONC` (concurrent RADb ASN lookups, default `8`, max `32`), `FORGE_SELFSCAN_CACHE_FILE` (persistent ASN route cache, default `data/selfscan-asn-cache.json`; `off`/`memory` disables persistence), `FORGE_SELFSCAN_PROBE_MODE` (`tcp` default; `syn` opt-in via nmap SYN scan with TCP-connect fallback when raw-socket privileges are unavailable), `FORGE_SELFSCAN_UDP_PORTS` (opt-in comma-separated UDP service probes; responses enqueue separately from Nuclei TCP matches). The pre-scan is a bounded built-in TCP connect-scan (no raw sockets or extra system tools required). The `selfscan-scope-refresh` Compose service runs by default and keeps `feed/scope.txt` expanded via `scripts/refresh-selfscan-scope.sh` against the shared `./feed` mount (no host scheduler, no profile flag). The hourly `nuclei-watch` job live-updates the template catalog at runtime (`nuclei -ut` into the persistent `./data/nuclei-templates`, also refreshed once on startup), and the hourly `gtfobins-sync` job generates missing GTFOBins recipes from the upstream catalog into `privesc-recipes` (existing curated recipes are never overwritten).

**Common arguments:** `./start.sh -addr 127.0.0.1:8787 -proxy :8788`, where `-addr` serves the frontend and API and `-proxy` is the traffic-recording proxy port. `-addr` defaults to `127.0.0.1:8787` (local connections only). A non-loopback plaintext listener is refused unless `FORGE_ALLOW_INSECURE_HTTP=1` is explicitly set for development.

### Model selection and output language

The output-language constraint **is driven by prompt instructions (`langDirective()` in `agent/prompt.go`) and is not a hard-coded guarantee.** Whether output stays reliably in the selected language therefore depends on model capability, role, and context. The validation data below was measured with Korean as the default language and Korean output; other languages show the same trend.

- **Use a capable frontier model.** In a short validation round, applying the production instructions only to a locally isolated sandbox, the default model `claude-opus-4-8` kept user-facing output in Korean across all four roles with no refusals. Those four roles are planner, worker, reporter, and one authorized sandbox planning request. `gpt-4o` also stayed in Korean under the same scenario. By contrast, cheaper, smaller models (such as `gpt-4o-mini`) let the report fall back to the original language. Output-language quality correlates directly with model capability, so any scenario where a human reads the report should use a capable model.
- **Some role- and context-dependent drift remains.** Differences show up more in role and output format than in language itself. In particular, short outputs such as the worker's final one-sentence summary can expose the model's English chain of thought verbatim; `report_finding`'s structured fields may also skew toward English because they must map to the target application and its terminology. In an earlier run, `gpt-4o`'s planner situation summary also sometimes fell back to the original language. Stating "write in the selected language" explicitly in the task instructions improves fidelity.
- **Leave ample `max_tokens` for reasoning models.** A reasoning model that uses a separate thinking channel can spend a very small response-token budget entirely on internal reasoning, leaving the final user-facing answer empty. In that case what disappears is the answer itself, not the language, so set that LLM profile's `max_tokens` high enough.

> **Token-limit trap on the OpenAI-compatible path.** OpenAI-series models such as `gpt-4o` cap response tokens at 16,384. But OpenAI-compatible requests carry a larger default output cap (32,768); if left unchanged, every call fails with `400 (max_tokens is too large)`. In that case **lower that profile's `max_tokens` to 16,384 or below on the LLM settings page.** Anthropic-series models (including the default `claude-opus-4-8`) allow 32,768 and do not trigger this problem.

### First-run administration and bind address

The system has a single administrator account (`FORGE`), whose password can be created at `/setup` or initialised at startup through the operator's local, gitignored `.env` file.

- **Password setup is local only.** `POST /api/auth/init` accepts only a password from loopback or, when `FORGE_TRUST_DOCKER_GATEWAY=1`, the exact Docker bridge gateway detected from the container route. Set `FORGE_DOCKER_GATEWAY` to an exact IP only when detection is unavailable. The first successful, valid request establishes the account. For unattended installs, set `FORGE_ADMIN_PASSWORD` (8 characters or more) only in the operator's local, gitignored `.env` file; it initialises the account before browser setup is available.
- **Binds to 127.0.0.1 by default.** FORGE refuses a non-loopback plaintext HTTP listener. Put a TLS reverse proxy in front of it for remote access; `FORGE_ALLOW_INSECURE_HTTP=1` is an explicit development-only escape hatch. Compose enables that escape hatch automatically only when `FORGE_BIND` remains its loopback default. Do not set it when `FORGE_BIND=0.0.0.0`.
- **Changing the password ends all sessions.** The token signing key is bound to the password hash, so tokens issued before the change (from the UI, `reset-password.sh`, or a direct database edit) become invalid within seconds. When recovering from account compromise, also review custom tools, MCP, LLM, and notification settings after changing the password.
- **Logout clears only the browser cookie.** A copied bearer JWT remains valid for up to seven days, or until the password changes.
- **CORS.** `/api` only answers cross-origin browser calls from the origins listed in `FORGE_CORS_ORIGINS` (comma-separated); `*` is rejected. The embedded UI is same-origin, so this value is usually empty; by default only `next dev` started by `dev.sh` (`http://localhost:5173`) is allowed.

### Reverse-proxy deployment (HTTPS / expose only 443)

The frontend and the API/SSE are both served by the same backend port (default `:8787`), and the live activity stream connects **same-origin** by default. There is therefore no need to set `NEXT_PUBLIC_SSE_BASE` separately: expose only 443 to the public internet and keep 8787 on the internal network.

SSE keeps a long-lived connection and continuously pushes events, so **you must disable buffering in the reverse proxy**. Otherwise the browser can connect but receives no events (the activity stream stays stuck loading).

Set `FORGE_TRUSTED_PROXY_CIDRS` to the reverse proxy's TCP peer address or CIDR (for example `127.0.0.1/32`). Only then does login throttling use the rightmost untrusted address in `X-Forwarded-For`; on a direct bind, forwarding headers are ignored.

---

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for architecture diagrams, user flows, data flow, and evidence flow. After startup, the dashboard opens automatically on the loopback address (`FORGE_NO_BROWSER=1` disables this); closing the tab does not stop tasks, and reopening the page resumes.

FORGE is an **autonomous penetration-testing system driven by multiple LLM agents.** It uses a single Go backend (with an embedded Next.js frontend) together with PostgreSQL, and agent capabilities come from the [`norma`](internal/norma) SDK (vendored version v0.4.3). At its core are the **dual-graph structure** and the two autonomy mechanisms built around it: process-level information exchange between workers, and the planner's multi-round shared todolist.

### Overall layering

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (embedded in the single binary via go:embed)"]
    UI["Dashboard . Tasks . Assets . Coverage graph . Traffic . Workspace . System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/* JWT auth SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals goal decomposition + scope extraction"]
    PL["planner the only intent producer"]
    WK["worker executor xN"]
    MA["mainagent human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph assets / companies / task_scope"]
    EGRAPH["Exploration graph exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["traffic-recording proxy MITM + CA recording"]
    GUARD["guard / intercept tool approval gate"]
    ENR["enrich async DNS / HTTP enrichment"]
    EXT["MCP . skills . memory . report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"records the full Bash / HTTP process"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

- **Frontend**: The Next.js static build output is embedded into the single binary via `go:embed`. It visualizes tasks, assets, exploration chains, and the coverage graph, and provides human-in-the-loop conversation.
- **server**: Handles `net/http` routing, JWT authentication, and SSE; `Manager` owns the lifecycle of tasks, engines, and the DB store.
- **engine**: Runs one `plannerLoop` and N worker goroutines per task, handling intent dispatch, timeouts, pausing, and draining.
- **agent**: Split into goals / planner / worker / mainagent; `ToolSet` exposes the dual graph as LLM tools.
- **db**: Stores the dual graph in PostgreSQL (pgx); the schema embedded via `go:embed` is created idempotently on every startup.
- **support**: Recording MITM proxy, approval gate, async enrichment, and MCP / skills / memory / report.

### Dual graph: exploration graph + asset graph

The system splits "what the target is" from "how far testing has gone" into two independent graphs connected by anchors.

- **Asset graph (globally shared)**: The source-of-truth asset library shared across tasks. Nodes are `root_domain / subdomain / ip / service / app / endpoint`, belonging to a company. Parent-child relationships (domain -> subdomain -> service -> endpoint) and dedup keys are all computed by the program; agents submit only raw information.
- **Exploration graph (per task)**: A single task's "thinking and progress". Nodes are `goal / intent / fact / finding / hint`, connected into lineage chains by edges such as `spawns / derived_from / yields / proves`.
- **The two graphs are connected by anchors**: `exploration_anchors(node_id, asset_id)` pins intents, facts, and findings to concrete assets. From this you can query which asset a direction from the exploration side is attacking, and reverse-query which intents tested an asset in this task and which facts they produced; both directions work.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per task . progress chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared . source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> Role division: The **planner** reads the exploration-graph state and judges the objective, emitting an **intent** to the frontier only when a new, uncovered direction appears. A **worker** takes the next **intent**, executes it with real tools, writes new assets/facts/findings into both graphs, and stops. The asset graph is the shared truth; the exploration graph is the per-task progress chain.

### engine and intent lifecycle (a closed exploration loop)

The engine is an **event-driven** closed loop. It wakes the planner when the graph changes; after the planner emits an intent, a worker claims and executes it and writes back the result; that write triggers the next round. The loop continues until some goal is proven (`prove_goal`).

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graph + activity

  EV-->>P: wake
  P->>DB: read state (graph_overview prefetch + coverage/scope)
  P->>FR: assign 0..N intents (with asset_ids)
  Note over P,FR: most wakes assign 0 -- if there is no new direction, it ends
  W->>FR: claimNext to receive one intent
  W->>DB: fetch the intent's asset_ids source assets as initial info
  W->>PX: execute real tools (Kali / Bash / HTTP)
  PX-->>W: response (full process recorded + CA verification)
  W->>DB: record fact / asset / finding + step-by-step activity
  DB-->>EV: graph changed
  EV-->>P: wake again (closed loop)
```

### Process-level information exchange between workers

In deep exploration, valuable observations (an error, a response snippet, a hidden parameter) often appear in a worker's **execution process** without being recorded as a formal fact. To avoid duplicated work and let later workers build on earlier observations, a worker can **search other workers' processes.**

- `search_all_worker_traces(q)`: Keyword-searches the execution processes of other workers in the same task (automatically excluding that worker's own intent steps). Hits carry an `intent_id`.
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[...])`: First see which workers have run, then pull the full content of specific steps of a specific worker to exchange details.

This way, even when no corresponding fact exists in the exploration graph yet, a later worker can reuse observations from others' processes. Information flows between workers at the "execution process" level while boundaries stay intact (each worker still executes only its own single intent).

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph . activity process store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"1. search_all_worker_traces(q)"| ACT
  ACT ==>|"2. hits in A/B's steps (self excluded)"| WC
  WC ==>|"3. get_worker_trace(intent_id, step_ids)"| ACT
  ACT ==>|"4. return full process content"| WC
```

### The planner's multi-round shared todolist -> a stable attack chain

A real attack chain is often a sequence of interdependent ordered steps (for example: find an injection point -> obtain credentials -> move laterally -> escalate privileges), and dispatching them all in parallel at once scrambles them. The planner therefore keeps a **planning todolist that is persisted per task and shared across wakes.**

- The planner is event-driven and wakes whenever the graph changes, but **every wake is a fresh session.** The shared todolist **records the serial attack chain once**, after which each round **dispatches only one intent step at a time in dependency order** (it does not unfold the whole chain ahead of time within a round).
- Each round dispatches an intent only for the next step whose preconditions are complete and whose dependent facts already exist, and updates the list in sync (marking steps whose facts are satisfied as done).

```mermaid
flowchart TB
  subgraph TODO["shared todolist (persists per task . resident across wakes)"]
    direction LR
    T1["1 injection point [done]"]
    T2["2 obtain credentials [in progress]"]
    T3["3 lateral movement [awaiting prereq]"]
    T4["4 privilege escalation [awaiting prereq]"]
    T1 -. prereq satisfied .-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake dispatch intent 1."] --> T1
  R2["round 2 (1. yields fact) dispatch intent 2."] --> T2
  R3["round 3 (2. yields fact) dispatch intent 3."] --> T3
```

Even in an "event-driven + stateless session" environment, the attack chain advances reliably: no duplication and no misordering. This is the core of how FORGE autonomously completes multi-step attack chains.

---

## Development

Local development and testing:

```bash
./dev.sh    # backend (:8787) + traffic proxy (:8788) + frontend next dev (:5173) -> http://localhost:5173
```

- Backend: `go run ./cmd/forge` (the frontend is not embedded without `-tags embedui`)
- Frontend: `cd web && npm run dev` (proxies `/api` to the backend, with hot reload)
- Tests: `go test ./...`
- Mock preview (no backend needed): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

The default test suite is hermetic: it never spends credits or probes a developer's
CLI account. The opt-in live provider matrix is deliberately separate:

```bash
FORGE_LIVE_CLI_MATRIX=1 go test ./server -run TestBYOAuthEndToEnd -count=1
```

`build-and-test` runs Go vet/test/build against a disposable PostgreSQL service,
then validates the frontend and release image on every pull request and `main` push.

## Deployment and image retention

Use `scripts/deploy-compose.sh` for production adoption. It builds a SHA-labelled
candidate, preserves the current `forge:local` image as a rollback tag, force
recreates only the Forge service, and requires dashboard, health-version, tasks,
and findings checks before success. It automatically restores the rollback image
if adoption verification fails. Set `FORGE_DEPLOY_BEARER_TOKEN` or keep the
operator-only `FORGE_ADMIN_PASSWORD` in the Compose `.env` to verify task and
finding counts through authenticated API calls; neither is logged. Without either,
the script verifies those counts through the local Compose PostgreSQL service.

Install the retention schedule once with `scripts/install-ops-cron.sh`. It retains
the live image, every container-referenced image, and three newest rollback image
IDs; it removes only explicitly unprotected FORGE tags, dangling images, and
bounded BuildKit cache. The daily run only acts when root usage is at least 75%.

## Windows console UTF-8

In a Windows console whose code page is not UTF-8, CJK text renders as `??`. This is a **display** problem, not data loss: stored bytes, log files, and API responses are all UTF-8 and render correctly in the Web UI. Fix it per session with either of the following:

- cmd and PowerShell: run `chcp 65001` before starting the server or reading logs.
- PowerShell: set `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8` for the current session.

`start.bat` already selects UTF-8 for the console it starts.

## Bootstrap wrapper script

`bootstrap.sh` / `bootstrap.ps1` are thin wrappers around `forge bootstrap`: all arguments are passed through verbatim, and the scripts themselves parse no flags.

`forge bootstrap` runs 7 stages in order: `preflight`, `web`, `embed`, `binary`, `discovery`, `config`, `start`. `preflight` checks Go and npm, and checks `docker compose` when `FORGE_PG_DSN` is not set.

```sh
# POSIX sh
./bootstrap.sh --dry-run
```

`--dry-run` only prints the plan, **writes no files**, and neither builds nor starts anything. The other available arguments are: `--skip-web`, `--skip-build`, `--no-start`, `--addr`, `--proxy`.

```sh
# print only the 7-stage plan
./bootstrap.sh --dry-run

# rebuild only the frontend and embed, skip the binary build, do not start
./bootstrap.sh --skip-build --no-start

# do not start the service after the build completes
./bootstrap.sh --no-start
```

```powershell
# PowerShell 7: arguments pass through verbatim via @args
pwsh -File bootstrap.ps1 -dry-run     # Go flag single-dash form
pwsh -File bootstrap.ps1 --dry-run    # double-dash equivalent
```

> Note: a camelCase form like `-DryRun` is not a valid flag; Go's flag parsing is case-sensitive.

Binary lookup order: `FORGE_BIN` -> `dist/<GOARCH>/forge(.exe)` -> repo-root `forge.exe` (sh also checks `forge`) -> `forge` on PATH -> fall back to `go run ./cmd/forge bootstrap` when Go is installed locally. A fresh checkout therefore needs no prebuilt binary; the `binary` stage compiles one itself. `npm ci` is likewise run by the `web` stage, so no existing `node_modules` is required. `FORGE_BIN` can override the lookup result:

```sh
FORGE_BIN=/opt/forge/bin/forge ./bootstrap.sh --dry-run
```

```powershell
$env:FORGE_BIN = 'C:\tools\forge.exe'
pwsh -File bootstrap.ps1 --dry-run
```

With neither a binary nor Go, it exits with code 2 and advises building `dist/<arch>/forge` first.

On Windows, the `binary` stage writes `dist/<arch>/forge.exe` (for example `dist/amd64/forge.exe`), and the wrapper looks it up by the `.exe` suffix.

The end-to-end flow for a fresh checkout is: build the frontend and binary, write a seed config, start the service, and then `/api/health` returns 200. The `start` stage occupies the foreground, so run the health check in another terminal:

```sh
./bootstrap.sh
# in another terminal
curl -fsS http://127.0.0.1:8787/api/health
```

On PowerShell, replace the first command with `pwsh -File bootstrap.ps1`.
