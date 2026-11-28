---
name: exfil-recipes
description: "Authorized data-collection pack: bounded discovery of configs, keys, databases, source and archives, sealed per-engagement transfer over the channel the egress fact allows (dns, icmp, https, chunked tunnel, cloud staging), with rate limiting and jitter, landing only in the evidence store."
---

# Exfil Recipes

## When to use

Use this pack on an authorized engagement after the foothold has discovered
in-scope data that must be collected as evidence, and after the egress probe has
recorded whether outbound TCP is open or filtered. The pack tags candidate
artefacts, packages them into bounded chunks, and hands channel execution to the
Go exfil engine. It never places artefact bytes in planner context, activity
summaries, chat, or reports.

## Prerequisites and authorization gate

- Every file, host, and network segment in the collection must already be in
  the operator's authorized target scope.
- The egress fact (`egress: open|filtered` plus internal reachability) must
  exist; without it the engine refuses to guess a channel.
- There is no separate approval step. The task's normal tool permission and
  guard hooks still apply to every step.
- Steps marked `needs_llm: true` stop the recipe and hand the decision to the
  planner. They are never executed as shell commands.

## Methodology

1. Confirm the artifact is in scope and is evidence for a recorded finding.
2. Run `exfil-data-discovery` to inventory candidate configs, keys, databases,
   source trees, and archives. It is bounded: it declares size/count limits,
   records name, size, and SHA-256 only, and prints no file contents.
3. Tag the selected artefacts for collection. Prefer the smallest artefact that
   proves the finding; skip secrets that are not needed as evidence.
4. Select the channel from the recorded egress fact: open egress uses https or
   cloud staging; filtered egress with an internal segment uses the chunked
   bind tunnel; otherwise dns with icmp as fallback.
5. Run `exfil-channel-transfer` to split a tagged artefact into bounded chunks
   and record per-chunk hashes. Channel delivery is performed by the Go engine
   with the per-engagement AES-GCM key, a rate limit, and jitter.
6. Run `exfil-cloud-staging` only when object storage is the chosen channel; it
   stages chunk metadata on the target and hands the upload to the planner.
7. Land the sealed artefact in the evidence store. Record only SHA-256, size,
   channel, and key id. The key itself never leaves the engine and never appears
   in a log or a recipe output.
8. Remove temporary chunk directories in the same engagement and record the
   cleanup.

## Safety limits

- Never print, return, or transmit plaintext artefact contents; outputs are
  names, sizes, hashes, and sealed chunks only.
- Never place artefacts or keys in planner context, activity summaries, or
  reports; the evidence store is the only landing zone.
- Bounded by construction: one artefact at most 16 MiB, chunks at most 64 KiB,
  at most 4096 chunks, at most three retries, and a per-chunk timeout.
- No approval gate is added and none is bypassed; guard denials are final.

## Placeholders

- `{host}` -- an in-scope host or foothold identifier.
- `{task_id}` -- the running task id, used to isolate temporary directories.
- `{objective}` -- the one-line collection objective supplied by the operator.
- `{domain}` -- the resolver zone for DNS-channel transfers.

## Provenance

- `references/02` internal-network operations corpus
- `references/03` data-collection and exfiltration corpus
