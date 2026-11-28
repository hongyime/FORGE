# Memory-safety and client-platform testing feasibility -- research (todo 42)

Date: 2026-11-01. Research only. Decision: **NO-GO** for this wave.

## Scope assessed

- Memory-safety / binary targets (asan/ubsan, fuzzing, crash triage).
- Desktop and mobile clients (Electron/native GUI, Android/iOS app bundles).
- IPC surfaces (D-Bus, named pipes, local sockets).

## Why NO-GO now

1. **No acquisition model.** FORGE's targets are network endpoints, cloud
   accounts and (optionally) operator-supplied URLs. Nothing in
   `server/intake.go`, `db/assets.go` or the phase ladder ingests source trees,
   binaries or app bundles. Running memory-safety work requires a source or
   binary artifact and build/harness context that the system does not have.
2. **No safe execution boundary for untrusted binaries.** The Docker image has
   scanner tooling, but no sandboxed build/fuzz runner or crash-artifact store
   equivalent to `evidence/store.go`; opening that surface needs a separate
   containment design.
3. **No finding taxonomy or evidence model yet.** Memory-safety findings need
   crash reproducers and sanitizer logs; the current `findings`/evidence model
   (traffic-bound) cannot represent those without a new artifact class.
4. **Effort is not bounded.** A first meaningful slice requires acquisition +
   sandbox + sanitizer harness + crash dedupe -- an L/XL effort compared with the
   M/S slices in the other research memos.

## Acquisition models compared

| Model | Meaningful? | Blocker |
| --- | --- | --- |
| Source ingestion (operator supplies repo/commit) | Yes, best signal | needs build system + sandbox + dependency/network policy |
| Binary fetch (operator supplies artifact) | Partial (triage only) | needs hash/verification + sandbox + symbol acquisition |
| Bug-bounty assets | No (authorization/scope varies per programme) | legal/ROE mapping not in FORGE's target list |

## If revisited: first bounded slice

1. Operator-supplied **binary triage** only: hash, `file`, `checksec`-style
   metadata, bounded `strings`/symbol scan, no execution. Insertion point:
   PhaseRecon/`runTypedRecon` extension or a worker-bound deterministic tool.
   Effort **S/M**.
2. Sandboxed `asan`/`ubsan` build + one fuzz target per supplied source tree
   (operator-supplied harness), with crash artifacts under
   `evidence/store.go`. Effort **L**.
3. Desktop/mobile/IPC surfaces only after an acquisition model is approved and
   a containment boundary exists. Effort **L/XL**.

## Decision

NO-GO for memory-safety/binary/desktop/mobile/IPC in this wave. Revisit when
the project approves a source/binary acquisition + sandbox model; the smallest
safe slice is the metadata-only binary triage above.
