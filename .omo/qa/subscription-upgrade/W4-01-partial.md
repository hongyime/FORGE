# W4-01 - Sandbox posture self-check (partial)

Date: 2026-12-18.

## Delivered

- `cmd/forge-work/posture.go`: parses `docker inspect` JSON (single object or array) and reports every violation of the tool-container posture: privileged mode, `cap_drop` missing ALL, capabilities added back, no pids limit, no memory limit, writable rootfs without any tmpfs, and no-new-privileges missing. Nameless containers and non-container JSON are rejected.
- `forge-work posture [CONTAINER...]` (default `forge-forge-1`): read-only `docker inspect`, prints every violation per container, exits 1 (fail closed) on any violation or inspect failure, 0 only on PASS.
- `cmd/forge-work/posture_test.go`: hardened fixture passes; a fully violating fixture reports exactly the 7 expected violations; tmpfs satisfies the rootfs rule; malformed/empty/nameless JSON is rejected.

## Not delivered (why)

- Automatic in-runtime enforcement "before every tool container use" is not wired. FORGE runs tools inside its own single container (no per-tool containers, no docker socket mounted), so it cannot inspect itself the way the reference's per-execution sandbox does. Making the app fail closed on its own current posture would halt the deployment until `docker-compose.yml` is hardened and redeployed - an operator decision with live-stack impact that was not taken here.

## Verification

```
go vet ./cmd/forge-work -> clean
go test ./cmd/forge-work -run 'TestPosture' -> PASS (4 tests)
go build ./cmd/forge-work -> ok
./scripts/test-with-pg.sh -count=1 (full suite) -> db 41.3s, agent 3.5s, server 225.4s, evidence 2.2s, traffic 8.0s, cmd/forge-work 0.8s - all ok
```
