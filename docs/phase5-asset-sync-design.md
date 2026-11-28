# FORGE Integration Design: Asset Synchronization (Phase 5)

Status: design record only; owner approval is required before implementation.

FORGE's asset graph remains the sole source of truth. A future ScopeSentry-compatible
adapter may perform incremental export or import, but it must not replace graph
deduplication or alter asset ownership. External synchronization is disabled by
default because it sends data off host.

Neither evaluated upstream project has a license suitable for code copying. The
approved approach is protocol and contract research only until licensing and owner
approval are resolved. Any future adapter must retain provenance, use explicit
credentials, audit each transfer, and have deterministic conflict handling.
