# Kill-Chain Corpus Import Scope Check

Status: scope review only; this record does not import corpus material.

`references/02` through `references/05` are read-only source collections. The
repository policy authorizes extraction into models, search indexes, test fixtures, or
business data when an approved integration requires it. The source files themselves
must remain byte-for-byte unchanged and must never become runtime or build
dependencies.

Any approved extraction needs provenance, a defined destination, content-size and
license review, deterministic tests, and redaction for credentials or personal data.
The intended coverage includes evasion, EDR interference, sandbox probing, payload
generation, credential export, privilege escalation, and tunneling. This record does
not authorize traffic, payload execution, or a new storage system.
