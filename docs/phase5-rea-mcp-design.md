# FORGE Integration Design: REA MCP Interoperability (Phase 5)

Status: design record only; each integration requires owner approval.

REA is an MIT reverse-engineering CLI and MCP reference. The preferred integration is
MCP interoperability rather than copying REA runtime code. If approved, expose only
analysis operations such as disassembly, strings, function enumeration, and evidence
export. Do not expose write or execution operations.

All targets remain subject to written authorization and scope rules. Any imported MIT
code must retain its original LICENSE and NOTICE, and credentials or analysis artifacts
must not be sent to an LLM without existing privacy controls.
