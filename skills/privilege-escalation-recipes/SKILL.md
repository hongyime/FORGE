---
name: privilege-escalation-recipes
description: "Authorization-gated methodology for privilege and authorization-model testing: baseline roles and endpoints, build a test matrix, and hand exploitation decisions to the planner without changing state."
---

# Privilege Escalation Recipes

## When to use

Use this pack when an authorized web engagement needs to reason about its
authorization model: which roles exist, which endpoints enforce which checks, and
where a horizontal or vertical boundary is suspected. The pack baselines the
surface and produces a test matrix. It does not perform account takeover or
privilege-changing actions.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope and written
  permission for authorization testing, including the accounts and roles that may
  be used.
- The guard/intercept approval gate applies to every command. Denied approval is
  final.
- Steps marked `needs_llm: true` are handed to the planner and are not executed
  as shell commands.
- Only accounts explicitly provided for testing may be used; never create,
  modify, or take over an account.

## Methodology

1. Confirm the authorized scope, the test accounts, and the roles they represent.
2. Baseline each in-scope endpoint: status code, authentication requirement, and
   cache/redirect behavior, using read-only requests.
3. Build a role-by-endpoint matrix from the observed baseline and the documented
   role model.
4. Identify candidate boundaries: endpoints that accept object identifiers,
   tenant identifiers, or role fields.
5. For each candidate, state the expected enforcement point and the observable
   difference that would prove a gap, without exercising it.
6. Rank candidates by impact and by how safely they can be verified.
7. Hand the ranked matrix to the planner with a `needs_llm` step; the planner
   authorizes any verification request.
8. Record the baseline and matrix as evidence, redacting account identifiers.

## Safety limits

- Read-only by default: `GET`/`HEAD` metadata, status codes, headers. No
  state-changing requests, no writes, no deletes, no approval actions.
- Never modify another user's data, role, or permissions.
- Never take over an account, reuse another user's session, or test with
  accounts outside the authorized set.
- No brute force, credential stuffing, or authentication bypass.
- Stop immediately if a request appears to have changed state.

## Placeholders

- `{url}` -- an in-scope URL.
- `{role}` -- a role name explicitly provided for testing.
- `{object_id}` -- a test object identifier supplied by the operator.

## Provenance

- `references/05 SRC/越权/中国电信防控通行监管系统平台存在垂直越权.pdf`
- `references/05 SRC/越权/上海交通水平越权.pdf`
- `references/05 SRC/逻辑漏洞/角色权限缺陷逻辑.pdf`
- `references/03 实战报告/史上最详细!逻辑漏洞全方位总结.pdf`
- `references/02 SRC2/04-企业级未授权访问漏洞防御实践.pdf`
