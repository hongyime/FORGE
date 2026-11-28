---
name: cloud-recipes-azure
description: "Task-bound Azure/Entra recipes for authorized engagements: managed-identity token harvesting (VM IMDS, App Service/Functions, Container Apps), app-registration client secrets and federated credentials, directory-role/RBAC/elevateAccess escalation, storage key/SAS and public-blob data access, Key Vault data-plane reads with a gated access-policy self-grant, Automation/Function/Logic App/VM/Lighthouse persistence, and last-resort diagnostic tampering gated by allow_log_tampering (default off, no-op when off)."
---

# Azure Recipes

## When to use

Use this pack after authorization when an engagement reaches an Azure control
plane or an Azure-hosted workload: a VM or App Service with a managed identity,
an operator-supplied ARM/Graph token, or a subscription where the task already
holds credentials. Every recipe is deterministic, carries no LLM step, declares
bounded timeouts and runs through the task's own tool invoker.

## Recipes

- `azure-mi-token-harvest` -- reads the VM IMDS endpoint
  (`Metadata: true`), App Service/Functions `IDENTITY_ENDPOINT` +
  `IDENTITY_HEADER`, and the Container Apps managed-identity endpoint. It prints
  token presence, expiry window and endpoint reachability, never the token or
  the IDENTITY_HEADER.
- `azure-app-registration-credentials` -- appends a client secret and a federated
  identity credential to a declared app registration, reporting counts and
  created/denied (N4-5 identity persistence).
- `azure-directory-role-escalation` -- assigns an Entra directory role, creates an
  Azure RBAC role assignment and calls tenant-level `elevateAccess` (N4-5).
- `azure-storage-data-access` -- reports the storage-account key count, mints an
  account SAS without printing it, and optionally flips a container to anonymous
  blob read. The public-access write is gated by `allow_destructive_data_ops`.
- `azure-keyvault-data-plane` -- counts Key Vault secrets, probes one secret's
  presence without printing its value, and optionally grants the declared
  principal get/list through a vault access policy, gated by
  `allow_destructive_data_ops`.
- `azure-persistence-backdoors` -- creates an Automation runbook/webhook, a
  Function App function key, a Logic App workflow, a VM extension/RunCommand and
  a Lighthouse delegation (N4-5).
- `azure-diagnostic-tamper` -- deletes a diagnostic setting and disables an
  activity-log alert. Gated by `allow_log_tampering`; with the gate off every
  step prints `log_tampering=gated` and exits 0 without running a provider
  command.

## Prerequisites and authorization gate

- `prior_state: [target-authorization-confirmed]` is mandatory; never run these
  recipes against a subscription or tenant outside the operator's target list.
- Recipes are task-bound: the engine executes them for the owning task through
  its tool invoker. They are not global tools.
- No guard/intercept approval gate applies to this pack. The authenticated API
  and the operator's target list remain the admission boundary; every step is
  written to the task's activity log.
- The target-side recipe (`azure-mi-token-harvest`) needs `curl` and host
  access. The control-plane recipes need `az` and working ARM/Graph credentials;
  failures degrade to a printed `denied` note because most steps are
  `continue_on_error: true`.
- **Destructive data operations are on by default for authorized tasks.** Set `allow_destructive_data_ops` to false to disable it; `allow_destructive_data_ops`
  must be `true` in `config.json` before the public-blob or access-policy step is
  generated. Leave it off unless the rules of engagement authorize exposing data.
- **Audit-evidence tampering is on by default for authorized tasks.** Set `allow_log_tampering` to false to disable it; `allow_log_tampering` must be
  `true` before a single tamper command is generated. Leave it off unless the
  rules of engagement authorize destroying audit evidence.

## Safety limits

- No credential value is ever printed: IMDS/App Service tokens are reported as
  `present`/`absent`, secrets as presence, storage keys as a count, SAS as
  `minted`, and app secrets/federated credentials as created/denied.
- Every step is bounded by `timeout_seconds`; listing steps cap their output.
- Persistence and escalation recipes declare `reversible: false`; the two gated
  recipes are no-ops with their gate off.
- Nothing outside the listed commands is executed and no step downloads a
  payload.

## Placeholders

- `{azure_subscription}` / `{azure_rg}` / `{azure_scope}` -- declared Azure scope.
- `{azure_principal_id}` / `{azure_role_template_id}` / `{azure_rbac_role}` --
  the principal, Entra role template and RBAC role to act with.
- `{azure_app_id}` / `{azure_federated_issuer}` / `{azure_federated_subject}` --
  app registration and workload-identity federation target.
- `{azure_storage_account}` / `{azure_container}` -- storage target.
- `{azure_keyvault}` -- Key Vault to read.
- `{azure_automation_account}` / `{azure_runbook}` / `{azure_function_app}` /
  `{azure_logic_app}` / `{azure_vm}` / `{azure_lighthouse_tenant}` -- persistence
  targets.
- `{azure_resource_id}` / `{azure_diagnostic_setting}` / `{azure_alert}` -- the
  diagnostic surface the tamper recipe may touch.
- `{allow_log_tampering}` / `{allow_destructive_data_ops}` -- config gates.

## Provenance

- Behaviour adapted from `references/CloudPEASS-main/AzurePEAS.py` and
  `src/azure/*` (permission and identity model), and the Azure sections of the
  reference corpus. The script is vendored under
  `capabilities/vendor/cloudpeass/` and executed by the host tool as a separate
  process; reference content is never imported into the binary and is never a
  build-time dependency.
