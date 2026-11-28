# 192.168.18.230 -- generic

- **Task**: 1
- **Operator**: FORGE
- **Generated**: 2026-11-02T01:54:38Z

## Executive Summary

- **Total findings**: 4

| Severity | Count |
| --- | --- |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 0 |
| OTHER | 4 |

## Goal

- **Objective**: confirmed_severity_per_asset (min severity high, 1 per asset)
- **Verdict**: NOT MET
- **Reason**: asset 1 has 0 confirmed high-or-higher findings; need 1

## Findings

### 1. [INFO] Exposed Swagger or OpenAPI Definition

- **ID**: 1
- **Status**: Unconfirmed
- **Severity basis**: unrated; no CVSS v4.0 assessment or analyst rationale

forge-swagger-openapi-exposed confirmed at http://192.168.18.230:19890/v2/api-docs

**Evidence excerpt:**

```
{"host":"192.168.18.230","matched_at":"http://192.168.18.230:19890/v2/api-docs","matcher":"","severity":"low","template_id":"forge-swagger-openapi-exposed"}
```

**False-positive gate:**

- severity has no CVSS v4 assessment or analyst rationale and is reported as unrated
- clean-state reproduction steps are required
- the minimal request or command is required
- before evidence is required
- after evidence is required
- no evidence artifacts recorded
- no chain of custody recorded
- independent re-run is not recorded
- negative control is not recorded

### 2. [INFO] Exposed Git Configuration

- **ID**: 2
- **Status**: Unconfirmed
- **Severity basis**: unrated; no CVSS v4.0 assessment or analyst rationale

forge-git-config-exposed confirmed at http://192.168.18.230:19890/.git/config

**Evidence excerpt:**

```
{"host":"192.168.18.230","matched_at":"http://192.168.18.230:19890/.git/config","matcher":"","severity":"medium","template_id":"forge-git-config-exposed"}
```

**False-positive gate:**

- severity has no CVSS v4 assessment or analyst rationale and is reported as unrated
- clean-state reproduction steps are required
- the minimal request or command is required
- before evidence is required
- after evidence is required
- no evidence artifacts recorded
- no chain of custody recorded
- independent re-run is not recorded
- negative control is not recorded

### 3. [INFO] Exposed Swagger or OpenAPI Definition

- **ID**: 3
- **Status**: Unconfirmed
- **Severity basis**: unrated; no CVSS v4.0 assessment or analyst rationale

forge-swagger-openapi-exposed confirmed at http://192.168.18.230:19890/openapi.json

**Evidence excerpt:**

```
{"host":"192.168.18.230","matched_at":"http://192.168.18.230:19890/openapi.json","matcher":"","severity":"low","template_id":"forge-swagger-openapi-exposed"}
```

**False-positive gate:**

- severity has no CVSS v4 assessment or analyst rationale and is reported as unrated
- clean-state reproduction steps are required
- the minimal request or command is required
- before evidence is required
- after evidence is required
- no evidence artifacts recorded
- no chain of custody recorded
- independent re-run is not recorded
- negative control is not recorded

### 4. [INFO] Missing HSTS and X-Frame-Options Headers

- **ID**: 4
- **Status**: Unconfirmed
- **Severity basis**: unrated; no CVSS v4.0 assessment or analyst rationale

forge-missing-security-headers confirmed at http://192.168.18.230:19890/

**Evidence excerpt:**

```
{"host":"192.168.18.230","matched_at":"http://192.168.18.230:19890/","matcher":"","severity":"low","template_id":"forge-missing-security-headers"}
```

**False-positive gate:**

- severity has no CVSS v4 assessment or analyst rationale and is reported as unrated
- clean-state reproduction steps are required
- the minimal request or command is required
- before evidence is required
- after evidence is required
- no evidence artifacts recorded
- no chain of custody recorded
- independent re-run is not recorded
- negative control is not recorded

## Evidence Appendix

_No evidence files were recorded._
