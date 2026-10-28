# FORGE Nuclei Exposure Templates

A small, self-authored set of nuclei templates for safe web-exposure checks.
The pack is curated for FORGE and ships inside the container image at
`/app/skills/nuclei-templates`.

## Provenance

Every template in this directory was written for FORGE. No files were copied,
downloaded, or derived from the public `nuclei-templates` repository or from
any other third-party template collection. There are no vendored template
trees and no upstream sync in this pack. The templates are distributed under
the same terms as the rest of the FORGE repository.

## What the pack checks

| Template | Check |
|---|---|
| `forge-git-config-exposed.yaml` | `/.git/config` is readable |
| `forge-dotenv-exposed.yaml` | `/.env` is readable |
| `forge-ds-store-exposed.yaml` | `/.DS_Store` is readable |
| `forge-directory-listing.yaml` | root directory index is enabled |
| `forge-phpinfo-exposed.yaml` | `phpinfo()` page is reachable |
| `forge-actuator-env-exposed.yaml` | Spring Boot `/actuator/env` is readable |
| `forge-actuator-health-exposed.yaml` | Spring Boot `/actuator/health` is readable |
| `forge-swagger-openapi-exposed.yaml` | `/v2/api-docs` or `/openapi.json` is readable |
| `forge-adminer-login-exposed.yaml` | Adminer login page is reachable |
| `forge-backup-file-exposed.yaml` | `index.php.bak` or `www.zip` is readable |
| `forge-cors-origin-reflected.yaml` | arbitrary Origin is reflected in ACAO |
| `forge-missing-security-headers.yaml` | HSTS and X-Frame-Options are absent |

## How they are loaded

Run the pack directly against a target list:

```sh
nuclei -t /app/skills/nuclei-templates -l targets.txt
```

In a checkout, point `-t` at `skills/nuclei-templates` instead. Validate the
pack without sending traffic:

```sh
bash scripts/validate-nuclei-templates.sh
```

## Using the full template collection

The curated `forge-*` pack above is self-authored and ships inside the image at
`/app/skills/nuclei-templates`. The image additionally clones the official
`projectdiscovery/nuclei-templates` collection at a pinned tag into
`/opt/nuclei-templates`, with the `forge-*` files merged in at
`/opt/nuclei-templates/forge/` so a single `-t` covers both.

`FORGE_NUCLEI_TEMPLATES` defaults to `/opt/nuclei-templates` in the image. Point
it at any other root to use a different set:

```sh
export FORGE_NUCLEI_TEMPLATES=/app/skills/nuclei-templates   # curated pack only
```

The recipe excludes `fuzz`, `fuzzing`, and `dos` tagged templates and caps the
run at 600 seconds so a broad collection stays bounded. The templates are never
committed to this repository; the Dockerfile clones them at build time.

## Safe-by-default rationale

- Every request is a single, deterministic `GET`. There are no `POST`, `PUT`,
  `DELETE`, or other state-changing verbs, no fuzzing payloads, no brute
  force, and no time-based blind checks.
- Matchers require both a successful status and a body or header signature
  specific to the exposed artifact, plus negative matches against generic
  HTML where a false positive is likely.
- The CORS probe uses the fixed, non-routable Origin
  `https://forge-cors-probe.example`, so it cannot be confused with real
  cross-origin traffic.
- The backup archive check matches the ZIP content type and magic bytes
  instead of downloading or unpacking the archive.
- The pack only reports evidence. It does not extract secrets, store
  responses, or reuse any value it finds.
