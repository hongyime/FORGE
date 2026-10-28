---
name: nuclei-templates
description: "Use for safe, non-destructive web-exposure detection with the curated FORGE nuclei pack: exposed .git, .env, .DS_Store, directory listing, phpinfo, Spring Boot Actuator, Swagger/OpenAPI, Adminer, backup files, CORS origin reflection, and missing security headers."
---

# Nuclei Exposure Templates

## When to use

Use this pack when an authorized task needs to confirm common web exposure
issues without exploitation: leaked configuration files, debug endpoints, API
definition documents, database admin logins, backup artifacts, permissive CORS,
or missing transport and framing headers.

Run it against an in-scope target list:

```sh
nuclei -t /app/skills/nuclei-templates -l targets.txt
```

Validate the templates before a run:

```sh
bash scripts/validate-nuclei-templates.sh
```

## Safety

- Only single, read-only `GET` requests are used. No state-changing verbs,
  fuzzing, brute force, or blind timing checks.
- Matchers require a specific body or header signature in addition to a 200
  status, and use negative HTML matches where relevant, to keep false
  positives low.
- Findings are indicators only. Do not extract, store, or reuse secrets or
  credentials discovered by these checks.
- The pack files are self-authored for FORGE. Do not replace them with the
  public nuclei-templates repository or any third-party template corpus.
- The operator must have an authorized target scope. The guard/intercept
  approval gate still applies to every command.
