# Reference corpus classifier

Deterministic keyword classifier for the extracted reference corpus. It maps
every row in `extract/manifest.json` (including `failed` and `skipped` rows) to
exactly one of seven penetration-capability areas, or to `unclassified`, and
writes `extract/classification.json`.

No network access, no model calls, no randomness. Identical inputs produce
byte-identical output.

## Usage

```sh
python scripts/classify-references/classify.py
```

Defaults derive the repository root from this file:

- `--manifest` -> `<repo>/extract/manifest.json`
- `--extract-root` -> `<repo>/extract` (`text_file` values are relative to it)
- `--out` -> `<repo>/extract/classification.json`
- `--quiet` -> suppress the summary

```sh
python scripts/classify-references/classify.py \
  --manifest extract/manifest.json \
  --extract-root extract \
  --out extract/classification.json
```

Output is UTF-8 without BOM, LF line endings, `sort_keys=True`, and documents
sorted by `file`. No timestamps or machine-specific values are recorded.

## Rules (rules_version 2)

Areas: `evasion`, `edr-interference`, `sandbox-detection`,
`payload-generation`, `credential-export`, `privilege-escalation`, `tunneling`.

1. Each area has an English + Chinese term table in `KEYWORDS`
   (`classify.py`). Chinese terms are substring matches. ASCII terms are
   matched on alphanumeric/underscore boundaries; a few short acronyms (EDR,
   AMSI, ETW, SAM, UAC, ...) are case-sensitive.
2. A term found anywhere in the document path (directories + filename) is
   worth **3** points. A term found in the body is worth **1** point per
   occurrence, capped at **2** occurrences per term. Repeated occurrences of a
   single word therefore cannot classify a document on their own.
3. The winner must score at least **3** and be **strictly higher** than the
   runner-up. Otherwise the row is `unclassified` (`below-threshold` or
   `ambiguous`). A path-only single term (3 points) therefore classifies on
   its own when no other area scores; a body-only win needs at least two
   distinct terms (2 + 1), since one body term alone caps at 2.
4. Every manifest row appears exactly once. `failed`/`skipped` rows and rows
   whose text file is missing/empty are scored from the path only. A missing
   text file is recorded as `text_chars: 0` and never aborts the run.
5. A non-`unclassified` row always has `score >= 3` and a non-empty `matched`
   list. `unclassified` rows keep the best candidate score for diagnostics but
   have an empty `matched` list.

Reasons in the output:

- `path+body keyword match`, `path keyword match`, `body keyword match`
- `no-keyword-signal` -- body read, no term matched
- `no-text-no-path-signal` -- no text (failed/skipped/missing) and no path term
- `below-threshold` -- signals existed but best score < 3
- `ambiguous` -- best score >= 3 but tied with the runner-up

## Deliberate term choices

- Bare `360` and bare `password` are not terms; they generate large numbers of
  false positives (company name, password-reset web bugs). Specific compounds
  such as `360 antivirus`, `browser password`, `password book`, and `password hash` are used instead.
- `authorization bypass` / `vertical authorization bypass` / `horizontal authorization bypass` are treated as the web-layer form of
  privilege escalation. The corpus is dominated by web/IDOR reports, so this
  keeps the area meaningful; it is a documented taxonomy choice, not a claim
  that every IDOR is local root escalation.
- `sandbox-detection` also accepts anti-VM / environment-detection signals
  (`virtual machine`, `device fingerprint`, `behavior analysis`, `human verification`). The corpus contains little
  malware-sandbox literature, and these are the closest available signals.
- `tunneling` includes internal-network assessment and port
  forwarding/proxy terms. A network-programming reference that covers local
  port forwarding can therefore appear in this area.

## No LLM step

The broader plan mentioned an optional LLM pass for ambiguous documents. It is
not used: this repository has no provider credentials for the classifier, and
the pipeline must remain reproducible. Ambiguous and low-signal documents stay
in the `unclassified` bucket with an explicit reason. `unclassified` is a
terminal result, not an error.

## Maintenance

Edit `KEYWORDS` in `classify.py` to extend coverage. Bump `RULES_VERSION` when
a scoring or table change alters material output, then rerun and update any
recorded counts. The script never writes to `references/`, the manifest, or the
extracted `.txt` files.
