# Reference corpus text extraction

Deterministic plain-text extraction for the read-only `references/` corpus.
The tool walks a source tree, extracts supported documents, and writes a
mirrored output tree plus a `manifest.json` describing every file it saw.

## Requirements

- Python 3.12
- `PyMuPDF` (`fitz`), `python-docx` (`docx`), `beautifulsoup4` (`bs4`)
- `pywin32` (`win32com`, `pythoncom`) and a local Microsoft Word install for
  legacy `.doc` files (COM automation)

No other dependencies are used.

## Usage

```sh
python scripts/extract-references/extract.py --src references/02 --out out/02
```

```sh
# Fast smoke run: first 10 files only, no per-file output
python scripts/extract-references/extract.py --src references/02 --out out/smoke --limit 10 --quiet
```

Flags:

| Flag | Meaning |
| --- | --- |
| `--src DIR` | Source directory. Required. Read only; never written to. |
| `--out DIR` | Output directory, created if missing. Must not overlap `--src` (neither nested inside it nor a parent of it). |
| `--limit N` | Process only the first `N` files in sorted order (smoke runs). |
| `--quiet` | Suppress per-file progress lines. |

Exit codes: `0` when the batch completes (even if individual files failed),
`2` for fatal setup errors (missing `--src`, un-creatable `--out`, `--out`
inside `--src`), `130` on Ctrl-C after writing a partial manifest.

## Behaviour

Files are processed in a deterministic order: relative POSIX path, sorted.
Every file is listed in the manifest, including skipped ones.

| Extension | Handling |
| --- | --- |
| `.pdf` | PyMuPDF `page.get_text()`; records `pages` |
| `.docx` | `python-docx` paragraphs and table cells in document order; records `paragraphs` |
| `.doc` | Word COM (one lazy instance for the whole run, `Quit()` in `finally`) |
| `.html`, `.htm`, `.mhtml` | BeautifulSoup, `script`/`style` dropped |
| `.txt`, `.md` | Decoded `utf-8-sig` -> `gb18030` -> `latin-1`; records `encoding` |
| `.png`, `.jpg`, `.jpeg`, `.ppt`, `.pptx`, `.xls`, `.xlsx`, `.xmind`, `.asx` | `status="skipped"`, `reason="unsupported-format"` |
| anything else | `status="skipped"`, `reason="unsupported-format"` |

## Output

- One `<original-filename>.txt` per extracted document under `--out`, mirroring
  the source tree. The `.txt` suffix is appended, so `foo.pdf` and `foo.docx`
  cannot collide (`foo.pdf.txt`, `foo.docx.txt`).
- UTF-8, no BOM. Text is verbatim apart from light normalization: trailing
  spaces per line are stripped and runs of 3+ blank lines collapse to 2.
- `--out/manifest.json`, UTF-8, sorted keys, no timestamps:

```json
{
  "schema": 1,
  "source_root": "references/02",
  "counts": {"total": 6, "ok": 4, "failed": 1, "skipped": 1},
  "documents": [
    {
      "file": "a/b.pdf",
      "format": "pdf",
      "status": "ok",
      "chars": 1234,
      "pages": 3,
      "text_file": "a/b.pdf.txt",
      "reason": "",
      "error": ""
    }
  ]
}
```

`documents` is sorted by `file`. `chars` is the length of the normalized text.
Per-format fields (`pages`, `paragraphs`, `encoding`) are additive to the core
schema. `error` is a short, path-sanitized message for `status="failed"`.

## Guarantees

- A corrupt or unreadable file yields `status="failed"` and does not abort the
  batch.
- Word is created lazily, once per run, and always quit and released, including
  on Ctrl-C.
- Re-running over unchanged input overwrites outputs and produces a
  byte-identical manifest.
- Nothing is ever written under `--src`; an `--out` that overlaps `--src` is rejected.
