#!/usr/bin/env python3
"""Extract text from PPTX and PDF files (the formats the corpus pipeline skipped).

Uses python-pptx for PPTX (slides, tables, notes) and pypdf for PDF pages.
Writes one .txt per input and a manifest with per-file counts.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def extract_pptx(path: Path) -> str:
    from pptx import Presentation

    prs = Presentation(str(path))
    out: list[str] = []
    for idx, slide in enumerate(prs.slides, 1):
        out.append(f"\n--- slide {idx} ---")
        for shape in slide.shapes:
            if getattr(shape, "has_text_frame", False) and shape.text_frame:
                text = shape.text_frame.text.strip()
                if text:
                    out.append(text)
            if getattr(shape, "has_table", False) and shape.table:
                for row in shape.table.rows:
                    cells = [c.text.strip() for c in row.cells]
                    if any(cells):
                        out.append(" | ".join(cells))
        if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
            notes = slide.notes_slide.notes_text_frame.text.strip()
            if notes:
                out.append(f"[notes] {notes}")
    return "\n".join(out)


def extract_pdf(path: Path) -> str:
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    out: list[str] = []
    for idx, page in enumerate(reader.pages, 1):
        text = (page.extract_text() or "").strip()
        if text:
            out.append(f"\n--- page {idx} ---\n{text}")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("files", nargs="+")
    args = ap.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name in args.files:
        src = Path(name)
        if not src.is_file():
            manifest.append({"file": name, "status": "missing"})
            continue
        ext = src.suffix.lower()
        try:
            if ext == ".pptx":
                text = extract_pptx(src)
            elif ext == ".pdf":
                text = extract_pdf(src)
            else:
                manifest.append({"file": name, "status": "unsupported", "ext": ext})
                continue
        except Exception as exc:  # noqa: BLE001 - report per file
            manifest.append({"file": name, "status": "failed", "error": str(exc)[:200]})
            continue
        stem = src.stem.replace(os.sep, "_")
        dst = out_dir / f"{stem}.txt"
        dst.write_text(text, encoding="utf-8")
        manifest.append({
            "file": name,
            "status": "ok",
            "out": str(dst),
            "chars": len(text),
            "pages_or_slides": text.count("--- "),
        })
    (out_dir / "manifest.json").write_text(
        json.dumps({"files": manifest}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"total": len(manifest), "ok": sum(1 for m in manifest if m["status"] == "ok")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
