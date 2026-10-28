#!/usr/bin/env python3
"""Extract plain text from the read-only ``references/`` corpus.

Walks ``--src`` recursively in deterministic (relative POSIX path) order,
extracts supported formats, and writes one ``<original-name>.txt`` per
document into a mirrored tree under ``--out`` plus a deterministic
``manifest.json``.

Usage:
    python scripts/extract-references/extract.py --src references/02 --out out/02

No timestamps are written; re-running over unchanged input produces a
byte-identical manifest.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

SCHEMA_VERSION = 1

# Word's Quit() returns before WINWORD.EXE actually exits (observed ~3s linger),
# so close() waits on the captured PID instead of trusting the COM call.
WORD_EXIT_WAIT_SECONDS = 15.0
WORD_EXIT_POLL_SECONDS = 0.2
WORD_FORCE_KILL_WAIT_SECONDS = 2.0

# Extensions that are recognized but intentionally not extracted in this tool.
SKIPPED_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".ppt",
    ".pptx",
    ".xls",
    ".xlsx",
    ".xmind",
    ".asx",
}

TEXT_EXTENSIONS = {".txt", ".md"}
HTML_EXTENSIONS = {".html", ".htm", ".mhtml"}


def configure_stdout() -> None:
    """Make console output UTF-8 safe on Windows (CJK file names)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def normalize_text(text: str | None) -> str:
    """Light normalization: strip trailing spaces per line, max 2 blank lines."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    blank_run = 0
    for line in text.split("\n"):
        line = line.rstrip(" \t")
        if line == "":
            blank_run += 1
            if blank_run > 2:
                continue
        else:
            blank_run = 0
        lines.append(line)
    return "\n".join(lines).strip("\n")


def sanitize_error(exc: BaseException, src_path: Path) -> str:
    """One-line error text, truncated, without absolute source/user paths."""
    message = " ".join(str(exc).split())
    candidates = {
        str(src_path),
        src_path.as_posix(),
        src_path.as_posix().replace("/", "\\"),
    }
    for candidate in sorted(candidates, key=len, reverse=True):
        if candidate:
            message = message.replace(candidate, "<src>")
    # Fallback: redact any remaining Windows absolute path.
    message = re.sub(r"[A-Za-z]:[\\/][^\s\"'<>]*", "<path>", message)
    return message[:200]


def extract_pdf(path: Path) -> tuple[str, dict]:
    import fitz  # PyMuPDF

    document = fitz.open(str(path))
    try:
        if document.page_count <= 0:
            # Truncated/damaged PDFs can open with a repaired but empty xref.
            raise ValueError("PDF contains no readable pages (damaged or truncated)")
        chunks = [page.get_text() for page in document]
        return "\n\n".join(chunks), {"pages": document.page_count}
    finally:
        document.close()


def extract_docx(path: Path) -> tuple[str, dict]:
    import docx
    from docx.oxml.ns import qn
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    document = docx.Document(str(path))
    paragraphs = 0
    chunks: list[str] = []
    # Iterate body children in document order so tables stay where they belong.
    for child in document.element.body.iterchildren():
        if child.tag == qn("w:p"):
            paragraphs += 1
            chunks.append(Paragraph(child, document).text)
        elif child.tag == qn("w:tbl"):
            table = Table(child, document)
            for row in table.rows:
                cells = [
                    " ".join(p.text for p in cell.paragraphs).strip()
                    for cell in row.cells
                ]
                chunks.append("\t".join(cells))
    return "\n".join(chunks), {"paragraphs": paragraphs}


def extract_html(path: Path) -> tuple[str, dict]:
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(path.read_bytes(), "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return soup.get_text("\n"), {}


def extract_plain_text(path: Path) -> tuple[str, dict]:
    data = path.read_bytes()
    for encoding in ("utf-8-sig", "gb18030", "latin-1"):
        try:
            return data.decode(encoding), {"encoding": encoding}
        except UnicodeDecodeError:
            continue
    # latin-1 never fails; kept as an explicit last resort.
    return data.decode("utf-8", errors="replace"), {"encoding": "utf-8-replace"}


def word_process_alive(pid: int) -> bool:
    """True while ``pid`` is still running; an unopenable PID counts as exited."""
    import win32api
    import win32con
    import win32process

    try:
        handle = win32api.OpenProcess(
            win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid
        )
    except Exception:
        return False
    try:
        return win32process.GetExitCodeProcess(handle) == win32con.STILL_ACTIVE
    except Exception:
        return False
    finally:
        try:
            win32api.CloseHandle(handle)
        except Exception:
            pass


def word_pid_listed(pid: int) -> bool:
    """True while the OS still lists the PID; exited processes linger briefly."""
    try:
        import win32process

        return pid in win32process.EnumProcesses()
    except Exception:
        return True


class WordSession:
    """One lazily-created Word COM instance for the whole run."""

    def __init__(self) -> None:
        self._app = None
        self._pid: int | None = None
        self._com_initialized = False

    def app(self):
        if self._app is None:
            import pythoncom
            import win32com.client

            pythoncom.CoInitialize()
            self._com_initialized = True
            application = win32com.client.DispatchEx("Word.Application")
            application.Visible = False
            application.DisplayAlerts = 0
            self._app = application
            self._pid = self._capture_pid(application)
        return self._app

    def remember_pid(self) -> None:
        """Capture the PID as soon as this instance owns a window."""
        if self._pid is None and self._app is not None:
            self._pid = self._capture_pid(self._app)

    @staticmethod
    def _capture_pid(application) -> int | None:
        """PID behind this run's own DispatchEx instance, else None (never guessed)."""
        import win32process

        # Word exposes no Application.Hwnd; its document window belongs to the
        # same process, so it is the equivalent handle on the same instance.
        handles = []
        for attribute in ("Hwnd", "ActiveWindow"):
            try:
                value = getattr(application, attribute)
                if attribute == "ActiveWindow":
                    value = value.Hwnd
                handles.append(value)
            except Exception:
                continue
        for hwnd in handles:
            try:
                pid = int(win32process.GetWindowThreadProcessId(hwnd)[1])
            except Exception:
                continue
            if pid > 0:
                return pid
        return None

    @staticmethod
    def _wait_for_pid_exit(pid: int, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            # Both oracles: the exit code catches termination, the process table
            # catches a still-listed PID (and a transient query failure).
            if not word_process_alive(pid) and not word_pid_listed(pid):
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(WORD_EXIT_POLL_SECONDS, remaining))

    def _ensure_pid_exited(self, pid: int) -> None:
        if self._wait_for_pid_exit(pid, WORD_EXIT_WAIT_SECONDS):
            return
        if not word_pid_listed(pid):
            return
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/F", "/T"],
                capture_output=True,
            )
        except Exception:
            pass
        self._wait_for_pid_exit(pid, WORD_FORCE_KILL_WAIT_SECONDS)

    def close(self) -> None:
        application = self._app
        self._app = None
        if application is not None:
            try:
                application.Quit()
            except Exception:
                pass
            try:
                del application
            except Exception:
                pass
        gc.collect()
        pid = self._pid
        if pid is not None:
            self._ensure_pid_exited(pid)
            # Only cleared once the wait finished: an interrupt keeps it so the
            # outer finally's close() retries the wait/kill.
            self._pid = None
        if self._com_initialized:
            try:
                import pythoncom

                pythoncom.CoUninitialize()
            except Exception:
                pass
            self._com_initialized = False


def extract_doc(path: Path, word: WordSession) -> tuple[str, dict]:
    application = word.app()
    document = None
    try:
        document = application.Documents.Open(
            str(path.resolve()),
            ConfirmConversions=False,
            ReadOnly=True,
            AddToRecentFiles=False,
        )
        word.remember_pid()
        return document.Content.Text or "", {}
    finally:
        if document is not None:
            try:
                document.Close(0)
            except Exception:
                pass


def collect_files(src: Path) -> list[tuple[str, Path]]:
    """All regular files under ``src`` sorted by relative POSIX path."""
    entries: list[tuple[str, Path]] = []
    for root, dirs, names in os.walk(src, followlinks=False):
        dirs.sort()
        for name in names:
            path = Path(root) / name
            relative = path.relative_to(src).as_posix()
            entries.append((relative, path))
    entries.sort(key=lambda item: item[0])
    return entries


def process_file(
    relative: str,
    path: Path,
    out_root: Path,
    word: WordSession,
    src_root: Path,
) -> dict:
    extension = path.suffix.lower()
    document = {
        "file": relative,
        "format": extension.lstrip("."),
        "status": "failed",
        "chars": 0,
        "text_file": "",
        "reason": "",
        "error": "",
    }

    if extension in SKIPPED_EXTENSIONS:
        document["status"] = "skipped"
        document["reason"] = "unsupported-format"
        return document

    if extension == ".pdf":
        handler = lambda p: extract_pdf(p)  # noqa: E731
    elif extension == ".docx":
        handler = lambda p: extract_docx(p)  # noqa: E731
    elif extension == ".doc":
        handler = lambda p: extract_doc(p, word)  # noqa: E731
    elif extension in HTML_EXTENSIONS:
        handler = lambda p: extract_html(p)  # noqa: E731
    elif extension in TEXT_EXTENSIONS:
        handler = lambda p: extract_plain_text(p)  # noqa: E731
    else:
        document["status"] = "skipped"
        document["reason"] = "unsupported-format"
        return document

    try:
        raw_text, extra = handler(path)
        text = normalize_text(raw_text)
        text_file = relative + ".txt"
        target = out_root / text_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
        document.update(extra)
        document["status"] = "ok"
        document["chars"] = len(text)
        document["text_file"] = text_file
    except Exception as exc:  # one bad file must never abort the batch
        document["status"] = "failed"
        document["error"] = sanitize_error(exc, src_root)

    return document


def display_source_root(src: Path) -> str:
    try:
        return src.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except (ValueError, OSError):
        return src.as_posix()


def write_manifest(out_root: Path, source_root: str, documents: list[dict]) -> None:
    documents = sorted(documents, key=lambda item: item["file"])
    counts = {
        "total": len(documents),
        "ok": sum(1 for d in documents if d["status"] == "ok"),
        "failed": sum(1 for d in documents if d["status"] == "failed"),
        "skipped": sum(1 for d in documents if d["status"] == "skipped"),
    }
    manifest = {
        "schema": SCHEMA_VERSION,
        "source_root": source_root,
        "counts": counts,
        "documents": documents,
    }
    payload = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    (out_root / "manifest.json").write_text(payload, encoding="utf-8", newline="\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract plain text from references/ into a mirrored tree plus manifest.json."
    )
    parser.add_argument("--src", required=True, help="Source directory (read-only).")
    parser.add_argument("--out", required=True, help="Output directory (created if missing).")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Only process the first N files (sorted order), for smoke runs.",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress per-file progress.")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_stdout()
    args = build_parser().parse_args(argv)

    src = Path(args.src)
    out = Path(args.out)

    if not src.is_dir():
        print(f"fatal: --src is not a directory: {src}", file=sys.stderr)
        return 2
    if args.limit is not None and args.limit < 0:
        print("fatal: --limit must be >= 0", file=sys.stderr)
        return 2

    src_resolved = src.resolve()
    out_resolved = out.resolve()
    if (
        out_resolved == src_resolved
        or src_resolved in out_resolved.parents
        or out_resolved in src_resolved.parents
    ):
        print(
            "fatal: --src and --out must not overlap (source is read-only)",
            file=sys.stderr,
        )
        return 2

    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"fatal: cannot create --out directory: {exc}", file=sys.stderr)
        return 2
    if not out.is_dir():
        print(f"fatal: --out is not a directory: {out}", file=sys.stderr)
        return 2

    files = collect_files(src_resolved)
    if args.limit is not None:
        files = files[: args.limit]

    word = WordSession()
    documents: list[dict] = []
    interrupted = False
    try:
        try:
            for relative, path in files:
                document = process_file(relative, path, out, word, src_resolved)
                documents.append(document)
                if not args.quiet:
                    if document["status"] == "ok":
                        detail = f'{document["chars"]} chars'
                        if "pages" in document:
                            detail += f', {document["pages"]} pages'
                        if "paragraphs" in document:
                            detail += f', {document["paragraphs"]} paragraphs'
                        print(f'[ok] {relative} ({detail})')
                    elif document["status"] == "skipped":
                        print(f'[skipped] {relative} ({document["reason"]})')
                    else:
                        print(f'[failed] {relative}: {document["error"]}')
        except KeyboardInterrupt:
            interrupted = True
            print("\ninterrupted: writing partial manifest", file=sys.stderr)
        finally:
            word.close()
    finally:
        # Defensive: guarantees Word is gone even if something outside the loop raised.
        word.close()

    write_manifest(out, display_source_root(src), documents)

    if not args.quiet:
        counts = {
            "total": len(documents),
            "ok": sum(1 for d in documents if d["status"] == "ok"),
            "failed": sum(1 for d in documents if d["status"] == "failed"),
            "skipped": sum(1 for d in documents if d["status"] == "skipped"),
        }
        print(
            "done: total={total} ok={ok} failed={failed} skipped={skipped}".format(
                **counts
            )
        )

    return 130 if interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
