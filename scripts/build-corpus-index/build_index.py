#!/usr/bin/env python3
"""Build a deterministic local BM25 index over the extracted reference corpus.

Reads ``extract/manifest.json``, indexes every ``status == "ok"`` row whose
``text_file`` exists and is non-empty, and writes two artifacts into
``extract/index``:

* ``bm25.json`` -- document table, BM25 parameters and an inverted index.
* ``manifest.json`` -- index metadata, statistics and input/output digests.

No network access, no third-party packages, no randomness, no timestamps:
identical inputs produce byte-identical output.  The builder never writes to
``references/``, the input manifest, or the extracted ``.txt`` files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from array import array
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "extract" / "manifest.json"
DEFAULT_EXTRACT_ROOT = REPO_ROOT / "extract"
DEFAULT_OUT = REPO_ROOT / "extract" / "index"

SCHEMA = 1
DEFAULT_K1 = 1.2
DEFAULT_B = 0.75
DEFAULT_MIN_DF = 2

# One pass over the text; CJK runs are matched whole so bigrams never straddle
# a script/latin boundary.
_CJK_CLASS = (
    "\u3040-\u30ff"  # Hiragana + Katakana
    "\u3400-\u4dbf"  # CJK Unified Ideographs Extension A
    "\u4e00-\u9fff"  # CJK Unified Ideographs
    "\uf900-\ufaff"  # CJK Compatibility Ideographs
    "\uac00-\ud7af"  # Hangul syllables
    "\U00020000-\U0002fa1f"  # CJK Unified Ideographs Extension B..F
)
TOKEN_RE = re.compile(f"[a-z0-9]+|[{_CJK_CLASS}]+")

TOKENIZER = (
    "lowercase; latin/digit runs of length >= 2 are terms; each CJK run "
    "(Han/Hiragana/Katakana/Hangul) contributes every character bigram, plus "
    "the single character when the run length is 1; no stemming, no stopwords"
)

JSON_SEPARATORS = (",", ":")


class BuildError(Exception):
    """A fatal input or configuration problem; the message is user-facing."""


def iter_tokens(text: str) -> Iterator[str]:
    """Yield index terms for ``text`` (see TOKENIZER for the exact rules)."""
    for match in TOKEN_RE.finditer(text.lower()):
        run = match.group(0)
        if run[0].isascii():
            if len(run) >= 2:  # single latin/digit characters are not terms
                yield run
            continue
        if len(run) == 1:
            yield run
        else:
            for index in range(len(run) - 1):
                yield run[index : index + 2]


def read_manifest(manifest_path: Path) -> tuple[bytes, dict[str, Any]]:
    """Return the raw manifest bytes (for the digest) and the parsed object."""
    if not manifest_path.exists():
        raise BuildError(f"manifest not found: {manifest_path}")
    if not manifest_path.is_file():
        raise BuildError(f"manifest is not a file: {manifest_path}")
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise BuildError(f"cannot read manifest {manifest_path}: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise BuildError(f"manifest is not UTF-8 ({manifest_path}): {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BuildError(f"manifest is not valid JSON ({manifest_path}): {exc}") from exc
    if not isinstance(data, dict):
        raise BuildError(f"manifest root must be a JSON object: {manifest_path}")
    if not isinstance(data.get("documents"), list):
        raise BuildError(f"manifest 'documents' must be a list: {manifest_path}")
    return raw, data


def select_documents(
    manifest: dict[str, Any], extract_root: Path
) -> list[tuple[str, str, Path]]:
    """Return ``(file, text_file, absolute_path)`` for indexable rows, sorted."""
    selected: list[tuple[str, str, Path]] = []
    skipped_rows = 0
    for row in manifest["documents"]:
        if not isinstance(row, dict) or row.get("status") != "ok":
            continue
        file_name = row.get("file")
        text_file = row.get("text_file")
        if not isinstance(file_name, str) or not isinstance(text_file, str):
            skipped_rows += 1
            continue
        if not file_name or not text_file:
            skipped_rows += 1
            continue
        path = extract_root / text_file
        try:
            if not path.is_file() or path.stat().st_size == 0:
                skipped_rows += 1
                continue
        except OSError:
            skipped_rows += 1
            continue
        selected.append((file_name, text_file, path))

    # `file` is unique in the input manifest; text_file is the tie-breaker so
    # ordering stays total even for a hypothetical duplicate path.
    selected.sort(key=lambda item: (item[0], item[1]))
    if not selected:
        raise BuildError(
            "no indexable documents: no 'ok' row has a non-empty text_file "
            f"under {extract_root}"
        )
    if skipped_rows:
        print(
            f"note: skipped {skipped_rows} 'ok' row(s) with a missing/empty text_file",
            file=sys.stderr,
        )
    return selected


def accumulate(
    selected: list[tuple[str, str, Path]],
) -> tuple[dict[str, array], list[int], int]:
    """Tokenise every document once, building compact postings and lengths.

    Postings are stored as a flat ``array('I')`` of alternating ``doc_id, tf``
    pairs, which keeps the working set small compared to list-of-list tuples.
    Documents are visited in ascending id order, so postings are already sorted.
    """
    postings: dict[str, array] = {}
    lengths: list[int] = []
    total_tokens = 0

    for doc_id, (_file_name, _text_file, path) in enumerate(selected):
        text = path.read_text(encoding="utf-8", errors="replace")
        term_freq: dict[str, int] = {}
        doc_tokens = 0
        for term in iter_tokens(text):
            doc_tokens += 1
            term_freq[term] = term_freq.get(term, 0) + 1
        del text

        total_tokens += doc_tokens
        lengths.append(doc_tokens)
        for term, freq in term_freq.items():
            arr = postings.get(term)
            if arr is None:
                postings[term] = array("I", (doc_id, freq))
            else:
                arr.extend((doc_id, freq))
        del term_freq

    return postings, lengths, total_tokens


def _json(value: Any) -> str:
    """Canonical JSON fragment: UTF-8 text, sorted keys, no padding."""
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=JSON_SEPARATORS,
    )


def _write_bm25(
    out_path: Path,
    docs: list[dict[str, Any]],
    params: dict[str, Any],
    stats: dict[str, Any],
    idfs: dict[str, float],
    postings: dict[str, array],
    term_keys: list[str],
) -> None:
    """Stream ``bm25.json`` so the serialised form never exists in memory."""
    tmp_path = out_path.with_name(out_path.name + ".tmp")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write('{"docs":[')
            for index, doc in enumerate(docs):
                if index:
                    handle.write(",")
                handle.write(_json(doc))
            handle.write('],"params":')
            handle.write(_json(params))
            handle.write(',"schema":')
            handle.write(_json(SCHEMA))
            handle.write(',"stats":')
            handle.write(_json(stats))
            handle.write(',"terms":{')
            for index, term in enumerate(term_keys):
                if index:
                    handle.write(",")
                arr = postings[term]
                pairs = ",".join(
                    f"[{arr[pos]},{arr[pos + 1]}]" for pos in range(0, len(arr), 2)
                )
                handle.write(_json(term))
                handle.write(':{"idf":')
                handle.write(json.dumps(idfs[term]))
                handle.write(',"postings":[')
                handle.write(pairs)
                handle.write("]}")
            handle.write("}}\n")
        os.replace(tmp_path, out_path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _write_manifest(out_path: Path, payload: dict[str, Any]) -> None:
    tmp_path = out_path.with_name(out_path.name + ".tmp")
    try:
        tmp_path.write_bytes((_json(payload) + "\n").encode("utf-8"))
        os.replace(tmp_path, out_path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def peak_rss_mb() -> float | None:
    """Best-effort peak resident set size in MiB (None when unavailable)."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(ProcessMemoryCounters)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            query = getattr(kernel32, "K32GetProcessMemoryInfo", None) or getattr(
                psapi, "GetProcessMemoryInfo"
            )
            query.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            query.restype = wintypes.BOOL
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            if not query(
                kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
            ):
                return None
            return counters.PeakWorkingSetSize / (1024 * 1024)
        except Exception:
            return None
    try:
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    except Exception:
        return None


def verify_bm25(
    path: Path, *, docs: int, stats: dict[str, Any], min_df: int
) -> None:
    """Re-read the emitted index and assert it is complete and self-consistent."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            parsed = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BuildError(f"emitted bm25.json is unreadable: {exc}") from exc

    if not isinstance(parsed, dict) or parsed.get("schema") != SCHEMA:
        raise BuildError("emitted bm25.json has an unexpected schema")
    parsed_docs = parsed.get("docs")
    parsed_terms = parsed.get("terms")
    if not isinstance(parsed_docs, list) or not isinstance(parsed_terms, dict):
        raise BuildError("emitted bm25.json is missing docs/terms")
    if [doc["id"] for doc in parsed_docs] != list(range(docs)):
        raise BuildError("emitted bm25.json has non-contiguous document ids")
    if len(parsed_terms) != stats["terms"]:
        raise BuildError("emitted bm25.json term count does not match stats")

    posting_total = 0
    for term, entry in parsed_terms.items():
        pairs = entry["postings"]
        posting_total += len(pairs)
        if len(pairs) < min_df:
            raise BuildError(f"emitted bm25.json kept {term!r} below min_df")
        doc_ids = [pair[0] for pair in pairs]
        if doc_ids != sorted(doc_ids):
            raise BuildError(f"emitted bm25.json postings for {term!r} are unsorted")
        expected_idf = round(
            math.log(
                1.0 + (stats["docs"] - len(pairs) + 0.5) / (len(pairs) + 0.5)
            ),
            6,
        )
        if entry["idf"] != expected_idf:
            raise BuildError(f"emitted bm25.json idf for {term!r} is wrong")
    if posting_total != stats["postings"]:
        raise BuildError("emitted bm25.json posting count does not match stats")


def build(
    manifest_path: Path,
    extract_root: Path,
    out_dir: Path,
    *,
    k1: float,
    b: float,
    min_df: int,
) -> dict[str, Any]:
    """Build the index and return a summary dict of the run."""
    raw_manifest, manifest = read_manifest(manifest_path)
    selected = select_documents(manifest, extract_root)

    postings, lengths, total_tokens = accumulate(selected)
    doc_count = len(selected)

    dropped = [term for term, arr in postings.items() if len(arr) < 2 * min_df]
    for term in dropped:
        del postings[term]
    del dropped

    term_keys = sorted(postings)
    if not term_keys:
        raise BuildError(f"no term reached min_df={min_df}")

    idfs: dict[str, float] = {}
    posting_count = 0
    for term in term_keys:
        df = len(postings[term]) // 2
        posting_count += df
        idfs[term] = round(math.log(1.0 + (doc_count - df + 0.5) / (df + 0.5)), 6)

    params = {"b": b, "k1": k1, "min_df": min_df}
    stats = {
        "avgdl": round(total_tokens / doc_count, 6),
        "docs": doc_count,
        "postings": posting_count,
        "terms": len(term_keys),
        "tokens": total_tokens,
    }
    docs = [
        {"id": doc_id, "file": file_name, "text_file": text_file, "len": lengths[doc_id]}
        for doc_id, (file_name, text_file, _path) in enumerate(selected)
    ]

    areas: dict[str, int] = {}
    for doc in docs:
        area = doc["file"].split("/", 1)[0]
        areas[area] = areas.get(area, 0) + 1

    out_dir.mkdir(parents=True, exist_ok=True)
    bm25_path = out_dir / "bm25.json"
    _write_bm25(bm25_path, docs, params, stats, idfs, postings, term_keys)
    try:
        verify_bm25(bm25_path, docs=doc_count, stats=stats, min_df=min_df)
    except BaseException:
        # Never leave an index behind that a consumer cannot trust.
        try:
            bm25_path.unlink()
        except OSError:
            pass
        raise

    manifest_path_out = out_dir / "manifest.json"
    payload = {
        "schema": SCHEMA,
        "tokenizer": TOKENIZER,
        "params": params,
        "stats": stats,
        "areas": dict(sorted(areas.items())),
        "input_manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
        "bm25_file": bm25_path.name,
        "bm25_sha256": sha256_file(bm25_path),
    }
    _write_manifest(manifest_path_out, payload)

    return {
        "stats": stats,
        "areas": payload["areas"],
        "bm25_path": bm25_path,
        "manifest_path": manifest_path_out,
        "bm25_size": bm25_path.stat().st_size,
        "manifest_size": manifest_path_out.stat().st_size,
        "bm25_sha256": payload["bm25_sha256"],
        "manifest_sha256": sha256_file(manifest_path_out),
        "input_manifest_sha256": payload["input_manifest_sha256"],
    }


def _reconfigure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _print_summary(summary: dict[str, Any]) -> None:
    stats = summary["stats"]
    print(f"docs: {stats['docs']}  terms: {stats['terms']}  postings: {stats['postings']}")
    print(
        f"tokens: {stats['tokens']}  avgdl: {stats['avgdl']}  "
        f"areas: {summary['areas']}"
    )
    peak = peak_rss_mb()
    if peak is not None:
        print(f"peak_rss_mb: {peak:.1f}")
    print(f"wrote {summary['bm25_path']} ({summary['bm25_size'] / 1e6:.2f} MB)")
    print(f"wrote {summary['manifest_path']} ({summary['manifest_size'] / 1024:.2f} KB)")
    print(f"bm25_sha256: {summary['bm25_sha256']}")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a deterministic BM25 index over the extracted corpus."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"input manifest JSON (default: {DEFAULT_MANIFEST})",
    )
    parser.add_argument(
        "--extract-root",
        type=Path,
        default=DEFAULT_EXTRACT_ROOT,
        help=f"root that text_file paths are relative to (default: {DEFAULT_EXTRACT_ROOT})",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help=f"output directory (default: {DEFAULT_OUT})",
    )
    parser.add_argument("--min-df", type=int, default=DEFAULT_MIN_DF, dest="min_df")
    parser.add_argument("--k1", type=float, default=DEFAULT_K1)
    parser.add_argument("--b", type=float, default=DEFAULT_B)
    parser.add_argument("--quiet", action="store_true", help="suppress the summary")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    _reconfigure_streams()

    if args.min_df < 1:
        raise BuildError(f"--min-df must be >= 1 (got {args.min_df})")
    if not (args.k1 > 0.0):
        raise BuildError(f"--k1 must be > 0 (got {args.k1})")
    if not (0.0 <= args.b <= 1.0):
        raise BuildError(f"--b must be within [0, 1] (got {args.b})")

    summary = build(
        args.manifest,
        args.extract_root,
        args.out,
        k1=args.k1,
        b=args.b,
        min_df=args.min_df,
    )
    if not args.quiet:
        _print_summary(summary)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2) from None
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        raise SystemExit(130) from None
