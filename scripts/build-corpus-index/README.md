# Corpus BM25 index builder

Builds a deterministic local BM25 index over the extracted reference corpus.
It reads `extract/manifest.json`, indexes every `status == "ok"` row whose
`text_file` exists and is non-empty, and writes two artifacts:

| file | contents |
| --- | --- |
| `extract/index/bm25.json` | document table, BM25 parameters, inverted index |
| `extract/index/manifest.json` | index metadata, statistics, input/output SHA256 |

Python 3.12, standard library only. No network, no third-party packages, no
randomness, no timestamps. The builder never writes to `references/`, the input
manifest, or the extracted `.txt` files.

## Usage

```sh
python scripts/build-corpus-index/build_index.py
```

Defaults derive the repository root from this file:

- `--manifest` -> `<repo>/extract/manifest.json`
- `--extract-root` -> `<repo>/extract` (`text_file` values are relative to it)
- `--out` -> `<repo>/extract/index`
- `--min-df` -> `2`
- `--k1` -> `1.2`, `--b` -> `0.75`
- `--quiet` -> suppress the summary

```sh
python scripts/build-corpus-index/build_index.py \
  --manifest extract/manifest.json --extract-root extract --out extract/index --min-df 2
```

The summary prints document/term/posting/token counts, `avgdl`, the indexable
document count per area, peak RSS, output sizes and the `bm25.json` digest. A
single `note:` line on stderr reports how many `ok` rows were skipped because
their `text_file` is missing or empty (63 of 1086 in the current corpus; those
are the scanned documents).

## Tokenizer (schema 1)

`TOKENIZER` in `build_index.py` and the `tokenizer` field of the output manifest
hold the same description:

1. Lowercase the text.
2. Latin/digit runs of length **>= 2** are terms (single characters are
   dropped).
3. Each CJK run (Han, Hiragana, Katakana, Hangul) contributes **every character
   bigram**; a run of length 1 contributes the single character. This gives
   usable Chinese/Japanese/Korean retrieval without a dictionary or segmenter.
4. No stemming and no stopword list: both would need a versioned table and
   would make rebuild stability depend on that table.

Example: `SQL injection detection` -> `sql`, `injection`, `detection`.

## Index

Documents are sorted by `file` and numbered `0..N-1` in that order. Per document
we store the term frequency (tf) and the token count (`len`); `avgdl` is the
mean `len`. Terms with document frequency `< min_df` are dropped, then terms are
sorted by code point and postings are stored sorted by document id:

```json
{"docs":[{"file":"02/x.pdf","id":0,"len":123,"text_file":"02/x.pdf.txt"}],
 "params":{"b":0.75,"k1":1.2,"min_df":2},
 "schema":1,
 "stats":{"avgdl":964.910068,"docs":1023,"postings":272922,"terms":43429,"tokens":987103},
 "terms":{"injection":{"idf":4.12,"postings":[[0,2],[5,1]]}}}
```

`idf` is `ln(1 + (N - df + 0.5) / (df + 0.5))`, rounded to 6 decimals.

A few extracted files contain only form feeds or punctuation. They are still
`ok` rows with a non-empty `text_file`, so they stay in `docs` with `"len": 0`
and simply never match a query; they are not silently dropped.

Scoring is left to the consumer:

```text
score(q, d) = sum over q terms t present in d:
    idf(t) * tf(t,d) * (k1 + 1) / (tf(t,d) + k1 * (1 - b + b * len(d) / avgdl))
```

Query text must be tokenised with the same rules.

## Determinism

Rebuilding over unchanged input produces byte-identical `bm25.json` and
`manifest.json`:

- The same document order (sorted by `file`) and the same document ids.
- Terms sorted once by code point, postings emitted in ascending document id.
- Fixed BM25 parameters, `idf`/`avgdl` rounded to 6 decimals.
- `sort_keys=True` JSON with sorted keys, `ensure_ascii=False`, compact
  separators, UTF-8 without BOM, LF line endings, one trailing newline.
- No timestamps, absolute paths, host names or Python versions in the output.
  (Absolute paths appear only in the human-readable summary on stdout.)
- Floats are written with Python's shortest-round-trip repr, which is stable
  across CPython versions on the same platform.

`manifest.json` records `input_manifest_sha256` (digest of the manifest file
bytes) and `bm25_sha256` (digest of the emitted `bm25.json`), so a consumer can
tell whether an index was built from the manifest it is holding.

After writing, the builder re-reads `bm25.json` and checks it against the
in-memory statistics (schema, contiguous document ids, term/posting counts,
`min_df`, posting order, `idf` formula). A failed check deletes the file and
exits non-zero rather than shipping an index a consumer cannot trust.

## Failure behaviour

The build validates inputs before writing anything, so a failed run never
leaves a partial `bm25.json` or `manifest.json` (each output is written to
`<name>.tmp` and renamed into place):

- missing `--manifest` path, or a directory instead of a file
- manifest bytes that are not UTF-8, or not JSON
- a manifest root that is not an object, or `documents` that is not a list
- no indexable documents, or no term reaching `min_df`
- invalid `--min-df` / `--k1` / `--b`

Each prints a single `error: ...` line on stderr and exits with status 2.
`--min-df` values are not clamped; a value above the document count fails
instead of silently emitting an empty index.

## Resources

The corpus is ~8 MB of text and ~1 M tokens, so a full build takes a couple of
seconds with a peak working set around 110 MB (the post-write verification
re-read is the high-water mark). Memory stays bounded because tokens are
streamed one document at a time, postings are packed as flat `array('I')` pairs
(document id, tf) rather than lists of tuples, and `bm25.json` is streamed to
disk instead of being serialised from an in-memory copy. If a future corpus
grows past ~2 GB of peak RSS, the summary reports the measured peak instead of
failing silently.
