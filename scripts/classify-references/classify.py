#!/usr/bin/env python3
"""Deterministic keyword classifier for the extracted reference corpus.

Maps every manifest document (including failed/skipped rows, which have no
text) to exactly one of seven penetration-capability areas, or to
``unclassified``.  No network access, no LLM, no randomness: identical inputs
produce byte-identical output.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "extract" / "manifest.json"
DEFAULT_EXTRACT_ROOT = REPO_ROOT / "extract"
DEFAULT_OUT = REPO_ROOT / "extract" / "classification.json"

SCHEMA = 1
RULES_VERSION = "2"

AREAS: tuple[str, ...] = (
    "evasion",
    "edr-interference",
    "sandbox-detection",
    "payload-generation",
    "credential-export",
    "privilege-escalation",
    "tunneling",
)

# A keyword found in the document path (directories + filename) is worth this
# many points.  A keyword found in the body text is worth 1 point, but body
# occurrences are capped per term so a single repeated word cannot dominate.
PATH_WEIGHT = 3
BODY_WEIGHT = 1
BODY_TERM_CAP = 2

# The winning area must reach this score and be strictly higher than the
# runner-up.  A single path match (3) therefore classifies on its own when
# no other area scores; a body-only win still needs at least two distinct
# terms (2 + 1) because one term alone caps at 2.
MIN_SCORE = 3

# ASCII terms are matched on token boundaries and case-insensitively, except
# for short/ambiguous acronyms where case is part of the signal.
CASE_SENSITIVE = frozenset(
    {
        "AV",
        "AMSI",
        "EDR",
        "ETW",
        "HIDS",
        "NIDS",
        "RASP",
        "SAM",
        "SUID",
        "UAC",
        "XDR",
    }
)

# Term tables.  Chinese terms are substring matches; ASCII terms are matched
# on alphanumeric/underscore boundaries.  Terms are intentionally specific:
# generic words (e.g. bare "\u5bc6\u7801", "\u5bfc\u51fa", "360") are avoided because they
# describe ordinary web-app findings rather than the capability area.
KEYWORDS: dict[str, tuple[str, ...]] = {
    "evasion": (
        "\u514d\u6740",
        "\u514d\u6740\u9a6c",
        "\u514d\u6740\u6280\u672f",
        "\u8fc7\u6740\u8f6f",
        "\u6740\u8f6f",
        "\u6740\u6bd2\u8f6f\u4ef6",
        "\u53cd\u75c5\u6bd2",
        "\u706b\u7ed2",
        "\u5361\u5df4\u65af\u57fa",
        "\u52a0\u58f3",
        "\u6df7\u6dc6",
        "\u7ed5\u8fc7",
        "\u7ed5\u8fc7\u68c0\u6d4b",
        "\u7ed5\u8fc7\u6740\u8f6f",
        "\u5bf9\u6297\u6740\u8f6f",
        "bypass",
        "antivirus",
        "anti-virus",
        "defender",
        "obfuscation",
        "obfuscate",
        "packer",
        "cryptor",
        "shellcode loader",
        "av evasion",
        "av bypass",
        "edr bypass",
        "amsi bypass",
        "etw bypass",
        "360\u5b89\u5168\u536b\u58eb",
        "360\u6740\u6bd2",
        "qihoo",
        "huorong",
        "unhook",
        "direct syscall",
        "indirect syscall",
        "sleep obfuscation",
        "process hollowing",
        "process doppelganging",
        "module stomping",
        "vmprotect",
        "themida",
        "AV",
    ),
    "edr-interference": (
        "EDR",
        "XDR",
        "HIDS",
        "NIDS",
        "RASP",
        "\u7ec8\u7aef\u68c0\u6d4b",
        "\u7ec8\u7aef\u9632\u62a4",
        "\u7ec8\u7aef\u5b89\u5168",
        "\u4e3b\u673a\u9632\u62a4",
        "\u4e3b\u673a\u5b89\u5168",
        "\u4e3b\u673a\u5165\u4fb5\u68c0\u6d4b",
        "\u4e3b\u673aIDS",
        "\u4e3b\u673a\u68c0\u6d4b",
        "\u544a\u8b66",
        "\u62e6\u622a\u65e5\u5fd7",
        "\u6df1\u4fe1\u670d",
        "\u5fae\u6b65",
        "\u5929\u64ce",
        "\u706b\u7ed2\u5251",
        "\u5b89\u5168\u72d7",
        "D\u76fe",
        "\u4e91\u9501",
        "\u9a71\u52a8\u5bf9\u6297",
        "\u5185\u6838\u56de\u8c03",
        "\u7ec8\u7aef\u68c0\u6d4b\u54cd\u5e94",
        "edr\u5bf9\u6297",
        "\u53cdedr",
        "minifilter",
        "kernel callback",
        "crowdstrike",
        "sysmon",
        "ETW",
        "AMSI",
        "osquery",
        "wazuh",
        "carbon black",
        "sentinelone",
        "cylance",
        "windows defender",
        "byovd",
        "vulnerable driver",
        "bring your own vulnerable driver",
        "callback removal",
        "ntdll unhook",
        "edr callback",
    ),
    "sandbox-detection": (
        "\u6c99\u7bb1",
        "\u6c99\u76d2",
        "sandbox",
        "\u865a\u62df\u673a\u68c0\u6d4b",
        "\u865a\u62df\u673a",
        "\u865a\u62df\u73af\u5883",
        "\u53cd\u8c03\u8bd5",
        "\u53cd\u6c99\u7bb1",
        "\u6c99\u7bb1\u68c0\u6d4b",
        "anti-debug",
        "anti-vm",
        "cuckoo",
        "\u884c\u4e3a\u5206\u6790",
        "\u73af\u5883\u68c0\u6d4b",
        "\u6a21\u62df\u5668",
        "\u8bbe\u5907\u6307\u7eb9",
        "\u4ee3\u7406ip",
        "\u4eba\u673a\u8bc6\u522b",
        "\u8bc6\u522b\u865a\u62df\u673a",
        "\u871c\u7f50",
        "honeypot",
        "virustotal",
        "any.run",
        "joe sandbox",
        "hybrid analysis",
        "anti-analysis",
        "sandbox evasion",
        "vm detection",
        "virtualbox",
        "vmware",
        "cpuid",
        "rdtsc",
        "mouse movement",
        "recent documents",
        "\u5a01\u80c1\u60c5\u62a5\u5e73\u53f0",
    ),
    "payload-generation": (
        "\u6728\u9a6c",
        "\u540e\u95e8",
        "\u514d\u6740\u9a6c",
        "payload",
        "msfvenom",
        "shellcode",
        "webshell",
        "\u51b0\u874e",
        "\u54e5\u65af\u62c9",
        "\u5185\u5b58\u9a6c",
        "\u751f\u6210\u5668",
        "meterpreter",
        "\u8fdc\u63a7",
        "cobalt strike",
        "sliver",
        "havoc c2",
        "c2 framework",
        "c2 server",
        "bind shell",
        "reverse_tcp",
        "stageless",
        "stager",
        "pupy",
        "quasar rat",
        "asyncrat",
        "remcos",
        "beacon",
        "\u52a0\u8f7d\u5668",
        "loader",
        "\u6076\u610f\u6837\u672c",
        "\u6076\u610f\u7a0b\u5e8f",
        "\u9493\u9c7c\u9a6c",
        "\u53cd\u5f39shell",
        "reverse shell",
        "\u8681\u5251",
        "\u83dc\u5200",
        "\u4e00\u53e5\u8bdd\u6728\u9a6c",
        "\u6316\u77ff\u75c5\u6bd2",
    ),
    "credential-export": (
        "\u51ed\u636e",
        "\u51ed\u8bc1",
        "\u767b\u5f55\u51ed\u8bc1",
        "\u6293\u5bc6\u7801",
        "mimikatz",
        "lsass",
        "hash dump",
        "hashdump",
        "credential",
        "SAM",
        "\u6d4f\u89c8\u5668\u5bc6\u7801",
        "\u5bc6\u7801\u672c",
        "cookie\u7a83\u53d6",
        "\u51ed\u636e\u5bfc\u51fa",
        "\u5bc6\u7801\u5bfc\u51fa",
        "ntds.dit",
        "secretsdump",
        "hashcat",
        "procdump",
        "minidump",
        "pwdump",
        "keychain",
        "keylog",
        "kerberoasting",
        "golden ticket",
        "silver ticket",
        "pass the hash",
        "pass-the-hash",
        "overpass the hash",
        "dcsync",
        "lazagne",
        "credential dumping",
        "lsass dump",
        "sekurlsa",
        "dpapi",
        "rainbow table",
        "\u5bc6\u7801hash",
    ),
    "privilege-escalation": (
        "\u63d0\u6743",
        "\u672c\u5730\u63d0\u6743",
        "\u6743\u9650\u63d0\u5347",
        "privilege escalation",
        "UAC",
        "SUID",
        "sudo",
        "\u5185\u6838\u6f0f\u6d1e",
        "\u7ba1\u7406\u5458\u6743\u9650",
        "\u6743\u9650\u7ed5\u8fc7",
        "\u6743\u9650\u8ba4\u8bc1\u7f3a\u9677",
        "\u89d2\u8272\u6743\u9650",
        "system\u6743\u9650",
        "root\u6743\u9650",
        "\u4ee4\u724c\u7a83\u53d6",
        "token\u7a83\u53d6",
        "setuid",
        "\u810f\u725b",
        "dirty pipe",
        "cve-2021-22555",
        "cve-2021-27365",
        "capability",
        "local privilege escalation",
        "potato attack",
        "juicy potato",
        "printspoofer",
        "rogue potato",
        "token impersonation",
        "impersonate token",
        "unquoted service path",
        "dll hijacking",
        "dll sideloading",
        "search order hijacking",
        "sudoers",
        "kernel exploit",
        "\u8d8a\u6743",
        "\u5782\u76f4\u8d8a\u6743",
        "\u6c34\u5e73\u8d8a\u6743",
    ),
    "tunneling": (
        "\u96a7\u9053",
        "tunnel",
        "\u4ee3\u7406",
        "\u4ee3\u7406\u670d\u52a1\u5668",
        "\u5185\u7f51\u7a7f\u900f",
        "\u5185\u7f51\u4ee3\u7406",
        "\u7aef\u53e3\u8f6c\u53d1",
        "port forward",
        "port forwarding",
        "frp",
        "ngrok",
        "chisel",
        "socks",
        "socks5",
        "\u6b63\u5411\u4ee3\u7406",
        "\u53cd\u5411\u4ee3\u7406",
        "proxychains",
        "dnscat",
        "dnscat2",
        "iodine",
        "stunnel",
        "sshuttle",
        "reverse tunnel",
        "dynamic port forwarding",
        "remote forwarding",
        "ligolo",
        "icmp tunnel",
        "http tunnel",
        "regeorg",
        "lcx",
        "ssh\u96a7\u9053",
        "\u6d41\u91cf\u8f6c\u53d1",
        "\u5185\u7f51\u6e17\u900f",
        "\u642d\u5efa\u96a7\u9053",
    ),
}

_ASCII_TERM_RE = re.compile(r"[A-Za-z0-9 _.\\-]+")


def _compile_term(term: str) -> re.Pattern[str]:
    """Compile one term using the ASCII-boundary or CJK-substring rules."""
    if _ASCII_TERM_RE.fullmatch(term):
        body = re.escape(term).replace(r"\ ", r"\s+")
        pattern = rf"(?<![A-Za-z0-9_]){body}(?![A-Za-z0-9_])"
        flags = 0 if term in CASE_SENSITIVE else re.IGNORECASE
        return re.compile(pattern, flags)
    return re.compile(re.escape(term))


COMPILED: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    area: tuple((term, _compile_term(term)) for term in terms)
    for area, terms in KEYWORDS.items()
}


def _body_hits(pattern: re.Pattern[str], text: str) -> int:
    """Count body occurrences, stopping at BODY_TERM_CAP."""
    hits = 0
    for _ in pattern.finditer(text):
        hits += 1
        if hits >= BODY_TERM_CAP:
            break
    return hits


def _score_document(
    file: str, text: str
) -> tuple[dict[str, int], dict[str, list[str]], dict[str, bool]]:
    """Return per-area scores, matched terms and whether any path term hit."""
    scores: dict[str, int] = {}
    matched: dict[str, list[str]] = {}
    path_hit: dict[str, bool] = {}
    for area in AREAS:
        total = 0
        terms: list[str] = []
        in_path = False
        for term, pattern in COMPILED[area]:
            path_match = pattern.search(file) is not None
            body_count = _body_hits(pattern, text) if text else 0
            if path_match or body_count:
                total += PATH_WEIGHT * (1 if path_match else 0)
                total += BODY_WEIGHT * body_count
                terms.append(term)
                in_path = in_path or path_match
        if total:
            scores[area] = total
            matched[area] = terms
            path_hit[area] = in_path
    return scores, matched, path_hit


def _read_body(extract_root: Path, text_file: str, status: str) -> tuple[str, bool]:
    """Read a body text defensively.  Returns (text, text_missing)."""
    if status != "ok" or not text_file:
        return "", True
    path = extract_root / text_file
    try:
        raw = path.read_bytes()
    except OSError:
        return "", True
    return raw.decode("utf-8", errors="replace"), False


def classify(manifest_path: Path, extract_root: Path) -> dict[str, Any]:
    """Classify every manifest row and return the output payload."""
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"error: cannot read manifest {manifest_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"error: invalid manifest JSON {manifest_path}: {exc}") from exc

    documents = manifest.get("documents")
    if not isinstance(documents, list):
        raise SystemExit(f"error: {manifest_path} has no 'documents' list")

    rows: list[dict[str, Any]] = []
    for doc in documents:
        file = str(doc.get("file", ""))
        text, text_missing = _read_body(
            extract_root, str(doc.get("text_file") or ""), str(doc.get("status", ""))
        )
        scores, matched, path_hit = _score_document(file, text)

        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], AREAS.index(kv[0])))
        if ranked:
            best_area, best_score = ranked[0]
            runner_up = ranked[1][1] if len(ranked) > 1 else 0
        else:
            best_area, best_score, runner_up = "", 0, 0

        if ranked and best_score >= MIN_SCORE and best_score > runner_up:
            area = best_area
            body_present = any(
                _body_hits(pattern, text) > 0
                for term, pattern in COMPILED[area]
                if term in matched[area]
            )
            if path_hit[area] and body_present:
                reason = "path+body keyword match"
            elif path_hit[area]:
                reason = "path keyword match"
            else:
                reason = "body keyword match"
            row_matched = matched[area]
            row_score = best_score
        else:
            area = "unclassified"
            row_score = best_score
            row_matched = []
            if not ranked:
                if text_missing or not text:
                    reason = "no-text-no-path-signal"
                else:
                    reason = "no-keyword-signal"
            elif best_score < MIN_SCORE:
                reason = "below-threshold"
            else:
                reason = "ambiguous"

        rows.append(
            {
                "file": file,
                "area": area,
                "score": row_score,
                "matched": row_matched,
                "reason": reason,
                "text_chars": len(text),
            }
        )

    rows.sort(key=lambda row: row["file"])

    by_area: dict[str, int] = {area: 0 for area in AREAS}
    by_area["unclassified"] = 0
    for row in rows:
        by_area[row["area"]] += 1

    unclassified = by_area["unclassified"]
    return {
        "schema": SCHEMA,
        "rules_version": RULES_VERSION,
        "areas": list(AREAS),
        "counts": {
            "total": len(rows),
            "classified": len(rows) - unclassified,
            "unclassified": unclassified,
            "by_area": by_area,
        },
        "documents": rows,
    }


def _write_output(payload: dict[str, Any], out_path: Path) -> None:
    """Write UTF-8 (no BOM), LF-only JSON with stable key order."""
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(text.encode("utf-8"))


def _print_summary(counts: dict[str, Any], out_path: Path) -> None:
    print(f"total: {counts['total']}")
    print(f"classified: {counts['classified']}")
    for area in AREAS:
        print(f"  {area:<22} {counts['by_area'][area]}")
    print(f"  {'unclassified':<22} {counts['unclassified']}")
    print(f"wrote {out_path}")


def _reconfigure_stdout() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify extracted references into seven capability areas."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"manifest JSON (default: {DEFAULT_MANIFEST})",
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
        help=f"output JSON path (default: {DEFAULT_OUT})",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="suppress the summary output"
    )
    args = parser.parse_args(argv)

    _reconfigure_stdout()
    payload = classify(args.manifest, args.extract_root)
    _write_output(payload, args.out)
    if not args.quiet:
        _print_summary(payload["counts"], args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
