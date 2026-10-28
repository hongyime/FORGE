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
RULES_VERSION = "1"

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
# runner-up.  With BODY_TERM_CAP=2 a body-only win needs at least two distinct
# terms (2 + 2 = 4); a single path match (3) is not enough on its own.
MIN_SCORE = 4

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
# generic words (e.g. bare "密码", "导出", "360") are avoided because they
# describe ordinary web-app findings rather than the capability area.
KEYWORDS: dict[str, tuple[str, ...]] = {
    "evasion": (
        "免杀",
        "免杀马",
        "免杀技术",
        "过杀软",
        "杀软",
        "杀毒软件",
        "反病毒",
        "火绒",
        "卡巴斯基",
        "加壳",
        "混淆",
        "绕过",
        "绕过检测",
        "绕过杀软",
        "对抗杀软",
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
        "360安全卫士",
        "360杀毒",
        "qihoo",
        "huorong",
        "AV",
    ),
    "edr-interference": (
        "EDR",
        "XDR",
        "HIDS",
        "NIDS",
        "RASP",
        "终端检测",
        "终端防护",
        "终端安全",
        "主机防护",
        "主机安全",
        "主机入侵检测",
        "主机IDS",
        "主机检测",
        "告警",
        "拦截日志",
        "深信服",
        "微步",
        "天擎",
        "火绒剑",
        "安全狗",
        "D盾",
        "云锁",
        "驱动对抗",
        "内核回调",
        "终端检测响应",
        "edr对抗",
        "反edr",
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
    ),
    "sandbox-detection": (
        "沙箱",
        "沙盒",
        "sandbox",
        "虚拟机检测",
        "虚拟机",
        "虚拟环境",
        "反调试",
        "反沙箱",
        "沙箱检测",
        "anti-debug",
        "anti-vm",
        "cuckoo",
        "行为分析",
        "环境检测",
        "模拟器",
        "设备指纹",
        "代理ip",
        "人机识别",
        "识别虚拟机",
        "蜜罐",
        "honeypot",
        "virustotal",
        "any.run",
        "joe sandbox",
        "hybrid analysis",
        "威胁情报平台",
    ),
    "payload-generation": (
        "木马",
        "后门",
        "免杀马",
        "payload",
        "msfvenom",
        "shellcode",
        "webshell",
        "冰蝎",
        "哥斯拉",
        "内存马",
        "生成器",
        "meterpreter",
        "远控",
        "cobalt strike",
        "beacon",
        "加载器",
        "loader",
        "恶意样本",
        "恶意程序",
        "钓鱼马",
        "反弹shell",
        "reverse shell",
        "蚁剑",
        "菜刀",
        "一句话木马",
        "挖矿病毒",
    ),
    "credential-export": (
        "凭据",
        "凭证",
        "登录凭证",
        "抓密码",
        "mimikatz",
        "lsass",
        "hash dump",
        "hashdump",
        "credential",
        "SAM",
        "浏览器密码",
        "密码本",
        "cookie窃取",
        "凭据导出",
        "密码导出",
        "ntds.dit",
        "secretsdump",
        "hashcat",
        "procdump",
        "minidump",
        "pwdump",
        "keychain",
        "keylog",
        "密码hash",
    ),
    "privilege-escalation": (
        "提权",
        "本地提权",
        "权限提升",
        "privilege escalation",
        "UAC",
        "SUID",
        "sudo",
        "内核漏洞",
        "管理员权限",
        "权限绕过",
        "权限认证缺陷",
        "角色权限",
        "system权限",
        "root权限",
        "令牌窃取",
        "token窃取",
        "setuid",
        "脏牛",
        "dirty pipe",
        "cve-2021-22555",
        "cve-2021-27365",
        "capability",
        "越权",
        "垂直越权",
        "水平越权",
    ),
    "tunneling": (
        "隧道",
        "tunnel",
        "代理",
        "代理服务器",
        "内网穿透",
        "内网代理",
        "端口转发",
        "port forward",
        "port forwarding",
        "frp",
        "ngrok",
        "chisel",
        "socks",
        "socks5",
        "正向代理",
        "反向代理",
        "proxychains",
        "regeorg",
        "lcx",
        "ssh隧道",
        "流量转发",
        "内网渗透",
        "搭建隧道",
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
