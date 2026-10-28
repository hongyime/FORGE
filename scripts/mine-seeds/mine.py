#!/usr/bin/env python3
"""Mine seed targets (domains and IPs) from extracted corpus/deck text.

Produces a deduplicated seed list for /api/intake. Filters obvious noise
(file extensions, documentation hosts, RFC-reserved examples) but keeps
private IPs because they are valid in-scope targets on internal engagements.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path

DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")

NOISE_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost", "w3.org",
    "schema.org", "json-schema.org", "apache.org", "nginx.org", "github.com",
    "githubusercontent.com", "microsoft.com", "google.com", "python.org",
    "golang.org", "nodejs.org", "npmjs.com", "openssl.org", "mitre.org",
}
NOISE_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".json",
                ".yaml", ".yml", ".html", ".htm", ".php", ".asp", ".aspx", ".txt")


def iter_text(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file() and p.suffix.lower() == ".txt":
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("*.txt")))
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("paths", nargs="+")
    args = ap.parse_args()
    domains: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    for f in iter_text(args.paths):
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in DOMAIN_RE.findall(text):
            d = m.lower().strip(".")
            if d in NOISE_DOMAINS or d.endswith(NOISE_SUFFIX) or len(d) > 253:
                continue
            if not d[0].isalpha():
                continue
            tld = d.rsplit(".", 1)[-1]
            if not tld.isalpha() or not (2 <= len(tld) <= 6):
                continue
            domains[d] += 1
        for m in IPV4_RE.findall(text):
            try:
                ip = ipaddress.ip_address(m)
            except ValueError:
                continue
            if ip.is_multicast or ip.is_unspecified:
                continue
            ips[str(ip)] += 1
    out = {
        "domains": [d for d, _ in domains.most_common()],
        "ips": [ip for ip, _ in ips.most_common()],
        "domain_counts": dict(domains.most_common(50)),
        "ip_counts": dict(ips.most_common(50)),
        "totals": {"domains": len(domains), "ips": len(ips)},
    }
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"domains": len(domains), "ips": len(ips), "out": args.out}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
