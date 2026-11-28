#!/usr/bin/env python3
"""\ucd94\uc801\ub418\ub294 \ub9c8\ud06c\ub2e4\uc6b4 \ubb38\uc11c\uac00 \uac00\ub9ac\ud0a4\ub294 \uc678\ubd80 \ub9c1\ud06c(http.https)\uac00 \uc544\uc9c1 \uc0b4\uc544 \uc788\ub294\uc9c0 \uc810\uac80\ud55c\ub2e4.

\uc790\ub9e4 \uc2a4\ud06c\ub9bd\ud2b8 `check-doc-links.py` \ub294 \uc800\uc7a5\uc18c \uc548 \ub0b4\ubd80 \ub9c1\ud06c.\uc575\ucee4\ub9cc \ubcf4\uace0 \uc678\ubd80 URL \uc740
\uc124\uacc4\uc0c1 \uac74\ub108\ub6f4\ub2e4(\ub124\ud2b8\uc6cc\ud06c\uc5d0 \uc758\uc874\ud574 flaky \ud558\ubbc0\ub85c \uba38\uc9c0 \uac8c\uc774\ud2b8\uc5d0\uc11c \ub2e4\ub8e8\uc9c0 \uc54a\ub294\ub2e4). \uc774
\uc2a4\ud06c\ub9bd\ud2b8\uac00 \uadf8 "\ubcc4\ub3c4 \uc810\uac80"\uc744 \ub9e1\ub294\ub2e4. README \ucd5c\uc0c1\ub2e8.\ubc29\uc5b4 \uac00\uc774\ub4dc.detections README \uac00
\ubc29\ubb38\uc790\uc640 \ubc29\uc5b4\uc790\uc5d0\uac8c "\uc5ec\uae30\ub85c \uac00 \ubcf4\ub77c"\uace0 \uc548\ub0b4\ud558\ub294 \uc678\ubd80 \ub9c1\ud06c(\uc0ac\uace0 \uc2e0\uace0 \ucc3d\uad6c boho.or.kr.
privacy.go.kr.pipc.go.kr.fsec.or.kr, CISA KEV, OWASP.SigmaHQ.Suricata.MITRE.MISP,
\uc6d0\ubcf8 \ub370\ubaa8 forge-demo.vercel.app, GitHub \ubc30\uc9c0 \ub4f1)\uac00 \ubcc0\uc9c8.\uc774\ub3d9.\ud3d0\uc1c4\ub418\uba74 \uc870\uc6a9\ud788 \uae68\uc9c4
\ucc44\ub85c \ub0a8\ub294\ub370, \uadf8\uac83\uc744 \uc8fc\uae30\uc801\uc73c\ub85c.\uc218\ub3d9\uc73c\ub85c \uc7a1\uc544\ub0b8\ub2e4.

\uc810\uac80 \ub300\uc0c1 URL \uc744 \uace0\ub974\ub294 \uaddc\uce59
- \ucd94\uc801\ub418\ub294 \ubaa8\ub4e0 `.md` \ub97c \ud6d1\ub418, fenced code block(``` \ub610\ub294 ~~~)\uacfc \uc778\ub77c\uc778 \ucf54\ub4dc \uc2a4\ud32c
  (`` `...` ``) \uc548\uc758 URL \uc740 \uac74\ub108\ub6f4\ub2e4. \uadf8 \uc548\uc758 URL \uc740 \uba85\ub839 \uc608\uc2dc.\uc124\uc815 \uac12.\uc778\uc6a9\ub41c \uc678\ubd80
  \uc790\uc0b0(\uc608: \uacc1\uc9c8\ubb38 \uac80\uc99d \ubb38\uc11c\uc758 `id.redhaze.top`)\uc774\ub77c "\ub3c5\uc790\uac00 \ub530\ub77c\uac08 \ucc38\uc870 \ub9c1\ud06c"\uac00 \uc544\ub2c8\ub2e4.
- \ub9c8\ud06c\ub2e4\uc6b4 \ub9c1\ud06c.\uc774\ubbf8\uc9c0(`[text](url)`.`![alt](url)`), \uc790\ub3d9 \ub9c1\ud06c(`<url>`), \uadf8\ub9ac\uace0 \ub0a8\uc740
  \uc0b0\ubb38 \uc548\uc758 \ub9e8 URL \uc5d0\uc11c http.https \uc8fc\uc18c\ub97c \ubaa8\uc740\ub2e4.
- \uc608\uc57d.\ud50c\ub808\uc774\uc2a4\ud640\ub354 \ud638\uc2a4\ud2b8\ub294 \uc81c\uc678\ud55c\ub2e4: localhost.\uc0ac\uc124/\ub8e8\ud504\ubc31 IP(127..10..192.168..
  169.254..172.16~31..0.0.0.0.::1), RFC 2606/6761 \uc608\uc57d(example.com/org/net/edu.
  `*.example.*`.`.test`.`.invalid`.`.local`.`.tld`), \uc810\uc774 \uc5c6\uc5b4 FQDN \uc774 \uc544\ub2cc \uc774\ub984(\uc608: `target`).

\uc0b4\uc544 \uc788\ub294\uc9c0 \ud655\uc778\ud558\ub294 \ubc29\ubc95 (MAINTAINING.md 8.2 \uc758 \uad50\ud6c8\uc744 \ucf54\ub4dc\ub85c \uc62e\uae34 \uac83)
\uad6d\ub0b4 \uacf5\uacf5.\ubcf4\uc548 \uae30\uad00 \uc0ac\uc774\ud2b8\ub294 HEAD \uc694\uccad.\uae30\ubcf8 User-Agent \ub97c \uac70\ubd80\ud558\uac70\ub098 \uc5ec\ub7ec \ubc88
\ub9ac\ub2e4\uc774\ub809\ud2b8\ud558\ubbc0\ub85c, \ub2e8\uc21c \ud655\uc778\uc740 \uba40\uca61\ud55c \ub9c1\ud06c\ub97c \uae68\uc9c4 \uac83\uc73c\ub85c \uc624\uc778\ud55c\ub2e4. \uadf8\ub798\uc11c \uc774 \uc2a4\ud06c\ub9bd\ud2b8\ub294
**\ube0c\ub77c\uc6b0\uc800 User-Agent \ub85c, GET \uc73c\ub85c, \ub9ac\ub2e4\uc774\ub809\ud2b8\ub97c \ub530\ub77c\uac00\uba70** \ud655\uc778\ud55c\ub2e4. \uc0c1\ud0dc\ub97c \uc138 \uac00\uc9c0\ub85c
\ub098\ub208\ub2e4.
- OK: \ucd5c\uc885 \uc0c1\ud0dc\uac00 2xx.3xx. \ub9c1\ud06c\uac00 \uc720\ud6a8\ud558\ub2e4.
- RESTRICTED: 401.403.405.429. \ud638\uc2a4\ud2b8\ub294 \uc0b4\uc544 \uc788\uc73c\ub098 \ud655\uc778 \ubc29\ubc95\uc774 \uc11c\ubc84 \uc811\uadfc \uc815\ucc45(\ubd07 \ucc28\ub2e8.
  \uba54\uc11c\ub4dc \uac70\ubd80.\uc18d\ub3c4 \uc81c\ud55c)\uc5d0 \ub9c9\ud78c \uac83\uc77c \ubfd0 \uae68\uc9c4 \ub9c1\ud06c\uac00 \uc544\ub2c8\ub2e4. \ubcf4\uace0\ud558\ub418 \uc2e4\ud328\ub85c \uce58\uc9c0 \uc54a\ub294\ub2e4.
- DOWN: 404.410.5xx(\uc7ac\uc2dc\ub3c4 \ud6c4\uc5d0\ub3c4).DNS/\uc5f0\uacb0/\ud0c0\uc784\uc544\uc6c3/SSL \uc624\ub958(\uc7ac\uc2dc\ub3c4 \ud6c4\uc5d0\ub3c4). \uc2e4\uc81c\ub85c
  \uae68\uc84c\uc744 \uac00\ub2a5\uc131\uc774 \ub192\ub2e4.

\ub124\ud2b8\uc6cc\ud06c \uc624\ub958.5xx.429 \ub294 \uc18c\ud3ed \uc9c0\uc5f0\uc744 \ub450\uace0 \uc7ac\uc2dc\ub3c4\ud574 \uc77c\uc2dc\uc801 \uae5c\ube61\uc784\uacfc \uc9c4\uc9dc \uc7a5\uc560\ub97c \uac00\ub978\ub2e4.
\ud45c\uc900 \ub77c\uc774\ube0c\ub7ec\ub9ac\ub9cc \uc4f4\ub2e4. \uc774 \uc2a4\ud06c\ub9bd\ud2b8\ub294 \uc800\uc7a5\uc18c\uc758 **\uacf5\uac1c \ubb38\uc11c\uac00 \uc774\ubbf8 \uac00\ub9ac\ud0a4\ub294** \ucc38\uc870 URL \uc5d0\ub9cc
GET \uc744 \ubcf4\ub0b4 \uc0dd\uc874\uc744 \ud655\uc778\ud560 \ubfd0, \uc5b4\ub5a4 \ub300\uc0c1\ub3c4 \uc2a4\uce94.\ud0d0\uce68\ud558\uc9c0 \uc54a\ub294\ub2e4.

\uc54c\ub824\uc9c4 \uc608\uc678(allowlist)
`scripts/external-links-allowlist.txt` \uc5d0 \uc801\ud78c URL \uc774 DOWN \uc73c\ub85c \ub098\uc624\uba74 "ALLOWED" \ub85c \ub530\ub85c
\ubd84\ub958\ud558\uace0 strict \uc885\ub8cc \ucf54\ub4dc\uc5d0 \ub123\uc9c0 \uc54a\ub294\ub2e4. \uc6b0\ub9ac\uac00 \uc18c\uc720\ud558\uc9c0 \uc54a\uc544 \uace0\uce60 \uc218 \uc5c6\ub294, \uc0c1\ub958 \uc6d0\ubb38 \ubcf4\uc874
\ud30c\uc77c(\uc608: \uc0c1\ub958 CHANGELOG.zh.md)\uc774 \ubb3c\ub824\ubc1b\uc740 \uc8fd\uc740 \ub9c1\ud06c\ub97c \ud22c\uba85\ud558\uac8c \uae30\ub85d\ud574, \uc8fc\uae30 strict \uc810\uac80\uc774
\uadf8 \ud558\ub098 \ub54c\ubb38\uc5d0 \uc601\uad6c\ud788 \ube68\uac1b\uac8c \ub418\uc9c0 \uc54a\uace0 **\uc0c8\ub85c \uae68\uc9c4 \ub9c1\ud06c\uac00 \uc0dd\uae38 \ub54c\ub9cc** \ube68\uac1b\uac8c \ub418\ub3c4\ub85d \ud55c\ub2e4.

\uc2e4\ud589
- \uae30\ubcf8(\ubcf4\uace0.\uc885\ub8cc \ucf54\ub4dc 0): `python3 -I scripts/check-external-links.py`
- \uba38\uc9c0 \uac8c\uc774\ud2b8\uac00 \uc544\ub2cc \uc8fc\uae30/\ub9b4\ub9ac\uc2a4 \uc810\uac80(\uc0c8\ub85c \uae68\uc9c4 \ub9c1\ud06c\uac00 \uc788\uc73c\uba74 \ube68\uac1b\uac8c): `--strict` (allowlist \uc5d0
  \uc5c6\ub294 DOWN \uc774 \ud558\ub098\ub77c\ub3c4 \uc788\uc73c\uba74 \uc885\ub8cc \ucf54\ub4dc 1). RESTRICTED.ALLOWED \ub294 strict \uc5d0\uc11c\ub3c4 \uc2e4\ud328\ub85c \uce58\uc9c0 \uc54a\ub294\ub2e4.
- \ub124\ud2b8\uc6cc\ud06c \uc5c6\uc774 \ucd94\ucd9c \uc9d1\ud569\ub9cc \ubbf8\ub9ac \ubcf4\uae30: `--list` (\ud638\ucd9c \uc5c6\uc774 \uc810\uac80 \ub300\uc0c1 URL \uacfc \ucd9c\ucc98\ub97c \ucd9c\ub825).
"""
import argparse
import http.client
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from urllib.parse import urlsplit

# [text](url) \ubcf8\ubb38 \ub9c1\ud06c(\uc774\ubbf8\uc9c0 \uc544\ub2d8)\uc640 ![alt](url) \uc774\ubbf8\uc9c0. \uacbd\ub85c\ub294 \uacf5\ubc31.\ub2eb\ub294 \uad04\ud638 \uc804\uae4c\uc9c0.
MD_LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)")
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)")
# <https://...> \uc790\ub3d9 \ub9c1\ud06c.
AUTOLINK = re.compile(r"<(https?://[^>\s]+)>")
# \uc0b0\ubb38 \uc548\uc758 \ub9e8 URL. \ub4a4\ub530\ub974\ub294 \uad6c\ub450\uc810\uc740 \ub4a4\uc5d0\uc11c \ubc97\uaca8\ub0b8\ub2e4.
BARE_URL = re.compile(r"https?://[^\s)>\]\"'`]+")
# \uc778\ub77c\uc778 \ucf54\ub4dc \uc2a4\ud32c `...` (\ub2e8\uc77c \ubc31\ud2f1). \ucd94\ucd9c \uc804\uc5d0 \uacf5\ubc31\uc73c\ub85c \uc9c0\uc6b4\ub2e4.
INLINE_CODE = re.compile(r"`[^`]*`")
# \uc0b0\ubb38 URL \ub05d\uc5d0 \ud754\ud788 \ubd99\ub294 \uad6c\ub450\uc810.
TRAILING_PUNCT = ".,;:!?\"'\u00bb)]}>"

# IPv4 \uc0ac\uc124/\ub8e8\ud504\ubc31/\ub9c1\ud06c\ub85c\uceec \ub300\uc5ed(172.16~31. \uc740 \ubcc4\ub3c4 \ud328\ud134).
PRIVATE_IPV4 = re.compile(r"^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$)")
PRIVATE_IPV4_172 = re.compile(r"^172\.(1[6-9]|2\d|3[01])\.")

BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
)

# \ud638\uc2a4\ud2b8\ub294 \uc0b4\uc544 \uc788\uc73c\ub098 \ud655\uc778 \ubc29\ubc95\uc774 \uc11c\ubc84 \uc815\ucc45\uc5d0 \ub9c9\ud78c \uc0c1\ud0dc \ucf54\ub4dc(\uae68\uc9d0 \uc544\ub2d8).
RESTRICTED_CODES = {401, 403, 405, 429}

ALLOWLIST_PATH = os.path.join("scripts", "external-links-allowlist.txt")


def load_allowlist(root: str) -> set:
    """\uc6b0\ub9ac\uac00 \uace0\uce60 \uc218 \uc5c6\ub294 \uc54c\ub824\uc9c4 DOWN URL \uc9d1\ud569\uc744 \uc77d\ub294\ub2e4(\uc5c6\uc73c\uba74 \ube48 \uc9d1\ud569).

    \ud55c \uc904\uc5d0 URL \ud558\ub098. `#` \ub4a4\ub294 \uc8fc\uc11d, \ube48 \uc904.\uc8fc\uc11d \uc804\uc6a9 \uc904\uc740 \ubb34\uc2dc\ud55c\ub2e4.
    """
    path = os.path.join(root, ALLOWLIST_PATH)
    allow = set()
    if not os.path.exists(path):
        return allow
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                allow.add(line)
    return allow


def strip_code(line: str) -> str:
    """fence \ubc16 \ud55c \uc904\uc5d0\uc11c \uc778\ub77c\uc778 \ucf54\ub4dc \uc2a4\ud32c\uc744 \uc9c0\uc6b4\ub2e4(\uadf8 \uc548\uc758 URL \uc740 \ucc38\uc870\uac00 \uc544\ub2c8\ub2e4)."""
    return INLINE_CODE.sub(" ", line)


def is_checkable(url: str) -> bool:
    """\uc608\uc57d.\ud50c\ub808\uc774\uc2a4\ud640\ub354 \ud638\uc2a4\ud2b8\ub97c \uac78\ub7ec, \uc2e4\uc81c \uc810\uac80\ud560 \uac00\uce58\uac00 \uc788\ub294 \uc678\ubd80 URL \ub9cc \ub0a8\uae34\ub2e4."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    host = parts.hostname
    if not host:
        return False
    host = host.lower()
    if host == "localhost" or host.endswith(".localhost"):
        return False
    if host == "::1":
        return False
    if PRIVATE_IPV4.match(host) or PRIVATE_IPV4_172.match(host):
        return False
    if host in ("example.com", "example.org", "example.net", "example.edu"):
        return False
    if host.endswith((".example.com", ".example.org", ".example.net", ".example")):
        return False
    if host.endswith((".test", ".invalid", ".local", ".localdomain", ".tld")):
        return False
    if "." not in host:  # FQDN \uc774 \uc544\ub2cc \ub9e8 \uc774\ub984(\uc608: target)
        return False
    return True


def extract(root: str, md_files: list) -> dict:
    """\ucd94\uc801 .md \uc5d0\uc11c \uc810\uac80\ud560 \uc678\ubd80 URL -> [(\ud30c\uc77c, \uc904\ubc88\ud638), ...] \uc0ac\uc804\uc744 \ub9cc\ub4e0\ub2e4."""
    found = defaultdict(list)
    for md in md_files:
        with open(os.path.join(root, md), encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        in_fence = False
        for lineno, raw in enumerate(lines, 1):
            stripped = raw.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            line = strip_code(raw)
            candidates = []
            for pattern in (MD_LINK, MD_IMAGE, AUTOLINK):
                candidates.extend(m.group(1) for m in pattern.finditer(line))
            for m in BARE_URL.finditer(line):
                candidates.append(m.group(0).rstrip(TRAILING_PUNCT))
            for url in candidates:
                url = url.strip().rstrip(TRAILING_PUNCT)
                if is_checkable(url):
                    where = (md, lineno)
                    if where not in found[url]:
                        found[url].append(where)
    return found


def probe(url: str, timeout: float, retries: int, delay: float):
    """URL \uc5d0 \ube0c\ub77c\uc6b0\uc800 UA \ub85c GET \uc744 \ubcf4\ub0b4 (\ubd84\ub958, \uc0c1\uc138) \ub97c \ub3cc\ub824\uc900\ub2e4.

    \ubd84\ub958\ub294 "OK" . "RESTRICTED" . "DOWN". \ub124\ud2b8\uc6cc\ud06c \uc624\ub958.5xx.429 \ub294 \uc7ac\uc2dc\ub3c4\ud55c\ub2e4.
    """
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": BROWSER_UA,
            "Accept": "*/*",
            "Accept-Language": "ko,en;q=0.8",
        },
    )
    last = ""
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = resp.getcode()
                if code in RESTRICTED_CODES:
                    return "RESTRICTED", f"HTTP {code}"
                return "OK", f"HTTP {code}"
        except urllib.error.HTTPError as exc:
            code = exc.code
            if code in RESTRICTED_CODES:
                return "RESTRICTED", f"HTTP {code}"
            if code >= 500 or code == 408:
                last = f"HTTP {code}"  # \uc77c\uc2dc\uc801\uc77c \uc218 \uc788\uc5b4 \uc7ac\uc2dc\ub3c4
            else:
                return "DOWN", f"HTTP {code}"  # 404.410 \ub4f1\uc740 \ud655\uc815, \uc7ac\uc2dc\ub3c4 \ubd88\uc694
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            ssl.SSLError,
            socket.timeout,
            ConnectionError,
            TimeoutError,
            OSError,
        ) as exc:
            reason = getattr(exc, "reason", exc)
            last = f"{type(exc).__name__}: {reason}"
        if attempt < retries:
            time.sleep(delay * (attempt + 1))
    return "DOWN", last


def main() -> int:
    ap = argparse.ArgumentParser(description="\ucd94\uc801 \ub9c8\ud06c\ub2e4\uc6b4\uc758 \uc678\ubd80 \ub9c1\ud06c \uc0dd\uc874 \uc810\uac80")
    ap.add_argument("--strict", action="store_true",
                    help="DOWN \uc774 \ud558\ub098\ub77c\ub3c4 \uc788\uc73c\uba74 \uc885\ub8cc \ucf54\ub4dc 1 (\uc8fc\uae30/\ub9b4\ub9ac\uc2a4 \uc810\uac80\uc6a9)")
    ap.add_argument("--list", action="store_true",
                    help="\ub124\ud2b8\uc6cc\ud06c \ud638\ucd9c \uc5c6\uc774 \uc810\uac80 \ub300\uc0c1 URL \uacfc \ucd9c\ucc98\ub9cc \ucd9c\ub825")
    ap.add_argument("--timeout", type=float, default=15.0, help="\uc694\uccad \ud0c0\uc784\uc544\uc6c3(\ucd08)")
    ap.add_argument("--retries", type=int, default=2, help="\ub124\ud2b8\uc6cc\ud06c \uc624\ub958.5xx.429 \uc7ac\uc2dc\ub3c4 \ud69f\uc218")
    ap.add_argument("--delay", type=float, default=0.5, help="\ud638\ucd9c \uac04.\uc7ac\uc2dc\ub3c4 \uac04 \uae30\ubcf8 \uc9c0\uc5f0(\ucd08)")
    args = ap.parse_args()

    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip()
    tracked = subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines()
    md_files = [f for f in tracked if f.endswith(".md")]

    allow = load_allowlist(root)
    found = extract(root, md_files)
    urls = sorted(found)
    print(f"\ucd94\uc801 \ub9c8\ud06c\ub2e4\uc6b4 {len(md_files)}\uac1c\uc5d0\uc11c \uc810\uac80 \ub300\uc0c1 \uc678\ubd80 URL {len(urls)}\uac1c \uc218\uc9d1")

    if args.list:
        for url in urls:
            where = ", ".join(f"{f}:{ln}" for f, ln in found[url])
            tag = " [allowlist]" if url in allow else ""
            print(f"  {url}{tag}  ({where})")
        return 0

    results = {"OK": [], "RESTRICTED": [], "ALLOWED": [], "DOWN": []}
    for i, url in enumerate(urls):
        if i:
            time.sleep(args.delay)  # \ud638\ucd9c \uac04 \uc18c\ud3ed \uc9c0\uc5f0(\uc0cc\ub4dc\ubc15\uc2a4 \uc870\uc808 \ud68c\ud53c)
        verdict, detail = probe(url, args.timeout, args.retries, args.delay)
        if verdict == "DOWN" and url in allow:
            verdict = "ALLOWED"  # \uace0\uce60 \uc218 \uc5c6\ub294 \uc54c\ub824\uc9c4 \uc0c1\ub958 \uc0c1\uc18d DOWN
        results[verdict].append((url, detail))
        print(f"  [{verdict:10}] {url} -- {detail}")

    print(
        f"\n\uc694\uc57d: OK {len(results['OK'])} . RESTRICTED {len(results['RESTRICTED'])} . "
        f"ALLOWED {len(results['ALLOWED'])} . DOWN {len(results['DOWN'])}"
    )
    if results["RESTRICTED"]:
        print("RESTRICTED(\ud638\uc2a4\ud2b8 \uc0dd\uc874.\ud655\uc778 \ubc29\ubc95\uc774 \ub9c9\ud798, \uae68\uc9c4 \ub9c1\ud06c \uc544\ub2d8):")
        for url, detail in results["RESTRICTED"]:
            print(f"  {url} -- {detail}")
    if results["ALLOWED"]:
        print("ALLOWED(allowlist \uc5d0 \uc801\ud78c \uc54c\ub824\uc9c4 DOWN -- \uc6b0\ub9ac\uac00 \uace0\uce60 \uc218 \uc5c6\uc5b4 strict \uc81c\uc678):")
        for url, detail in results["ALLOWED"]:
            where = ", ".join(f"{f}:{ln}" for f, ln in found[url])
            print(f"  {url} -- {detail}  (\ucc38\uc870: {where})")
    if results["DOWN"]:
        print("DOWN(\uae68\uc84c\uc744 \uac00\ub2a5\uc131 \ub192\uc74c -- \ud655\uc778 \ud544\uc694):")
        for url, detail in results["DOWN"]:
            where = ", ".join(f"{f}:{ln}" for f, ln in found[url])
            print(f"  {url} -- {detail}  (\ucc38\uc870: {where})")

    if args.strict and results["DOWN"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
