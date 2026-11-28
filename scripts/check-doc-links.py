#!/usr/bin/env python3
"""\uc800\uc7a5\uc18c \uc548 \ub9c8\ud06c\ub2e4\uc6b4 \ubb38\uc11c\uc758 \ub0b4\ubd80 \ub9c1\ud06c.\uc774\ubbf8\uc9c0.\uc575\ucee4 \ucc38\uc870 \ubb34\uacb0\uc131\uc744 \uac80\uc0ac\ud55c\ub2e4.

\ucd94\uc801\ub418\ub294 \ubaa8\ub4e0 `.md` \ubb38\uc11c\ub97c \ud6d1\uc5b4 \ub450 \uac00\uc9c0\ub97c \ud655\uc778\ud55c\ub2e4.

1. \uc800\uc7a5\uc18c \uc548 \ub2e4\ub978 \ud30c\uc77c\uc744 \uac00\ub9ac\ud0a4\ub294 \uc0c1\ub300 \uacbd\ub85c \ub9c1\ud06c(`[text](path)`)\uc640 \uc774\ubbf8\uc9c0
   \ucc38\uc870(`![alt](path)`.`<img src="path">`)\uac00 \uc2e4\uc81c\ub85c \uc874\uc7ac\ud558\ub294 \ud30c\uc77c\uc744 \uac00\ub9ac\ud0a4\ub294\uc9c0.
2. \ubb38\uc11c \uc575\ucee4 \ub9c1\ud06c(`[text](#heading)`.`[text](other.md#heading)`)\uac00 \ub300\uc0c1 `.md`
   \ubb38\uc11c\uc5d0 \uc2e4\uc81c\ub85c \uc788\ub294 \ud5e4\ub529\uc744 \uac00\ub9ac\ud0a4\ub294\uc9c0. \uc575\ucee4 slug \ub294 GitHub \uc758 \uaddc\uce59
   (\uc18c\ubb38\uc790\ud654 -> `\\p{Word}`.\ud558\uc774\ud508.\uacf5\ubc31\ub9cc \ub0a8\uae30\uace0 \uc81c\uac70 -> \uacf5\ubc31\uc744 \ud558\uc774\ud508\uc73c\ub85c,
   \uac19\uc740 slug \uac00 \uacb9\uce58\uba74 \ub4f1\uc7a5 \uc21c\uc11c\ub300\ub85c `-1`.`-2` \uc811\ubbf8)\uc744 \ud45c\uc900 \ub77c\uc774\ube0c\ub7ec\ub9ac\ub85c
   \uc7ac\ud604\ud574 \uc0dd\uc131\ud55c\ub2e4.

\uae68\uc9c4 \ucc38\uc870\uac00 \ud558\ub098\ub77c\ub3c4 \uc788\uc73c\uba74 \uc885\ub8cc \ucf54\ub4dc 1 \ub85c \ub05d\ub098\ubbc0\ub85c, CI \uba38\uc9c0 \uac8c\uc774\ud2b8
(`.github/workflows/docs.yml`)\uc640 \uae30\uc5ec\uc790\uc758 \ub85c\uceec \uac80\uc99d\uc5d0 \uadf8\ub300\ub85c \uc4f8 \uc218 \uc788\ub2e4.

\uac80\uc0ac \ub300\uc0c1\uc774 \uc544\ub2cc \uac83:
- \uc678\ubd80 URL(`http://`.`https://`.`mailto:`.`tel:`.`data:`): \ub124\ud2b8\uc6cc\ud06c\uc5d0 \uc758\uc874\ud574
  flaky \ud558\ubbc0\ub85c \uc774 \uacb0\uc815\ub860\uc801 \uac8c\uc774\ud2b8\uc5d0\uc11c\ub294 \ub2e4\ub8e8\uc9c0 \uc54a\ub294\ub2e4. \uc678\ubd80 \ub9c1\ud06c \uc0c1\ud0dc\ub294 \ubcc4\ub3c4\ub85c
  \uc810\uac80\ud55c\ub2e4.
- `.md` \uac00 \uc544\ub2cc \ud30c\uc77c\uc744 \uac00\ub9ac\ud0a4\ub294 \ub9c1\ud06c\uc758 `#` \ub4a4 \uc870\uac01(\uc608: \uc18c\uc2a4 \ucf54\ub4dc \uc904 \ubc88\ud638): \ud5e4\ub529
  \uc575\ucee4\uac00 \uc544\ub2c8\ubbc0\ub85c \ud30c\uc77c \uc2e4\uc874\ub9cc \ud655\uc778\ud558\uace0 \uc575\ucee4\ub294 \uac80\uc0ac\ud558\uc9c0 \uc54a\ub294\ub2e4.
- \uc774\ubbf8\uc9c0 \ucc38\uc870\uc758 `#` \uc870\uac01: \uc774\ubbf8\uc9c0\uc5d0\ub294 \ud5e4\ub529 \uc575\ucee4\uac00 \uc758\ubbf8\uac00 \uc5c6\ub2e4.
- fenced code block(``` \ub610\ub294 ~~~ \ub85c \uac10\uc2fc \ube14\ub85d) \uc548\uc758 \uc608\uc2dc \ub9c1\ud06c.\ud5e4\ub529 \uaf34 \uc8fc\uc11d:
  \uc2e4\uc81c \ucc38\uc870.\ud5e4\ub529\uc774 \uc544\ub2c8\ub77c \ucf54\ub4dc \uc608\uc2dc\uc774\ubbc0\ub85c \uac74\ub108\ub6f4\ub2e4.

\ud45c\uc900 \ub77c\uc774\ube0c\ub7ec\ub9ac\ub9cc \uc4f0\uace0 \ub124\ud2b8\uc6cc\ud06c\uc5d0 \uc811\uc18d\ud558\uc9c0 \uc54a\ub294\ub2e4. \uc2e4\ud589: `python3 -I scripts/check-doc-links.py`
"""
import os
import re
import subprocess
import sys
import unicodedata
from collections import defaultdict

# [text](path) \uc911 \uc774\ubbf8\uc9c0(`![...]`)\uac00 \uc544\ub2cc \ub9c1\ud06c. \uacbd\ub85c\ub294 \uacf5\ubc31 \uc804\uae4c\uc9c0(\uc81c\ubaa9 "..." \uc81c\uc678).
MD_LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)")
# ![alt](path) \uc774\ubbf8\uc9c0 \ub9c1\ud06c.
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)")
# <img ... src="path" ...> HTML \uc774\ubbf8\uc9c0.
HTML_IMAGE = re.compile(r"<img[^>]*\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE)

# \ub124\ud2b8\uc6cc\ud06c.\ube44\ud30c\uc77c \uc2a4\ud0b4. \uc575\ucee4(`#`)\ub294 \uac19\uc740 \ubb38\uc11c \ucc38\uc870\uc774\ubbc0\ub85c \uc5ec\uae30 \ub123\uc9c0 \uc54a\ub294\ub2e4.
EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "tel:", "data:")

ATX_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
# \ud5e4\ub529 \ud14d\uc2a4\ud2b8 \uc548\uc758 \uc778\ub77c\uc778 \ub9c8\ud06c\ub2e4\uc6b4\uc744 \uac77\uc5b4\ub0b4 \uc21c\uc218 \ud14d\uc2a4\ud2b8\ub9cc \ub0a8\uae34\ub2e4.
MD_INLINE_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")


def is_external(target: str) -> bool:
    return target.startswith(EXTERNAL_PREFIXES)


def _is_word_char(ch: str) -> bool:
    """GitHub \uc758 \uc575\ucee4 slug \uaddc\uce59\uc774 \ub0a8\uae30\ub294 `\\p{Word}` \ubb38\uc790\uc778\uc9c0 \ud310\uc815\ud55c\ub2e4.

    Ruby \uc815\uaddc\uc2dd `\\p{Word}` = Letter(L*) + Mark(M*) + Decimal_Number(Nd)
    + Connector_Punctuation(Pc) + Join_Control(U+200C.U+200D). \ud55c\uae00.\ud55c\uc790.
    \uc5b8\ub354\uc2a4\ucf54\uc5b4.\uc774\ubaa8\uc9c0\uc758 variation selector(Mn) \ub4f1\uc774 \uadf8\ub300\ub85c \uc720\uc9c0\ub41c\ub2e4.
    """
    if ch == "_":
        return True
    if ch in ("", ""):
        return True
    category = unicodedata.category(ch)
    if category[0] in ("L", "M"):
        return True
    return category in ("Nd", "Pc")


def slugify(text: str) -> str:
    """\ud5e4\ub529 \ud14d\uc2a4\ud2b8\ub97c GitHub \uc758 \uc575\ucee4 slug \ub85c \ubcc0\ud658\ud55c\ub2e4(\uc911\ubcf5 \uc811\ubbf8 \ucc98\ub9ac \uc81c\uc678)."""
    text = text.strip().lower()
    out = []
    for ch in text:
        if ch == " ":
            out.append("-")
        elif ch == "-" or _is_word_char(ch):
            out.append(ch)
    return "".join(out)


def heading_slugs(root: str, md: str) -> set:
    """\ud30c\uc77c\uc758 \ubaa8\ub4e0 ATX \ud5e4\ub529\uc5d0\uc11c GitHub \uc575\ucee4 slug \uc9d1\ud569\uc744 \ub9cc\ub4e0\ub2e4.

    \uac19\uc740 slug \uac00 \uacb9\uce58\uba74 GitHub \ucc98\ub7fc \ub4f1\uc7a5 \uc21c\uc11c\ub300\ub85c `-1`.`-2` \uc811\ubbf8\ub97c \ubd99\uc778\ub2e4.
    """
    slugs = set()
    counts = defaultdict(int)
    in_fence = False
    with open(os.path.join(root, md), encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            match = ATX_HEADING.match(line.rstrip("\n"))
            if not match:
                continue
            raw = match.group(2)
            raw = MD_INLINE_LINK.sub(r"\1", raw)
            raw = raw.replace("`", "").replace("*", "").replace("_", "")
            base = slugify(raw)
            seen = counts[base]
            counts[base] += 1
            slugs.add(base if seen == 0 else f"{base}-{seen}")
    return slugs


def main() -> int:
    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip()
    tracked = subprocess.check_output(
        ["git", "ls-files"], cwd=root, text=True
    ).splitlines()
    md_files = [f for f in tracked if f.endswith(".md")]

    slug_cache: dict = {}

    def slugs_of(md_path: str) -> set:
        if md_path not in slug_cache:
            slug_cache[md_path] = heading_slugs(root, md_path)
        return slug_cache[md_path]

    checked_files = 0
    checked_anchors = 0
    broken_files = []
    broken_anchors = []
    for md in md_files:
        with open(os.path.join(root, md), encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        base_dir = os.path.dirname(md)
        in_fence = False
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for pattern in (MD_LINK, MD_IMAGE, HTML_IMAGE):
                for match in pattern.finditer(line):
                    target = match.group(1).strip()
                    if is_external(target):
                        continue

                    if target.startswith("#"):
                        file_part, anchor = "", target[1:]
                    elif "#" in target:
                        file_part, anchor = target.split("#", 1)
                    else:
                        file_part, anchor = target, ""
                    file_part = file_part.split("?", 1)[0]
                    anchor = anchor.strip()

                    # \uac00\ub9ac\ud0a4\ub294 .md \ubb38\uc11c(\uc575\ucee4 \uac80\uc0ac \ub300\uc0c1). \ub2e4\ub978 \ud30c\uc77c \ub9c1\ud06c\uba74 \uadf8 \ud30c\uc77c,
                    # \ud30c\uc77c \uc870\uac01\uc774 \uc5c6\ub294 `#\uc575\ucee4`\uba74 \uc790\uae30 \ubb38\uc11c.
                    target_md = None
                    if file_part:
                        checked_files += 1
                        resolved = os.path.normpath(
                            os.path.join(root, base_dir, file_part)
                        )
                        if not os.path.exists(resolved):
                            broken_files.append((md, lineno, target))
                            continue
                        if file_part.endswith(".md"):
                            target_md = os.path.normpath(
                                os.path.join(base_dir, file_part)
                            )
                    else:
                        target_md = md

                    # \uc575\ucee4\ub294 \ubcf8\ubb38 \ub9c1\ud06c(MD_LINK)\uc5d0\ub9cc \uc758\ubbf8\uac00 \uc788\ub2e4. \uc774\ubbf8\uc9c0 \ucc38\uc870\uc758
                    # `#` \uc870\uac01\uc740 \uac74\ub108\ub6f4\ub2e4.
                    if anchor and target_md is not None and pattern is MD_LINK:
                        checked_anchors += 1
                        if anchor not in slugs_of(target_md):
                            broken_anchors.append((md, lineno, target, target_md))

    print(
        f"\ucd94\uc801 \ub9c8\ud06c\ub2e4\uc6b4 {len(md_files)}\uac1c . \ud30c\uc77c \ucc38\uc870 {checked_files}\uac1c . "
        f"\uc575\ucee4 \ucc38\uc870 {checked_anchors}\uac1c \uac80\uc0ac"
    )
    if broken_files:
        print(f"\uae68\uc9c4 \ud30c\uc77c \ucc38\uc870 {len(broken_files)}\uac1c -- \uac00\ub9ac\ud0a4\ub294 \ud30c\uc77c\uc774 \uc800\uc7a5\uc18c\uc5d0 \uc5c6\uc2b5\ub2c8\ub2e4:")
        for md, lineno, target in broken_files:
            print(f"  {md}:{lineno} -> {target}")
    if broken_anchors:
        print(f"\uae68\uc9c4 \uc575\ucee4 \ucc38\uc870 {len(broken_anchors)}\uac1c -- \ub300\uc0c1 \ubb38\uc11c\uc5d0 \uadf8 \ud5e4\ub529\uc774 \uc5c6\uc2b5\ub2c8\ub2e4:")
        for md, lineno, target, target_md in broken_anchors:
            print(f"  {md}:{lineno} -> {target}  (\ub300\uc0c1: {target_md})")
    if broken_files or broken_anchors:
        return 1
    print("\uae68\uc9c4 \ucc38\uc870 0 -- \ubaa8\ub4e0 \ub0b4\ubd80 \ub9c1\ud06c.\uc774\ubbf8\uc9c0.\uc575\ucee4\uac00 \uc2e4\uc874 \ub300\uc0c1\uc744 \uac00\ub9ac\ud0b5\ub2c8\ub2e4.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
