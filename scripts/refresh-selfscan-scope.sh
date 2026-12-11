#!/bin/sh
set -eu

scope_file=${SELFSCAN_SCOPE_FILE:-feed/scope.txt}
archive=${SELFSCAN_ASIPBLOCKS_ARCHIVE:-}
download_url=${SELFSCAN_ASIPBLOCKS_URL:-https://github.com/ipverse/as-ip-blocks/releases/latest/download/as-ip-blocks.tar.gz}

work=$(mktemp -d)
tmp_out=""
cleanup() {
	rm -rf "$work"
	if [ -n "$tmp_out" ]; then
		rm -f "$tmp_out"
	fi
}
trap cleanup EXIT INT TERM

if [ -z "$archive" ]; then
	archive="$work/as-ip-blocks.tar.gz"
	curl -fsSL --retry 3 -o "$archive" "$download_url"
fi

mkdir -p "$work/data"
tar -xzf "$archive" -C "$work/data"

scope_dir=$(dirname "$scope_file")
mkdir -p "$scope_dir"
tmp_out=$(mktemp "$scope_dir/.scope.XXXXXX")

python3 - "$scope_file" "$work/data" "$tmp_out" <<'PY'
import ipaddress
import re
import sys
from pathlib import Path

scope_path = Path(sys.argv[1])
data_root = Path(sys.argv[2])
out_path = Path(sys.argv[3])
asn_re = re.compile(r"^AS([0-9]+)$", re.IGNORECASE)


def find_as_root(root):
    candidates = [root, *sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name)]
    for child in candidates:
        if (child / "as" / "13335" / "ipv4-aggregated.txt").exists():
            return child / "as"
        if (child / "13335" / "ipv4-aggregated.txt").exists():
            return child
    return root / "as"


def active_token(raw):
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    cut = len(line)
    for sep in (" ", "\t", "#"):
        idx = line.find(sep)
        if idx >= 0:
            cut = min(cut, idx)
    token = line[:cut].strip()
    return token or None


def is_network_token(token):
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


as_root = find_as_root(data_root)
tokens = []
if scope_path.exists():
    for raw in scope_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        token = active_token(raw)
        if token:
            tokens.append(token)

has_asn = any(asn_re.fullmatch(token) for token in tokens)
seen = set()
lines = []


def emit_network(value):
    s = value.strip()
    if not s or s.startswith("#"):
        return
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return
    s = str(net)
    if s not in seen:
        seen.add(s)
        lines.append(s)


def emit_custom(token):
    try:
        ipaddress.ip_network(token, strict=False)
        emit_network(token)
        return
    except ValueError:
        pass
    try:
        s = str(ipaddress.ip_address(token))
    except ValueError:
        s = token
    if s not in seen:
        seen.add(s)
        lines.append(s)


def emit_asn(asn):
    base = as_root / str(asn)
    for name in ("ipv4-aggregated.txt", "ipv6-aggregated.txt"):
        path = base / name
        if path.exists():
            for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                emit_network(raw)


if has_asn:
    for token in tokens:
        match = asn_re.fullmatch(token)
        if match:
            emit_asn(int(match.group(1)))
        else:
            emit_custom(token)
else:
    for token in tokens:
        if not is_network_token(token):
            emit_custom(token)
    asn_dirs = [p for p in as_root.iterdir() if p.is_dir() and p.name.isdigit()] if as_root.exists() else []
    for directory in sorted(asn_dirs, key=lambda p: int(p.name)):
        emit_asn(int(directory.name))

out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
print(f"wrote {len(lines)} scope entries")
PY

chmod 0644 "$tmp_out"
mv "$tmp_out" "$scope_file"
tmp_out=""
printf '%s\n' "refreshed $scope_file"
