#!/usr/bin/env bash
# FORGE \uc5c5\ub370\uc774\ud2b8 \uc2a4\ud06c\ub9bd\ud2b8: 1. Docker \uc5c5\ub370\uc774\ud2b8(\uc0c8 \uc774\ubbf8\uc9c0\ub97c \ubc1b\uc544 \uc7ac\uad6c\uc131)  2. \ub85c\uceec \ucef4\ud30c\uc77c \uc5c5\ub370\uc774\ud2b8(\ubc14\uc774\ub108\ub9ac \uc7ac\ube4c\ub4dc)
# install.sh \uc640 \uc9dd\uc744 \uc774\ub8f9\ub2c8\ub2e4. install \uc740 \ucd5c\ucd08 \uc124\uce58\ub97c, update \ub294 \uc0c8 \ubc84\uc804\uc73c\ub85c\uc758 \uc5c5\uadf8\ub808\uc774\ub4dc\ub97c \ub2f4\ub2f9\ud569\ub2c8\ub2e4.
# DB \ub9c8\uc774\uadf8\ub808\uc774\uc158\uc740 \uc9c1\uc811 \uc2e4\ud589\ud560 \ud544\uc694\uac00 \uc5c6\uc2b5\ub2c8\ub2e4. forge \ub294 \uae30\ub3d9\ud560 \ub54c\ub9c8\ub2e4 schema.sql \uc744 \uba71\ub4f1\ud558\uac8c \ub2e4\uc2dc \ub3cc\ub9ac\ubbc0\ub85c(ADD COLUMN/CREATE
# INDEX IF NOT EXISTS \ud3ec\ud568) "\uc7ac\uc2dc\uc791\uc774 \uace7 \ub9c8\uc774\uadf8\ub808\uc774\uc158"\uc785\ub2c8\ub2e4. \ub370\uc774\ud130(pgdata \ubcfc\ub968, ./data, ./skills)\ub294 \uc601\ud5a5\uc744 \ubc1b\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# -- \uc120\ud0dd: \uc800\uc7a5\uc18c\ub97c \ucd5c\uc2e0 \ucf54\ub4dc\ub85c \ub3d9\uae30\ud654\ud569\ub2c8\ub2e4(compose.\uc2a4\ud06c\ub9bd\ud2b8.\ub85c\uceec \ucef4\ud30c\uc77c \uc18c\uc2a4\uac00 \ubaa8\ub450 \uc774\uac78\ub85c \uac31\uc2e0\ub429\ub2c8\ub2e4) -------
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "not a Git working tree; skipping git pull"; return; }
  [ "$(ask 'Fetch latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull --ff-only failed (local changes or diverged branch); resolve it and retry. Continuing with current code."
  fi
}

# -- 1. Docker \uc5c5\ub370\uc774\ud2b8 -------------------------------
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not found; run ./install.sh first"
  [ -f .env ] || die ".env not found; complete the initial ./install.sh deployment first"

  # \uc120\ud0dd: \uc9c0\uc815\ud55c \ubc84\uc804 tag \ub85c \uc5c5\uadf8\ub808\uc774\ub4dc\ud569\ub2c8\ub2e4(\ube44\uc6cc \ub450\uba74 .env \uc758 FORGE_TAG \ub97c \ub530\ub974\uace0, \uae30\ubcf8\uac12\uc740 latest \uc785\ub2c8\ub2e4)
  local tag; tag="$(ask 'Target image tag (Enter uses .env / latest)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^FORGE_TAG=' .env; then
      sed -i.bak "s|^FORGE_TAG=.*|FORGE_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nFORGE_TAG=%s\n' "$tag" >> .env
    fi
    ok "FORGE_TAG set to ${tag}"
  fi

  # forge \ub9cc \uac74\ub4dc\ub9bd\ub2c8\ub2e4. postgres \ub294 16-alpine \ub85c \uace0\uc815\uc774\ub77c \ub530\ub77c \uc62c\ub9b4 \ud544\uc694\uac00 \uc5c6\uc2b5\ub2c8\ub2e4(\ubc1b\uc544 \ubd10\uc57c \ub300\uc5ed\ud3ed \ub0ad\ube44\uc774\uace0,
  # \uba54\uc774\uc800 \ubc84\uc804\uc774 \ubc14\ub00c\uba74 \ud638\ud658\uc131 \uc704\ud5d8\ub3c4 \uc788\uc2b5\ub2c8\ub2e4). forge \ub294 depends_on postgres \ub97c \uc120\uc5b8\ud558\ubbc0\ub85c \uc11c\ube44\uc2a4\uba85\uc744 \ubd99\uc5ec
  # up \ud558\uba74 pg \uac00 \uc548 \ub5a0 \uc788\uc744 \ub54c \uc790\ub3d9\uc73c\ub85c \ub744\uc6b0\uace0, \uc774\ubbf8 \ub5a0 \uc788\uc73c\uba74 \uadf8\ub300\ub85c \ub450\uace0 \uc7ac\uad6c\uc131\ud558\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4.
  info "building the new image (forge only)..."
  if ! docker compose build forge; then
    warn "image build failed; verify dist/<arch>/forge and network access"
    die "image update failed; choose local Go recompilation instead"
  fi
  info "starting after recreation (forge migrates schema on startup)..."
  docker compose up -d forge
  ok "updated -> http://localhost:8787"
  info "logs: docker compose logs -f forge"
  info "optional old-image cleanup: docker image prune -f"
}

# -- 2. \ub85c\uceec \ucef4\ud30c\uc77c \uc5c5\ub370\uc774\ud2b8 ------------------------------
update_local(){
  command -v go >/dev/null 2>&1 || die "Go >=1.26 not found: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found; use ./install.sh for an initial deployment"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "rebuilding the frontend static export..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "recompiling a single binary with embedded frontend..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o forge ./cmd/forge
  else
    warn "npm not found: compiling backend only (run frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o forge ./cmd/forge
  fi
  ok "compiled -> ./forge"
  warn "restart any running forge process to apply changes (schema migrates on restart)"
}

echo "=============================="
echo "  FORGE update"
echo "  1) Docker update (build and recreate image)"
echo "  2) Local update (Go recompilation)"
echo "=============================="
case "$(ask 'Choice' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "invalid choice" ;;
esac
