#!/usr/bin/env bash
# FORGE \uc124\uce58 \uc2a4\ud06c\ub9bd\ud2b8: 1. \uc804\ubd80 Docker  2. \ub85c\uceec \ucef4\ud30c\uc77c \uc2e4\ud589
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# -- docker \ud658\uacbd \uac10\uc9c0 / \uc790\ub3d9 \uc124\uce58 ------------------
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "docker and docker compose found"; return
  fi
  warn "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (sign in again for docker group changes to take effect)"
      else
        die "install Docker manually, then run this script again"
      fi ;;
    Darwin) die "install Docker Desktop on macOS: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "install Docker manually, then run this script again" ;;
  esac
}

# -- 1. \uc804\ubd80 Docker ------------------------------
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask 'Postgres password (Enter generates one)' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY (optional; configure later in the UI)' '')"
    sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${pw}|" .env
    sed -i.bak "s|^ANTHROPIC_API_KEY=.*|ANTHROPIC_API_KEY=${key}|" .env
    rm -f .env.bak
    ok ".env created (POSTGRES_PASSWORD configured)"
  else
    info "using existing .env"
  fi
  info "building and starting images..."
  if ! docker compose up -d --build; then
    warn "image build failed; verify dist/<arch>/forge and network access"
    warn "choose local Go compilation or follow the README single-binary build path"
    die "Docker Compose startup failed"
  fi
  ok "started -> http://localhost:8787"
  info "on first visit, set an administrator password at /setup (8+ characters; no setup token)"
  info "for unattended setup use FORGE_ADMIN_PASSWORD in .env; FORGE_BIND changes the default 127.0.0.1 bind"
  info "logs: docker compose logs -f forge"
}

# -- 2. \ub85c\uceec \ucef4\ud30c\uc77c \uc2e4\ud589 ----------------------------
install_local(){
  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL"
  echo "  2) Start PostgreSQL with Docker"
  case "$(ask 'Choice' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres password (Enter generates one)' "$(rand)")"
      docker run -d --name forge-pg -p 5432:5432 \
        -e POSTGRES_USER=forge -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=forge \
        -v forge-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=forge DB_PASS="$pw" DB_NAME=forge DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'User' forge)"
      DB_PASS="$(ask 'Password' '')"
      DB_NAME="$(ask 'Database name' forge)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # config.json \uc0dd\uc131
  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  ok "config.json created"

  # go \ud658\uacbd \ud655\uc778
  command -v go >/dev/null 2>&1 || die "Go not found. Install Go >=1.26: https://go.dev/dl/"
  ok "Go: $(go version)"

  # \ud504\ub7f0\ud2b8\uc5d4\ub4dc\ub97c \ub0b4\uc7a5\ud558\ub824\uba74 node \ub85c \uc815\uc801 \uc0b0\ucd9c\ubb3c\uc744 \ub9cc\ub4e4\uc5b4\uc57c \ud569\ub2c8\ub2e4
  if command -v npm >/dev/null 2>&1; then
    info "building the frontend static export..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
    info "compiling a single binary with embedded frontend..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o forge ./cmd/forge
  else
    warn "npm not found: compiling backend only (run the frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o forge ./cmd/forge
  fi
  ok "compiled -> ./forge"

  info "starting... (Ctrl-C stops it). Default bind is 127.0.0.1:8787; set an 8+ character administrator password at /setup."
  ./forge
}

echo "=============================="
echo "  FORGE installation"
echo "  1) Docker installation"
echo "  2) Local run (Go compilation)"
echo "=============================="
case "$(ask 'Choice' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "invalid choice" ;;
esac
