#!/usr/bin/env bash
# =============================================================================
# FORGE \uad00\ub9ac\uc790 \ube44\ubc00\ubc88\ud638 \uc7ac\uc124\uc815 \uc2a4\ud06c\ub9bd\ud2b8
#
# \ub85c\uadf8\uc778 \uc0ac\uc6a9\uc790 \uc774\ub984\uc740 FORGE \ub85c \uace0\uc815\uc785\ub2c8\ub2e4. \ube44\ubc00\ubc88\ud638\ub294 bcrypt \ud574\uc2dc\ub85c \ub370\uc774\ud130\ubca0\uc774\uc2a4 settings \ud14c\uc774\ube14\uc758
# auth.password_hash \ud0a4\uc5d0 \uc800\uc7a5\ub429\ub2c8\ub2e4. \uc774 \uc2a4\ud06c\ub9bd\ud2b8\ub294 \ub370\uc774\ud130\ubca0\uc774\uc2a4\uc5d0 \uc811\uc18d\ud55c \ub4a4 pgcrypto \ub85c DB \uc548\uc5d0\uc11c bcrypt \ud574\uc2dc\ub97c \uc0dd\uc131\ud574
# \uadf8 \ud0a4\uc5d0 \ub2e4\uc2dc \uc501\ub2c8\ub2e4. \ubc31\uc5d4\ub4dc \ub85c\uadf8\uc778 \uac80\uc99d(golang.org/x/crypto/bcrypt)\uacfc \uc644\uc804\ud788 \ud638\ud658\ub429\ub2c8\ub2e4.
#
# \ubc30\ud3ec \ubc29\uc2dd \ub450 \uac00\uc9c0:
#   local (\uae30\ubcf8\uac12) -- \ud638\uc2a4\ud2b8\uc5d0\uc11c psql \ub85c \ub370\uc774\ud130\ubca0\uc774\uc2a4\uc5d0 \uc9c1\uc811 \uc811\uc18d\ud569\ub2c8\ub2e4. \uc811\uc18d \uc815\ubcf4\ub294 \ub2e4\uc74c \uc6b0\uc120\uc21c\uc704\ub85c \uac00\uc838\uc635\ub2c8\ub2e4:
#                    \uba85\ub839\ud589 \uc778\uc790 > --dsn/$FORGE_PG_DSN > config.json \uc758 database.*
#   docker        -- `docker compose exec`(\ub610\ub294 `docker exec`)\ub85c postgres
#                    \ucee8\ud14c\uc774\ub108 \uc548\uc5d0\uc11c psql \uc744 \uc2e4\ud589\ud569\ub2c8\ub2e4(compose \ub294 \uae30\ubcf8\uc801\uc73c\ub85c 5432 \ub97c \ud638\uc2a4\ud2b8\uc5d0 \ub178\ucd9c\ud558\uc9c0 \uc54a\uc544 \ucee8\ud14c\uc774\ub108 \uc548\uc5d0\uc11c \uc2e4\ud589\ud569\ub2c8\ub2e4).
#
# \uc0ac\uc6a9 \uc608:
#   ./reset-password.sh                          # \ub85c\uceec, config.json/\ud658\uacbd\uc744 \uc790\ub3d9\uc73c\ub85c \uc77d\uace0 \uc0c8 \ube44\ubc00\ubc88\ud638\ub97c \ub300\ud654\ud615\uc73c\ub85c \uc785\ub825
#   ./reset-password.sh -p 'NewPass!'            # \ub85c\uceec, \uc0c8 \ube44\ubc00\ubc88\ud638\ub97c \uc9c1\uc811 \uc9c0\uc815
#   ./reset-password.sh --dsn postgres://u:p@h:5432/forge
#   ./reset-password.sh -H 127.0.0.1 -P 5433 -U autopentest -W pass -d forge
#   ./reset-password.sh -m docker                # docker \ubc30\ud3ec(.env \uc758 POSTGRES_* \ub97c \uc77d\uc74c)
#   ./reset-password.sh -m docker -c pg\ucee8\ud14c\uc774\ub108\uba85 --exec docker
#
# \ubcf4\uc548: \uc0c8 \ube44\ubc00\ubc88\ud638\ub294 \ud658\uacbd \ubcc0\uc218 + psql \getenv \ub85c \uc804\ub2ec\ub418\uba70(\ud504\ub85c\uc138\uc2a4 argv \uc5d0 \ub4e4\uc5b4\uac00\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4), :'var' \ub85c
# \uc790\ub3d9 \uc774\uc2a4\ucf00\uc774\ud504\ub429\ub2c8\ub2e4(SQL \uc778\uc81d\uc158 \ubc29\uc9c0). \ub370\uc774\ud130\ubca0\uc774\uc2a4 \ube44\ubc00\ubc88\ud638\ub294 PGPASSWORD \ub85c \uc804\ub2ec\ub418\uc5b4 \ub9c8\ucc2c\uac00\uc9c0\ub85c argv \uc5d0 \ub4e4\uc5b4\uac00\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4.
# =============================================================================
set -euo pipefail

PASS_KEY="auth.password_hash"
BCRYPT_COST=10

MODE=""            # local | docker (empty selects automatically)
DSN=""
HOST="" PORT="" USER="" DBPASS="" DBNAME="" SSLMODE=""
CONFIG=""
CONTAINER=""       # postgres service/container for docker mode (default postgres)
EXEC_KIND=""       # compose | docker (empty selects automatically)
NEWPASS=""
ASSUME_YES=0

die() { echo "error: $*" >&2; exit 1; }
info() { echo ". $*" >&2; }

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---- \uc778\uc790 \ud30c\uc2f1 -------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -m|--mode)        MODE="${2:-}"; shift 2 ;;
    --dsn)            DSN="${2:-}"; shift 2 ;;
    -H|--host)        HOST="${2:-}"; shift 2 ;;
    -P|--port)        PORT="${2:-}"; shift 2 ;;
    -U|--user)        USER="${2:-}"; shift 2 ;;
    -W|--db-password) DBPASS="${2:-}"; shift 2 ;;
    -d|--dbname)      DBNAME="${2:-}"; shift 2 ;;
    --sslmode)        SSLMODE="${2:-}"; shift 2 ;;
    --config)         CONFIG="${2:-}"; shift 2 ;;
    -c|--container)   CONTAINER="${2:-}"; shift 2 ;;
    --exec)           EXEC_KIND="${2:-}"; shift 2 ;;
    -p|--new-password) NEWPASS="${2:-}"; shift 2 ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    -h|--help)        usage ;;
    *) die "unknown argument: $1 (use -h for help)" ;;
  esac
done

# ---- config.json \uc5d0\uc11c database.* \uc77d\uae30(local \ubaa8\ub4dc\uc774\uace0 \uc811\uc18d \uc815\ubcf4\ub97c \uba85\uc2dc\ud558\uc9c0 \uc54a\uc558\uc744 \ub54c\ub9cc) -----
# python3 \ub85c \ud30c\uc2f1\ud558\ub294 \uac83\uc744 \uc6b0\uc120\ud569\ub2c8\ub2e4(\uacac\uace0\ud568). python3 \uac00 \uc5c6\uc73c\uba74 grep \uc73c\ub85c \ub300\uccb4\ud569\ub2c8\ub2e4(config.json \uc774 \uc815\ub3c8\ub41c \ubd84\ub9ac \ud544\ub4dc\ub77c\uc11c).
read_config_json() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$path" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("database", {})
except Exception:
    sys.exit(1)
# dsn \uc744 \uc9c1\uc811 \uc8fc\uac70\ub098 \ud544\ub4dc\ub97c \ub098\ub220 \uc904 \uc218 \uc788\uc2b5\ub2c8\ub2e4
if d.get("dsn"):
    print("DSN\t" + d["dsn"]); sys.exit(0)
for k in ("host","port","user","password","dbname","sslmode"):
    if d.get(k) is not None:
        print(k.upper() + "\t" + str(d[k]))
PY
  else
    # \uc544\uc8fc \ub2e8\uc21c\ud55c \ud6c4\uc21c\uc704: \ud0a4\ub9c8\ub2e4 grep(\uac12\uc740 \ubb38\uc790\uc5f4 \ub610\ub294 \uc22b\uc790)
    local k
    for k in host port user password dbname sslmode; do
      local v
      v=$(grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" "$path" 2>/dev/null \
            | head -1 | sed -E "s/.*:[[:space:]]*//; s/^\"//; s/\"$//") || true
      [[ -n "$v" ]] && echo -e "${k^^}\t$v"
    done
  fi
}

apply_config_fields() {
  local line key val
  while IFS=$'\t' read -r key val; do
    [[ -z "$key" ]] && continue
    case "$key" in
      DSN)      [[ -z "$DSN" ]] && DSN="$val" ;;
      HOST)     [[ -z "$HOST" ]] && HOST="$val" ;;
      PORT)     [[ -z "$PORT" ]] && PORT="$val" ;;
      USER)     [[ -z "$USER" ]] && USER="$val" ;;
      PASSWORD) [[ -z "$DBPASS" ]] && DBPASS="$val" ;;
      DBNAME)   [[ -z "$DBNAME" ]] && DBNAME="$val" ;;
      SSLMODE)  [[ -z "$SSLMODE" ]] && SSLMODE="$val" ;;
    esac
  done
}

# ---- \ubaa8\ub4dc \uc790\ub3d9 \ud310\uc815 ---------------------------------------------------------
if [[ -z "$MODE" ]]; then
  if [[ -n "$DSN$HOST$USER$DBNAME" || -n "${FORGE_PG_DSN:-}" || -f "${CONFIG:-config.json}" ]]; then
    MODE="local"
  elif command -v docker >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
    MODE="docker"
  else
    MODE="local"
  fi
fi
info "deployment mode: $MODE"

# ---- \uc0c8 \ube44\ubc00\ubc88\ud638 \uc218\uc9d1 -----------------------------------------------------------
if [[ -z "$NEWPASS" ]]; then
  read -r -s -p "New password (username is FORGE):" NEWPASS; echo >&2
  [[ -n "$NEWPASS" ]] || die "password cannot be empty"
  read -r -s -p "Repeat password:" NEWPASS2; echo >&2
  [[ "$NEWPASS" == "$NEWPASS2" ]] || die "passwords do not match"
fi
[[ -n "$NEWPASS" ]] || die "password cannot be empty"

# \ud658\uacbd \ubcc0\uc218\ub85c \ube44\ubc00\ubc88\ud638\ub97c psql \uc5d0 \uc804\ub2ec\ud569\ub2c8\ub2e4(\getenv \ub85c \uc77d\uc73c\uba70 argv/ps \uc5d0 \ub4e4\uc5b4\uac00\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4)
export FORGE_RESET_NEWPASS="$NEWPASS"

# DB \uc548\uc5d0\uc11c bcrypt \ub97c \uc0dd\uc131\ud574 upsert \ud569\ub2c8\ub2e4. \ube44\ubc00\ubc88\ud638\ub294 :'newpw' \ub85c \uc790\ub3d9 \uc774\uc2a4\ucf00\uc774\ud504\ub429\ub2c8\ub2e4. CREATE EXTENSION \uc740 \uba71\ub4f1\uc774\uba70,
# \ub370\uc774\ud130\ubca0\uc774\uc2a4 \uc5ed\ud560\uc5d0 \ud655\uc7a5 \uc0dd\uc131 \uad8c\ud55c\uc774 \uc5c6\uc73c\uba74 \uc5ec\uae30\uc11c \uc624\ub958\uac00 \ub0a9\ub2c8\ub2e4(\uc548\ub0b4\ub294 \uc544\ub798 run \uc758 \uc2e4\ud328 \ubd84\uae30 \ucc38\uc870).
SQL=$(cat <<SQL
\\set ON_ERROR_STOP on
\\getenv newpw FORGE_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('$PASS_KEY', crypt(:'newpw', gen_salt('bf', $BCRYPT_COST)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SQL
)

# ---- \uc2e4\ud589 -----------------------------------------------------------------
if [[ "$MODE" == "local" ]]; then
  # \uc811\uc18d \uc815\ubcf4 \uc6b0\uc120\uc21c\uc704: \uba85\ub839\ud589 > --dsn/$FORGE_PG_DSN > config.json
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    [[ -n "${FORGE_PG_DSN:-}" ]] && DSN="$FORGE_PG_DSN"
  fi
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    cfg="${CONFIG:-config.json}"
    if [[ -f "$cfg" ]]; then
      info "reading database settings from $cfg"
      apply_config_fields < <(read_config_json "$cfg")
    fi
  fi

  command -v psql >/dev/null 2>&1 || die "psql not found (install postgresql-client or use -m docker)"

  declare -a PSQL_ARGS=()
  if [[ -n "$DSN" ]]; then
    PSQL_ARGS=("$DSN")
    target="$DSN"
  else
    [[ -n "$USER"   ]] || die "database user (-U) or valid config.json/DSN is missing"
    [[ -n "$DBNAME" ]] || die "database name (-d) or valid config.json/DSN is missing"
    HOST="${HOST:-127.0.0.1}"; PORT="${PORT:-5432}"; SSLMODE="${SSLMODE:-disable}"
    PSQL_ARGS=(-h "$HOST" -p "$PORT" -U "$USER" -d "$DBNAME")
    [[ -n "$SSLMODE" ]] && export PGSSLMODE="$SSLMODE"
    [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
    target="$USER@$HOST:$PORT/$DBNAME"
  fi

  info "target database: $target"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the FORGE password in this database? [y/N]" ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "cancelled"
  fi

  if ! printf '%s\n' "$SQL" | psql "${PSQL_ARGS[@]}" -v ON_ERROR_STOP=1 -q >/dev/null; then
    die "write failed. Ensure the role can create pgcrypto, or run CREATE EXTENSION pgcrypto first."
  fi

else
  # ---- docker ----
  command -v docker >/dev/null 2>&1 || die "docker not found"
  CONTAINER="${CONTAINER:-postgres}"

  # exec \ubc29\uc2dd \uc120\ud0dd: docker compose exec(\uc11c\ube44\uc2a4\uba85)\ub97c \uc6b0\uc120\ud558\uace0, \uc544\ub2c8\uba74 docker exec(\ucee8\ud14c\uc774\ub108\uba85)
  if [[ -z "$EXEC_KIND" ]]; then
    if docker compose version >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
      EXEC_KIND="compose"
    else
      EXEC_KIND="docker"
    fi
  fi

  # \ucee8\ud14c\uc774\ub108 \uc548 psql \uc790\uaca9 \uc99d\uba85: \uba85\ub839\ud589\uc744 \uc6b0\uc120, \ub2e4\uc74c .env \uc758 POSTGRES_*, \ub9c8\uc9c0\ub9c9\uc73c\ub85c compose \uae30\ubcf8\uac12(forge)
  if [[ -f .env ]]; then
    # shellcheck disable=SC1091
    set -a; . ./.env; set +a
  fi
  DUSER="${USER:-${POSTGRES_USER:-forge}}"
  DNAME="${DBNAME:-${POSTGRES_DB:-forge}}"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  [[ -z "${PGPASSWORD:-}" && -n "${POSTGRES_PASSWORD:-}" ]] && export PGPASSWORD="$POSTGRES_PASSWORD"

  info "target: psql -U $DUSER -d $DNAME in container $CONTAINER (exec=$EXEC_KIND)"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "Reset the FORGE password in this container database? [y/N]" ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "cancelled"
  fi

  # -e \ub294 \uc774\ub984\ub9cc \uc8fc\uace0 \uac12\uc740 \uc8fc\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4 -> \ud604\uc7ac \ud658\uacbd\uc5d0\uc11c \uc0c1\uc18d\ud558\ubbc0\ub85c \ube44\ubc00\ubc88\ud638\uac00 docker \uba85\ub839 argv \uc5d0 \ub098\ud0c0\ub098\uc9c0 \uc54a\uc2b5\ub2c8\ub2e4.
  declare -a EXEC_CMD
  if [[ "$EXEC_KIND" == "compose" ]]; then
    EXEC_CMD=(docker compose exec -T -e FORGE_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  else
    EXEC_CMD=(docker exec -i -e FORGE_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  fi

  if ! printf '%s\n' "$SQL" | "${EXEC_CMD[@]}" >/dev/null; then
    die "write failed. Check container (-c), database account (.env POSTGRES_*), and pgcrypto permissions."
  fi
fi

unset FORGE_RESET_NEWPASS
echo "[ok] FORGE administrator password reset. Sign in as FORGE with the new password; no service restart is needed."
echo "  Existing login sessions are invalidated within seconds. After account compromise, also review custom tools, MCP, LLM, and notification settings."
