#!/usr/bin/env bash
# foothold-e2e.sh -- live proof that FORGE's generalized credential foothold flow
# sprays real database/service credentials, not just SSH. It stands up disposable
# postgres, mysql and redis instances with known weak credentials, then runs hydra
# from the forge image (the same binary and modules runCredentialFlow invokes)
# with the exact argv shape buildHydraServiceArgs produces (scheme://host, -L/-P
# lists for login services, -P only for redis). A recovered credential proves the
# service module works end to end. It also confirms the DVWA web lab is reachable.
#
# This is an opt-in eval gate, not part of `go test ./...`: it needs Docker and
# egress to pull images. Run it on an upgrade that touches the foothold flow.
#
# Usage: XDG_RUNTIME_DIR=/run/user/1000 bash scripts/foothold-e2e.sh
set -u

IMAGE="${FORGE_IMAGE:-forge:local}"
NET="forge-foothold-e2e-$$"
DVWA_URL="${DVWA_URL:-http://127.0.0.1:4280}"
FAIL=0

log()  { printf '%s\n' "$*"; }
pass() { printf '[PASS] %s\n' "$*"; }
bad()  { printf '[FAIL] %s\n' "$*"; FAIL=1; }

cleanup() {
  for c in e2e-pg e2e-mysql e2e-redis; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$NET" >/dev/null 2>&1 || { echo "cannot create docker network"; exit 2; }

log "== starting disposable weak-credential services =="
docker run -d --name e2e-pg    --network "$NET" -e POSTGRES_PASSWORD=postgres postgres:16-alpine >/dev/null 2>&1 \
  || docker run -d --name e2e-pg --network "$NET" -e POSTGRES_PASSWORD=postgres postgres:16 >/dev/null 2>&1 || bad "postgres start"
docker run -d --name e2e-redis --network "$NET" redis:7-alpine redis-server --requirepass weakpass >/dev/null 2>&1 \
  || docker run -d --name e2e-redis --network "$NET" redis:7 redis-server --requirepass weakpass >/dev/null 2>&1 || bad "redis start"
docker run -d --name e2e-mysql --network "$NET" -e MYSQL_ROOT_PASSWORD=root mysql:5.7 >/dev/null 2>&1 || bad "mysql start"

# Wait for each service to accept connections (bounded). Uses nc from the forge
# image; the image's /bin/sh is dash, which has no /dev/tcp.
wait_tcp() { # name host port
  for _ in $(seq 1 60); do
    if docker run --rm --network "$NET" --entrypoint nc "$IMAGE" -z -w 3 "$2" "$3" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

# spray <svc> <scheme> <port> <userline> <passline> <needs_login>
spray() {
  svc="$1"; scheme="$2"; port="$3"; userline="$4"; passline="$5"; needs_login="$6"; host="e2e-$svc"
  [ "$svc" = "pg" ] && host="e2e-pg"
  if ! wait_tcp "$svc" "$host" "$port"; then bad "$svc did not come up on $port"; return; fi
  if [ "$needs_login" = yes ]; then
    args="printf '%s\n' $userline > /tmp/u; printf '%s\n' $passline > /tmp/p; hydra -L /tmp/u -P /tmp/p -s $port -t 4 -W 2 -f $scheme://$host"
  else
    args="printf '%s\n' $passline > /tmp/p; hydra -P /tmp/p -s $port -t 4 -W 2 -f $scheme://$host"
  fi
  out=$(docker run --rm --network "$NET" --entrypoint sh "$IMAGE" -c "$args" 2>&1)
  if printf '%s' "$out" | grep -qiE "\[$port\]\[$scheme\] host:"; then
    pass "$svc spray recovered a credential via $scheme://"
  else
    bad "$svc spray recovered nothing"
    printf '%s\n' "$out" | tail -n 6 | sed 's/^/    /'
  fi
}

log "== spraying services (hydra from $IMAGE) =="
spray pg    postgres 5432 "'postgres'"       "'wrong' 'postgres'" yes
spray mysql mysql    3306 "'root'"            "'wrong' 'root'"     yes
spray redis redis    6379 ""                  "'nope' 'weakpass'"  no

log "== DVWA web lab reachability =="
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$DVWA_URL" 2>/dev/null || echo 000)
if [ "$code" != "000" ]; then pass "DVWA reachable at $DVWA_URL (HTTP $code)"; else bad "DVWA not reachable at $DVWA_URL"; fi

echo
if [ "$FAIL" -eq 0 ]; then echo "FOOTHOLD E2E: PASS"; else echo "FOOTHOLD E2E: FAIL"; fi
exit "$FAIL"
