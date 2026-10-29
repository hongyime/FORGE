#!/usr/bin/env bash
# test-bootstrap-e2e.sh - shell counterpart of ./test-bootstrap-e2e.ps1. Keep behaviour in sync with the .ps1.
#
# End-to-end test for the export -> bootstrap -> serve -> auth -> tasks flow.
#
# Deviations from a strictly "pristine" run, documented here on purpose:
#  * web dependencies normally come from `npm ci` in the export. Only when npm ci
#    fails (offline with a cold cache) does it fall back to copying the live
#    checkout's web/node_modules, which skips exercising the install. No build
#    output is ever copied - web/out and dist/ are produced from scratch.
#    shortcut: offline fallback copies the dev dependency cache; revisit (drop the
#    fallback) when e2e must gate on fresh-lockfile resolution, e.g. in CI.
#  * the negative case uses an unreachable DSN (127.0.0.1:1) instead of a bad
#    config.example.json, because that example points at port 5433 - the
#    operator's live cluster. The unreachable DSN cannot touch it.
#
# The script never prints .env values and never touches port 5433, data/, pgdata/
# or the main checkout's .env contents.
#
# Shell specifics: bash 4+ (associative arrays), git, docker, go, curl.
# Port helpers use /dev/tcp; the launched process tree is killed with taskkill on
# Git Bash / MSYS / Cygwin and with the process group (setsid) elsewhere.

set -euo pipefail

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
evidence_dir="$repo/.omo/evidence"
mkdir -p "$evidence_dir"

tmp=''

die() {
	printf '%s\n' "$*" >&2
	if [ -n "${tmp:-}" ]; then printf '%s' "$*" >"$tmp/error"; fi
	exit 1
}

cleanup() {
	if [ -n "${tmp:-}" ]; then
		kill_tree "${neg_pid:-}" 2>/dev/null || true
		kill_tree "$(cat "$tmp/boot.pid" 2>/dev/null || true)" 2>/dev/null || true
		rm -rf "$tmp" 2>/dev/null || true
	fi
}

# kill_tree <pid> -- terminate a process and its children, like the ps1's taskkill /T.
kill_tree() {
	local pid=${1:-}
	[ -n "$pid" ] || return 0
	kill -0 "$pid" 2>/dev/null || return 0
	if command -v taskkill >/dev/null 2>&1; then
		taskkill //PID "$pid" //T //F >/dev/null 2>&1 || true
		return 0
	fi
	kill -- "-$pid" 2>/dev/null || { pkill -P "$pid" 2>/dev/null || true; kill "$pid" 2>/dev/null || true; }
}

trap cleanup EXIT

# 1) parse .env into an associative array (never echo values)
env_file="$repo/.env"
[ -f "$env_file" ] || die ".env not found at $env_file"
declare -A dotenv=()
while IFS= read -r line || [ -n "$line" ]; do
	line=${line%$'\r'}
	case "$line" in '#'*) continue ;; esac
	if [[ "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
		key=${BASH_REMATCH[1]}
		val=${BASH_REMATCH[2]}
		val=${val#"${val%%[![:space:]]*}"}
		val=${val%"${val##*[![:space:]]}"}
		val=${val#\"}; val=${val%\"}
		val=${val#\'}; val=${val%\'}
		dotenv["$key"]=$val
	fi
done <"$env_file"
for k in POSTGRES_USER POSTGRES_PASSWORD; do
	[ -n "${dotenv[$k]:-}" ] || die ".env missing $k"
done
pg_user=${dotenv[POSTGRES_USER]}
pg_pass=${dotenv[POSTGRES_PASSWORD]}
pg_container='forge-pg-test'
test_db='forge_e2e'
admin_pass='E2ePass12345'

arch=$(go env GOARCH 2>/dev/null || true)
[ -n "$arch" ] || arch=amd64
exe=''
case "$(uname -s 2>/dev/null)" in
	MINGW*|MSYS*|CYGWIN*) exe=.exe ;;
esac

# 2) helpers
port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# Free port by probing: the OS port-0 trick is not reachable from bash, so pick a
# random high port and require it to be closed (same residual race as any probe).
free_port() {
	local i p
	for i in $(seq 1 200); do
		p=$(( (RANDOM % 20000) + 40000 ))
		if ! port_open "$p"; then printf '%s\n' "$p"; return 0; fi
	done
	die 'no free port found'
}

uri_escape() {
	local s=$1 out='' c i
	for (( i=0; i<${#s}; i++ )); do
		c=${s:i:1}
		case "$c" in
			[A-Za-z0-9._~-]) out+=$c ;;
			*) out+=$(printf '%%%02X' "'$c") ;;
		esac
	done
	printf '%s' "$out"
}

psql_run() {
	local out
	out=$(docker exec -e "PGPASSWORD=$pg_pass" "$pg_container" \
		psql -v ON_ERROR_STOP=1 -q -U "$pg_user" -d postgres -c "$1" 2>&1) \
		|| die "psql failed: ${out//$'\n'/ }"
	printf '%s\n' "$out"
}

remove_test_db() {
	psql_run "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$test_db' AND pid <> pg_backend_pid();" >/dev/null
	psql_run "SET client_min_messages TO warning; DROP DATABASE IF EXISTS $test_db;" >/dev/null
}

new_test_db() {
	remove_test_db
	psql_run "CREATE DATABASE $test_db;" >/dev/null
}

copy_boot_logs() {
	local n
	for n in boot.out.log boot.err.log; do
		if [ -f "$tmp/$n" ]; then
			cp -f "$tmp/$n" "$evidence_dir/wave9-$n"
		fi
	done
}

show_tails() {
	local n
	for n in boot.out.log boot.err.log; do
		if [ -f "$tmp/$n" ]; then
			echo "--- tail $n ---"
			tail -n 40 "$tmp/$n"
		fi
	done
}

# Invoke-Health: wait for 200; throw if the bootstrap process died first.
health_wait() {
	local p=$1 pid=$2 timeout=${3:-900} deadline code rc
	deadline=$(( $(date +%s) + timeout ))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		if ! kill -0 "$pid" 2>/dev/null; then
			rc=0
			wait "$pid" 2>/dev/null || rc=$?
			die "bootstrap exited early with code $rc before health became ready"
		fi
		code=$(curl -s -o "$tmp/health.json" -w '%{http_code}' --max-time 5 \
			"http://127.0.0.1:$p/api/health" 2>/dev/null || true)
		if [ "$code" = '200' ]; then return 0; fi
		sleep 1
	done
	die "health did not become ready within ${timeout}s"
}

login_token() {
	local p=$1 code
	code=$(curl -s -o "$tmp/login.json" -w '%{http_code}' --max-time 15 -X POST \
		-H 'Content-Type: application/json' \
		--data-binary "{\"username\":\"FORGE\",\"password\":\"$admin_pass\"}" \
		"http://127.0.0.1:$p/api/auth/login" 2>/dev/null || true)
	if [ "$code" != '200' ]; then
		die "login returned $code: $(cat "$tmp/login.json" 2>/dev/null || true)"
	fi
	local token
	token=$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$tmp/login.json" | head -n 1)
	[ -n "$token" ] || die 'login response had no token'
	printf '%s' "$token"
}

# 3) fresh export of the working tree (tracked + untracked non-ignored files),
#    so the run exercises local changes under test, not just HEAD.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/forge-e2e-XXXXXXXX") || die 'mktemp failed'
export_dir="$tmp/checkout"
mkdir -p "$export_dir"
files=$(git -C "$repo" ls-files --cached --others --exclude-standard) || die 'git ls-files failed'
while IFS= read -r rel; do
	[ -n "$rel" ] || continue
	src="$repo/$rel"
	[ -f "$src" ] || continue
	dst="$export_dir/$rel"
	mkdir -p "$(dirname -- "$dst")"
	cp -f "$src" "$dst"
done <<<"$files"
[ ! -e "$export_dir/web/node_modules" ] || die 'export unexpectedly contains web/node_modules'
[ ! -e "$export_dir/dist" ] || die 'export unexpectedly contains dist'
if ! ( cd "$export_dir/web" && npm ci --prefer-offline ); then
	# shortcut: offline fallback copies the dev dependency cache; revisit (drop the fallback) when e2e must gate on fresh-lockfile resolution, e.g. in CI
	printf 'WARNING: npm ci failed in the e2e fixture; falling back to copying the dev dependency cache - a broken dependency install is NOT exercised\n' >&2
	cp -Rf "$repo/web/node_modules" "$export_dir/web/node_modules"
fi

happy_status='FAIL'
happy_health_status=''
happy_body=''
happy_tasks_status=''
happy_own_start=''
happy_error=''
neg_status='FAIL'
neg_exit=''
neg_message=''
neg_port_free=''
neg_pid=''
port=0
proxy=0
kill_receipt='no bootstrap process started'

# 4) fresh database, 5) bootstrap the export end to end, 6) health, 7) login + tasks.
# Runs with errexit in a background subshell: results travel through files because
# the subshell cannot assign to this shell.
happy_path() {
	new_test_db

	port=$(free_port)
	proxy=$(free_port)
	printf '%s %s\n' "$port" "$proxy" >"$tmp/ports"
	# bootstrap's start stage execs dist/<arch>/forge[.exe] itself, so this is the
	# real product path - no -no-start, no manual artifact start.
	export FORGE_PG_DSN="postgres://$(uri_escape "$pg_user"):$(uri_escape "$pg_pass")@127.0.0.1:5432/$test_db?sslmode=disable"
	export FORGE_CONFIG="$export_dir/config.json"
	export FORGE_ADMIN_PASSWORD="$admin_pass"

	local boot_cmd=(go run ./cmd/forge bootstrap -addr "127.0.0.1:$port" -proxy "127.0.0.1:$proxy")
	if command -v setsid >/dev/null 2>&1; then boot_cmd=(setsid "${boot_cmd[@]}"); fi
	( cd "$export_dir" && exec "${boot_cmd[@]}" ) >"$tmp/boot.out.log" 2>"$tmp/boot.err.log" &
	local bpid=$!
	printf '%s\n' "$bpid" >"$tmp/boot.pid"

	health_wait "$port" "$bpid" 900
	cp "$tmp/health.json" "$tmp/happy.body"
	local body
	body=$(cat "$tmp/happy.body")
	[[ "$body" == *'"version"'* ]] || die "health body lacks a version key: $body"

	local built="$export_dir/dist/$arch/forge$exe"
	[ -f "$built" ] || die "bootstrap did not produce $built"
	[ -d "$export_dir/server/webui/dist" ] || die 'bootstrap did not embed the static UI'
	[ -f "$FORGE_CONFIG" ] || die 'bootstrap did not seed config.json'

	local token code
	token=$(login_token "$port")
	code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 \
		-H "Authorization: Bearer $token" "http://127.0.0.1:$port/api/tasks" 2>/dev/null || true)
	[ "$code" = '200' ] || die "GET /api/tasks returned $code"
}

( set -e; happy_path ) &
happy_pid=$!
happy_rc=0
wait "$happy_pid" || happy_rc=$?
if [ -f "$tmp/ports" ]; then read -r port proxy <"$tmp/ports" || true; fi
if [ "$happy_rc" -eq 0 ]; then
	happy_status='PASS'
	happy_health_status=200
	happy_body=$(cat "$tmp/happy.body" 2>/dev/null || true)
	happy_tasks_status=200
	happy_own_start='true'
else
	happy_error=$(cat "$tmp/error" 2>/dev/null || true)
	[ -n "$happy_error" ] || happy_error="happy path failed with exit $happy_rc"
	copy_boot_logs
	show_tails
	echo "HAPPY FAILED: $happy_error"
fi

# kill the whole tree: go run's child is the forge server bootstrap started
boot_pid=$(cat "$tmp/boot.pid" 2>/dev/null || true)
if [ -n "$boot_pid" ]; then
	kill_tree "$boot_pid"
	for _ in $(seq 1 100); do
		kill -0 "$boot_pid" 2>/dev/null || break
		sleep 0.1
	done
	if kill -0 "$boot_pid" 2>/dev/null; then has_exited=False; else has_exited=True; fi
	kill_receipt="kill_tree $boot_pid (HasExited=$has_exited)"
fi

if drop_out=$( { remove_test_db; } 2>&1 ); then
	drop_receipt="dropped $test_db"
else
	drop_receipt="drop FAILED: $drop_out"
fi

# 9) negative: unreachable DSN must fail loudly and bind nothing
neg_port=$(free_port)
neg_proxy=$(free_port)
neg_out="$tmp/neg.out.log"
neg_err="$tmp/neg.err.log"
export FORGE_PG_DSN='postgres://forge:invalid@127.0.0.1:1/forge?sslmode=disable'
export FORGE_CONFIG="$tmp/neg-config.json"
neg_cmd=(go run ./cmd/forge bootstrap -skip-web -skip-build -addr "127.0.0.1:$neg_port" -proxy "127.0.0.1:$neg_proxy")
( cd "$export_dir" && exec "${neg_cmd[@]}" ) >"$neg_out" 2>"$neg_err" &
neg_pid=$!
exited=0
for _ in $(seq 1 300); do
	if ! kill -0 "$neg_pid" 2>/dev/null; then exited=1; break; fi
	sleep 1
done
if [ "$exited" -eq 1 ]; then
	neg_rc=0
	wait "$neg_pid" 2>/dev/null || neg_rc=$?
	neg_exit=$neg_rc
else
	kill_tree "$neg_pid"
	wait "$neg_pid" 2>/dev/null || true
	neg_exit='timeout'
fi
neg_text=$( { cat "$neg_out" 2>/dev/null; cat "$neg_err" 2>/dev/null; } || true )
neg_message=''
while IFS= read -r l; do
	neg_message+="${neg_message:+ | }$l"
done < <(grep -Ei 'cannot reach|connection refused|PostgreSQL|database|dial' <<<"$neg_text" | head -n 3)
if [ -z "$neg_message" ]; then
	while IFS= read -r l; do
		neg_message+="${neg_message:+ | }$l"
	done < <(tail -n 3 <<<"$neg_text")
fi
if port_open "$neg_port"; then neg_port_free=False; else neg_port_free=True; fi
neg_nonzero=0
if [ "$exited" -eq 1 ] && [ "$neg_exit" != '0' ]; then neg_nonzero=1; fi
if [ "$neg_nonzero" -eq 1 ] && [ "$neg_port_free" = 'True' ] &&
	grep -Eqi 'connection refused|cannot reach postgresql|database|dial' <<<"$neg_text"; then
	neg_status='PASS'
fi

# 8) remove the temp export
tmp_removed=False
if rm -rf "$tmp" 2>/dev/null; then
	if [ ! -e "$tmp" ]; then tmp_removed=True; fi
fi

# restore/clear the environment so nothing leaks into later shells
unset FORGE_PG_DSN FORGE_CONFIG FORGE_ADMIN_PASSWORD

# 10) evidence
{
	printf '%s\n' \
		"case: happy path (fresh export -> bootstrap build/embed/seed/start -> health -> login -> tasks)" \
		"repo HEAD: $(git -C "$repo" rev-parse HEAD 2>/dev/null || true)" \
		"export: $export_dir (working tree via git ls-files; .env/dist/config.json excluded by gitignore; node_modules copied from live checkout)" \
		"bootstrap: go run ./cmd/forge bootstrap -addr 127.0.0.1:$port -proxy 127.0.0.1:$proxy (long-running; killed after checks)" \
		"bootstrap produced dist/$arch/forge$exe (native binary name via bootBinaryName) and started it itself; no manual binary start, no -no-start, no copy-to-forge workaround remains" \
		"health status: $happy_health_status (served by bootstrap's own start stage: $happy_own_start)" \
		"health body: $happy_body" \
		"login: 200 (token not recorded)" \
		"GET /api/tasks with Bearer: $happy_tasks_status" \
		"teardown: $kill_receipt" \
		"teardown: $drop_receipt" \
		"teardown: temp removed=$tmp_removed ($tmp)" \
		"result: $happy_status"
} >"$evidence_dir/wave9-e2e.txt"

{
	printf '%s\n' \
		"case: negative (unreachable DSN; no config.example.json because it points at live 5433)" \
		"dsn: postgres://forge:invalid@127.0.0.1:1/forge?sslmode=disable" \
		"exit: $neg_exit (non-zero required)" \
		"message: $neg_message" \
		"port free after exit: $neg_port_free" \
		"note: native binary name handled in cmd/forge/bootstrap.go (bootBinaryName); no workaround remains" \
		"result: $neg_status"
} >"$evidence_dir/wave9-e2e-neg.txt"

echo "happy=$happy_status negative=$neg_status"
if [ "$happy_status" != 'PASS' ] || [ "$neg_status" != 'PASS' ]; then exit 1; fi
exit 0
