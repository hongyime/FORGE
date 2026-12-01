#!/usr/bin/env bash
# DVWA preflight helper - checks DVWA instance is reachable and configured
set -euo pipefail

BASE_URL="${DVWA_BASE_URL:-http://localhost:8080}"
TIMEOUT="${DVWA_TIMEOUT:-10}"
ERRORS=0

echo "DVWA Preflight Check"
echo "===================="
echo "Base URL: $BASE_URL"
echo ""

# Check curl
if ! command -v curl &>/dev/null; then
    echo "FAIL: curl not found"
    exit 1
fi
echo "PASS: curl available"

# Check DVWA is reachable
RESPONSE=$(curl -sS -m "$TIMEOUT" -o /dev/null -w "%{http_code}" "$BASE_URL/" 2>/dev/null || echo "000")
if [ "$RESPONSE" = "200" ] || [ "$RESPONSE" = "302" ]; then
    echo "PASS: DVWA reachable (HTTP $RESPONSE)"
else
    echo "FAIL: DVWA not reachable (HTTP $RESPONSE)"
    ERRORS=$((ERRORS + 1))
fi

# Check login page
RESPONSE=$(curl -sS -m "$TIMEOUT" -o /dev/null -w "%{http_code}" "$BASE_URL/login.php" 2>/dev/null || echo "000")
if [ "$RESPONSE" = "200" ]; then
    echo "PASS: Login page accessible"
else
    echo "FAIL: Login page not accessible (HTTP $RESPONSE)"
    ERRORS=$((ERRORS + 1))
fi

# Check setup page (indicates DVWA is installed)
RESPONSE=$(curl -sS -m "$TIMEOUT" -o /dev/null -w "%{http_code}" "$BASE_URL/setup.php" 2>/dev/null || echo "000")
if [ "$RESPONSE" = "200" ] || [ "$RESPONSE" = "302" ]; then
    echo "PASS: Setup page accessible"
else
    echo "WARN: Setup page not accessible (HTTP $RESPONSE) - may need setup"
fi

# Check if database is setup
DB_CHECK=$(curl -sS -m "$TIMEOUT" "$BASE_URL/setup.php" 2>/dev/null | grep -c "Database Setup" || echo "0")
if [ "$DB_CHECK" -gt 0 ]; then
    echo "WARN: Database may need setup"
fi

echo ""
if [ "$ERRORS" -eq 0 ]; then
    echo "===================="
    echo "PASS: All checks passed"
    exit 0
else
    echo "===================="
    echo "FAIL: $ERRORS check(s) failed"
    exit 1
fi
