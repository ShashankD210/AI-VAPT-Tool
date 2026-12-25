#!/usr/bin/env bash
# Read-only checks for a deployed VAPT API host. Run as root after deployment.
set -Eeuo pipefail
SERVICE_NAME="${VAPT_SYSTEMD_SERVICE:-vapt-tool.service}"
ENV_FILE="${VAPT_ENV_FILE:-/etc/vapt-tool/vapt.env}"
LOCAL_HEALTH_URL="${VAPT_LOCAL_HEALTH_URL:-http://127.0.0.1:8000/health}"
PUBLIC_HEALTH_URL="${VAPT_PUBLIC_HEALTH_URL:-}"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
need() { command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"; }
[[ "$EUID" -eq 0 ]] || fail "Run with sudo/root so service and file permissions can be inspected."
for command in systemctl systemd-analyze stat curl; do need "$command"; done
[[ -f "$ENV_FILE" ]] || fail "Environment file missing: $ENV_FILE"
env_meta="$(stat -c '%U:%G %a' "$ENV_FILE")"
[[ "$env_meta" == "root:vapt 640" ]] || fail "Expected $ENV_FILE ownership/mode root:vapt 640; found $env_meta"
pass "Secret environment file ownership and mode"
# Load the protected KEY=value deployment configuration without printing secrets.
set -a
. "$ENV_FILE"
set +a
[[ "${VAPT_API_TOKEN:-}" != "" && "${#VAPT_API_TOKEN}" -ge 32 ]] || fail "VAPT_API_TOKEN must contain at least 32 characters"
[[ "$VAPT_API_TOKEN" != *replace-with-* ]] || fail "VAPT_API_TOKEN still contains the example placeholder"
pass "API token is configured and meets the minimum length (value not displayed)"
UNIT_FILE="/etc/systemd/system/$SERVICE_NAME"
[[ -f "$UNIT_FILE" ]] || fail "Systemd unit missing: $UNIT_FILE"
systemd-analyze verify "$UNIT_FILE" || fail "systemd-analyze verify failed"
pass "Systemd unit syntax"
check_property() {
    local property="$1" expected="$2" actual
    actual="$(systemctl show "$SERVICE_NAME" --property="$property" --value)"
    [[ "$actual" == "$expected" ]] || fail "$SERVICE_NAME $property expected '$expected', got '$actual'"
}
check_property User vapt
check_property Group vapt
check_property NoNewPrivileges yes
check_property ProtectSystem strict
check_property ProtectHome yes
check_property PrivateTmp yes
check_property PrivateDevices yes
check_property RestrictSUIDSGID yes
check_property MemoryDenyWriteExecute yes
check_property RestrictAddressFamilies "AF_UNIX AF_INET AF_INET6"
pass "Systemd runtime hardening properties"
APP_META="$(stat -c '%U:%G %a' /opt/vapt-tool)"
[[ "$APP_META" == "root:vapt 750" ]] || fail "Expected /opt/vapt-tool ownership/mode root:vapt 750; found $APP_META"
pass "Application tree ownership and permissions"
systemctl is-active --quiet "$SERVICE_NAME" || fail "$SERVICE_NAME is not active"
pass "Systemd service is active"
need nginx
nginx -t || fail "Nginx configuration test failed"
pass "Nginx configuration parses"
curl --proto '=http' --fail --silent --show-error --max-time 5 "$LOCAL_HEALTH_URL" >/dev/null || fail "Local API health check failed: $LOCAL_HEALTH_URL"
pass "Local API health endpoint"
if [[ -n "$PUBLIC_HEALTH_URL" ]]; then
    [[ "$PUBLIC_HEALTH_URL" == https://* ]] || fail "VAPT_PUBLIC_HEALTH_URL must use https://"
    curl --proto '=https' --fail --silent --show-error --max-time 10 "$PUBLIC_HEALTH_URL" >/dev/null || fail "Public TLS health check failed: $PUBLIC_HEALTH_URL"
    pass "Public HTTPS health endpoint (certificate verification enabled)"
else
    warn "Set VAPT_PUBLIC_HEALTH_URL=https://your-host/health to verify public TLS and proxy routing."
fi
if [[ -n "${VAPT_RATE_LIMIT_REDIS_URL:-}" ]]; then
    python - <<'PY'
import os
from urllib.parse import urlsplit

url = urlsplit(os.environ["VAPT_RATE_LIMIT_REDIS_URL"])
if url.scheme not in {"redis", "rediss"} or not url.hostname:
    raise SystemExit("Redis URL must use redis:// or rediss:// and include a host")
if url.password is None:
    raise SystemExit("Redis URL must include a password (use a dedicated ACL user)")
if url.scheme == "redis" and url.hostname not in {"localhost", "127.0.0.1", "::1"}:
    raise SystemExit("Remote Redis connections must use rediss:// TLS")
if url.scheme == "redis":
    print("WARN: Redis is local and authenticated but not TLS-encrypted.")
else:
    print("PASS: Redis URL uses TLS and password authentication.")
PY
    python - <<'PY'
import asyncio
import os
from redis.asyncio import from_url
async def main():
    client = from_url(os.environ["VAPT_RATE_LIMIT_REDIS_URL"], socket_connect_timeout=3, socket_timeout=3)
    try:
        if await client.ping() is not True:
            raise SystemExit("Redis PING did not return PONG")
    finally:
        await client.aclose()
asyncio.run(main())
PY
    pass "Configured Redis endpoint authenticates and responds to PING"
    python deployment/verify-redis-sharing.py
    pass "Independent API middleware instances share one Redis rate-limit counter"
else
    warn "VAPT_RATE_LIMIT_REDIS_URL is unset; shared multi-worker rate limiting is not configured or verified."
fi
if command -v ufw >/dev/null 2>&1; then
    ufw status verbose || warn "Could not read UFW status"
elif command -v nft >/dev/null 2>&1; then
    nft list ruleset || warn "Could not read nftables ruleset"
elif command -v iptables >/dev/null 2>&1; then
    iptables -S || warn "Could not read iptables rules"
else
    warn "No supported firewall inspection command found; verify host/network firewall rules manually."
fi
systemd-analyze security "$SERVICE_NAME" || warn "systemd security scoring command reported an issue."
printf '\nHost checks completed. Review firewall output and systemd security findings before sign-off.\n'
