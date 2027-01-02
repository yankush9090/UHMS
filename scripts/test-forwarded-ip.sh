#!/usr/bin/env bash
# Live check of client-IP handling between the real frontend nginx.conf and a uvicorn started with the SAME proxy flags
# as the production gateway (--proxy-headers --forwarded-allow-ips <nginx address>). Uses a private throw-away network,
# publishes no ports and touches no other container. Requires Docker and a built `uhms-backend:prod` image.
set -euo pipefail
cd "$(dirname "$0")/.."
P="uhms-fwdip-$$"; NET="$P-net"; SUBNET="172.29.77.0/24"; NGX_IP="172.29.77.250"
IMG="${BACKEND_IMAGE:-uhms-backend:prod}"
export MSYS_NO_PATHCONV=1
fail=0
cleanup() { docker rm -f "$P-nginx" "$P-up" "$P-c1" "$P-c2" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
check() { # description expected actual
  if [ "$2" = "$3" ]; then echo "PASS  $1 (client=$3)"; else echo "FAIL  $1: expected $2, got $3"; fail=1; fi
}
docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker run -d --name "$P-up" --network "$NET" --network-alias gateway -v "$PWD/scripts/ci/ip_echo_app.py:/echo/ip_echo_app.py:ro" \
  -e PYTHONPATH=/echo "$IMG" uvicorn ip_echo_app:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips "$NGX_IP" >/dev/null
docker run -d --name "$P-nginx" --network "$NET" --ip "$NGX_IP" -v "$PWD/frontend/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
  nginxinc/nginx-unprivileged:1.28.2-alpine >/dev/null
docker run -d --name "$P-c1" --network "$NET" --ip 172.29.77.10 python:3.12.16-slim sleep 600 >/dev/null
docker run -d --name "$P-c2" --network "$NET" --ip 172.29.77.20 python:3.12.16-slim sleep 600 >/dev/null

get() { # container url [spoofed XFF]
  docker exec "$1" python -c "
import json, sys, urllib.request
req = urllib.request.Request(sys.argv[1])
if len(sys.argv) > 2: req.add_header('X-Forwarded-For', sys.argv[2])
print(json.load(urllib.request.urlopen(req, timeout=10))['client'])" "$2" ${3:+"$3"}
}
for _ in $(seq 1 60); do
  docker exec "$P-c1" python -c "import urllib.request;urllib.request.urlopen('http://$NGX_IP:8080/healthz',timeout=2)" 2>/dev/null && break; sleep 1; done

U="http://$NGX_IP:8080/api/v1/echo"
check "client 1 through nginx is seen as itself"                      172.29.77.10 "$(get "$P-c1" "$U")"
check "client 2 through nginx is seen as itself (separate bucket key)" 172.29.77.20 "$(get "$P-c2" "$U")"
check "spoofed X-Forwarded-For through nginx is overwritten"           172.29.77.20 "$(get "$P-c2" "$U" "6.6.6.6")"
check "spoofed chain through nginx is overwritten"                     172.29.77.10 "$(get "$P-c1" "$U" "6.6.6.6, 7.7.7.7")"
check "direct to gateway: header from an untrusted peer is ignored"    172.29.77.20 "$(get "$P-c2" "http://$P-up:8000/" "6.6.6.6")"
exit $fail
