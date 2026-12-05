#!/usr/bin/env bash
# Post-deploy smoke test for the phishing checker.
#
#   WEB_URL=https://<web>.onrender.com scripts/smoke.sh
#   WEB_URL=http://localhost:3000 GATEWAY_URL=http://127.0.0.1:8000 \
#     AGENTSHIELD_API_KEY=... scripts/smoke.sh
#
# Checks: gateway /health (if GATEWAY_URL is set), the public /analyze page,
# the public analyze proxy (scam -> high/critical, genuine -> low), the
# phone-mode /api/public/sms route, and the
# gateway's /v1/phishing/analyze directly (if GATEWAY_URL + key are set).
set -euo pipefail

WEB_URL="${WEB_URL:-http://localhost:3000}"
GATEWAY_URL="${GATEWAY_URL:-}"
KEY="${AGENTSHIELD_API_KEY:-}"
fail=0

check() { # name, condition-result
  if [ "$2" = "ok" ]; then echo "PASS  $1"; else echo "FAIL  $1 ($2)"; fail=1; fi
}

json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null || true; }

SCAM='{"message":"Dear customer, your SBI YONO account is blocked. Update KYC now: http://sbi-kyc-update.in/login"}'
LEGIT='{"message":"123456 is your OTP for HDFC Bank. Do not share it with anyone."}'

if [ -n "$GATEWAY_URL" ]; then
  status=$(curl -s -o /dev/null -w '%{http_code}' "$GATEWAY_URL/health")
  [ "$status" = 200 ] && check "gateway /health" ok || check "gateway /health" "HTTP $status"
fi

status=$(curl -s -o /dev/null -w '%{http_code}' "$WEB_URL/analyze")
[ "$status" = 200 ] && check "web /analyze page" ok || check "web /analyze page" "HTTP $status"

level=$(curl -s -X POST "$WEB_URL/api/public/analyze" -H "Origin: $WEB_URL" \
  -H 'Content-Type: application/json' --data "$SCAM" | json_field risk_level)
case "$level" in high|critical) check "public analyze: KYC scam is high/critical" ok ;;
  *) check "public analyze: KYC scam is high/critical" "got '$level'" ;; esac

level=$(curl -s -X POST "$WEB_URL/api/public/analyze" -H "Origin: $WEB_URL" \
  -H 'Content-Type: application/json' --data "$LEGIT" | json_field risk_level)
[ "$level" = low ] && check "public analyze: bank OTP is low" ok || check "public analyze: bank OTP is low" "got '$level'"

# Phone mode: raw SMS text in, one plain-text line out (quotes + newline on purpose).
reply=$(printf 'Dear customer, your SBI "YONO" account is blocked.\nUpdate KYC now: http://sbi-kyc-update.in/login' \
  | curl -s -X POST "$WEB_URL/api/public/sms" -H "Origin: $WEB_URL" -H 'Content-Type: text/plain' --data-binary @-)
case "$reply" in *CRITICAL*|*HIGH*) check "public sms: KYC scam line is HIGH/CRITICAL" ok ;;
  *) check "public sms: KYC scam line is HIGH/CRITICAL" "got '${reply:0:80}'" ;; esac

if [ -n "$GATEWAY_URL" ] && [ -n "$KEY" ]; then
  level=$(curl -s -X POST "$GATEWAY_URL/v1/phishing/analyze" -H "X-API-Key: $KEY" \
    -H 'Content-Type: application/json' --data "$SCAM" | json_field risk_level)
  case "$level" in high|critical) check "gateway /v1/phishing/analyze" ok ;;
    *) check "gateway /v1/phishing/analyze" "got '$level'" ;; esac
fi

exit $fail
