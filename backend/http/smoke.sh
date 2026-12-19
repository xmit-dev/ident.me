#!/usr/bin/env bash
# Run against a local MMDB file with a disposable Redis and self-signed keys.
set -euo pipefail
db=${1:?Usage: bash smoke.sh path/to/test.mmdb}
tmp=$(mktemp -d)
cleanup() {
  if [[ -n ${server:-} ]]; then kill "$server" 2>/dev/null || true; fi
  if [[ -n ${redis:-} ]]; then kill "$redis" 2>/dev/null || true; fi
  wait || true
  rm -rf "$tmp"
}
trap cleanup EXIT

for algorithm in ec rsa; do
  if [[ $algorithm == ec ]]; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/key"
    cache="$tmp/ident.me"
  else
    openssl genrsa -traditional -out "$tmp/key" 2048
    cache="$tmp/ident.me+rsa"
  fi
  openssl req -new -x509 -key "$tmp/key" -days 1 -subj /CN=ident.me \
    -addext subjectAltName=DNS:ident.me -out "$tmp/cert"
  cat "$tmp/key" "$tmp/cert" > "$cache"
  cat "$tmp/cert" >> "$tmp/ca"
done

redis-server --bind 127.0.0.1 --port 16389 --save '' --dir "$tmp" > "$tmp/redis.log" &
redis=$!
IDENT_REDIS_ADDR=127.0.0.1:16389 "${IDENTHTTP:-target/release/identhttp}" \
  -no-acme -cert-directory="$tmp" -geoip-path="$db" -listen-address=127.0.0.1 \
  -listen-address=::1 -http-port=18089 -https-port=18449 &
server=$!
get() { curl --noproxy '*' -fsS --max-time 5 "$@"; }
url=http://127.0.0.1:18089
get --retry 5 --retry-connrefused --retry-delay 1 "$url/headers" > /dev/null
kill -0 "$server" "$redis"
[[ $(get "$url/") == 127.0.0.1 ]]
[[ $(get "$url/.json") == '{"address": "127.0.0.1"}' ]]
[[ $(get "http://[::1]:18089/.xml") == '<address>::1</address>' ]]
get "$url/json" | jq -e '.ip == "127.0.0.1"' > /dev/null
[[ $(get "$url/n") == 0000000000000001 ]]
[[ $(get "$url/n") == 0000000000000002 ]]
for proto in --http1.1 --http2 --http3-only; do
  version=$(get "$proto" --cacert "$tmp/ca" --resolve ident.me:18449:127.0.0.1 \
    -o "$tmp/output" -w '%{http_version}' https://ident.me:18449/)
  [[ $proto == "--http$version" || $proto == "--http$version-only" ]]
  [[ $(cat "$tmp/output") == 127.0.0.1 ]]
done
get --tls-max 1.2 --ciphers ECDHE-RSA-AES128-GCM-SHA256 --cacert "$tmp/ca" \
  --resolve ident.me:18449:127.0.0.1 https://ident.me:18449/ > /dev/null
sleep 0.1
get "$url/stats" | jq -e '
  (.hourly.reqs | length) == 24 and (.daily.ips | length) == 90 and
  (.daily.reqs | add) == 8 and (.daily.ipv4 | add) == 7 and
  (.daily.ipv6 | add) == 1 and (.daily.ips | add) >= 2 and .ua.curl > 0'
kill "$redis"
wait "$redis"
redis=
[[ $(get "$url/") == 127.0.0.1 ]]
[[ $(curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{response_code}' "$url/n") == 500 ]]
