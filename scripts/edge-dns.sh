#!/usr/bin/env bash
# Ensure <name> is a DNS-only CNAME to <target> in Cloudflare, with TTL 300.
#
#   CLOUDFLARE_API_TOKEN=... scripts/edge-dns.sh <name> <target> [--dry-run]
#
# It creates the record if it is missing, and corrects it if it differs.
# It refuses a name that holds any other record type: removing a record is a
# person's decision. DNS-only, because the WSL Proxy edge terminates TLS and
# obtains its certificate over HTTP-01.
set -euo pipefail
name=$1 target=$2 dry=${3:-}
: "${CLOUDFLARE_API_TOKEN:?CLOUDFLARE_API_TOKEN is not set}"
host='^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$'
[[ $name =~ $host ]] || { echo "not a hostname: '$name'" >&2; exit 1; }
[[ $target =~ $host ]] || { echo "$name: not a hostname to point at: '$target'" >&2; exit 1; }
api=https://api.cloudflare.com/client/v4
cf() {
  local out
  out=$(curl -sS --fail-with-body --max-time 30 -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
    -H 'Content-Type: application/json' "$@") || {
    echo "Cloudflare refused: $(jq -c '.errors // .' <<<"$out" 2>/dev/null || printf '%s' "$out")" >&2
    return 1
  }
  printf '%s' "$out"
}

# The zone is the name itself (an apex such as wslvault.org), or else its
# longest parent that Cloudflare holds (workstation.co.uk, not co.uk).
zone='' z=$name
while [ -z "$zone" ] && [[ $z == *.* ]]; do
  zone=$(cf "$api/zones?name=$z" | jq -r '.result[0].id // empty')
  [ -n "$zone" ] || z=${z#*.}
done
[ -n "$zone" ] || { echo "no Cloudflare zone holds $name" >&2; exit 1; }

recs=$(cf "$api/zones/$zone/dns_records?name=$name" | jq -c '.result')
if [ "$(jq '[.[] | select(.type != "CNAME")] | length' <<<"$recs")" != 0 ]; then
  echo "$name holds records other than a CNAME; resolve that by hand" >&2
  exit 1
fi
cur=$(jq -c '.[0] // empty | {content, proxied, ttl}' <<<"$recs")
want=$(jq -nc --arg t "$target" '{content: $t, proxied: false, ttl: 300}')
if [ "$cur" = "$want" ]; then
  echo "= $name -> $target"
  exit 0
fi
if [ "$dry" = --dry-run ]; then
  echo "would set $name -> $target (now ${cur:-absent})"
  exit 0
fi
body=$(jq -nc --arg n "$name" --arg t "$target" \
  '{type: "CNAME", name: $n, content: $t, proxied: false, ttl: 300}')
if [ -z "$cur" ]; then
  cf -X POST "$api/zones/$zone/dns_records" --data "$body" >/dev/null
  echo "+ $name -> $target"
else
  # PATCH, not PUT: the record keeps its comment.
  cf -X PATCH "$api/zones/$zone/dns_records/$(jq -r '.[0].id' <<<"$recs")" --data "$body" >/dev/null
  echo "~ $name -> $target (was $cur)"
fi
