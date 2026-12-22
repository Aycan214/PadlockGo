#!/usr/bin/env bash
# Runs the comparison again. Needs Docker, Go and Python.
#
#   benchmarks/run.sh latest [TOOL...]     36 servers written after the last change
#   benchmarks/run.sh fresh  [TOOL...]     20 servers
#   benchmarks/run.sh unseen [TOOL...]     26 servers
#   benchmarks/run.sh own    [TOOL...]     112 servers: badssl.com and our own
#   benchmarks/run.sh mail   [TOOL...]     24 mail, database, chat and directory servers
#   benchmarks/run.sh connections          how many connections each tool opens
#
# Tools: padlockgo testssl sslyze sslscan tlsx tlschecker nmap (all without a name).
# testssl.sh needs about a minute per server. Everything runs in containers of
# this computer; results go to benchmarks/raw.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
what=${1:-}; shift || true
case "$what" in
  latest) name=padlockgo-latest set=G hosts=unseen3.example ;;
  fresh) name=padlockgo-fresh set=F hosts=unseen2.example ;;
  unseen) name=padlockgo-unseen set=D hosts=unseen.example ;;
  own|connections) name=padlockgo-bench set= hosts=bench.example ;;
  mail) name=padlockgo-mail ;;
  *) sed -n '2,14p' run.sh; exit 2 ;;
esac
mkdir -p raw work

(cd .. && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o benchmarks/work/padlockgo .)
for tool in testssl sslscan tlschecker nmap; do docker build -q --platform linux/amd64 --label padlockgo=test -t "padlockgo-rival-$tool" "tools/$tool" >/dev/null; done

docker rm -f "$name" >/dev/null 2>&1 || true
if [ "$what" = mail ]; then
  docker build -q --label padlockgo=test -t padlockgo-mail mail >/dev/null
  docker run -d --name "$name" --label padlockgo=test --cpus 2 --memory 2g --cap-add NET_ADMIN padlockgo-mail >/dev/null
else
  docker build -q --label padlockgo=test -t padlockgo-bench server >/dev/null
  docker run -d --name "$name" --label padlockgo=test --cpus 4 --cap-add NET_ADMIN -e "SET=$set" padlockgo-bench >/dev/null
fi
trap 'docker rm -f "$name" >/dev/null' EXIT
for _ in $(seq 90); do docker logs "$name" 2>&1 | grep -q '^ready' && break; sleep 1; done

# OpenSSL says what is wrong with each server, not PadlockGo.
measure() { docker exec "$name" python3 -W ignore truth.py "$@"; }
case "$what" in
  mail) measure > raw/truth-mail.json ;;
  own|connections) measure bench.example > raw/truth-bench.json; measure badssl.example > raw/truth-badssl.json ;;
  *) measure "$hosts" > "raw/truth-$what.json" ;;
esac
if [ "$what" = connections ]; then python connections.py "$@"; exit; fi
[ $# -gt 0 ] || set -- padlockgo sslyze sslscan tlsx tlschecker nmap testssl
[ "$what" = mail ] && set -- $(printf '%s\n' "$@" | grep -v -e tlsx -e tlschecker)  # they have no STARTTLS
rm -rf "raw/$what/padlockgo"  # the program may have changed, the others have fixed versions
python run.py "$what" "$@"
python score.py "$what"
