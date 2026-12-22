#!/bin/sh
# Starts or stops the TLS servers that the tests with CERTGATE_DOCKER=1 use.
# Usage: test/servers/servers.sh up|down
cd "$(dirname "$0")" || exit 1
case "$1" in
up)
  docker build -q --label certgate=test --cpu-quota 400000 -t certgate-test-old -f Dockerfile.old . || exit 1
  docker build -q --label certgate=test -t certgate-test-new -f Dockerfile.new . || exit 1
  docker run -d --rm --label certgate=test --name certgate-test-old --cpus 1 -p 127.0.0.1:4001-4008:4001-4008 certgate-test-old
  docker run -d --rm --label certgate=test --name certgate-test-new --cpus 1 -p 127.0.0.1:5001-5005:5001-5005 certgate-test-new
  ;;
down)
  docker rm -f certgate-test-old certgate-test-new
  ;;
*)
  echo "usage: $0 up|down" >&2; exit 2 ;;
esac
