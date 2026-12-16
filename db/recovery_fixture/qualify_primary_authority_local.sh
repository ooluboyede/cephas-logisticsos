#!/usr/bin/env bash
# Reuse hosted fixture runner locally with a fresh loopback-only disposable container.
set -Eeuo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
docker image inspect postgres:16 >/dev/null
bootstrap="$(openssl rand -hex 32)"
CID="$(docker run --pull=never --detach --network bridge -p 127.0.0.1::5432 \
  -e POSTGRES_DB=cephas_t02_test -e POSTGRES_PASSWORD="$bootstrap" \
  -e 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust' postgres:16)"
trap 'docker rm -fv "$CID" >/dev/null' EXIT
ready=0
for ((i=0; i<60; i++)); do
  if docker exec "$CID" sh -c '[ "$(cat /proc/1/comm)" = postgres ]' && \
     docker exec "$CID" psql -X -w -U postgres -d cephas_t02_test -Atqc 'SELECT 1' >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[[ "$ready" == 1 ]]
port="$(docker port "$CID" 5432/tcp)"
[[ "$port" =~ ^127\.0\.0\.1:([0-9]+)$ ]]
# GITHUB_ACTIONS is a fixture guard here, not a claim that hosted CI ran.
GITHUB_ACTIONS=true PG16_CONTAINER_ID="$CID" CEPHAS_PG_PORT="${BASH_REMATCH[1]}" \
  bash db/recovery_fixture/run_signed_integration.sh | sed 's/^::add-mask::.*/::add-mask::[redacted disposable credential]/'
