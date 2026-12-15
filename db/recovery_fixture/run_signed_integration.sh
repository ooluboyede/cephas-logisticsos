#!/usr/bin/env bash
# CI-only synthetic database; existing disposable service, no customer access.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]]
: "${PG16_CONTAINER_ID:?}"
: "${CEPHAS_PG_PORT:?}"
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$CEPHAS_PG_PORT" =~ ^[0-9]+$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d postgres \
  -v ON_ERROR_STOP=1 -c 'CREATE DATABASE cephas_recovery_fixture'
docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
  -v ON_ERROR_STOP=1 < db/recovery_fixture/journal.sql
password="$(openssl rand -hex 32)"
[[ "$password" =~ ^[a-f0-9]{64}$ ]]
printf '::add-mask::%s\n' "$password"
printf "ALTER ROLE recovery_fixture_a PASSWORD '%s';\n" "$password" | \
  docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
  -v ON_ERROR_STOP=1 >/dev/null
export CEPHAS_RECOVERY_FIXTURE_DSN="host=127.0.0.1 port=$CEPHAS_PG_PORT dbname=cephas_recovery_fixture user=recovery_fixture_a password=$password sslmode=disable"
python -m engineering.pg_signed_recovery_integration
python -m engineering.pg_recovery_reconciliation
