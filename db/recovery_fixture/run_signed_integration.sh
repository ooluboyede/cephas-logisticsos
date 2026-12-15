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
export CEPHAS_RECOVERY_PASSWORD="$password"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fixture() {
  env -u PG16_CONTAINER_ID python -m engineering.pg_recovery_tls_integration "$1" "$tmp"
}
admin() {
  docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
    -v ON_ERROR_STOP=1 "$@"
}
fixture generate
docker cp "$tmp/server.key" "$PG16_CONTAINER_ID:/tmp/recovery-tls.key"
docker cp "$tmp/server.pem" "$PG16_CONTAINER_ID:/tmp/recovery-tls.pem"
docker exec "$PG16_CONTAINER_ID" chown postgres:postgres /tmp/recovery-tls.key /tmp/recovery-tls.pem
docker exec "$PG16_CONTAINER_ID" chmod 600 /tmp/recovery-tls.key
admin -c "ALTER SYSTEM SET ssl_cert_file='/tmp/recovery-tls.pem'"
admin -c "ALTER SYSTEM SET ssl_key_file='/tmp/recovery-tls.key'"
admin -c "ALTER SYSTEM SET ssl=on"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'cp "$PGDATA/pg_hba.conf" "$PGDATA/recovery-hba-original"; { printf "%s\n" "hostnossl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 reject" "hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 scram-sha-256"; cat "$PGDATA/recovery-hba-original"; } > "$PGDATA/pg_hba.conf"'
reload() {
  admin -Atqc 'SELECT pg_reload_conf()' | grep -Fx t
  sleep 2
}
reload
fixture valid
docker cp "$tmp/expired.pem" "$PG16_CONTAINER_ID:/tmp/recovery-tls.pem"
reload
fixture expired
docker cp "$tmp/server.pem" "$PG16_CONTAINER_ID:/tmp/recovery-tls.pem"
reload
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'sed -i "s|^hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 scram-sha-256$|hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 trust|" "$PGDATA/pg_hba.conf"'
reload
fixture no-binding
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'sed -i "s|^hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 trust$|hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 scram-sha-256|" "$PGDATA/pg_hba.conf"'
reload
fixture valid
echo RECOVERY_TLS_INTEGRATION=PASS
