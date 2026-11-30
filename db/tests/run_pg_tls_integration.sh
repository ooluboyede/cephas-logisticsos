#!/usr/bin/env bash
set -euo pipefail
: "${PG16_CONTAINER_ID:?Required disposable postgres service container}"
[[ "${GITHUB_ACTIONS:-}" == true ]]
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
admin() {
    docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_t02_test -v ON_ERROR_STOP=1 "$@"
}
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export CEPHAS_TLS_FIXTURE=1
export CEPHAS_TLS_ADDRESS="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PG16_CONTAINER_ID")"
export CEPHAS_PG_LOOKUP_PASSWORD="$(openssl rand -hex 32)"
printf '::add-mask::%s\n' "$CEPHAS_PG_LOOKUP_PASSWORD"
printf "ALTER ROLE cephas_membership PASSWORD '%s';\n" "$CEPHAS_PG_LOOKUP_PASSWORD" | admin >/dev/null
# Keep orchestration variables in the shell, not the libpq-facing process.
fixture_python() {
    env -u PG16_CONTAINER_ID python -m engineering.pg_tls_integration "$@"
}
fixture_python generate "$tmp"
docker cp "$tmp/server.key" "$PG16_CONTAINER_ID:/tmp/cephas-tls.key"
docker cp "$tmp/server.pem" "$PG16_CONTAINER_ID:/tmp/cephas-tls.pem"
docker exec "$PG16_CONTAINER_ID" chown postgres:postgres /tmp/cephas-tls.key /tmp/cephas-tls.pem
docker exec "$PG16_CONTAINER_ID" chmod 600 /tmp/cephas-tls.key
admin -c "ALTER SYSTEM SET ssl_cert_file='/tmp/cephas-tls.pem'"
admin -c "ALTER SYSTEM SET ssl_key_file='/tmp/cephas-tls.key'"
admin -c "ALTER SYSTEM SET ssl=on"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'cp "$PGDATA/pg_hba.conf" "$PGDATA/cephas-hba-original"; { printf "%s\n" "hostnossl cephas_t02_test cephas_membership 0.0.0.0/0 reject" "hostssl cephas_t02_test cephas_membership 0.0.0.0/0 scram-sha-256"; cat "$PGDATA/cephas-hba-original"; } > "$PGDATA/pg_hba.conf"'
reload() {
    admin -Atqc 'SELECT pg_reload_conf()' | grep -Fx t
    sleep 2
}
reload
admin -Atqc 'SHOW ssl' | grep -Fx on
fixture_python valid "$tmp"
docker cp "$tmp/expired.pem" "$PG16_CONTAINER_ID:/tmp/cephas-tls.pem"
reload
fixture_python expired "$tmp"
docker cp "$tmp/server.pem" "$PG16_CONTAINER_ID:/tmp/cephas-tls.pem"
reload
fixture_python valid "$tmp"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'sed -i "s|^hostssl cephas_t02_test cephas_membership 0.0.0.0/0 scram-sha-256$|hostssl cephas_t02_test cephas_membership 0.0.0.0/0 trust|" "$PGDATA/pg_hba.conf"'
reload
fixture_python no-binding "$tmp"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'sed -i "s|^hostssl cephas_t02_test cephas_membership 0.0.0.0/0 trust$|hostssl cephas_t02_test cephas_membership 0.0.0.0/0 scram-sha-256|" "$PGDATA/pg_hba.conf"'
reload
fixture_python valid "$tmp"
admin < db/tests/0006_final_role_inventory.sql
admin < db/tests/0006_membership_full_catalog.sql
echo 'T-02.2E.2C.3B real TLS and channel binding qualification passed'
