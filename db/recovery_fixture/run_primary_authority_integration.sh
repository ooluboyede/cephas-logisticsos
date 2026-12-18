#!/usr/bin/env bash
# Disposable TLS journal service only, invoked after the prior TLS controls.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]]
: "${PG16_CONTAINER_ID:?}"
: "${CEPHAS_RECOVERY_PASSWORD:?}"
: "${CEPHAS_PG_PORT:?}"
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
CERTS="${1:?Require disposable TLS directory}"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
admin() {
  docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
    -v ON_ERROR_STOP=1 "$@"
}
admin < db/recovery_fixture/primary_registry.sql
password="$(openssl rand -hex 32)"
[[ "$password" =~ ^[a-f0-9]{64}$ ]]
printf '::add-mask::%s\n' "$password"
printf "ALTER ROLE recovery_primary_authority PASSWORD '%s';\n" "$password" | admin >/dev/null
export CEPHAS_PRIMARY_AUTHORITY_PASSWORD="$password"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c '{ printf "%s\n" "hostnossl cephas_recovery_fixture recovery_primary_authority 0.0.0.0/0 reject" "hostssl cephas_recovery_fixture recovery_primary_authority 0.0.0.0/0 scram-sha-256"; cat "$PGDATA/pg_hba.conf"; } > "$PGDATA/cephas-primary-hba-new"; cat "$PGDATA/cephas-primary-hba-new" > "$PGDATA/pg_hba.conf"; rm "$PGDATA/cephas-primary-hba-new"'
admin -Atqc 'SELECT pg_reload_conf()' | grep -Fx t
sleep 2
bash db/recovery_fixture/run_claim_broker_integration.sh "$CERTS"
python -m engineering.pg_primary_authority_integration "$CERTS"
