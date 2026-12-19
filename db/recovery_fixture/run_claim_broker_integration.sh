#!/usr/bin/env bash
# Run only inside the disposable TLS service, before the primary transition tests.
set -Eeuo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true ]]
: "${PG16_CONTAINER_ID:?}" "${CEPHAS_PG_PORT:?}" "${CEPHAS_RECOVERY_PASSWORD:?}"
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
CERTS="${1:?Require fixture certificate directory}"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
admin() {
  docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
    -v ON_ERROR_STOP=1 "$@"
}
admin < db/recovery_fixture/claim_registry.sql
admin < db/recovery_fixture/claim_broker.sql
writer="$(openssl rand -hex 32)"
reader="$(openssl rand -hex 32)"
[[ "$writer" =~ ^[a-f0-9]{64}$ && "$reader" =~ ^[a-f0-9]{64}$ ]]
printf '::add-mask::%s\n' "$writer" "$reader"
printf "ALTER ROLE recovery_claim_writer PASSWORD '%s';\nALTER ROLE recovery_claim_reader PASSWORD '%s';\n" "$writer" "$reader" | admin >/dev/null
export CEPHAS_CLAIM_WRITER_PASSWORD="$writer" CEPHAS_CLAIM_READER_PASSWORD="$reader"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c '{ printf "%s\n" "hostnossl cephas_recovery_fixture recovery_claim_writer,recovery_claim_reader 0.0.0.0/0 reject" "hostssl cephas_recovery_fixture recovery_claim_writer,recovery_claim_reader 0.0.0.0/0 scram-sha-256"; cat "$PGDATA/pg_hba.conf"; } > "$PGDATA/cephas-claim-hba-new"; mv "$PGDATA/cephas-claim-hba-new" "$PGDATA/pg_hba.conf"'
admin -Atqc 'SELECT pg_reload_conf()' | grep -Fx t
sleep 2
python -m engineering.pg_claim_broker_integration "$CERTS"
admin < db/recovery_fixture/claim_verifier.sql
python -m engineering.pg_claim_verifier_integration "$CERTS"
admin < db/recovery_fixture/lifetime_binding.sql
lifetime="$(openssl rand -hex 32)"
[[ "$lifetime" =~ ^[a-f0-9]{64}$ ]]
printf '::add-mask::%s\n' "$lifetime"
printf "ALTER ROLE recovery_lifetime_writer PASSWORD '%s';\n" "$lifetime" | admin >/dev/null
export CEPHAS_LIFETIME_WRITER_PASSWORD="$lifetime"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c '{ printf "%s\n" "hostnossl cephas_recovery_fixture recovery_lifetime_writer 0.0.0.0/0 reject" "hostssl cephas_recovery_fixture recovery_lifetime_writer 0.0.0.0/0 scram-sha-256"; cat "$PGDATA/pg_hba.conf"; } > "$PGDATA/cephas-lifetime-hba-new"; mv "$PGDATA/cephas-lifetime-hba-new" "$PGDATA/pg_hba.conf"'
admin -Atqc 'SELECT pg_reload_conf()' | grep -Fx t
sleep 2
python -m engineering.pg_lifetime_binding_integration "$CERTS"
python -m engineering.pg_historical_lifetime_integration "$CERTS"
python -m engineering.pg_backend_identity_integration "$CERTS"
python -m engineering.pg_backend_namespace_integration "$CERTS"
