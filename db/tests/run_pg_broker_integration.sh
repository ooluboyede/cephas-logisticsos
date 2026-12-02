#!/usr/bin/env bash
set -euo pipefail
: "${PG16_CONTAINER_ID:?Required disposable postgres service container}"
: "${CEPHAS_PG_PORT:?Required mapped service port}"
[[ "${GITHUB_ACTIONS:-}" == true ]]
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
admin() {
    docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_t02_test -v ON_ERROR_STOP=1 "$@"
}
export CEPHAS_PG_FIXTURE=1
export CEPHAS_PG_LOOKUP_PASSWORD="$(openssl rand -hex 32)"
export CEPHAS_PG_ADMIN_PASSWORD="$(openssl rand -hex 32)"
export CEPHAS_BROKER_PASSWORD_A="$(openssl rand -hex 32)"
export CEPHAS_BROKER_PASSWORD_B="$(openssl rand -hex 32)"
printf '::add-mask::%s\n' "$CEPHAS_PG_LOOKUP_PASSWORD" "$CEPHAS_PG_ADMIN_PASSWORD" "$CEPHAS_BROKER_PASSWORD_A" "$CEPHAS_BROKER_PASSWORD_B"
printf "ALTER ROLE cephas_membership PASSWORD '%s'; ALTER ROLE cephas_membership_admin PASSWORD '%s'; ALTER ROLE cephas_test_assoc_1 PASSWORD '%s'; ALTER ROLE cephas_test_assoc_3 PASSWORD '%s';\n" "$CEPHAS_PG_LOOKUP_PASSWORD" "$CEPHAS_PG_ADMIN_PASSWORD" "$CEPHAS_BROKER_PASSWORD_A" "$CEPHAS_BROKER_PASSWORD_B" | admin >/dev/null
export CEPHAS_BROKER_OID_A="$(admin -Atqc "SELECT oid FROM pg_roles WHERE rolname='cephas_test_assoc_1'")"
export CEPHAS_BROKER_OID_B="$(admin -Atqc "SELECT oid FROM pg_roles WHERE rolname='cephas_test_assoc_3'")"
[[ "$CEPHAS_BROKER_OID_A" =~ ^[0-9]+$ && "$CEPHAS_BROKER_OID_B" =~ ^[0-9]+$ ]]
python -m engineering.pg_broker_integration
admin -Atqc "SELECT count(*) FROM membership.change_audit WHERE change_ref IN ('broker-root-a','broker-root-b','broker-refresh','broker-revoke')" | grep -Fx 4
admin -Atqc "SELECT count(*) FROM pg_stat_activity WHERE datname='cephas_t02_test' AND usename IN ('cephas_test_assoc_1','cephas_test_assoc_3','cephas_membership','cephas_membership_admin')" | grep -Fx 0
admin < db/tests/0006_final_role_inventory.sql
admin < db/tests/0006_membership_full_catalog.sql
