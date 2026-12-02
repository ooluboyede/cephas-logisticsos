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
CEPHAS_CANCEL_FIXTURE_PASSWORD="$(openssl rand -hex 32)"
export CEPHAS_CANCEL_FIXTURE_PASSWORD
[[ "$CEPHAS_CANCEL_FIXTURE_PASSWORD" =~ ^[a-f0-9]{64}$ ]]
printf '::add-mask::%s\n' "$CEPHAS_CANCEL_FIXTURE_PASSWORD"
printf "ALTER ROLE cephas_test_assoc_1 PASSWORD '%s';\n" "$CEPHAS_CANCEL_FIXTURE_PASSWORD" | admin >/dev/null
python -m engineering.pg_cancel_integration
admin -Atqc "SELECT count(*) FROM pg_stat_activity WHERE datname='cephas_t02_test' AND usename='cephas_test_assoc_1'" | grep -Fx 0
admin < db/tests/0006_final_role_inventory.sql
admin < db/tests/0006_membership_full_catalog.sql
