#!/usr/bin/env bash
set -euo pipefail
: "${PG16_CONTAINER_ID:?Required disposable postgres service container}"
: "${CEPHAS_PG_PORT:?Required mapped service port}"
[[ "${GITHUB_ACTIONS:-}" == true ]]
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
[[ "$CEPHAS_PG_PORT" =~ ^[0-9]{1,5}$ ]]
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
admin() {
    docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_t02_test -v ON_ERROR_STOP=1 "$@"
}
export CEPHAS_PG_LOOKUP_PASSWORD="$(openssl rand -hex 32)"
export CEPHAS_PG_ADMIN_PASSWORD="$(openssl rand -hex 32)"
printf '::add-mask::%s\n' "$CEPHAS_PG_LOOKUP_PASSWORD" "$CEPHAS_PG_ADMIN_PASSWORD"
printf "ALTER ROLE cephas_membership PASSWORD '%s'; ALTER ROLE cephas_membership_admin PASSWORD '%s';\n" "$CEPHAS_PG_LOOKUP_PASSWORD" "$CEPHAS_PG_ADMIN_PASSWORD" | admin >/dev/null
export CEPHAS_PG_FIXTURE=1
python -m engineering.pg_membership_integration
admin -Atqc "SELECT count(*) FROM membership.change_audit WHERE change_ref IN ('driver-root-1','driver-root-2','driver-revoke','driver-successor')" | grep -Fx 4
admin -Atqc "SELECT count(*) FROM membership.change_audit WHERE change_ref='driver-uncommitted'" | grep -Fx 0
admin < db/tests/0006_final_role_inventory.sql
admin < db/tests/0006_membership_full_catalog.sql
