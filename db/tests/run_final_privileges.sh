#!/usr/bin/env bash
set -euo pipefail
: "${PG16_CONTAINER_ID:?Required disposable postgres service container}"
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
admin() {
    docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_t02_test -v ON_ERROR_STOP=1 "$@"
}
verify() {
    admin < db/tests/0006_final_role_inventory.sql || return $?
    admin < db/tests/0006_final_registry_manifest.sql || return $?
    admin < db/tests/0004_entity_manifest.sql || return $?
    admin < db/tests/0004_association_manifest.sql || return $?
    admin < db/tests/0004_registry_expressions.sql || return $?
    admin < db/tests/0006_membership_admin_catalog.sql || return $?
    admin < db/tests/0006_membership_full_catalog.sql || return $?
}
drift() {
    local mutation="$1" restore="$2" reason="$3" output
    admin -c "$mutation"
    if output="$(verify 2>&1)"; then
        echo "Final privilege manifest unexpectedly accepted: $reason" >&2; exit 1
    fi
    if ! grep -Fq "ERROR:  $reason" <<< "$output"; then
        printf 'Unexpected final privilege failure: %s\n%s\n' "$reason" "$output" >&2; exit 1
    fi
    admin -c "$restore"
    verify
    printf 'Final privilege manifest detected drift: %s\n' "$reason"
}
sha256sum db/tests/0006_final_role_inventory.sql db/tests/0006_final_registry_manifest.sql
verify
drift 'GRANT cephas_membership_executor TO cephas_membership_admin' 'REVOKE cephas_membership_executor FROM cephas_membership_admin' 'role manifest: membership graph'
drift 'GRANT CONNECT ON DATABASE cephas_t02_test TO cephas_membership_executor' 'REVOKE CONNECT ON DATABASE cephas_t02_test FROM cephas_membership_executor' 'role manifest: database ACL'
drift 'GRANT USAGE ON SCHEMA membership TO scoped_runtime' 'REVOKE USAGE ON SCHEMA membership FROM scoped_runtime' 'role manifest: schema ACL'
drift 'REVOKE USAGE ON DOMAIN security.identifier FROM cephas_membership_executor' 'GRANT USAGE ON DOMAIN security.identifier TO cephas_membership_executor' 'registry manifest: domain ACL'
drift 'GRANT EXECUTE ON FUNCTION membership.change_state(uuid,bigint,boolean,text) TO scoped_runtime' 'REVOKE EXECUTE ON FUNCTION membership.change_state(uuid,bigint,boolean,text) FROM scoped_runtime' 'role manifest: effective administration execute'
echo 'T-02.2E.1D final six-migration privilege reconciliation passed'
