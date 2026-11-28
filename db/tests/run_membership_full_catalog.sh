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
    admin < db/tests/0006_membership_admin_catalog.sql || return $?
    admin < db/tests/0006_membership_full_catalog.sql || return $?
}
drift() {
    local mutation="$1" restore="$2" reason="$3" output
    admin -c "$mutation"
    if output="$(verify 2>&1)"; then
        echo "Membership manifest unexpectedly accepted: $reason" >&2; exit 1
    fi
    if ! grep -Fq "ERROR:  $reason" <<< "$output"; then
        printf 'Unexpected manifest failure: %s\n%s\n' "$reason" "$output" >&2; exit 1
    fi
    admin -c "$restore"
    verify
    printf 'Membership manifest detected drift: %s\n' "$reason"
}
sha256sum db/tests/0006_membership_full_catalog.sql
verify
drift 'GRANT SELECT (change_ref) ON membership.subject_scope TO cephas_membership' 'REVOKE SELECT (change_ref) ON membership.subject_scope FROM cephas_membership' 'membership full manifest: column ACL'
drift 'ALTER POLICY member_executor_update ON membership.subject_scope USING (true)' 'ALTER POLICY member_executor_update ON membership.subject_scope USING (active)' 'membership full manifest: policy expressions'
drift 'ALTER TABLE membership.subject_scope DROP CONSTRAINT member_revision_reserve' 'ALTER TABLE membership.subject_scope ADD CONSTRAINT member_revision_reserve CHECK (NOT active OR revision<9223372036854775807)' 'membership full manifest: CHECK expressions'
drift 'DROP INDEX membership.member_active_scope; CREATE UNIQUE INDEX member_active_scope ON membership.subject_scope(subject_id,tenant_id,business_unit_id) WHERE false' 'DROP INDEX membership.member_active_scope; CREATE UNIQUE INDEX member_active_scope ON membership.subject_scope(subject_id,tenant_id,business_unit_id) WHERE active' 'membership full manifest: partial-index expressions'
drift 'ALTER FUNCTION membership.change_state(uuid,bigint,boolean,text) SET search_path=public,pg_catalog' 'ALTER FUNCTION membership.change_state(uuid,bigint,boolean,text) SET search_path=pg_catalog,pg_temp' 'membership admin manifest: function inventory'
# Direct TCP fixture race. Temporarily allow two sessions only in this disposable cluster.
# Restore the original limit even if an assertion fails.
pw="$(openssl rand -hex 32)"
printf "ALTER ROLE cephas_membership_admin PASSWORD '%s';\n" "$pw" | admin >/dev/null
login() {
    docker exec -i -e PGPASSWORD="$pw" "$PG16_CONTAINER_ID" psql -X -w -h 127.0.0.1 -U cephas_membership_admin -d cephas_t02_test -v ON_ERROR_STOP=1 -v VERBOSITY=verbose "$@"
}
prior=13000000-0000-4000-8000-000000000001
winner=13000000-0000-4000-8000-000000000002
loser=13000000-0000-4000-8000-000000000003
[[ "$(login -Atqc "SELECT membership.enrol('member-race','ASSOCA','1','$prior',NULL,NULL,'race-root')")" == 1 ]]
[[ "$(login -Atqc "SELECT membership.change_state('$prior',1,false,'race-revoke')")" == 2 ]]
tmp="$(mktemp -d)"
cleanup() {
    admin -c 'ALTER ROLE cephas_membership_admin CONNECTION LIMIT 1' >/dev/null
    rm -rf "$tmp"
}
trap cleanup EXIT
admin -c 'ALTER ROLE cephas_membership_admin CONNECTION LIMIT 2'
login -Atqc "BEGIN; SET LOCAL application_name='member-successor-first'; SELECT membership.enrol('member-race','ASSOCA','1','$winner','$prior',2,'race-winner'); SELECT pg_sleep(12); COMMIT;" >"$tmp/first" 2>&1 &
first=$!
seen=false
for _ in $(seq 1 80); do
    if [[ "$(admin -Atqc "SELECT count(*) FROM pg_stat_activity WHERE application_name='member-successor-first' AND wait_event='PgSleep'")" == 1 ]]; then seen=true; break; fi
    sleep 0.1
done
[[ "$seen" == true ]]
login -Atqc "BEGIN; SET LOCAL application_name='member-successor-second'; SET LOCAL statement_timeout='25s'; SELECT membership.enrol('member-race','ASSOCA','1','$loser','$prior',2,'race-loser'); COMMIT;" >"$tmp/second" 2>&1 &
second=$!
seen=false
for _ in $(seq 1 50); do
    if [[ "$(admin -Atqc "SELECT count(*) FROM pg_stat_activity WHERE application_name='member-successor-second' AND wait_event_type='Lock'")" == 1 ]]; then seen=true; break; fi
    sleep 0.1
done
[[ "$seen" == true ]]
wait "$first"
if wait "$second"; then echo 'Competing successor unexpectedly committed' >&2; exit 1; fi
grep -Eq 'ERROR:[[:space:]]+23505:' "$tmp/second"
[[ "$(head -n1 "$tmp/first")" == 1 ]]
[[ "$(admin -Atqc "SELECT generation FROM membership.subject_scope WHERE previous_generation='$prior'")" == "$winner" ]]
[[ "$(admin -Atqc "SELECT count(*) FROM membership.subject_scope WHERE subject_id='member-race' AND active")" == 1 ]]
[[ "$(admin -Atqc "SELECT count(*) FROM membership.change_audit WHERE generation='$loser' OR change_ref='race-loser'")" == 0 ]]
[[ "$(admin -Atqc "SELECT count(*) FROM membership.change_audit WHERE generation='$winner' AND revision=1")" == 1 ]]
cleanup
trap - EXIT
verify
echo 'T-02.2E.1C membership definitions and competing successor qualification passed'
