#!/usr/bin/env bash
# Network-disabled disposable database only; never targets a customer system.
set -Eeuo pipefail
umask 077
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE="${1:?Supply a new evidence directory}"
mkdir -m 700 -- "$EVIDENCE"
EVIDENCE="$(cd -- "$EVIDENCE" && pwd)"
trap 'echo "PRIMARY_REGISTRY_FAILED_AT_LINE=$LINENO EVIDENCE=$EVIDENCE"' ERR
IMAGE="$(docker image inspect postgres:16 --format '{{.Id}}')"
[[ "$IMAGE" =~ ^sha256:[a-f0-9]{64}$ ]]
printf '%s\n' "$IMAGE" > "$EVIDENCE/image.txt"
CID="$(docker run --pull=never --detach --network none \
  -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=cephas_recovery_fixture \
  "$IMAGE" -c listen_addresses='')"
trap 'docker rm -fv "$CID" >/dev/null' EXIT
psql_as() {
  local role="$1"; shift
  docker exec -i "$CID" psql -X -w -h /var/run/postgresql \
    -U "$role" -d cephas_recovery_fixture -v ON_ERROR_STOP=1 -v VERBOSITY=verbose "$@"
}
ready() {
  for ((i=0; i<60; i++)); do
    if docker exec "$CID" sh -c '[ "$(cat /proc/1/comm)" = postgres ]' && \
       psql_as postgres -Atqc 'SELECT 1' >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}
ready
psql_as postgres -Atqc 'SHOW server_version_num' > "$EVIDENCE/version.txt"
psql_as postgres < "$DIR/journal.sql" > "$EVIDENCE/journal.log" 2>&1
psql_as postgres < "$DIR/primary_registry.sql" > "$EVIDENCE/registry.log" 2>&1
D=00000000-0000-0000-0000-000000000001
P=00000000-0000-0000-0000-000000000002
Q=00000000-0000-0000-0000-000000000003
R=00000000-0000-0000-0000-000000000004
A=recovery_fixture_a
B=recovery_primary_authority
fence() { printf "SELECT recovery_primary.fence('%s','%s',%s)" "$D" "$1" "$2"; }
advance() { printf "SELECT recovery_primary.advance('%s','%s',%s,'%s')" "$D" "$1" "$2" "$3"; }
scalar() {
  local label="$1" role="$2" expected="$3" sql="$4" actual
  actual="$(psql_as "$role" -Atqc "$sql")"
  printf '%s\n' "$actual" > "$EVIDENCE/$label.log"
  [[ "$actual" == "$expected" ]]
  echo "$label PASS"
}
deny() {
  local label="$1" role="$2" state="$3" sql="$4"
  if psql_as "$role" -c "$sql" > "$EVIDENCE/$label.log" 2>&1; then
    echo "BLOCKED: $label unexpectedly succeeded"; return 1
  fi
  grep -Eq "ERROR:  +$state:" "$EVIDENCE/$label.log"
  echo "$label PASS"
}
scalar initial_fence "$A" t "$(fence "$P" 7)"
deny stale_epoch "$A" P0001 "$(fence "$P" 6)"
deny wrong_primary "$A" P0001 "$(fence "$Q" 7)"
deny unknown_deployment "$A" 42501 "SELECT recovery_primary.fence('$Q','$P',7)"
deny null_epoch "$A" P0001 "$(fence "$P" NULL)"
deny other_bu recovery_fixture_a2 42501 "$(fence "$P" 7)"
deny other_tenant recovery_fixture_b 42501 "$(fence "$P" 7)"
deny untrusted recovery_fixture_untrusted 42501 "$(fence "$P" 7)"
deny reader_transition "$A" 42501 "$(advance "$P" 7 "$Q")"
deny authority_read "$B" 42501 "$(fence "$P" 7)"
deny authority_direct_update "$B" 42501 "UPDATE recovery_primary.registry SET epoch=100"
deny reader_direct_read "$A" 42501 "SELECT * FROM recovery_primary.registry"
deny authority_delete "$B" 42501 "DELETE FROM recovery_primary.registry"
deny authority_truncate "$B" 42501 "TRUNCATE recovery_primary.registry"
deny authority_create "$B" 42501 "CREATE TABLE recovery_primary.untrusted_table (id int)"
deny same_primary "$B" 22023 "$(advance "$P" 7 "$P")"
deny null_transition "$B" 22023 "SELECT recovery_primary.advance('$D','$P',7,NULL)"
# Rollback must not change the primary or epoch.
psql_as "$B" -c "BEGIN; $(advance "$P" 7 "$Q"); ROLLBACK;" > "$EVIDENCE/rollback.log"
scalar rollback_preserved "$A" t "$(fence "$P" 7)"
# Observe the lock holder's server-side sleep before attempting competing transition.
# This avoids treating startup delay as evidence of locking.
psql_as "$A" -c "BEGIN; SET LOCAL application_name='cephas_fence_holder'; $(fence "$P" 7); SELECT pg_sleep(8); COMMIT;" > "$EVIDENCE/holder.log" 2>&1 & HOLDER=$!
observed=0
for ((i=0; i<50; i++)); do
  active="$(psql_as postgres -Atqc "SELECT count(*) FROM pg_stat_activity WHERE application_name='cephas_fence_holder' AND wait_event='PgSleep'")"
  if [[ "$active" == 1 ]]; then observed=1; break; fi
  sleep 0.1
done
[[ "$observed" == 1 ]]
deny fence_blocks_transition "$B" 55P03 "SET lock_timeout='500ms'; $(advance "$P" 7 "$Q")"
wait "$HOLDER"
scalar advance_epoch "$B" 8 "$(advance "$P" 7 "$Q")"
deny old_primary "$A" P0001 "$(fence "$P" 7)"
scalar new_primary "$A" t "$(fence "$Q" 8)"
# Two transitions with the same compare-and-swap expected state: exactly one wins.
psql_as "$B" -Atqc "$(advance "$Q" 8 "$P")" > "$EVIDENCE/race1.log" 2>&1 & X=$!
psql_as "$B" -Atqc "$(advance "$Q" 8 "$R")" > "$EVIDENCE/race2.log" 2>&1 & Y=$!
XRC=0; YRC=0
wait "$X" || XRC=$?
wait "$Y" || YRC=$?
if [[ "$XRC" == 0 && "$YRC" != 0 ]]; then
  grep -Fx 9 "$EVIDENCE/race1.log"
  grep -Eq 'ERROR:  +P0001:' "$EVIDENCE/race2.log"
  WINNER="$P"
elif [[ "$YRC" == 0 && "$XRC" != 0 ]]; then
  grep -Fx 9 "$EVIDENCE/race2.log"
  grep -Eq 'ERROR:  +P0001:' "$EVIDENCE/race1.log"
  WINNER="$R"
else
  echo 'BLOCKED: compare-and-swap race failed'; exit 1
fi
scalar race_winner "$A" t "$(fence "$WINNER" 9)"
deny stale_transition "$B" P0001 "$(advance "$Q" 8 "$R")"
docker restart "$CID" >/dev/null
ready
scalar restart_persistence "$A" t "$(fence "$WINNER" 9)"
deny restart_stale "$A" P0001 "$(fence "$Q" 8)"
echo PRIMARY_REGISTRY_FENCE_FIXTURE=PASS
echo NO_LIVE_HA_AUTHORITY_OR_TLS_REGISTRY_INTEGRATION_OR_EXECUTION_AUTHORITY
bash "$DIR/qualify_claim_registry.sh" "$EVIDENCE/claim-registry"
