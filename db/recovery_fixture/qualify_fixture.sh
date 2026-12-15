#!/usr/bin/env bash
# Standalone socket-only disposable PostgreSQL fixture. No production access.
set -Eeuo pipefail
umask 077
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE="${1:?Supply a new evidence directory}"
mkdir -m 700 -- "$EVIDENCE"
EVIDENCE="$(cd -- "$EVIDENCE" && pwd)"
trap 'echo "FIXTURE_FAILED_AT_LINE=$LINENO EVIDENCE=$EVIDENCE"' ERR
# Use only an already-present image. Never pull or expose a port.
IMAGE="$(docker image inspect postgres:16 --format '{{.Id}}')"
[[ "$IMAGE" =~ ^sha256:[a-f0-9]{64}$ ]]
echo "IMAGE=$IMAGE" | tee "$EVIDENCE/image.log"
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
    # PID 1 must be the final server, not the image's temporary init server.
    if docker exec "$CID" sh -c '[ "$(cat /proc/1/comm)" = postgres ]' && \
       psql_as postgres -Atqc 'SELECT 1' >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo 'BLOCKED: fixture startup failed'; return 1
}
ready
psql_as postgres -Atqc 'SHOW server_version_num' | tee "$EVIDENCE/version.log"
psql_as postgres < "$DIR/journal.sql" > "$EVIDENCE/schema.log" 2>&1
insert_sql() {
  local nonce="$1" attempt="$2" tenant="$3" unit="$4" offset="${5:-0}"
  printf "INSERT INTO recovery_fixture.admission (nonce,attempt_id,tenant,unit,issued_at,expires_at,payload,signature) VALUES ('00000000-0000-0000-0000-%012d','00000000-0000-0000-0000-%012d','%s','%s',floor(extract(epoch FROM clock_timestamp()))::bigint+(%d),floor(extract(epoch FROM clock_timestamp()))::bigint+(%d)+60,decode('616263','hex'),decode(repeat('00',64),'hex'));\n" "$nonce" "$attempt" "$tenant" "$unit" "$offset" "$offset"
}
allow() {
  local label="$1" role="$2" sql="$3"
  psql_as "$role" -c "$sql" > "$EVIDENCE/$label.log" 2>&1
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
scalar() {
  local label="$1" role="$2" expected="$3" sql="$4" actual
  actual="$(psql_as "$role" -Atqc "$sql")"
  printf '%s\n' "$actual" > "$EVIDENCE/$label.log"
  [[ "$actual" == "$expected" ]]
  echo "$label PASS"
}
TABLE=recovery_fixture.admission
allow admission recovery_fixture_a "$(insert_sql 1 2 A 1)"
deny nonce_replay recovery_fixture_a 23505 "$(insert_sql 1 3 A 1)"
deny attempt_replay recovery_fixture_a 23505 "$(insert_sql 3 2 A 1)"
deny wrong_tenant recovery_fixture_a 42501 "$(insert_sql 4 5 B 1)"
deny wrong_unit recovery_fixture_a 42501 "$(insert_sql 4 5 A 2)"
deny unauthorized recovery_fixture_untrusted 42501 "$(insert_sql 4 5 A 1)"
deny expired recovery_fixture_a 42501 "$(insert_sql 4 5 A 1 -120)"
deny future recovery_fixture_a 42501 "$(insert_sql 4 5 A 1 120)"
deny update recovery_fixture_a 42501 "UPDATE $TABLE SET payload=decode('00','hex')"
deny delete recovery_fixture_a 42501 "DELETE FROM $TABLE"
deny truncate recovery_fixture_a 42501 "TRUNCATE $TABLE"
deny disable_rls recovery_fixture_a 42501 "ALTER TABLE $TABLE DISABLE ROW LEVEL SECURITY"
scalar tenant_read recovery_fixture_b 0 "SELECT count(*) FROM $TABLE"
scalar unit_read recovery_fixture_a2 0 "SELECT count(*) FROM $TABLE"
scalar digest recovery_fixture_a ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad "SELECT encode(payload_sha256,'hex') FROM $TABLE"
allow rollback recovery_fixture_a "BEGIN; $(insert_sql 4 5 A 1) ROLLBACK;"
allow reuse_rolled_back recovery_fixture_a "$(insert_sql 4 5 A 1)"
# Two independent database sessions race on the same unique keys.
SQL="$(insert_sql 6 7 A 1)"
psql_as recovery_fixture_a -c "$SQL" > "$EVIDENCE/race1.log" 2>&1 & P1=$!
psql_as recovery_fixture_a -c "$SQL" > "$EVIDENCE/race2.log" 2>&1 & P2=$!
R1=0; R2=0
wait "$P1" || R1=$?
wait "$P2" || R2=$?
if [[ "$R1" == 0 && "$R2" != 0 ]]; then
  grep -Eq 'ERROR:  +23505:' "$EVIDENCE/race2.log"
elif [[ "$R2" == 0 && "$R1" != 0 ]]; then
  grep -Eq 'ERROR:  +23505:' "$EVIDENCE/race1.log"
else
  echo 'BLOCKED: concurrent replay result unexpected'; exit 1
fi
scalar concurrent_replay recovery_fixture_a 3 "SELECT count(*) FROM $TABLE"
docker restart "$CID" >/dev/null
ready
scalar restart_persistence recovery_fixture_a 3 "SELECT count(*) FROM $TABLE"
deny restart_nonce_replay recovery_fixture_a 23505 "$(insert_sql 1 10 A 1)"
deny restart_attempt_replay recovery_fixture_a 23505 "$(insert_sql 10 2 A 1)"
# This is fixture evidence, not proof of authenticated application admission.
echo 'RECOVERY_JOURNAL_STORAGE_FIXTURE=PASS'
echo 'NO_SIGNATURE_TO_DATABASE_BINDING_OR_TLS_OR_EXECUTION_QUALIFICATION'
echo "EVIDENCE=$EVIDENCE"
