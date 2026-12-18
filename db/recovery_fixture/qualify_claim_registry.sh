#!/usr/bin/env bash
# Disposable network-disabled PG16 fixture; never connects to a customer service.
set -Eeuo pipefail
umask 077
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
EVIDENCE="${1:?Supply new evidence directory}"
mkdir -m 700 -- "$EVIDENCE"
EVIDENCE="$(cd -- "$EVIDENCE" && pwd)"
trap 'echo "CLAIM_REGISTRY_FAILED_AT_LINE=$LINENO EVIDENCE=$EVIDENCE" >&2' ERR
IMAGE="$(docker image inspect postgres:16 --format '{{.Id}}')"
[[ "$IMAGE" =~ ^sha256:[a-f0-9]{64}$ ]]
printf '%s\n' "$IMAGE" > "$EVIDENCE/image.txt"
CID="$(docker run --pull=never --detach --network none -e POSTGRES_HOST_AUTH_METHOD=trust \
    -e POSTGRES_DB=cephas_recovery_fixture "$IMAGE" -c listen_addresses='')"
trap 'docker rm -fv "$CID" >/dev/null' EXIT
psql_as() {
    local role="$1"; shift
    docker exec -i "$CID" psql -X -w -h /var/run/postgresql -U "$role" \
        -d cephas_recovery_fixture -v ON_ERROR_STOP=1 -v VERBOSITY=verbose "$@"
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
for file in journal primary_registry claim_registry; do
    psql_as postgres < "$DIR/$file.sql" > "$EVIDENCE/$file.log" 2>&1
done
W=recovery_claim_writer
R=recovery_claim_reader
A=recovery_primary_authority
D=00000000-0000-0000-0000-000000000001
P=00000000-0000-0000-0000-000000000002
Q=00000000-0000-0000-0000-000000000003
uid() { printf '10000000-0000-0000-0000-%012d' "$1"; }
claim() {
    local c="$1" r="$2" a="$3" n="$4" h="$5" p="${6:-$P}" e="${7:-7}" t="${8:-A}" u="${9:-1}" i="${10:--1}" x="${11:-30}" d="${12:-$D}"
    # Values are fixed synthetic test data. Times are computed by PostgreSQL.
    printf "SELECT recovery_claim.record_once('%s','%s','%s','%s',sha256(convert_to('%s','UTF8')),'%s','%s',%s,'%s','%s',floor(extract(epoch FROM clock_timestamp()))::bigint+(%s),floor(extract(epoch FROM clock_timestamp()))::bigint+(%s))" \
        "$(uid "$c")" "$(uid "$r")" "$(uid "$a")" "$(uid "$n")" "$h" "$d" "$p" "$e" "$t" "$u" "$i" "$x"
}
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
        echo "BLOCKED: $label unexpectedly succeeded" >&2; return 1
    fi
    grep -Eq "ERROR:  +$state:" "$EVIDENCE/$label.log"
    echo "$label PASS"
}
count() { scalar "$1" "$R" "$2" 'SELECT count(*) FROM recovery_claim.record'; }
count initial_empty 0
for role in recovery_fixture_a recovery_fixture_a2 recovery_fixture_b recovery_fixture_untrusted "$A" "$R"; do
    deny "denied_submit_$role" "$role" 42501 "$(claim 1 2 3 4 one)"
done
deny writer_direct_read "$W" 42501 'SELECT * FROM recovery_claim.record'
deny writer_direct_insert "$W" 42501 'INSERT INTO recovery_claim.record DEFAULT VALUES'
deny writer_update "$W" 42501 'UPDATE recovery_claim.record SET epoch=99'
deny writer_delete "$W" 42501 'DELETE FROM recovery_claim.record'
deny writer_truncate "$W" 42501 'TRUNCATE recovery_claim.record'
deny reader_update "$R" 42501 'UPDATE recovery_claim.record SET epoch=99'
deny writer_set_owner "$W" 42501 'SET ROLE recovery_claim_owner'
deny writer_internal_fence "$W" 42501 "SELECT recovery_primary.claim_fence('$D','$P',7)"
deny cross_tenant "$W" 42501 "$(claim 1 2 3 4 one "$P" 7 B 1)"
deny cross_unit "$W" 42501 "$(claim 1 2 3 4 one "$P" 7 A 2)"
deny wrong_deployment "$W" 42501 "$(claim 1 2 3 4 one "$P" 7 A 1 -1 30 "$Q")"
deny stale_epoch "$W" P0001 "$(claim 1 2 3 4 one "$P" 6)"
deny wrong_primary "$W" P0001 "$(claim 1 2 3 4 one "$Q" 7)"
deny expired "$W" 22023 "$(claim 1 2 3 4 one "$P" 7 A 1 -20 -1)"
deny future "$W" 22023 "$(claim 1 2 3 4 one "$P" 7 A 1 10 30)"
deny excessive_window "$W" 22023 "$(claim 1 2 3 4 one "$P" 7 A 1 -1 90)"
deny same_recovery_attempt "$W" 23514 "$(claim 1 2 2 4 one)"
count denied_no_records 0
scalar initial_claim "$W" "$(uid 1)" "$(claim 1 2 3 4 one)"
count first_record 1
scalar binding "$R" t "SELECT deployment='$D' AND primary_id='$P' AND epoch=7 AND tenant='A' AND unit='1' AND authorization_digest=sha256(convert_to('one','UTF8')) AND authorization_nonce='$(uid 4)' AND recovery_id='$(uid 2)' AND attempt_id='$(uid 3)' FROM recovery_claim.record WHERE claim_id='$(uid 1)'"
deny duplicate_claim "$W" 23505 "$(claim 1 12 13 14 two)"
deny duplicate_recovery "$W" 23505 "$(claim 11 2 13 14 two)"
deny duplicate_attempt "$W" 23505 "$(claim 11 12 3 14 two)"
deny duplicate_nonce "$W" 23505 "$(claim 11 12 13 4 two)"
deny duplicate_digest "$W" 23505 "$(claim 11 12 13 14 one)"
psql_as "$W" -c "BEGIN; $(claim 11 12 13 14 two); ROLLBACK;" > "$EVIDENCE/rollback.log"
count rollback_preserved 1
# Real concurrent submissions: different claim IDs, identical recovery and attempt.
psql_as "$W" -Atqc "$(claim 21 22 23 24 race)" > "$EVIDENCE/race1.log" 2>&1 & X=$!
psql_as "$W" -Atqc "$(claim 25 22 23 24 race)" > "$EVIDENCE/race2.log" 2>&1 & Y=$!
XRC=0; YRC=0
wait "$X" || XRC=$?
wait "$Y" || YRC=$?
if [[ "$XRC" == 0 && "$YRC" != 0 ]]; then
    grep -Fx "$(uid 21)" "$EVIDENCE/race1.log"
    grep -Eq 'ERROR:  +23505:' "$EVIDENCE/race2.log"
elif [[ "$YRC" == 0 && "$XRC" != 0 ]]; then
    grep -Fx "$(uid 25)" "$EVIDENCE/race2.log"
    grep -Eq 'ERROR:  +23505:' "$EVIDENCE/race1.log"
else
    echo 'BLOCKED: duplicate claim race failed' >&2; exit 1
fi
count race_single_winner 2
# Observe the writer while its transaction holds the registry row lock.
psql_as "$W" -c "BEGIN; SET LOCAL application_name='cephas_claim_holder'; $(claim 31 32 33 34 held); SELECT pg_sleep(8); ROLLBACK;" > "$EVIDENCE/holder.log" 2>&1 & HOLDER=$!
observed=0
for ((i=0; i<50; i++)); do
    active="$(psql_as postgres -Atqc "SELECT count(*) FROM pg_stat_activity WHERE application_name='cephas_claim_holder' AND wait_event='PgSleep'")"
    if [[ "$active" == 1 ]]; then observed=1; break; fi
    sleep 0.1
done
[[ "$observed" == 1 ]]
ADVANCE="SELECT recovery_primary.advance('$D','$P',7,'$Q')"
deny claim_fence_blocks_transition "$A" 55P03 "SET lock_timeout='500ms'; $ADVANCE"
wait "$HOLDER"
count holder_rollback 2
scalar transition "$A" 8 "$ADVANCE"
deny post_transition_stale "$W" P0001 "$(claim 31 32 33 34 held)"
scalar current_epoch_claim "$W" "$(uid 31)" "$(claim 31 32 33 34 held "$Q" 8)"
count final_records 3
docker restart "$CID" >/dev/null
ready
count restart_persistence 3
deny restart_duplicate "$W" 23505 "$(claim 31 42 43 44 restart "$Q" 8)"
deny restart_stale "$W" P0001 "$(claim 41 42 43 44 restart)"
count restart_unchanged 3
echo CLAIM_REGISTRY_STORAGE_FIXTURE=PASS
echo NO_CRYPTOGRAPHIC_CLAIM_OR_PROCESS_LIFETIME_OR_EXECUTION_AUTHORITY
