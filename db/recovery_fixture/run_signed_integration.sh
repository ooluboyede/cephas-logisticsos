#!/usr/bin/env bash
# CI-only synthetic database; existing disposable service, no customer access.
set -Eeuo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]]
: "${PG16_CONTAINER_ID:?}"
: "${CEPHAS_PG_PORT:?}"
[[ "$PG16_CONTAINER_ID" =~ ^[a-f0-9]{12,64}$ ]]
[[ "$CEPHAS_PG_PORT" =~ ^[0-9]+$ ]]
[[ "$(docker inspect --format '{{.Config.Image}}' "$PG16_CONTAINER_ID")" == postgres:16 ]]
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d postgres \
  -v ON_ERROR_STOP=1 -c 'CREATE DATABASE cephas_recovery_fixture'
docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
  -v ON_ERROR_STOP=1 < db/recovery_fixture/journal.sql
password="$(openssl rand -hex 32)"
[[ "$password" =~ ^[a-f0-9]{64}$ ]]
printf '::add-mask::%s\n' "$password"
printf "ALTER ROLE recovery_fixture_a PASSWORD '%s';\n" "$password" | \
  docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
  -v ON_ERROR_STOP=1 >/dev/null
export CEPHAS_RECOVERY_PASSWORD="$password"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fixture() {
  env -u PG16_CONTAINER_ID python -m engineering.pg_recovery_tls_integration "$1" "$tmp"
}
admin() {
  docker exec -i "$PG16_CONTAINER_ID" psql -X -w -U postgres -d cephas_recovery_fixture \
    -v ON_ERROR_STOP=1 "$@"
}
# Install each replacement as postgres-owned, readable certificate, then atomically rename.
install_certificate() {
  docker cp "$1" "$PG16_CONTAINER_ID:/tmp/recovery-tls.next.source"
  docker exec -u 0 "$PG16_CONTAINER_ID" sh -eu -c '
    install -o postgres -g postgres -m 0644 /tmp/recovery-tls.next.source /tmp/recovery-tls.next
    mv -f /tmp/recovery-tls.next /tmp/recovery-tls.pem
    rm -f /tmp/recovery-tls.next.source
  '
  docker exec -u postgres "$PG16_CONTAINER_ID" test -r /tmp/recovery-tls.pem
}
# Diagnostic peer fingerprint only: no PostgreSQL login, no credentials and no
# acceptance of an untrusted TLS session. The real verify-full tests still run.
await_certificate() {
  local expected actual attempt
  expected="$(openssl x509 -in "$1" -noout -fingerprint -sha256)"
  [[ -n "$expected" ]]
  for ((attempt=0; attempt<20; attempt++)); do
    timeout 3 openssl s_client -starttls postgres \
      -connect "127.0.0.1:$CEPHAS_PG_PORT" -servername db.fixture.test \
      -showcerts </dev/null > "$tmp/peer.out" 2> "$tmp/peer.err" || true
    actual="$(openssl x509 -in "$tmp/peer.out" -noout -fingerprint -sha256 2>/dev/null || true)"
    if [[ "$actual" == "$expected" ]]; then
      echo "RECOVERY_CERTIFICATE_PRESENTED=$(basename "$1") $expected"
      return 0
    fi
    sleep 1
  done
  echo "BLOCKED: PostgreSQL did not present $(basename "$1") after reload" >&2
  docker logs "$PG16_CONTAINER_ID" 2>&1 | grep -Ei 'SSL configuration|certificate file|could not load|could not read' | tail -20 >&2 || true
  return 1
}
fixture generate
openssl x509 -in "$tmp/server.pem" -checkend 0 -noout >/dev/null
if openssl x509 -in "$tmp/expired.pem" -checkend 0 -noout >/dev/null; then
  echo "BLOCKED: expired control certificate is not expired" >&2
  exit 1
fi
docker cp "$tmp/server.key" "$PG16_CONTAINER_ID:/tmp/recovery-tls.key"
install_certificate "$tmp/server.pem"
docker exec "$PG16_CONTAINER_ID" chown postgres:postgres /tmp/recovery-tls.key /tmp/recovery-tls.pem
docker exec "$PG16_CONTAINER_ID" chmod 600 /tmp/recovery-tls.key
admin -c "ALTER SYSTEM SET ssl_cert_file='/tmp/recovery-tls.pem'"
admin -c "ALTER SYSTEM SET ssl_key_file='/tmp/recovery-tls.key'"
admin -c "ALTER SYSTEM SET ssl=on"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'cp "$PGDATA/pg_hba.conf" "$PGDATA/recovery-hba-original"; { printf "%s\n" "hostnossl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 reject" "hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 scram-sha-256"; cat "$PGDATA/recovery-hba-original"; } > "$PGDATA/pg_hba.conf"'
reload() {
  admin -Atqc 'SELECT pg_reload_conf()' | grep -Fx t
  sleep 2
}
reload
await_certificate "$tmp/server.pem"
fixture valid
install_certificate "$tmp/expired.pem"
reload
await_certificate "$tmp/expired.pem"
fixture expired
install_certificate "$tmp/server.pem"
reload
await_certificate "$tmp/server.pem"
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'sed -i "s|^hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 scram-sha-256$|hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 trust|" "$PGDATA/pg_hba.conf"'
reload
fixture no-binding
docker exec -u postgres "$PG16_CONTAINER_ID" sh -eu -c 'sed -i "s|^hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 trust$|hostssl cephas_recovery_fixture recovery_fixture_a 0.0.0.0/0 scram-sha-256|" "$PGDATA/pg_hba.conf"'
reload
fixture valid
echo RECOVERY_TLS_INTEGRATION=PASS
bash db/recovery_fixture/run_primary_authority_integration.sh "$tmp"
