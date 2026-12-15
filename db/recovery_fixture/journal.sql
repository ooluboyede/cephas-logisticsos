-- Standalone disposable PG16 fixture; never apply to customer databases.
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $guard$
BEGIN
    IF current_database() <> 'cephas_recovery_fixture'
       OR current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999
       OR session_user <> 'postgres' THEN
        RAISE EXCEPTION 'requires isolated PG16 recovery fixture';
    END IF;
END
$guard$;
CREATE ROLE recovery_fixture_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE recovery_fixture_a LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE recovery_fixture_a2 LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE recovery_fixture_b LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE recovery_fixture_untrusted LOGIN NOSUPERUSER NOBYPASSRLS;
REVOKE ALL ON DATABASE cephas_recovery_fixture FROM PUBLIC;
GRANT CONNECT ON DATABASE cephas_recovery_fixture TO recovery_fixture_a,
    recovery_fixture_a2, recovery_fixture_b, recovery_fixture_untrusted;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA recovery_fixture AUTHORIZATION recovery_fixture_owner;
SET LOCAL ROLE recovery_fixture_owner;
CREATE TABLE recovery_fixture.admission (
    nonce uuid PRIMARY KEY CHECK (nonce <> '00000000-0000-0000-0000-000000000000'),
    attempt_id uuid NOT NULL UNIQUE CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000'),
    tenant text NOT NULL,
    unit text NOT NULL,
    issued_at bigint NOT NULL CHECK (issued_at > 0),
    expires_at bigint NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8192),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    payload_sha256 bytea GENERATED ALWAYS AS (sha256(payload)) STORED,
    admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (expires_at::numeric - issued_at::numeric BETWEEN 1 AND 60)
);
ALTER TABLE recovery_fixture.admission ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_fixture.admission FORCE ROW LEVEL SECURITY;
CREATE POLICY scoped_read ON recovery_fixture.admission FOR SELECT TO
    recovery_fixture_a, recovery_fixture_a2, recovery_fixture_b
    USING ((session_user = 'recovery_fixture_a' AND tenant = 'A' AND unit = '1')
        OR (session_user = 'recovery_fixture_a2' AND tenant = 'A' AND unit = '2')
        OR (session_user = 'recovery_fixture_b' AND tenant = 'B' AND unit = '1'));
CREATE POLICY scoped_admit ON recovery_fixture.admission FOR INSERT TO
    recovery_fixture_a, recovery_fixture_a2, recovery_fixture_b
    WITH CHECK (((session_user = 'recovery_fixture_a' AND tenant = 'A' AND unit = '1')
        OR (session_user = 'recovery_fixture_a2' AND tenant = 'A' AND unit = '2')
        OR (session_user = 'recovery_fixture_b' AND tenant = 'B' AND unit = '1'))
        AND issued_at <= extract(epoch FROM clock_timestamp())
        AND expires_at > extract(epoch FROM clock_timestamp()));
GRANT USAGE ON SCHEMA recovery_fixture TO recovery_fixture_a, recovery_fixture_a2,
    recovery_fixture_b;
GRANT SELECT ON recovery_fixture.admission TO recovery_fixture_a, recovery_fixture_a2,
    recovery_fixture_b;
GRANT INSERT (nonce, attempt_id, tenant, unit, issued_at, expires_at, payload, signature)
    ON recovery_fixture.admission TO recovery_fixture_a, recovery_fixture_a2, recovery_fixture_b;
COMMIT;
