-- Disposable PG16 storage fixture only. Records never authorize execution.
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $guard$
BEGIN
    IF current_database() <> 'cephas_recovery_fixture'
       OR current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999
       OR session_user <> 'postgres' THEN
        RAISE EXCEPTION 'requires disposable PG16 recovery fixture';
    END IF;
END
$guard$;
CREATE ROLE recovery_claim_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT;
CREATE ROLE recovery_claim_writer LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT;
CREATE ROLE recovery_claim_reader LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT;
GRANT CONNECT ON DATABASE cephas_recovery_fixture TO recovery_claim_writer, recovery_claim_reader;
CREATE SCHEMA recovery_claim AUTHORIZATION recovery_claim_owner;
SET LOCAL ROLE recovery_primary_owner;
-- Only the claim owner may call this internal fence; original session must be the writer.
CREATE FUNCTION recovery_primary.claim_fence(d uuid, p uuid, e bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE actual_primary uuid; actual_epoch bigint;
BEGIN
    IF session_user <> 'recovery_claim_writer'
       OR d IS DISTINCT FROM '00000000-0000-0000-0000-000000000001'::uuid THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'claim scope denied';
    END IF;
    SELECT primary_id, epoch INTO actual_primary, actual_epoch
        FROM recovery_primary.registry WHERE deployment = d FOR SHARE;
    IF NOT FOUND OR p IS DISTINCT FROM actual_primary OR e IS DISTINCT FROM actual_epoch THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'stale claim primary';
    END IF;
END
$fn$;
REVOKE ALL ON FUNCTION recovery_primary.claim_fence(uuid,uuid,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_primary TO recovery_claim_owner;
GRANT EXECUTE ON FUNCTION recovery_primary.claim_fence(uuid,uuid,bigint) TO recovery_claim_owner;
RESET ROLE;
SET LOCAL ROLE recovery_claim_owner;
CREATE TABLE recovery_claim.record (
    claim_id uuid PRIMARY KEY CHECK (claim_id <> '00000000-0000-0000-0000-000000000000'),
    recovery_id uuid NOT NULL UNIQUE CHECK (recovery_id <> '00000000-0000-0000-0000-000000000000'),
    attempt_id uuid NOT NULL UNIQUE CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000'),
    authorization_nonce uuid NOT NULL UNIQUE CHECK (authorization_nonce <> '00000000-0000-0000-0000-000000000000'),
    authorization_digest bytea NOT NULL UNIQUE CHECK (octet_length(authorization_digest) = 32),
    deployment uuid NOT NULL CHECK (deployment = '00000000-0000-0000-0000-000000000001'),
    primary_id uuid NOT NULL CHECK (primary_id <> '00000000-0000-0000-0000-000000000000'),
    epoch bigint NOT NULL CHECK (epoch > 0),
    tenant text NOT NULL CHECK (tenant = 'A'),
    unit text NOT NULL CHECK (unit = '1'),
    issued_at bigint NOT NULL CHECK (issued_at > 0),
    expires_at bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    CHECK (recovery_id <> attempt_id),
    CHECK (expires_at::numeric - issued_at::numeric BETWEEN 1 AND 60),
    CHECK (issued_at <= extract(epoch FROM recorded_at) AND expires_at > extract(epoch FROM recorded_at))
);
CREATE FUNCTION recovery_claim.record_once(c uuid, r uuid, a uuid, n uuid, h bytea,
    d uuid, p uuid, e bigint, t text, u text, i bigint, x bigint)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE observed timestamptz;
BEGIN
    IF session_user <> 'recovery_claim_writer' OR t IS DISTINCT FROM 'A' OR u IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'claim scope denied';
    END IF;
    PERFORM recovery_primary.claim_fence(d,p,e);
    observed := clock_timestamp();
    IF i IS NULL OR x IS NULL OR i <= 0 OR x::numeric - i::numeric NOT BETWEEN 1 AND 60
       OR i > extract(epoch FROM observed) OR x <= extract(epoch FROM observed) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid claim validity';
    END IF;
    INSERT INTO recovery_claim.record VALUES (c,r,a,n,h,d,p,e,t,u,i,x,observed);
    RETURN c;
END
$fn$;
REVOKE ALL ON FUNCTION recovery_claim.record_once(uuid,uuid,uuid,uuid,bytea,uuid,uuid,bigint,text,text,bigint,bigint) FROM PUBLIC;
REVOKE ALL ON TABLE recovery_claim.record FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_claim TO recovery_claim_writer, recovery_claim_reader;
GRANT EXECUTE ON FUNCTION recovery_claim.record_once(uuid,uuid,uuid,uuid,bytea,uuid,uuid,bigint,text,text,bigint,bigint) TO recovery_claim_writer;
GRANT SELECT ON recovery_claim.record TO recovery_claim_reader;
COMMIT;
