-- Disposable PG16 fixture only; historical observations, never execution authority.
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
CREATE ROLE recovery_lifetime_writer LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT;
GRANT CONNECT ON DATABASE cephas_recovery_fixture TO recovery_lifetime_writer;
SET LOCAL ROLE recovery_fixture_owner;
CREATE POLICY lifetime_read ON recovery_fixture.admission FOR SELECT TO recovery_lifetime_writer
    USING (session_user = 'recovery_lifetime_writer' AND tenant = 'A' AND unit = '1');
GRANT USAGE ON SCHEMA recovery_fixture TO recovery_lifetime_writer;
GRANT SELECT ON recovery_fixture.admission TO recovery_lifetime_writer;
RESET ROLE;
SET LOCAL ROLE recovery_primary_owner;
CREATE FUNCTION recovery_primary.lifetime_fence(d uuid,p uuid,e bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE actual_primary uuid; actual_epoch bigint;
BEGIN
    IF session_user <> 'recovery_lifetime_writer'
       OR d IS DISTINCT FROM '00000000-0000-0000-0000-000000000001'::uuid THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'lifetime scope denied';
    END IF;
    SELECT primary_id,epoch INTO actual_primary,actual_epoch
        FROM recovery_primary.registry WHERE deployment=d FOR SHARE;
    IF NOT FOUND OR p IS DISTINCT FROM actual_primary OR e IS DISTINCT FROM actual_epoch THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'stale lifetime primary';
    END IF;
    RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION recovery_primary.lifetime_fence(uuid,uuid,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_primary TO recovery_lifetime_writer;
GRANT EXECUTE ON FUNCTION recovery_primary.lifetime_fence(uuid,uuid,bigint)
    TO recovery_lifetime_writer, recovery_claim_owner;
RESET ROLE;
SET LOCAL ROLE recovery_claim_owner;
CREATE TABLE recovery_claim.lifetime_observation (
    claim_id uuid PRIMARY KEY REFERENCES recovery_claim.record(claim_id),
    authorization_digest bytea NOT NULL CHECK (octet_length(authorization_digest)=32),
    lifetime_ref uuid NOT NULL UNIQUE CHECK (lifetime_ref <> '00000000-0000-0000-0000-000000000000'),
    pid integer NOT NULL CHECK (pid>0),
    start_ticks bigint NOT NULL CHECK (start_ticks>0),
    witness_challenge uuid NOT NULL UNIQUE
        CHECK (witness_challenge <> '00000000-0000-0000-0000-000000000000'),
    attestation_payload bytea NOT NULL CHECK (octet_length(attestation_payload) BETWEEN 1 AND 4096),
    witness_signature bytea NOT NULL CHECK (octet_length(witness_signature)=64),
    binding_signature bytea NOT NULL CHECK (octet_length(binding_signature)=64),
    attestation_issued_at bigint NOT NULL CHECK (attestation_issued_at>0),
    attestation_expires_at bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    CHECK (attestation_expires_at::numeric-attestation_issued_at::numeric BETWEEN 1 AND 10),
    CHECK (attestation_issued_at<=extract(epoch FROM recorded_at)
           AND attestation_expires_at>extract(epoch FROM recorded_at))
);
CREATE FUNCTION recovery_claim.record_lifetime_once(c uuid,h bytea,r uuid,p integer,t bigint,
    ch uuid,ap bytea,ws bytea,bs bytea,i bigint,x bigint)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE original recovery_claim.record%ROWTYPE; observed timestamptz;
BEGIN
    IF session_user <> 'recovery_lifetime_writer' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'lifetime writer denied';
    END IF;
    SELECT * INTO original FROM recovery_claim.record WHERE claim_id=c;
    IF NOT FOUND OR original.authorization_digest IS DISTINCT FROM h THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'claim binding mismatch';
    END IF;
    PERFORM recovery_primary.lifetime_fence(original.deployment,original.primary_id,original.epoch);
    observed := clock_timestamp();
    IF i IS NULL OR x IS NULL OR i<original.issued_at OR x>original.expires_at
       OR x::numeric-i::numeric NOT BETWEEN 1 AND 10
       OR i>extract(epoch FROM observed) OR x<=extract(epoch FROM observed) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'lifetime evidence expired';
    END IF;
    INSERT INTO recovery_claim.lifetime_observation VALUES (c,h,r,p,t,ch,ap,ws,bs,i,x,observed);
    RETURN c;
END
$fn$;
REVOKE ALL ON TABLE recovery_claim.lifetime_observation FROM PUBLIC;
REVOKE ALL ON FUNCTION recovery_claim.record_lifetime_once(
    uuid,bytea,uuid,integer,bigint,uuid,bytea,bytea,bytea,bigint,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_claim TO recovery_lifetime_writer;
GRANT SELECT ON recovery_claim.record TO recovery_lifetime_writer;
GRANT SELECT ON recovery_claim.lifetime_observation TO recovery_claim_reader;
GRANT EXECUTE ON FUNCTION recovery_claim.record_lifetime_once(
    uuid,bytea,uuid,integer,bigint,uuid,bytea,bytea,bytea,bigint,bigint) TO recovery_lifetime_writer;
COMMIT;
