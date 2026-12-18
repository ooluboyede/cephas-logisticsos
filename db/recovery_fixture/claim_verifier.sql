-- Disposable PG16 fixture only; no execution grants.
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
SET LOCAL ROLE recovery_fixture_owner;
CREATE POLICY claim_verifier_read ON recovery_fixture.admission FOR SELECT TO recovery_claim_reader
    USING (session_user = 'recovery_claim_reader' AND tenant = 'A' AND unit = '1');
GRANT USAGE ON SCHEMA recovery_fixture TO recovery_claim_reader;
GRANT SELECT ON recovery_fixture.admission TO recovery_claim_reader;
RESET ROLE;
SET LOCAL ROLE recovery_primary_owner;
CREATE FUNCTION recovery_primary.verify_claim_fence(d uuid,p uuid,e bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE actual_primary uuid; actual_epoch bigint;
BEGIN
    IF session_user <> 'recovery_claim_reader'
       OR d IS DISTINCT FROM '00000000-0000-0000-0000-000000000001'::uuid THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'verification scope denied';
    END IF;
    SELECT primary_id,epoch INTO actual_primary,actual_epoch
        FROM recovery_primary.registry WHERE deployment=d FOR SHARE;
    IF NOT FOUND OR p IS DISTINCT FROM actual_primary OR e IS DISTINCT FROM actual_epoch THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'stale verification primary';
    END IF;
    RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION recovery_primary.verify_claim_fence(uuid,uuid,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_primary TO recovery_claim_reader;
GRANT EXECUTE ON FUNCTION recovery_primary.verify_claim_fence(uuid,uuid,bigint) TO recovery_claim_reader;
COMMIT;
