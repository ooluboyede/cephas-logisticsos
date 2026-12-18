-- Disposable PG16 fixture only. Trust the isolated broker credential, not journal writers.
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
CREATE POLICY broker_read ON recovery_fixture.admission FOR SELECT TO recovery_claim_writer
    USING (session_user = 'recovery_claim_writer' AND tenant = 'A' AND unit = '1');
GRANT USAGE ON SCHEMA recovery_fixture TO recovery_claim_writer;
GRANT SELECT ON recovery_fixture.admission TO recovery_claim_writer;
COMMIT;
