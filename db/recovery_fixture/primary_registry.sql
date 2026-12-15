-- Disposable PG16 fixture only. No production migration or signaling privileges.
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
CREATE ROLE recovery_primary_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE recovery_primary_authority LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT CONNECT ON DATABASE cephas_recovery_fixture TO recovery_primary_authority;
CREATE SCHEMA recovery_primary AUTHORIZATION recovery_primary_owner;
SET LOCAL ROLE recovery_primary_owner;
CREATE TABLE recovery_primary.registry (
    deployment uuid PRIMARY KEY CHECK (deployment <> '00000000-0000-0000-0000-000000000000'),
    primary_id uuid NOT NULL CHECK (primary_id <> '00000000-0000-0000-0000-000000000000'),
    epoch bigint NOT NULL CHECK (epoch > 0)
);
INSERT INTO recovery_primary.registry VALUES
    ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002', 7);
-- One fixed synthetic deployment, one scoped fixture reader. This is not a global registry.
CREATE FUNCTION recovery_primary.fence(d uuid, p uuid, e bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE actual_primary uuid; actual_epoch bigint;
BEGIN
    IF session_user <> 'recovery_fixture_a'
       OR d IS DISTINCT FROM '00000000-0000-0000-0000-000000000001'::uuid THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'scope denied';
    END IF;
    SELECT primary_id, epoch INTO actual_primary, actual_epoch
        FROM recovery_primary.registry WHERE deployment = d FOR SHARE;
    IF NOT FOUND OR p IS DISTINCT FROM actual_primary OR e IS DISTINCT FROM actual_epoch THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'stale or unknown primary';
    END IF;
    RETURN true;
END
$fn$;
CREATE FUNCTION recovery_primary.advance(d uuid, old_p uuid, old_e bigint, new_p uuid)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE next_epoch bigint;
BEGIN
    IF session_user <> 'recovery_primary_authority'
       OR d IS DISTINCT FROM '00000000-0000-0000-0000-000000000001'::uuid THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'authority denied';
    END IF;
    IF new_p IS NULL OR new_p = '00000000-0000-0000-0000-000000000000'::uuid
       OR new_p IS NOT DISTINCT FROM old_p OR old_e IS NULL OR old_e <= 0
       OR old_e = 9223372036854775807 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid transition';
    END IF;
    UPDATE recovery_primary.registry SET primary_id = new_p, epoch = epoch + 1
        WHERE deployment = d AND primary_id = old_p AND epoch = old_e
        RETURNING epoch INTO next_epoch;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'stale transition';
    END IF;
    RETURN next_epoch;
END
$fn$;
REVOKE ALL ON FUNCTION recovery_primary.fence(uuid,uuid,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION recovery_primary.advance(uuid,uuid,bigint,uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA recovery_primary TO recovery_fixture_a, recovery_primary_authority;
GRANT EXECUTE ON FUNCTION recovery_primary.fence(uuid,uuid,bigint) TO recovery_fixture_a;
GRANT EXECUTE ON FUNCTION recovery_primary.advance(uuid,uuid,bigint,uuid) TO recovery_primary_authority;
COMMIT;
