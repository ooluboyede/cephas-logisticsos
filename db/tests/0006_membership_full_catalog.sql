-- T-02.2E.1C: source-pinned membership security expectations; disposable PG16 only.
BEGIN;
SET LOCAL search_path=pg_catalog;
DO $check$
DECLARE
    own oid := 'cephas_owner'::regrole;
    got text[];
BEGIN
    IF current_database()<>'cephas_t02_test' OR current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999
        OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper)
    THEN RAISE EXCEPTION 'membership full manifest: environment'; END IF;
    SELECT array_agg(c.relname::text ORDER BY c.relname COLLATE "C") INTO got
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership';
    IF got IS DISTINCT FROM ARRAY['change_audit','change_audit_change_ref_key','change_audit_pkey','member_active_scope','member_root_scope','subject_scope','subject_scope_generation_key','subject_scope_pkey','subject_scope_previous_generation_key']::text[]
        OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='membership' AND (c.relowner<>own OR c.relkind NOT IN ('r','i')
                OR c.relpersistence<>'p' OR (c.relkind='r' AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity))))
        OR EXISTS (SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid IN (i.inhrelid,i.inhparent)
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership')
        OR EXISTS (SELECT 1 FROM pg_rewrite w JOIN pg_class c ON c.oid=w.ev_class
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership')
    THEN RAISE EXCEPTION 'membership full manifest: relation inventory'; END IF;
    SELECT array_agg(attname::text||':'||atttypid::regtype::text||':'||attnotnull::text ORDER BY attnum)
        INTO got FROM pg_attribute WHERE attrelid='membership.subject_scope'::regclass AND attnum>0;
    IF got IS DISTINCT FROM ARRAY['subject_id:security.identifier:true','tenant_id:security.identifier:true','business_unit_id:security.identifier:true','generation:uuid:true','revision:bigint:true','active:boolean:true','change_ref:security.identifier:true','changed_at:timestamp with time zone:true','previous_generation:uuid:false']::text[]
    THEN RAISE EXCEPTION 'membership full manifest: columns'; END IF;
    SELECT array_agg(attname::text||':'||atttypid::regtype::text||':'||attnotnull::text ORDER BY attnum)
        INTO got FROM pg_attribute WHERE attrelid='membership.change_audit'::regclass AND attnum>0;
    IF got IS DISTINCT FROM ARRAY['generation:uuid:true','revision:bigint:true','subject_id:security.identifier:true','tenant_id:security.identifier:true','business_unit_id:security.identifier:true','active:boolean:true','change_ref:security.identifier:true','actor:name:true','changed_at:timestamp with time zone:true']::text[]
        OR EXISTS (SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership' AND c.relkind='r'
            AND a.attnum>0 AND (a.attisdropped OR a.attidentity<>'' OR a.attgenerated<>''
                OR a.atttypmod<>-1 OR (a.atttypid='security.identifier'::regtype AND a.attcollation<>'pg_catalog."C"'::regcollation)))
    THEN RAISE EXCEPTION 'membership full manifest: columns'; END IF;

    SELECT array_agg(c.relname::text||':'||x.grantee::regrole::text||':'||x.privilege_type
        ORDER BY (c.relname::text||':'||x.grantee::regrole::text||':'||x.privilege_type) COLLATE "C") INTO got
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL aclexplode(c.relacl) x
    WHERE n.nspname='membership' AND c.relkind='r' AND x.grantee<>own;
    IF got IS DISTINCT FROM ARRAY['change_audit:cephas_membership_executor:INSERT','subject_scope:cephas_membership_executor:SELECT']::text[]
        OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            CROSS JOIN LATERAL aclexplode(c.relacl) x WHERE n.nspname='membership'
            AND x.grantee<>own AND (x.grantor<>own OR x.is_grantable))
    THEN RAISE EXCEPTION 'membership full manifest: table ACL'; END IF;
    SELECT array_agg(c.relname::text||':'||a.attname::text||':'||x.grantee::regrole::text||':'||x.privilege_type
        ORDER BY (c.relname::text||':'||a.attname::text||':'||x.grantee::regrole::text||':'||x.privilege_type) COLLATE "C") INTO got
    FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
    CROSS JOIN LATERAL aclexplode(a.attacl) x WHERE n.nspname='membership' AND a.attnum>0;
    IF got IS DISTINCT FROM ARRAY['subject_scope:active:cephas_membership:SELECT','subject_scope:active:cephas_membership_executor:UPDATE','subject_scope:business_unit_id:cephas_membership:SELECT','subject_scope:business_unit_id:cephas_membership_executor:INSERT','subject_scope:change_ref:cephas_membership_executor:INSERT','subject_scope:change_ref:cephas_membership_executor:UPDATE','subject_scope:generation:cephas_membership:SELECT','subject_scope:generation:cephas_membership_executor:INSERT','subject_scope:previous_generation:cephas_membership_executor:INSERT','subject_scope:revision:cephas_membership:SELECT','subject_scope:subject_id:cephas_membership:SELECT','subject_scope:subject_id:cephas_membership_executor:INSERT','subject_scope:tenant_id:cephas_membership:SELECT','subject_scope:tenant_id:cephas_membership_executor:INSERT']::text[]
        OR EXISTS (SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
            JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL aclexplode(a.attacl) x
            WHERE n.nspname='membership' AND (x.grantor<>own OR x.is_grantable))
    THEN RAISE EXCEPTION 'membership full manifest: column ACL'; END IF;

    WITH key_rows AS (
        SELECT c.relname::text||':'||k.contype::text||':'||
            (SELECT string_agg(a.attname::text,',' ORDER BY u.ord)
                FROM unnest(k.conkey) WITH ORDINALITY u(num,ord)
                JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=u.num)||
            CASE WHEN k.contype='f' THEN ':'||tn.nspname::text||'.'||target.relname::text||':'||
                (SELECT string_agg(a.attname::text,',' ORDER BY u.ord)
                    FROM unnest(k.confkey) WITH ORDINALITY u(num,ord)
                    JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=u.num)
                ELSE '' END AS item
        FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_class target ON target.oid=k.confrelid
        LEFT JOIN pg_namespace tn ON tn.oid=target.relnamespace
        WHERE n.nspname='membership' AND k.contype IN ('p','u','f')
    )
    SELECT array_agg(item ORDER BY item COLLATE "C") INTO got FROM key_rows;
    IF got IS DISTINCT FROM ARRAY['change_audit:f:generation:membership.subject_scope:generation','change_audit:p:generation,revision','change_audit:u:change_ref','subject_scope:f:subject_id,tenant_id,business_unit_id,previous_generation:membership.subject_scope:subject_id,tenant_id,business_unit_id,generation','subject_scope:f:tenant_id,business_unit_id:security.business_unit:tenant_id,business_unit_id','subject_scope:p:subject_id,tenant_id,business_unit_id,generation','subject_scope:u:generation','subject_scope:u:previous_generation']::text[]
        OR EXISTS (SELECT 1 FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership'
            AND (NOT k.convalidated OR k.condeferrable OR (k.contype='f'
                AND (k.confmatchtype<>'s' OR k.confupdtype<>'a' OR k.confdeltype<>'a'))))
    THEN RAISE EXCEPTION 'membership full manifest: keys'; END IF;
    SELECT array_agg(c.relname::text||':'||a.attname::text||':'||pg_get_expr(d.adbin,d.adrelid)
        ORDER BY (c.relname::text||':'||a.attname::text) COLLATE "C") INTO got
    FROM pg_attrdef d JOIN pg_class c ON c.oid=d.adrelid JOIN pg_namespace n ON n.oid=c.relnamespace
    JOIN pg_attribute a ON a.attrelid=d.adrelid AND a.attnum=d.adnum WHERE n.nspname='membership';
    IF got IS DISTINCT FROM ARRAY['subject_scope:active:true','subject_scope:changed_at:statement_timestamp()',
        'subject_scope:revision:1']
    THEN RAISE EXCEPTION 'membership full manifest: defaults'; END IF;
    IF (SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership')<>7
        OR EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership'
            AND (NOT i.indisunique OR NOT i.indisvalid OR NOT i.indisready OR NOT i.indislive
                OR i.indexprs IS NOT NULL OR i.indnatts<>i.indnkeyatts))
    THEN RAISE EXCEPTION 'membership full manifest: indexes'; END IF;

    SELECT array_agg(c.relname::text||':'||t.tgname::text||':'||p.proname::text||':'||t.tgtype::text
        ORDER BY (c.relname::text||':'||t.tgname::text) COLLATE "C") INTO got
    FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
    JOIN pg_proc p ON p.oid=t.tgfoid WHERE n.nspname='membership' AND NOT t.tgisinternal;
    IF got IS DISTINCT FROM ARRAY['change_audit:audit_immutable:reject_removal:27','change_audit:audit_no_truncate:reject_removal:34','subject_scope:member_audit:record_change:21','subject_scope:member_no_truncate:reject_removal:34','subject_scope:member_predecessor_immutable:guard_predecessor:19','subject_scope:member_transition:guard_subject_scope:31']::text[]
        OR EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership'
            AND (t.tgenabled<>'O' OR (NOT t.tgisinternal AND (t.tgqual IS NOT NULL OR t.tgnargs<>0
                OR NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace pn ON pn.oid=p.pronamespace
                    WHERE p.oid=t.tgfoid AND pn.nspname='membership')))))
    THEN RAISE EXCEPTION 'membership full manifest: triggers'; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='membership.guard_subject_scope()'::regprocedure
        AND p.prosrc=$body$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.revision<>1 OR NEW.active IS DISTINCT FROM true
        THEN RAISE EXCEPTION 'invalid initial membership' USING ERRCODE='42501'; END IF;
    ELSIF TG_OP='UPDATE' THEN
        IF ROW(NEW.subject_id,NEW.tenant_id,NEW.business_unit_id,NEW.generation)
            IS DISTINCT FROM ROW(OLD.subject_id,OLD.tenant_id,OLD.business_unit_id,OLD.generation)
            OR NEW.revision IS DISTINCT FROM OLD.revision
            OR NEW.changed_at IS DISTINCT FROM OLD.changed_at
            OR NEW.change_ref=OLD.change_ref
            OR NOT OLD.active
            OR OLD.revision=9223372036854775807
        THEN RAISE EXCEPTION 'invalid membership transition' USING ERRCODE='42501'; END IF;
        NEW.revision := OLD.revision+1;
    ELSE
        RAISE EXCEPTION 'membership removal prohibited' USING ERRCODE='42501';
    END IF;
    NEW.changed_at := statement_timestamp();
    RETURN NEW;
END
$body$
        AND p.proowner='cephas_owner'::regrole
        AND p.prosecdef=false AND p.prokind='f' AND p.provolatile='v'
        AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proleakproof
        AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
        AND p.prorettype='trigger'::regtype
        AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND p.proconfig=ARRAY['search_path=pg_catalog'])
    THEN RAISE EXCEPTION 'membership full manifest: routine definition'; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='membership.record_change()'::regprocedure
        AND p.prosrc=$body$
BEGIN
    INSERT INTO membership.change_audit
        (generation,revision,subject_id,tenant_id,business_unit_id,active,change_ref,actor,changed_at)
    VALUES (NEW.generation,NEW.revision,NEW.subject_id,NEW.tenant_id,NEW.business_unit_id,
        NEW.active,NEW.change_ref,SESSION_USER,NEW.changed_at);
    RETURN NEW;
END
$body$
        AND p.proowner='cephas_owner'::regrole
        AND p.prosecdef=false AND p.prokind='f' AND p.provolatile='v'
        AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proleakproof
        AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
        AND p.prorettype='trigger'::regtype
        AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND p.proconfig=ARRAY['search_path=pg_catalog'])
    THEN RAISE EXCEPTION 'membership full manifest: routine definition'; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='membership.reject_removal()'::regprocedure
        AND p.prosrc=$body$
BEGIN
    RAISE EXCEPTION 'immutable membership audit or removal' USING ERRCODE='42501';
END
$body$
        AND p.proowner='cephas_owner'::regrole
        AND p.prosecdef=false AND p.prokind='f' AND p.provolatile='v'
        AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proleakproof
        AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
        AND p.prorettype='trigger'::regtype
        AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND p.proconfig=ARRAY['search_path=pg_catalog'])
    THEN RAISE EXCEPTION 'membership full manifest: routine definition'; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='membership.guard_predecessor()'::regprocedure
        AND p.prosrc=$body$
BEGIN
    IF NEW.previous_generation IS DISTINCT FROM OLD.previous_generation
    THEN RAISE EXCEPTION 'immutable membership predecessor' USING ERRCODE='42501'; END IF;
    RETURN NEW;
END
$body$
        AND p.proowner='cephas_owner'::regrole
        AND p.prosecdef=false AND p.prokind='f' AND p.provolatile='v'
        AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proleakproof
        AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
        AND p.prorettype='trigger'::regtype
        AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
    THEN RAISE EXCEPTION 'membership full manifest: routine definition'; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='membership.enrol(text,text,text,uuid,uuid,bigint,text)'::regprocedure
        AND p.prosrc=$body$
DECLARE
    prior membership.subject_scope%ROWTYPE;
    result bigint;
BEGIN
    IF SESSION_USER<>'cephas_membership_admin' OR pg_is_in_recovery()
        OR current_setting('transaction_isolation')<>'read committed'
        OR p_generation IS NULL OR p_subject IS NULL OR p_tenant IS NULL
        OR p_unit IS NULL OR p_change IS NULL
        OR (p_previous IS NULL)<>(p_expected_revision IS NULL)
        OR p_generation=p_previous
    THEN RAISE EXCEPTION 'membership enrolment denied' USING ERRCODE='42501'; END IF;
    IF p_previous IS NOT NULL THEN
        -- Predecessor is terminal and immutable. Unique successor and active/root indexes
        -- serialize competing inserts even if both read the same predecessor.
        SELECT * INTO prior FROM membership.subject_scope
        WHERE generation=p_previous AND subject_id=p_subject
            AND tenant_id=p_tenant AND business_unit_id=p_unit;
        IF NOT FOUND OR prior.active OR prior.revision IS DISTINCT FROM p_expected_revision
        THEN RAISE EXCEPTION 'membership predecessor denied' USING ERRCODE='42501'; END IF;
        IF EXISTS (SELECT 1 FROM membership.subject_scope WHERE previous_generation=p_previous)
        THEN RAISE EXCEPTION 'membership predecessor already consumed' USING ERRCODE='42501'; END IF;
    END IF;
    INSERT INTO membership.subject_scope
        (subject_id,tenant_id,business_unit_id,generation,previous_generation,change_ref)
    VALUES (p_subject,p_tenant,p_unit,p_generation,p_previous,p_change)
    RETURNING revision INTO result;
    RETURN result;
END
$body$
        AND p.proowner='cephas_membership_executor'::regrole
        AND p.prosecdef=true AND p.prokind='f' AND p.provolatile='v'
        AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proleakproof
        AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
        AND p.prorettype='bigint'::regtype
        AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
    THEN RAISE EXCEPTION 'membership full manifest: routine definition'; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='membership.change_state(uuid,bigint,boolean,text)'::regprocedure
        AND p.prosrc=$body$
DECLARE
    result bigint;
BEGIN
    IF SESSION_USER<>'cephas_membership_admin' OR pg_is_in_recovery()
        OR current_setting('transaction_isolation')<>'read committed'
        OR p_generation IS NULL OR p_expected_revision IS NULL
        OR p_expected_revision<=0 OR p_active IS NULL OR p_change IS NULL
        OR (p_active AND p_expected_revision>=9223372036854775806)
    THEN RAISE EXCEPTION 'membership change denied' USING ERRCODE='42501'; END IF;
    UPDATE membership.subject_scope SET active=p_active,change_ref=p_change
    WHERE generation=p_generation AND revision=p_expected_revision AND active
    RETURNING revision INTO result;
    IF NOT FOUND
    THEN RAISE EXCEPTION 'membership change denied' USING ERRCODE='42501'; END IF;
    RETURN result;
END
$body$
        AND p.proowner='cephas_membership_executor'::regrole
        AND p.prosecdef=true AND p.prokind='f' AND p.provolatile='v'
        AND p.proparallel='u' AND NOT p.proisstrict AND NOT p.proleakproof
        AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
        AND p.prorettype='bigint'::regtype
        AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
    THEN RAISE EXCEPTION 'membership full manifest: routine definition'; END IF;
    IF (SELECT count(*) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership')<>7
        OR EXISTS (SELECT 1 FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid
            JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='membership'
            AND left(p.polname::text,9)='manifest_')
    THEN RAISE EXCEPTION 'membership full manifest: policy inventory'; END IF;
END
$check$;
CREATE POLICY manifest_member_owner_read ON membership.subject_scope FOR SELECT TO cephas_owner USING (true);
CREATE POLICY manifest_member_lookup ON membership.subject_scope FOR SELECT TO cephas_membership USING (true);
CREATE POLICY manifest_member_executor_read ON membership.subject_scope FOR SELECT TO cephas_membership_executor USING (true);
CREATE POLICY manifest_member_executor_insert ON membership.subject_scope FOR INSERT TO cephas_membership_executor WITH CHECK (active AND revision=1);
CREATE POLICY manifest_member_executor_update ON membership.subject_scope FOR UPDATE TO cephas_membership_executor USING (active) WITH CHECK (true);
CREATE POLICY manifest_audit_owner_read ON membership.change_audit FOR SELECT TO cephas_owner USING (true);
CREATE POLICY manifest_audit_executor_insert ON membership.change_audit FOR INSERT TO cephas_membership_executor WITH CHECK (actor=SESSION_USER AND SESSION_USER='cephas_membership_admin');
DO $policies$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_policy e JOIN pg_class c ON c.oid=e.polrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_policy a ON a.polrelid=e.polrelid AND a.polname=substring(e.polname::text FROM 10)
        WHERE n.nspname='membership' AND left(e.polname::text,9)='manifest_'
        AND (a.oid IS NULL OR a.polcmd<>e.polcmd OR a.polpermissive<>e.polpermissive OR a.polroles<>e.polroles
            OR pg_get_expr(a.polqual,a.polrelid) IS DISTINCT FROM pg_get_expr(e.polqual,e.polrelid)
            OR pg_get_expr(a.polwithcheck,a.polrelid) IS DISTINCT FROM pg_get_expr(e.polwithcheck,e.polrelid)))
    THEN RAISE EXCEPTION 'membership full manifest: policy expressions'; END IF;
END
$policies$;

ALTER TABLE membership.subject_scope ADD CONSTRAINT manifest_revision CHECK (revision>0) NOT VALID;
ALTER TABLE membership.subject_scope ADD CONSTRAINT manifest_predecessor CHECK (previous_generation IS DISTINCT FROM generation) NOT VALID;
ALTER TABLE membership.subject_scope ADD CONSTRAINT manifest_reserve CHECK (NOT active OR revision<9223372036854775807) NOT VALID;
ALTER TABLE membership.change_audit ADD CONSTRAINT manifest_revision CHECK (revision>0) NOT VALID;
DO $checks$
DECLARE
    t regclass;
    expected text[];
    actual text[];
BEGIN
    FOR t IN SELECT unnest(ARRAY['membership.subject_scope'::regclass,'membership.change_audit'::regclass]) LOOP
        SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY pg_get_expr(conbin,conrelid) COLLATE "C")
        INTO expected FROM pg_constraint WHERE conrelid=t AND contype='c' AND left(conname::text,9)='manifest_';
        SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY pg_get_expr(conbin,conrelid) COLLATE "C")
        INTO actual FROM pg_constraint WHERE conrelid=t AND contype='c' AND left(conname::text,9)<>'manifest_';
        IF expected IS DISTINCT FROM actual
        THEN RAISE EXCEPTION 'membership full manifest: CHECK expressions'; END IF;
    END LOOP;
END
$checks$;
CREATE UNIQUE INDEX manifest_root ON membership.subject_scope(subject_id,tenant_id,business_unit_id) WHERE previous_generation IS NULL;
CREATE UNIQUE INDEX manifest_active ON membership.subject_scope(subject_id,tenant_id,business_unit_id) WHERE active;
DO $indexes$
DECLARE
    p record;
BEGIN
    FOR p IN SELECT * FROM (VALUES
        ('membership.member_root_scope'::regclass,'membership.manifest_root'::regclass),
        ('membership.member_active_scope'::regclass,'membership.manifest_active'::regclass)
    ) AS pairs(actual,expected) LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_index a CROSS JOIN pg_index e
            WHERE a.indexrelid=p.actual AND e.indexrelid=p.expected
            AND a.indrelid=e.indrelid AND a.indkey=e.indkey AND a.indclass=e.indclass
            AND a.indcollation=e.indcollation AND a.indoption=e.indoption
            AND pg_get_expr(a.indpred,a.indrelid) IS NOT DISTINCT FROM pg_get_expr(e.indpred,e.indrelid))
        THEN RAISE EXCEPTION 'membership full manifest: partial-index expressions'; END IF;
    END LOOP;
END
$indexes$;
ROLLBACK;
