-- Extend only the built-in Shnir vocabulary. Keep revision 1 byte-for-byte
-- reproducible, including its digest. No installation, target, request,
-- grant, link, inventory or stream is created or promoted here.
ALTER FUNCTION psina.builtin_operations() RENAME TO builtin_operations_035;
CREATE FUNCTION psina.builtin_operations() RETURNS TABLE(product text,object_type text,operation text)
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM psina.builtin_operations_035()
    UNION ALL SELECT 'shnir','project','detail.read'
$$;

CREATE OR REPLACE FUNCTION psina.builtin_revisions()
RETURNS TABLE(product text,revision bigint,publisher_id text,digest text,manifest jsonb)
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    WITH operations AS (
        SELECT o.product,1::bigint AS revision,o.operation FROM psina.builtin_operations_035() o
        UNION ALL
        SELECT o.product,2::bigint,o.operation FROM psina.builtin_operations() o WHERE o.product='shnir'
    ), docs AS (
        SELECT o.product,o.revision,jsonb_build_object('schema_major',1,'service_type',o.product,
            'revision',o.revision,'capabilities',jsonb_build_object('login','oidc',
                'permissions',jsonb_agg(o.operation ORDER BY o.operation COLLATE "C"))) AS doc
        FROM operations o GROUP BY o.product,o.revision
    )
    SELECT d.product,d.revision,'psina.builtin'::text,
        encode(sha256(convert_to(d.doc::text,'UTF8')),'hex'),d.doc FROM docs d
$$;

-- The external manifest index deliberately rejects built-ins. Only this
-- locked migration may append the deterministic second revision. Keep all
-- three immutability triggers in force, including during the insert.
ALTER TABLE psina.service_revisions DROP CONSTRAINT service_revisions_check,
    ADD CONSTRAINT service_revisions_check CHECK (publisher_id<>'psina.builtin'
        OR revision=1 OR (product='shnir' AND revision=2));
ALTER TABLE psina.service_revisions DISABLE TRIGGER index_service_revision;
INSERT INTO psina.service_revisions SELECT * FROM psina.builtin_revisions()
    WHERE product='shnir' AND revision=2;
ALTER TABLE psina.service_revisions ENABLE TRIGGER index_service_revision;
INSERT INTO psina.service_operations(product,object_type,operation) VALUES ('shnir','project','detail.read');

-- A stale or hand-imported target must never become usable merely because
-- the vocabulary now permits it. The machine constraint also covers replay
-- with business triggers suppressed and does not replace the 035 policy.
ALTER TABLE psina.machine_grants ADD CONSTRAINT no_machine_detail
    CHECK ((scope->>'operation') IS DISTINCT FROM 'detail.read');
DO $$
BEGIN
    IF EXISTS (SELECT FROM psina.access_targets WHERE operation='detail.read')
       OR EXISTS (SELECT FROM psina.access_grants WHERE operation='detail.read')
    THEN RAISE EXCEPTION 'unexpected historical detail scope' USING ERRCODE='23514'; END IF;
END;
$$;

CREATE FUNCTION psina.require_detail_target() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.object_type<>'project' OR NEW.local_role COLLATE "C" IS DISTINCT FROM 'detail.read'
    THEN RAISE EXCEPTION 'invalid detail target' USING ERRCODE='23514'; END IF;
    PERFORM FROM psina.project_maps m JOIN psina.installations i ON i.id=m.installation_id
        WHERE i.id=NEW.installation_id AND i.product='shnir' AND i.status='active'
          AND m.project_id=NEW.project_id AND m.status='active' AND m.local_id=NEW.object_id
        FOR SHARE OF i,m;
    IF NOT FOUND THEN RAISE EXCEPTION 'invalid detail project' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER detail_target BEFORE INSERT OR UPDATE ON psina.access_targets
    FOR EACH ROW WHEN (NEW.operation='detail.read') EXECUTE FUNCTION psina.require_detail_target();

-- Match the current local ID even if a project has since been remapped.
-- The caller holds the 017/018 locks on the installation and active map.
CREATE FUNCTION psina.detail_target_matches(inst text,proj text,obj text) RETURNS boolean
LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.access_targets t JOIN psina.project_maps m USING(installation_id,project_id)
        JOIN psina.installations i ON i.id=t.installation_id
        WHERE i.id=$1 AND i.product='shnir' AND i.status='active' AND m.status='active'
          AND m.project_id=$2 AND m.local_id=$3 AND t.object_type='project'
          AND t.object_id=$3 AND t.operation='detail.read' AND t.local_role COLLATE "C"='detail.read'
    )
$$;

ALTER FUNCTION psina.profile_targets(text,jsonb) RENAME TO profile_targets_040;
CREATE FUNCTION psina.profile_targets(project text,rules jsonb) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT psina.profile_targets_040(project,rules) THEN RETURN false; END IF;
    RETURN NOT EXISTS (
        SELECT FROM jsonb_array_elements(rules) f WHERE f->>'operation'='detail.read'
          AND psina.detail_target_matches(f->>'installation_id',project,f->>'object_id') IS NOT TRUE
    );
END;
$$;

-- The original preview locks the active human, project, map and link and
-- snapshots their versions. Enforce direct assignment at draft and again
-- at review, delivery and confirmation via validate_request. Removal of an
-- operation remains possible even when it no longer has a matching target.
ALTER FUNCTION psina.access_preview(text,text,text,bigint,text,text[],text) RENAME TO access_preview_040;
CREATE FUNCTION psina.access_preview(who text,project text,profile text,revision bigint,
    inst text,teams text[],batch text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    snapshot jsonb;
BEGIN
    snapshot:=psina.access_preview_040(who,project,profile,revision,inst,teams,batch);
    IF snapshot->>'product'='shnir' AND EXISTS (
        SELECT FROM psina.profile_rules f WHERE f.project_id=project AND f.profile_id=profile
          AND f.version=revision AND f.installation_id=inst AND f.operation='detail.read'
          AND (cardinality(teams) IS DISTINCT FROM 0 OR snapshot->>'link_id' IS NULL
            OR psina.detail_target_matches(inst,project,f.object_id) IS NOT TRUE)
    ) THEN RAISE EXCEPTION 'invalid detail assignment'; END IF;
    RETURN snapshot;
END;
$$;

-- 040 grant_live rechecks the exact human, membership, mapping, link,
-- role and target generation. 045 check_adapter keeps detail.read outside
-- the cacheable list (read=false, ttl_ms=0) and enforces the current cursor.
REVOKE ALL ON FUNCTION psina.builtin_operations_035(),psina.builtin_operations(),psina.builtin_revisions(),
    psina.require_detail_target(),psina.detail_target_matches(text,text,text),
    psina.profile_targets_040(text,jsonb),psina.profile_targets(text,jsonb),
    psina.access_preview_040(text,text,text,bigint,text,text[],text),
    psina.access_preview(text,text,text,bigint,text,text[],text)
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
