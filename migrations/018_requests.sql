-- Logical clock injection is reserved for the owner of the disposable test DB.
-- SECURITY DEFINER changes current_user. It must not enable an app override.
CREATE FUNCTION psina.access_now() RETURNS timestamptz LANGUAGE sql STABLE
SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE WHEN session_user='psina_migrator'
        THEN coalesce(nullif(current_setting('psina.test_time',true),'')::timestamptz,statement_timestamp())
        ELSE statement_timestamp() END
$$;

-- Provisioned by the trusted installation operator. NULL is explicit lack of
-- support. Missing targets are also unsupported. No wildcard or fallback role.
CREATE TABLE psina.product_owners (
    installation_id text COLLATE "C" REFERENCES psina.installations(id),
    principal_id text COLLATE "C" REFERENCES psina.principals(id),
    PRIMARY KEY (installation_id,principal_id)
);
CREATE TABLE psina.access_targets (
    installation_id text COLLATE "C" REFERENCES psina.installations(id),
    project_id text COLLATE "C" REFERENCES psina.projects(id),
    object_type text COLLATE "C",
    object_id text COLLATE "C",
    operation text COLLATE "C",
    local_role text CHECK (btrim(local_role)<>'' AND length(local_role)<=256),
    generation uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (installation_id,project_id,object_type,object_id,operation)
);
CREATE FUNCTION psina.rotate_target() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    NEW.generation:=gen_random_uuid();
    RETURN NEW;
END;
$$;
CREATE TRIGGER rotate_target BEFORE UPDATE ON psina.access_targets
    FOR EACH ROW EXECUTE FUNCTION psina.rotate_target();

-- A single invitation may create a membership on receipt of its first
-- confirmed product. Only siblings of that batch may reuse that change
-- without preparing a new preview.
CREATE TABLE psina.access_joins (
    membership_id text COLLATE "C" PRIMARY KEY REFERENCES psina.memberships(id),
    batch_id text COLLATE "C" NOT NULL
);

CREATE TABLE psina.access_requests (
    id text COLLATE "C" PRIMARY KEY DEFAULT gen_random_uuid()::text,
    batch_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    profile_id text COLLATE "C" NOT NULL,
    profile_version bigint NOT NULL,
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.installations(id),
    team_ids text[] NOT NULL,
    requested_by text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    lead_id text COLLATE "C" REFERENCES psina.principals(id) CHECK(lead_id<>principal_id),
    owner_id text COLLATE "C" REFERENCES psina.principals(id) CHECK(owner_id<>principal_id AND owner_id<>lead_id),
    status text NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','review','applying','confirmed',
        'denied','cancelled','unsupported','unknown','expired','revoking','revoked')),
    version bigint NOT NULL DEFAULT 1,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT psina.access_now(),
    checked_at timestamptz,
    preview jsonb NOT NULL,
    UNIQUE (batch_id,installation_id),
    FOREIGN KEY(project_id,profile_id,profile_version) REFERENCES psina.profile_versions(project_id,profile_id,version),
    CHECK(expires_at>created_at AND isfinite(expires_at))
);
CREATE INDEX request_scope ON psina.access_requests(project_id,principal_id,installation_id);
CREATE INDEX request_subject ON psina.access_requests(principal_id);
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.access_requests
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('batch_id','project_id','principal_id','profile_id',
        'profile_version','installation_id','team_ids','requested_by','expires_at','created_at','preview');

CREATE TABLE psina.access_grants (
    id text COLLATE "C" PRIMARY KEY DEFAULT gen_random_uuid()::text,
    request_id text COLLATE "C" NOT NULL REFERENCES psina.access_requests(id),
    request_version bigint NOT NULL,
    membership_id text COLLATE "C" NOT NULL REFERENCES psina.memberships(id),
    object_type text COLLATE "C" NOT NULL,
    object_id text COLLATE "C" NOT NULL,
    operation text COLLATE "C" NOT NULL,
    local_role text NOT NULL,
    target_revision uuid NOT NULL,
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL CHECK(ends_at>starts_at),
    revoked_at timestamptz,
    link_id text COLLATE "C" NOT NULL REFERENCES psina.links(id),
    map_id text COLLATE "C" NOT NULL REFERENCES psina.project_maps(id),
    link_version bigint NOT NULL,
    map_version bigint NOT NULL,
    installation_version bigint NOT NULL,
    UNIQUE(request_id,membership_id,object_type,object_id,operation)
);
CREATE INDEX active_access ON psina.access_grants(membership_id) WHERE revoked_at IS NULL;

-- One immutable record per committed decision. Workers can reconcile by
-- (request_id,version) even if an acknowledgement is lost.
CREATE TABLE psina.access_decisions (
    decision_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id text COLLATE "C" NOT NULL REFERENCES psina.access_requests(id),
    version bigint NOT NULL,
    actor_id text COLLATE "C" REFERENCES psina.principals(id),
    outcome text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(request_id,version)
);
CREATE FUNCTION psina.record_access() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO psina.access_decisions(request_id,version,actor_id,outcome)
        VALUES(NEW.id,NEW.version,nullif(current_setting('psina.request_actor',true),''),NEW.status);
    RETURN NULL;
END;
$$;
CREATE TRIGGER record_access AFTER INSERT OR UPDATE ON psina.access_requests
    FOR EACH ROW EXECUTE FUNCTION psina.record_access();

REVOKE ALL ON psina.product_owners,psina.access_targets,psina.access_joins,psina.access_requests,psina.access_grants,
    psina.access_decisions FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT SELECT ON psina.access_decisions TO psina_auditor;

CREATE FUNCTION psina.grant_live(gid text) RETURNS boolean LANGUAGE sql STABLE
SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.access_grants g JOIN psina.access_requests r ON r.id=g.request_id
        JOIN psina.memberships m ON m.id=g.membership_id AND m.project_id=r.project_id AND m.principal_id=r.principal_id
        JOIN psina.studios s ON s.id=m.studio_id
        JOIN psina.projects p ON p.id=m.project_id
        JOIN psina.principals h ON h.id=m.principal_id
        JOIN psina.installations i ON i.id=r.installation_id AND i.version=g.installation_version
        JOIN psina.links l ON l.id=g.link_id AND l.version=g.link_version AND l.principal_id=h.id AND l.installation_id=i.id
        JOIN psina.project_maps a ON a.id=g.map_id AND a.version=g.map_version AND a.project_id=p.id AND a.installation_id=i.id
        JOIN psina.access_targets t ON t.project_id=p.id AND t.installation_id=i.id AND t.object_id=g.object_id
            AND t.object_type=g.object_type AND t.operation=g.operation AND t.local_role=g.local_role
            AND t.generation=g.target_revision
        WHERE g.id=gid AND r.status='confirmed' AND g.revoked_at IS NULL
          AND s.status='active' AND p.status='active' AND h.status='active' AND h.kind='human'
          AND m.status='active' AND i.status='active' AND l.status='active' AND a.status='active'
          AND NOT EXISTS (SELECT FROM psina.project_maps other WHERE other.project_id=p.id
              AND other.installation_id=i.id AND other.status='active' AND other.id<>a.id)
          AND psina.access_now()>=greatest(m.starts_at,g.starts_at)
          AND psina.access_now()<least(m.ends_at,g.ends_at,r.expires_at)
          AND (cardinality(r.team_ids)=0 OR EXISTS (
              SELECT FROM psina.team_members tm JOIN psina.teams team ON team.id=tm.team_id
              WHERE tm.id=m.id AND tm.team_id=ANY(r.team_ids) AND team.status='active' AND tm.status='active'
                AND tm.starts_at<=psina.access_now() AND (tm.ends_at IS NULL OR tm.ends_at>psina.access_now())))
    )
$$;

-- A replacement operates only on the chosen bases of this profile. In
-- particular a direct grant can never silently replace a team assignment.
CREATE FUNCTION psina.same_basis(teams text[],basis text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE WHEN cardinality(teams)=0 THEN basis='direct'
        ELSE EXISTS(SELECT FROM unnest(teams) t WHERE basis='team:'||t) END
$$;

CREATE FUNCTION psina.access_preview(who text,project text,profile text,revision bigint,
    inst text,teams text[],batch text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    snapshot jsonb;
    changes jsonb;
BEGIN
    SELECT jsonb_build_object('project_version',p.version,'subject_version',h.version,
        'installation_version',i.version,'product',i.product,'map_id',a.id,'map_version',a.version,
        'link_id',l.id,'link_version',l.version,
        'target_revisions',(SELECT coalesce(jsonb_agg(t.generation ORDER BY t.generation),'[]')
            FROM psina.profile_rules f JOIN psina.access_targets t
              USING(installation_id,project_id,object_type,object_id,operation)
            WHERE f.project_id=project AND f.profile_id=profile AND f.version=revision AND f.installation_id=inst),
        'intervals',(SELECT coalesce(jsonb_object_agg(tm.id,tm.version),'{}')
            FROM psina.team_members tm WHERE tm.principal_id=who AND tm.team_id=ANY(teams)
            AND tm.status='active' AND tm.starts_at<=clock_timestamp()
            AND (tm.ends_at IS NULL OR tm.ends_at>clock_timestamp())
            AND NOT EXISTS (SELECT FROM psina.access_joins j WHERE j.membership_id=tm.id AND j.batch_id=batch)),
        'teams',(
            SELECT coalesce(jsonb_object_agg(t.id,t.version),'{}') FROM psina.teams t
            WHERE t.id=ANY(teams) AND t.project_id=project AND t.status='active'))
    INTO STRICT snapshot
    FROM psina.projects p JOIN psina.principals h ON h.studio_id=p.studio_id
    JOIN psina.installations i ON i.studio_id=p.studio_id
    JOIN psina.project_maps a ON a.installation_id=i.id AND a.project_id=p.id
    LEFT JOIN psina.links l ON l.installation_id=i.id AND l.principal_id=h.id AND l.status='active'
    WHERE p.id=project AND h.id=who AND i.id=inst AND h.kind='human' AND h.status='active'
      AND p.status='active' AND i.status='active' AND a.status='active'
    FOR SHARE OF p,h,i,a;
    IF snapshot->>'link_id' IS NOT NULL THEN
        PERFORM FROM psina.links WHERE id=snapshot->>'link_id' AND status='active'
            AND version=(snapshot->>'link_version')::bigint FOR SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION 'inactive link'; END IF;
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(snapshot->'teams'))<>cardinality(teams)
        OR revision IS DISTINCT FROM (SELECT max(version) FROM psina.profile_versions
            WHERE project_id=project AND profile_id=profile)
    THEN RAISE EXCEPTION 'stale access input'; END IF;

    WITH previous AS (
        SELECT g.id,jsonb_build_object('object_type',g.object_type,'object_id',g.object_id,
            'operation',g.operation,'local_role',g.local_role,'days',rule.days) item
        FROM psina.access_requests r JOIN psina.access_grants g ON g.request_id=r.id
        JOIN psina.memberships m ON m.id=g.membership_id
        JOIN psina.profile_rules rule ON rule.project_id=r.project_id AND rule.profile_id=r.profile_id
          AND rule.version=r.profile_version AND rule.installation_id=inst AND rule.object_type=g.object_type
          AND rule.object_id=g.object_id AND rule.operation=g.operation
        WHERE r.project_id=project AND r.principal_id=who AND r.installation_id=inst AND r.profile_id=profile
          AND psina.same_basis(teams,m.basis) AND psina.grant_live(g.id)
    ), prior_items AS (
        SELECT DISTINCT item FROM previous
    ), desired AS (
        SELECT jsonb_build_object('object_type',f.object_type,'object_id',f.object_id,
            'operation',f.operation,'local_role',t.local_role,'days',f.days) item
        FROM psina.profile_rules f LEFT JOIN psina.access_targets t
          USING(installation_id,project_id,object_type,object_id,operation)
        WHERE f.project_id=project AND f.profile_id=profile AND f.version=revision AND f.installation_id=inst
    )
    SELECT jsonb_build_object(
        'prior_grants',(SELECT coalesce(jsonb_agg(id ORDER BY id),'[]') FROM previous),
        'added',coalesce(jsonb_agg(d.item ORDER BY d.item) FILTER(WHERE b.item IS NULL),'[]'),
        'removed',coalesce(jsonb_agg(b.item ORDER BY b.item) FILTER(WHERE d.item IS NULL),'[]'),
        'unchanged',coalesce(jsonb_agg(d.item ORDER BY d.item) FILTER(WHERE b.item IS NOT NULL AND d.item IS NOT NULL),'[]'),
        'supported',coalesce(bool_and(d.item->>'local_role' IS NOT NULL) FILTER(WHERE d.item IS NOT NULL),true))
    INTO changes FROM prior_items b FULL JOIN desired d USING(item);
    RETURN snapshot||changes;
END;
$$;

CREATE FUNCTION psina.draft_access(actor text,who text,project text,profile text,revision bigint,
    teams text[],deadline timestamptz) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    batch text := gen_random_uuid()::text;
    inst text;
    result jsonb := '[]';
    item psina.access_requests;
BEGIN
    SELECT studio_id INTO STRICT studio FROM psina.projects WHERE id=project AND status='active' FOR UPDATE;
    IF NOT (psina.authorized(studio,actor,project,'membership.review')
            OR (actor=who AND psina.authorized(studio,actor,project,'access.request')))
       OR deadline<=clock_timestamp() OR deadline>clock_timestamp()+interval '10 years'
       OR teams IS NULL OR cardinality(teams)>32 OR array_position(teams,NULL) IS NOT NULL
       OR (actor=who AND EXISTS(SELECT t FROM unnest(teams) t EXCEPT SELECT psina.active_teams(who)))
    THEN RAISE EXCEPTION 'access denied'; END IF;
    PERFORM set_config('psina.request_actor',actor,true);
    FOR inst IN
        SELECT installation_id FROM psina.profile_rules
            WHERE project_id=project AND profile_id=profile AND version=revision
        UNION
        SELECT r.installation_id FROM psina.access_requests r JOIN psina.access_grants g ON g.request_id=r.id
            JOIN psina.memberships m ON m.id=g.membership_id
            WHERE r.project_id=project AND r.principal_id=who AND r.profile_id=profile
                AND psina.same_basis(teams,m.basis) AND psina.grant_live(g.id)
        ORDER BY 1
    LOOP
        INSERT INTO psina.access_requests(batch_id,project_id,principal_id,profile_id,profile_version,
            installation_id,team_ids,requested_by,expires_at,preview)
        VALUES(batch,project,who,profile,revision,inst,teams,actor,deadline,
            psina.access_preview(who,project,profile,revision,inst,teams,batch))
        RETURNING * INTO item;
        result:=result||to_jsonb(item);
    END LOOP;
    IF NOT EXISTS (SELECT FROM psina.access_requests WHERE batch_id=batch AND preview->>'link_id' IS NOT NULL)
    THEN RAISE EXCEPTION 'missing profile or link'; END IF;
    RETURN jsonb_build_object('batch_id',batch,'requests',result);
END;
$$;
REVOKE ALL ON FUNCTION psina.access_now(),psina.grant_live(text),psina.record_access(),psina.rotate_target(),
    psina.same_basis(text[],text),psina.access_preview(text,text,text,bigint,text,text[],text),
    psina.draft_access(text,text,text,text,bigint,text[],timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.draft_access(text,text,text,text,bigint,text[],timestamptz) TO psina_app;
