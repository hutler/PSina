-- A team belongs to one project. Names are display labels, never identity keys.
CREATE TABLE psina.teams (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    name text NOT NULL CHECK (btrim(name)<>'' AND length(name)<=160 AND name !~ '[[:cntrl:]]'),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
    UNIQUE (studio_id,id),
    FOREIGN KEY (studio_id,project_id) REFERENCES psina.projects(studio_id,id)
);
CREATE INDEX teams_project ON psina.teams(project_id);

-- Each interval is a separate historical assignment with a corresponding
-- project membership. Closing it must not affect another team's assignment.
CREATE TABLE psina.team_members (
    id text COLLATE "C" PRIMARY KEY DEFAULT gen_random_uuid()::text,
    studio_id text COLLATE "C" NOT NULL,
    team_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    starts_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ends_at timestamptz,
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
    CHECK (ends_at IS NULL OR ends_at>starts_at),
    FOREIGN KEY (studio_id,team_id) REFERENCES psina.teams(studio_id,id),
    FOREIGN KEY (studio_id,principal_id) REFERENCES psina.principals(studio_id,id)
);
CREATE UNIQUE INDEX one_team_interval ON psina.team_members(team_id,principal_id) WHERE status='active';
CREATE INDEX teams_by_person ON psina.team_members(principal_id) WHERE status='active';

CREATE UNIQUE INDEX one_project_owner_record ON psina.memberships(project_id,principal_id)
    WHERE status='active' AND role='lead' AND basis='project_owner';
CREATE TABLE psina.project_owner_barrier (
    project_id text COLLATE "C" PRIMARY KEY REFERENCES psina.projects(id)
);
REVOKE ALL ON psina.teams,psina.team_members,psina.project_owner_barrier
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.teams
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id','project_id');
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.team_members
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id','team_id','principal_id');
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.teams
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.team_members
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();

-- Client-visible group lookup for the policy engine. Use one timestamp for
-- the entire query. An expired membership is invisible before cleanup runs.
CREATE FUNCTION psina.active_teams(who text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT t.id FROM psina.team_members a
    JOIN psina.teams t ON t.id=a.team_id
    JOIN psina.projects p ON p.id=t.project_id
    JOIN psina.studios s ON s.id=t.studio_id
    JOIN psina.principals h ON h.id=a.principal_id
    JOIN psina.memberships m ON m.id=a.id
    WHERE a.principal_id=who AND h.kind='human' AND h.status='active'
      AND a.status='active' AND t.status='active' AND p.status='active'
      AND s.status='active' AND m.status='active'
      AND a.starts_at<=statement_timestamp() AND (a.ends_at IS NULL OR a.ends_at>statement_timestamp())
      AND m.starts_at<=statement_timestamp() AND (m.ends_at IS NULL OR m.ends_at>statement_timestamp())
    ORDER BY t.id
$$;

-- An archived project cannot acquire new grants, even through the pre-M05 table.
CREATE FUNCTION psina.require_open_project() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.project_id IS NOT NULL AND NEW.status='active' THEN
        PERFORM FROM psina.projects WHERE id=NEW.project_id AND studio_id=NEW.studio_id
            AND status='active' FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'inactive project' USING ERRCODE='23503';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER require_open_project BEFORE INSERT OR UPDATE ON psina.memberships
    FOR EACH ROW EXECUTE FUNCTION psina.require_open_project();
CREATE TRIGGER require_open_project BEFORE INSERT OR UPDATE ON psina.teams
    FOR EACH ROW EXECUTE FUNCTION psina.require_open_project();

-- Mirror team assignments into the original roles table so T014 and adapters
-- agree on membership. Both changes use the same transaction and immutable ID.
CREATE FUNCTION psina.sync_team_member() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    project text;
BEGIN
    IF NEW.status='active' THEN
        SELECT t.project_id INTO project FROM psina.teams t
        JOIN psina.principals p ON p.studio_id=t.studio_id AND p.id=NEW.principal_id
        WHERE t.id=NEW.team_id AND t.studio_id=NEW.studio_id AND t.status='active'
          AND p.status='active' AND p.kind='human' FOR SHARE OF t,p;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'inactive member or team' USING ERRCODE='23514';
        END IF;
    END IF;
    IF TG_OP='INSERT' THEN
        INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role,basis,starts_at,ends_at)
            VALUES (NEW.id,NEW.studio_id,NEW.principal_id,project,'member','team:'||NEW.team_id,
                    NEW.starts_at,NEW.ends_at);
    ELSE
        UPDATE psina.memberships SET starts_at=NEW.starts_at,ends_at=NEW.ends_at,
            status=NEW.status,version=version+1 WHERE id=NEW.id AND status='active';
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER sync_member AFTER INSERT OR UPDATE ON psina.team_members
    FOR EACH ROW EXECUTE FUNCTION psina.sync_team_member();

CREATE FUNCTION psina.close_directory_scope() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='projects' THEN
        UPDATE psina.teams SET status='archived',version=version+1
            WHERE project_id=NEW.id AND status='active';
        UPDATE psina.memberships SET status='revoked',version=version+1
            WHERE project_id=NEW.id AND status<>'revoked';
    ELSIF TG_TABLE_NAME='teams' THEN
        UPDATE psina.team_members SET status='revoked',version=version+1
            WHERE team_id=NEW.id AND status='active';
    ELSE
        UPDATE psina.team_members SET status='revoked',version=version+1
            WHERE principal_id=NEW.id AND status='active';
        UPDATE psina.memberships SET status='revoked',version=version+1
            WHERE principal_id=NEW.id AND basis='project_owner' AND status='active';
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER archive_directory AFTER UPDATE OF status ON psina.projects
    FOR EACH ROW WHEN (NEW.status='archived') EXECUTE FUNCTION psina.close_directory_scope();
CREATE TRIGGER archive_directory AFTER UPDATE OF status ON psina.teams
    FOR EACH ROW WHEN (NEW.status='archived') EXECUTE FUNCTION psina.close_directory_scope();
CREATE TRIGGER close_directory_memberships AFTER UPDATE OF status ON psina.principals
    FOR EACH ROW WHEN (OLD.status='active' AND NEW.status<>'active')
    EXECUTE FUNCTION psina.close_directory_scope();

-- A write barrier serializes competing removals through distinct membership
-- rows, including account deactivations. Legacy lead assignments are unchanged.
CREATE FUNCTION psina.guard_project_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO psina.project_owner_barrier(project_id) VALUES (OLD.project_id)
        ON CONFLICT (project_id) DO UPDATE SET project_id=excluded.project_id;
    IF EXISTS (SELECT FROM psina.projects WHERE id=OLD.project_id AND status<>'archived')
       AND NOT EXISTS (
           SELECT FROM psina.memberships m JOIN psina.principals p ON p.id=m.principal_id
           WHERE m.project_id=OLD.project_id AND m.role='lead' AND m.basis='project_owner'
             AND m.status='active' AND p.status='active' AND p.kind='human'
             AND m.starts_at<=clock_timestamp() AND m.ends_at IS NULL
       ) THEN
        RAISE EXCEPTION 'permanent project owner required' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER protect_project_owner AFTER UPDATE OF status,starts_at,ends_at ON psina.memberships
    FOR EACH ROW WHEN (OLD.role='lead' AND OLD.basis='project_owner' AND OLD.status='active')
    EXECUTE FUNCTION psina.guard_project_owner();

CREATE FUNCTION psina.project_owner(actor text, project text) RETURNS boolean
LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.memberships m
        JOIN psina.studios s ON s.id=m.studio_id
        JOIN psina.principals h ON h.id=m.principal_id
        JOIN psina.projects p ON p.id=m.project_id
        WHERE h.id=actor AND h.kind='human' AND h.status='active'
          AND m.project_id=project AND p.status='active' AND s.status='active'
          AND m.basis='project_owner' AND m.role='lead' AND m.status='active'
          AND m.starts_at<=clock_timestamp() AND m.ends_at IS NULL
        FOR SHARE OF m,h,s
    )
$$;

CREATE FUNCTION psina.create_project(actor text, project text, label text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text := psina.enrollment_studio(actor);
BEGIN
    IF studio IS NULL OR project IS NULL OR project COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
       OR label IS NULL OR btrim(label)='' OR length(label)>160 OR label ~ '[[:cntrl:]]' THEN
        RETURN false;
    END IF;
    INSERT INTO psina.projects(id,studio_id,name) VALUES (project,studio,label) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO psina.memberships(id,studio_id,project_id,principal_id,role,basis)
        VALUES (gen_random_uuid()::text,studio,project,actor,'lead','project_owner');
    INSERT INTO psina.auth_events(actor_id,action) VALUES (actor,'project.create');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.change_project_owner(
    actor text, project text, who text, operation text, expected bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
BEGIN
    SELECT studio_id INTO studio FROM psina.projects
        WHERE id=project AND status='active' AND version=expected FOR UPDATE;
    IF NOT FOUND OR NOT psina.project_owner(actor,project)
       OR operation IS NULL OR operation NOT IN ('add','remove','transfer') THEN
        RETURN false;
    END IF;
    PERFORM FROM psina.principals WHERE id=who AND studio_id=studio
        AND status='active' AND kind='human' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF operation IN ('add','transfer') THEN
        IF actor=who THEN RETURN false; END IF;
        INSERT INTO psina.memberships(id,studio_id,project_id,principal_id,role,basis)
            VALUES (gen_random_uuid()::text,studio,project,who,'lead','project_owner')
            ON CONFLICT DO NOTHING;
        IF NOT FOUND AND operation='add' THEN RETURN false; END IF;
    END IF;
    IF operation IN ('remove','transfer') THEN
        IF operation='remove' AND NOT EXISTS (
            SELECT FROM psina.memberships m JOIN psina.principals p ON p.id=m.principal_id
            WHERE m.project_id=project AND m.principal_id<>who AND m.basis='project_owner'
              AND m.role='lead' AND m.status='active' AND p.status='active'
              AND m.starts_at<=clock_timestamp() AND m.ends_at IS NULL
        ) THEN RETURN false; END IF;
        UPDATE psina.memberships SET status='revoked',version=version+1
        WHERE project_id=project AND principal_id=(CASE WHEN operation='transfer' THEN actor ELSE who END)
          AND basis='project_owner' AND role='lead' AND status='active';
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    UPDATE psina.projects SET version=version+1 WHERE id=project;
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES (actor,who,'project.owner.'||operation);
    RETURN true;
END;
$$;

CREATE FUNCTION psina.archive_project(actor text, project text, expected bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM FROM psina.projects WHERE id=project AND version=expected AND status='active' FOR UPDATE;
    IF NOT FOUND OR NOT psina.project_owner(actor,project) THEN RETURN false; END IF;
    UPDATE psina.projects SET status='archived',version=version+1 WHERE id=project;
    INSERT INTO psina.auth_events(actor_id,action) VALUES (actor,'project.archive');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.create_team(actor text,project text,team text,label text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
BEGIN
    SELECT studio_id INTO studio FROM psina.projects WHERE id=project AND status='active' FOR SHARE;
    IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'team.manage')
       OR team IS NULL OR team COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
       OR label IS NULL OR btrim(label)='' OR length(label)>160 OR label ~ '[[:cntrl:]]' THEN
        RETURN false;
    END IF;
    INSERT INTO psina.teams(id,studio_id,project_id,name)
        VALUES (team,studio,project,label) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO psina.auth_events(actor_id,action) VALUES (actor,'team.create');
    RETURN true;
END;
$$;

-- Always lock the project before the team to serialize with archival.
CREATE FUNCTION psina.lock_team(actor text,team text) RETURNS text
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    project text;
BEGIN
    SELECT p.studio_id,p.id INTO studio,project FROM psina.projects p
        JOIN psina.teams t ON p.id=t.project_id
        WHERE t.id=team AND p.status='active' FOR SHARE OF p;
    IF NOT FOUND THEN RETURN NULL; END IF;
    PERFORM FROM psina.teams WHERE id=team AND status='active' FOR UPDATE;
    IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'team.manage') THEN RETURN NULL; END IF;
    RETURN studio;
END;
$$;

CREATE FUNCTION psina.change_team(actor text,team text,label text,expected bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF psina.lock_team(actor,team) IS NULL OR btrim(label)='' OR length(label)>160
       OR label ~ '[[:cntrl:]]' THEN RETURN false; END IF;
    UPDATE psina.teams SET name=coalesce(label,name),
           status=CASE WHEN label IS NULL THEN 'archived' ELSE status END,version=version+1
        WHERE id=team AND version=expected;
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO psina.auth_events(actor_id,action)
        VALUES (actor,CASE WHEN label IS NULL THEN 'team.archive' ELSE 'team.rename' END);
    RETURN true;
END;
$$;

CREATE FUNCTION psina.add_team_member(actor text,team text,who text,until_time timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text := psina.lock_team(actor,team);
    stamp timestamptz;
BEGIN
    IF studio IS NULL OR actor=who THEN RETURN false; END IF;
    PERFORM FROM psina.principals WHERE id=who AND studio_id=studio
        AND status='active' AND kind='human' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    stamp := clock_timestamp();
    IF until_time<=stamp THEN RETURN false; END IF;
    UPDATE psina.team_members SET status='revoked',version=version+1
        WHERE team_id=team AND principal_id=who AND status='active' AND ends_at<=stamp;
    INSERT INTO psina.team_members(studio_id,team_id,principal_id,starts_at,ends_at)
        VALUES (studio,team,who,stamp,until_time) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES (actor,who,'team.join');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.remove_team_member(actor text,team text,who text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF psina.lock_team(actor,team) IS NULL THEN RETURN false; END IF;
    UPDATE psina.team_members SET status='revoked',version=version+1
        WHERE team_id=team AND principal_id=who AND status='active';
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES (actor,who,'team.leave');
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION psina.require_open_project(),psina.sync_team_member(),
    psina.close_directory_scope(),psina.guard_project_owner(),psina.project_owner(text,text),
    psina.lock_team(text,text),psina.active_teams(text),psina.create_project(text,text,text),
    psina.change_project_owner(text,text,text,text,bigint),psina.archive_project(text,text,bigint),
    psina.create_team(text,text,text,text),psina.change_team(text,text,text,bigint),
    psina.add_team_member(text,text,text,timestamptz),psina.remove_team_member(text,text,text)
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.active_teams(text),psina.create_project(text,text,text),
    psina.change_project_owner(text,text,text,text,bigint),psina.archive_project(text,text,bigint),
    psina.create_team(text,text,text,text),psina.change_team(text,text,text,bigint),
    psina.add_team_member(text,text,text,timestamptz),psina.remove_team_member(text,text,text)
    TO psina_app;
