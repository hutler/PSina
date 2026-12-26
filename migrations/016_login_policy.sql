-- '*' denotes the studio. Team identifiers cannot contain '*'.
CREATE TABLE psina.login_rules (
    scope text COLLATE "C" PRIMARY KEY,
    methods text[] NOT NULL CHECK(cardinality(methods)>0 AND array_position(methods,NULL) IS NULL),
    require_mfa boolean NOT NULL
);
INSERT INTO psina.login_rules VALUES ('*',ARRAY['local'],true);
REVOKE ALL ON psina.login_rules FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;

ALTER TABLE psina.sessions
    ADD COLUMN external_source text COLLATE "C" REFERENCES psina.external_sources(id),
    ADD COLUMN external_auth timestamptz,
    ADD COLUMN external_mfa boolean NOT NULL DEFAULT false,
    ADD CHECK ((external_source IS NULL)=(external_auth IS NULL));
CREATE INDEX external_deadline ON psina.sessions(external_auth) WHERE external_auth IS NOT NULL;
CREATE INDEX sessions_provider ON psina.sessions(external_source) WHERE external_source IS NOT NULL;

CREATE TABLE psina.external_approvals (
    session_id uuid PRIMARY KEY REFERENCES psina.sessions(id) ON DELETE CASCADE,
    args text[] NOT NULL,
    expires_at timestamptz NOT NULL
);
REVOKE ALL ON psina.external_approvals FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT INSERT,DELETE,SELECT ON psina.external_approvals TO psina_app;

-- Only methods available to the actual account participate in the intersection.
CREATE FUNCTION psina.method_allowed(who text,method text,strong boolean) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT (method='local' OR EXISTS (
        SELECT FROM psina.external_links l JOIN psina.external_sources p USING(id)
        WHERE l.principal_id=who AND p.id=method AND p.status='enabled'))
    AND (strong OR NOT EXISTS (
        SELECT FROM psina.memberships WHERE principal_id=who AND project_id IS NULL
        AND status='active' AND starts_at<=clock_timestamp() AND (ends_at IS NULL OR ends_at>clock_timestamp())))
    AND NOT EXISTS (
        SELECT FROM psina.login_rules WHERE (scope='*' OR scope IN (SELECT psina.active_teams(who)))
        AND (NOT method=ANY(methods) OR (require_mfa AND NOT strong)))
$$;
CREATE FUNCTION psina.session_allowed(device uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT psina.method_allowed(principal_id,coalesce(external_source,'local'),external_source IS NULL OR external_mfa)
        AND (external_source IS NULL OR external_auth>clock_timestamp()-interval '8 hours')
    FROM psina.sessions WHERE id=device
$$;

-- The console runs preflight in a transaction, then rolls it back. Applying
-- repeats the entire check with the same lock, after the proposed mutation.
CREATE FUNCTION psina.stranded() RETURNS SETOF text
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    SELECT a.login FROM psina.local_accounts a JOIN psina.principals p ON p.id=a.principal_id
    WHERE p.status='active' AND NOT psina.method_allowed(a.principal_id,'local',true)
    AND NOT EXISTS (SELECT FROM psina.external_links l WHERE l.principal_id=a.principal_id
        AND psina.method_allowed(a.principal_id,l.id,true)) ORDER BY a.login
$$;
CREATE FUNCTION psina.prune_logins() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DELETE FROM psina.sessions WHERE NOT psina.session_allowed(id)
$$;
CREATE FUNCTION psina.unlink_external(who text,provider text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,4);
    UPDATE psina.identities SET status='disabled',version=version+1
        WHERE principal_id=who AND status='active' AND issuer=(SELECT issuer FROM psina.external_sources WHERE id=provider);
    IF NOT FOUND OR EXISTS (SELECT FROM psina.stranded() s(login) JOIN psina.local_accounts a USING(login)
        WHERE a.principal_id=who) THEN RAISE EXCEPTION 'unlink denied'; END IF;
    PERFORM psina.prune_logins();
END;
$$;

-- Serialize changes of the effective rule set with new sessions and grants.
-- Reads re-evaluate time-bound membership, even without any write to the directory.
CREATE FUNCTION psina.directory_policy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,4);
    IF EXISTS (SELECT FROM psina.stranded()) THEN RAISE EXCEPTION 'login policy conflict' USING ERRCODE='23514'; END IF;
    PERFORM psina.prune_logins();
    RETURN NULL;
END;
$$;
CREATE TRIGGER login_membership AFTER INSERT OR UPDATE ON psina.team_members
    FOR EACH STATEMENT EXECUTE FUNCTION psina.directory_policy();
CREATE TRIGGER login_team AFTER UPDATE ON psina.teams
    FOR EACH STATEMENT EXECUTE FUNCTION psina.directory_policy();

CREATE FUNCTION psina.guard_login() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock_shared(1347635534,4);
    IF TG_TABLE_NAME='sessions' THEN
        IF NOT psina.method_allowed(NEW.principal_id,coalesce(NEW.external_source,'local'),
                NEW.external_source IS NULL OR NEW.external_mfa)
           OR (NEW.external_source IS NOT NULL AND
                (NEW.external_auth<=clock_timestamp()-interval '5 minutes' OR NEW.external_auth>clock_timestamp()))
        THEN RAISE EXCEPTION 'login denied' USING ERRCODE='23514'; END IF;
    ELSIF psina.session_allowed(NEW.session_id) IS DISTINCT FROM true
        OR EXISTS(SELECT FROM psina.sessions WHERE id=NEW.session_id AND external_source IS NOT NULL AND NOT external_mfa)
    THEN
        RAISE EXCEPTION 'grant denied' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_login BEFORE INSERT ON psina.sessions FOR EACH ROW EXECUTE FUNCTION psina.guard_login();
CREATE TRIGGER check_login BEFORE INSERT ON psina.oidc_codes FOR EACH ROW EXECUTE FUNCTION psina.guard_login();
CREATE TRIGGER check_login BEFORE INSERT ON psina.oidc_grants FOR EACH ROW EXECUTE FUNCTION psina.guard_login();

REVOKE ALL ON FUNCTION psina.method_allowed(text,text,boolean),psina.session_allowed(uuid),psina.stranded(),
    psina.prune_logins(),psina.unlink_external(text,text),psina.directory_policy(),psina.guard_login() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.method_allowed(text,text,boolean),psina.session_allowed(uuid),
    psina.unlink_external(text,text) TO psina_app;
