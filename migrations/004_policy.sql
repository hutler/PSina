-- Internal checks for a trusted command. These functions are not API entry points.
CREATE FUNCTION psina.authorized(
    p_studio text, p_actor text, p_project text, p_action text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    expires_at timestamptz;
BEGIN
    IF p_project IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM psina.projects
        WHERE studio_id = p_studio AND id = p_project AND status = 'active'
    ) THEN
        RETURN false;
    END IF;

    -- Keep the proof of the grant stable for the caller's transaction. No permission
    -- here implies a right to read any product data or to approve one's own request.
    SELECT m.ends_at INTO expires_at
    FROM psina.studios AS s
    JOIN psina.principals AS actor ON actor.studio_id = s.id
    JOIN psina.memberships AS m ON m.studio_id = s.id AND m.principal_id = actor.id
    WHERE s.id = p_studio AND s.status = 'active'
      AND actor.id = p_actor AND actor.status = 'active' AND actor.kind = 'human'
      AND m.status = 'active' AND m.starts_at <= clock_timestamp()
      AND (m.ends_at IS NULL OR m.ends_at > clock_timestamp())
      AND (
        (p_project IS NULL AND m.project_id IS NULL AND (
            (m.role = 'owner' AND p_action IN ('admin.assign', 'studio.transfer', 'recovery.approve'))
            OR (m.role = 'admin' AND p_action IN ('account.manage', 'installation.manage', 'audit.read'))
        ))
        OR (p_project IS NOT NULL AND (
            (m.role = 'owner' AND m.project_id IS NULL AND p_action = 'project.rename')
            OR (m.project_id = p_project AND (
                (m.role = 'lead' AND p_action IN ('project.rename', 'team.manage', 'membership.review'))
                OR (m.role IN ('lead', 'member') AND p_action IN ('membership.read_self', 'access.request'))
            ))
        ))
      )
    ORDER BY m.ends_at DESC NULLS FIRST, m.id
    LIMIT 1 FOR SHARE OF s, actor, m;

    -- Acquiring a row lock can outlast the remaining duration of a grant.
    RETURN FOUND AND (expires_at IS NULL OR expires_at > clock_timestamp());
END;
$$;

CREATE FUNCTION psina.rename_checked(
    p_studio text, p_actor text, p_project text, p_name text, p_version bigint
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    current_version bigint;
BEGIN
    IF p_name IS NULL OR btrim(p_name) = '' OR p_version IS NULL
       OR NOT psina.authorized(p_studio, p_actor, p_project, 'project.rename') THEN
        RETURN 'denied';
    END IF;

    SELECT version INTO current_version
    FROM psina.projects
    WHERE studio_id = p_studio AND id = p_project AND status = 'active'
    FOR UPDATE;

    IF NOT FOUND OR NOT psina.authorized(p_studio, p_actor, p_project, 'project.rename') THEN
        RETURN 'denied';
    END IF;
    IF current_version <> p_version OR current_version >= 9007199254740991 THEN
        RETURN 'conflict';
    END IF;

    UPDATE psina.projects SET name = p_name, version = version + 1
    WHERE studio_id = p_studio AND id = p_project AND version = p_version AND status = 'active';
    RETURN CASE WHEN FOUND THEN 'ok' ELSE 'conflict' END;
END;
$$;

REVOKE ALL ON FUNCTION psina.authorized(text, text, text, text),
    psina.rename_checked(text, text, text, text, bigint) FROM PUBLIC, psina_app;
