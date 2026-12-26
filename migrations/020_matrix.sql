-- T055. The service supplies the authenticated principal, never a caller-selected actor.
-- Read one snapshot. Scope rows before text search, counting or building the export.
CREATE FUNCTION psina.access_matrix(actor text, project text DEFAULT NULL,
    who text DEFAULT NULL, search text DEFAULT NULL) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
WITH
scope AS MATERIALIZED (
    -- Same project role as membership.review, evaluated at the access clock.
    -- Ownership of a studio or installation is not a project role.
    SELECT p.id,p.studio_id,p.name,psina.access_now() AS stamp,
        EXISTS (
            SELECT FROM psina.memberships m
            WHERE m.studio_id=p.studio_id AND m.project_id=p.id AND m.principal_id=h.id
              AND m.role='lead' AND m.status='active' AND m.starts_at<=psina.access_now()
              AND (m.ends_at IS NULL OR m.ends_at>psina.access_now())
        ) AS review
    FROM psina.principals h
    JOIN psina.studios s ON s.id=h.studio_id AND s.status='active'
    JOIN psina.projects p ON p.studio_id=s.id AND p.status='active'
    WHERE h.id=$1 AND h.kind='human' AND h.status='active' AND ($2 IS NULL OR p.id=$2)
),
members AS MATERIALIZED (
    SELECT m.id,m.principal_id,h.display_name,m.project_id,p.name AS project_name,
        m.role,m.basis,t.id AS team_id,t.name AS team_name,
        m.version,m.starts_at,m.ends_at,m.status AS stored_status,
        CASE WHEN m.status<>'active' THEN m.status
             WHEN m.ends_at<=p.stamp THEN 'expired'
             WHEN m.starts_at>p.stamp THEN 'scheduled'
             WHEN h.status<>'active' THEN 'disabled'
             ELSE 'active' END AS status
    FROM scope p
    JOIN psina.memberships m ON m.project_id=p.id AND m.studio_id=p.studio_id
    JOIN psina.principals h ON h.id=m.principal_id AND h.studio_id=p.studio_id
    LEFT JOIN psina.team_members a ON a.id=m.id AND a.principal_id=m.principal_id
    LEFT JOIN psina.teams t ON t.id=a.team_id AND t.project_id=p.id
    WHERE ($3 IS NULL OR m.principal_id=$3)
      AND (p.review OR (m.principal_id=$1 AND m.status='active' AND m.starts_at<=p.stamp
           AND (m.ends_at IS NULL OR m.ends_at>p.stamp)))
),
requests AS MATERIALIZED (
    -- An employee may have a pending request before acquiring a membership.
    -- Project only explicit fields. Never expose the preview, profiles of other
    -- projects, product-local identities, connection details or credential refs.
    SELECT r.id,r.batch_id,r.principal_id,h.display_name,r.project_id,p.name AS project_name,
        i.product,r.installation_id,r.profile_id,r.profile_version,r.requested_by,
        r.lead_id,r.owner_id,r.version,r.created_at,r.checked_at,r.expires_at,
        r.status AS stored_status,
        CASE WHEN r.status IN ('draft','review','applying','confirmed') AND r.expires_at<=p.stamp
             THEN 'expired' ELSE r.status END AS status,
        teams.team_ids,teams.team_names,
        (SELECT coalesce(jsonb_agg(jsonb_build_object(
            'object_type',f.object_type,'object_id',f.object_id,'operation',f.operation,'days',f.days)
            ORDER BY f.object_type,f.object_id,f.operation),'[]')
         FROM psina.profile_rules f
         WHERE f.project_id=r.project_id AND f.profile_id=r.profile_id
           AND f.version=r.profile_version AND f.installation_id=r.installation_id) AS targets,
        (SELECT coalesce(jsonb_agg(jsonb_build_object(
            'version',d.version,'actor_id',d.actor_id,'outcome',d.outcome,'occurred_at',d.occurred_at)
            ORDER BY d.version),'[]')
         FROM psina.access_decisions d WHERE d.request_id=r.id) AS decisions
    FROM scope p
    JOIN psina.access_requests r ON r.project_id=p.id
    JOIN psina.principals h ON h.id=r.principal_id AND h.studio_id=p.studio_id
    JOIN psina.installations i ON i.id=r.installation_id AND i.studio_id=p.studio_id
    CROSS JOIN LATERAL (
        SELECT coalesce(array_agg(t.id ORDER BY t.id),'{}') AS team_ids,
               coalesce(array_agg(t.name ORDER BY t.id),'{}') AS team_names
        FROM psina.teams t WHERE t.project_id=p.id AND t.id=ANY(r.team_ids)
    ) teams
    WHERE ($3 IS NULL OR r.principal_id=$3) AND (p.review OR r.principal_id=$1)
),
rights AS MATERIALIZED (
    -- One entry per independent live basis. The grant's request_version is
    -- historical and must never be replaced with a later request revision.
    SELECT g.id,r.principal_id,r.display_name,r.project_id,r.project_name,r.product,r.installation_id,
        g.object_type,g.object_id,g.operation,g.local_role,g.membership_id,m.basis,m.team_id,m.team_name,
        greatest(g.starts_at,m.starts_at) AS starts_at,least(g.ends_at,m.ends_at,r.expires_at) AS ends_at,
        g.request_id,g.request_version,r.profile_id,r.profile_version,
        r.requested_by,r.lead_id,r.owner_id,r.checked_at,r.status
    FROM requests r
    JOIN psina.access_grants g ON g.request_id=r.id
    JOIN members m ON m.id=g.membership_id AND m.project_id=r.project_id
        AND m.principal_id=r.principal_id
    WHERE psina.grant_live(g.id)
),
items AS (
    SELECT 'memberships' AS category,m.id,to_jsonb(m) AS item FROM members m
    UNION ALL SELECT 'requests',r.id,to_jsonb(r) FROM requests r
    UNION ALL SELECT 'rights',g.id,to_jsonb(g) FROM rights g
)
SELECT jsonb_build_object(
    'memberships',coalesce(jsonb_agg(item ORDER BY id) FILTER (WHERE category='memberships'),'[]'),
    'requests',coalesce(jsonb_agg(item ORDER BY id) FILTER (WHERE category='requests'),'[]'),
    'rights',coalesce(jsonb_agg(item ORDER BY id) FILTER (WHERE category='rights'),'[]'),
    'count',count(*))
FROM items
WHERE $4 IS NULL OR $4='' OR EXISTS (
    SELECT FROM jsonb_each_text(item) field
    WHERE strpos(lower(field.value COLLATE pg_unicode_fast), lower($4 COLLATE pg_unicode_fast))>0
)
$$;

CREATE FUNCTION psina.access_export(actor text, project text DEFAULT NULL,
    who text DEFAULT NULL, search text DEFAULT NULL) RETURNS jsonb
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT psina.access_matrix($1,$2,$3,$4)
$$;
REVOKE ALL ON FUNCTION psina.access_matrix(text,text,text,text),psina.access_export(text,text,text,text)
    FROM PUBLIC,psina_dispatch,psina_auditor,psina_app;
GRANT EXECUTE ON FUNCTION psina.access_matrix(text,text,text,text),psina.access_export(text,text,text,text)
    TO psina_app;
