-- A dedicated confidential client is pinned by the operator. Its bearer is
-- accepted only at the two entry points below, never as an API client.
CREATE TABLE psina.workspace_clients (
    client_id text COLLATE "C" PRIMARY KEY REFERENCES psina.oidc_clients(client_id)
);

-- Serialize the four competing registrations on the client itself. In
-- particular, binding a portal to a legacy adapter after pinning is invalid.
CREATE FUNCTION psina.workspace_client_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    c psina.oidc_clients;
BEGIN
    IF NEW.client_id IS NULL THEN RETURN NEW; END IF;
    SELECT * INTO STRICT c FROM psina.oidc_clients WHERE client_id=NEW.client_id FOR UPDATE;
    IF TG_TABLE_NAME='workspace_clients' THEN
        IF c.kind<>'web' OR NOT c.enabled OR c.logout_uri IS NULL OR c.secret_hash IS NULL
            OR EXISTS (SELECT FROM psina.extension_trust WHERE client_id=c.client_id)
            OR EXISTS (SELECT FROM psina.adapter_streams WHERE client_id=c.client_id)
            OR EXISTS (SELECT FROM psina.api_clients WHERE client_id=c.client_id)
            OR EXISTS (SELECT FROM psina.oidc_grants WHERE client_id=c.client_id)
            OR EXISTS (SELECT FROM psina.oidc_codes WHERE client_id=c.client_id)
        THEN RAISE EXCEPTION 'invalid workspace client' USING ERRCODE='23514'; END IF;
    ELSIF EXISTS (SELECT FROM psina.workspace_clients WHERE client_id=c.client_id) THEN
        -- manage_adapter checks FOUND and translates a rejected binding to denial.
        IF TG_TABLE_NAME='adapter_streams' AND TG_OP='UPDATE' THEN RETURN NULL; END IF;
        RAISE EXCEPTION 'reserved workspace client' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER reserve_workspace BEFORE INSERT OR UPDATE OF client_id ON psina.workspace_clients
    FOR EACH ROW EXECUTE FUNCTION psina.workspace_client_guard();
CREATE TRIGGER reserve_workspace BEFORE INSERT OR UPDATE OF client_id ON psina.adapter_streams
    FOR EACH ROW EXECUTE FUNCTION psina.workspace_client_guard();
CREATE TRIGGER reserve_workspace BEFORE INSERT OR UPDATE OF client_id ON psina.extension_trust
    FOR EACH ROW EXECUTE FUNCTION psina.workspace_client_guard();
CREATE TRIGGER reserve_workspace BEFORE INSERT OR UPDATE OF client_id ON psina.api_clients
    FOR EACH ROW EXECUTE FUNCTION psina.workspace_client_guard();

-- The layout revision belongs to the project view, not to an installation.
-- Reset removes personal choices without rolling the concurrency token back.
CREATE TABLE psina.workspace_layouts (
    studio_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    PRIMARY KEY(studio_id,principal_id,project_id),
    FOREIGN KEY(studio_id,principal_id) REFERENCES psina.principals(studio_id,id),
    FOREIGN KEY(studio_id,project_id) REFERENCES psina.projects(studio_id,id)
);
CREATE TABLE psina.workspace_preferences (
    studio_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    installation_id text COLLATE "C" NOT NULL,
    widget text COLLATE "C" NOT NULL CHECK (widget='service'),
    rank integer NOT NULL CHECK (rank>0),
    hidden boolean NOT NULL,
    PRIMARY KEY(studio_id,principal_id,project_id,installation_id,widget),
    FOREIGN KEY(studio_id,principal_id,project_id) REFERENCES psina.workspace_layouts,
    FOREIGN KEY(studio_id,installation_id) REFERENCES psina.installations(studio_id,id)
);
CREATE TABLE psina.workspace_receipts (
    principal_id text COLLATE "C" NOT NULL REFERENCES psina.principals,
    idempotency_key uuid NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    fingerprint bytea NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY(principal_id,idempotency_key)
);
REVOKE ALL ON psina.workspace_clients,psina.workspace_layouts,psina.workspace_preferences,
    psina.workspace_receipts FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;

-- Private, never exposed to psina_app. The cookie verifier and CSRF digest
-- remain inside the database even for the M17 handoff.
CREATE FUNCTION psina.workspace_session(credential bytea)
RETURNS TABLE(actor text,studio text,person_name text,admin boolean,deadline timestamptz,mfa timestamptz,
    verifier bytea,csrf bytea)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock_shared(1347635534,4);
    RETURN QUERY SELECT p.id,p.studio_id,p.display_name,psina.extension_admin(p.id,p.studio_id),
        least(g.expires_at,s.created+interval '8 hours',s.seen+interval '30 minutes',
            s.external_auth+interval '8 hours'),s.mfa,s.verifier,s.csrf
    FROM psina.oidc_grants g JOIN psina.workspace_clients w USING(client_id)
        JOIN psina.oidc_clients c USING(client_id)
        JOIN psina.sessions s ON s.id=g.session_id AND s.principal_id=g.principal_id
        JOIN psina.principals p ON p.id=s.principal_id
    WHERE g.access_hash=credential AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
      AND c.enabled AND c.kind='web' AND c.logout_uri IS NOT NULL AND c.secret_hash IS NOT NULL
      AND NOT EXISTS (SELECT FROM psina.extension_trust t WHERE t.client_id=w.client_id)
      AND NOT EXISTS (SELECT FROM psina.adapter_streams a WHERE a.client_id=w.client_id)
      AND NOT EXISTS (SELECT FROM psina.api_clients a WHERE a.client_id=w.client_id)
      AND s.epoch=psina.live_epoch(p.id) AND psina.session_allowed(s.id)
      AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes'
    FOR SHARE OF g,w,c,s,p;
END;
$$;

-- A common projection drives both catalog and open. Only a pinned origin
-- (or the operator-registered web callback of a legacy adapter) can supply
-- a destination. Neither card preferences nor client input are URLs.
CREATE FUNCTION psina.workspace_cards(studio text,actor text,project text)
RETURNS TABLE(installation_id text,product text,template text,unavailable boolean,home text)
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    WITH eligible AS (
        SELECT e.installation_id,e.product,
            CASE WHEN (d.manifest->'capabilities'->'widgets') ? 'recent-items' THEN 'list'
                 WHEN NOT (d.manifest->'capabilities' ? 'permissions') THEN 'action'
                 ELSE 'status' END AS template,
            t.fingerprint IS NOT NULL AND (s.last_contact IS NULL
                OR s.last_contact<=clock_timestamp()-interval '90 seconds') AS unavailable,
            CASE WHEN starts_with(c.redirect_uri,t.origin||'/') AND starts_with(c.logout_uri,t.origin||'/')
                THEN t.origin||'/' END AS home
        FROM psina.extension_installations e
        JOIN psina.extension_trust t ON t.installation_id=e.installation_id AND t.studio_id=$1
        JOIN psina.service_revisions d ON d.product=e.product AND d.revision=e.revision
        JOIN psina.oidc_clients c ON c.client_id=e.client_id AND c.kind='web' AND c.enabled
        LEFT JOIN psina.adapter_streams s ON s.installation_id=e.installation_id
        LEFT JOIN psina.adapter_registry r ON r.installation_id=e.installation_id
        WHERE e.project_id=$3 AND psina.extension_member_until(e.installation_id,$2)>clock_timestamp()
            AND (t.fingerprint IS NULL OR (r.fingerprint=t.fingerprint AND t.peer_proven=t.fingerprint
                AND NOT r.revoked AND s.client_id=e.client_id AND s.mode='managed'))
        UNION ALL
        SELECT i.id,i.product,'status',
            r.installation_id IS NOT NULL AND (r.revoked OR s.last_contact IS NULL
                OR s.last_contact<=clock_timestamp()-interval '90 seconds'),
            CASE WHEN NOT r.revoked AND c.kind='web' AND c.enabled AND s.sequence=s.last_ack
                    AND (s.mode='managed' OR (s.mode='pilot' AND l.local_id=ANY(s.pilot)))
                THEN substring(c.redirect_uri FROM '^https://[a-zA-Z0-9.:-]+/') END
        FROM psina.installations i
        JOIN psina.links l ON l.installation_id=i.id AND l.principal_id=$2 AND l.status='active'
        LEFT JOIN psina.adapter_registry r ON r.installation_id=i.id
        LEFT JOIN psina.adapter_streams s ON s.installation_id=i.id
        LEFT JOIN psina.oidc_clients c ON c.client_id=s.client_id
        WHERE i.studio_id=$1 AND i.status='active' AND position('.' IN i.product)=0
          AND EXISTS (SELECT FROM psina.access_requests q JOIN psina.access_grants g ON g.request_id=q.id
              WHERE q.installation_id=i.id AND q.project_id=$3 AND q.principal_id=$2
                AND g.link_id=l.id AND psina.grant_live(g.id))
    )
    SELECT v.installation_id,v.product,v.template,v.unavailable,
        CASE WHEN NOT v.unavailable THEN v.home END
    FROM eligible v WHERE psina.authorized($1,$2,$3,'access.request')
$$;

-- Prior to F20 a list template is a catalog tile, not synthetic activity.
-- Do not put an origin, a credential, counts or an operator reason on a tile.
CREATE FUNCTION psina.workspace_view(studio text,actor text,project text) RETURNS jsonb
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    WITH cards AS (
        SELECT c.installation_id,c.product,c.template,c.unavailable,c.home,
            p.rank,p.hidden,CASE c.product
                WHEN 'studio.wiki' THEN 'База знаний'
                WHEN 'studio.files' THEN 'Файлы'
                WHEN 'studio.chat' THEN 'Чат'
                WHEN 'lode' THEN 'Lode'
                WHEN 'smelter' THEN 'Smelter'
                WHEN 'potaskuha' THEN 'POTaskUHA'
                WHEN 'shnir' THEN 'Shnir'
                ELSE c.product END AS title,
            CASE c.product
                WHEN 'studio.wiki' THEN 'Статьи и документация проекта'
                WHEN 'studio.files' THEN 'Файлы проекта'
                WHEN 'studio.chat' THEN 'Общение команды'
                WHEN 'lode' THEN 'Ревизии и полки'
                WHEN 'smelter' THEN 'Сборки и журналы'
                WHEN 'potaskuha' THEN 'Задачи команды'
                WHEN 'shnir' THEN 'Сводки проекта'
                ELSE 'Сервис проекта' END AS description
        FROM psina.workspace_cards($1,$2,$3) c
        LEFT JOIN psina.workspace_preferences p ON p.studio_id=$1 AND p.principal_id=$2
          AND p.project_id=$3 AND p.installation_id=c.installation_id AND p.widget='service'
    )
    SELECT jsonb_build_object(
        'cards',coalesce(jsonb_agg(jsonb_build_object('id',installation_id,'product',product,
            'name',title||' · '||installation_id,'description',description,'template',template,
            'state',CASE WHEN unavailable THEN 'unavailable' ELSE 'active' END,'can_open',home IS NOT NULL)
            ORDER BY rank NULLS LAST,installation_id COLLATE "C"),'[]'),
        'preferences',jsonb_build_object('version',coalesce((SELECT l.version FROM psina.workspace_layouts l
            WHERE l.studio_id=$1 AND l.principal_id=$2 AND l.project_id=$3),0),
            'order',coalesce(jsonb_agg(installation_id ORDER BY rank NULLS LAST,installation_id COLLATE "C"),'[]'),
            'hidden',coalesce(jsonb_agg(installation_id ORDER BY rank,installation_id COLLATE "C")
                FILTER (WHERE hidden),'[]')))
    FROM cards
$$;

-- Only the operator can create extension_trust. An unclaimed pin has no
-- project yet. Once claimed it is visible here only under its own project.
CREATE FUNCTION psina.workspace_management(studio text,project text) RETURNS jsonb
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    SELECT jsonb_build_object('services',coalesce(jsonb_agg(jsonb_build_object(
        'id',t.installation_id,'product',t.product,'revision',t.revision,'publisher',d.publisher_id,
        'origin',t.origin,'state',coalesce(e.state,'prepared'),'version',coalesce(e.generation,0),
        'audience',e.audience,'permissions',coalesce(e.permissions,'{}'::text[]),
        'available',ARRAY(SELECT value FROM jsonb_array_elements_text(d.manifest->'capabilities'->'permissions')
            WHERE t.fingerprint IS NOT NULL AND (e.installation_id IS NULL OR EXISTS (
                SELECT FROM psina.access_targets a WHERE a.installation_id=e.installation_id
                  AND a.project_id=$2 AND a.operation=value AND a.local_role IS NOT NULL
                  AND psina.revision_operation(e.product,e.revision,a.object_type,a.operation)))
            ORDER BY value COLLATE "C"),
        'proven',t.fingerprint IS NULL OR (t.peer_proven IS NOT DISTINCT FROM t.fingerprint
            AND EXISTS (SELECT FROM psina.adapter_registry r WHERE r.installation_id=t.installation_id
                AND NOT r.revoked AND r.fingerprint=t.fingerprint)),
        'waiting',coalesce((psina.extension_status(e)->>'waiting')::boolean,false),
        'pending',EXISTS (SELECT FROM psina.extension_proposals x
            WHERE x.installation_id=e.installation_id AND x.expires_at>clock_timestamp()),
        'sessions',(SELECT count(*) FROM psina.oidc_grants g WHERE g.client_id=t.client_id AND g.revoked_at IS NULL),
        'grants',(SELECT count(*) FROM psina.access_grants g JOIN psina.access_requests q ON q.id=g.request_id
            WHERE q.installation_id=t.installation_id AND q.project_id=$2 AND g.revoked_at IS NULL
                AND psina.grant_live(g.id))
    ) ORDER BY t.installation_id),'[]'))
    FROM psina.extension_trust t JOIN psina.service_revisions d USING(product,revision)
    JOIN psina.extension_publishers u USING(publisher_id)
    JOIN psina.oidc_clients c USING(client_id)
    LEFT JOIN psina.extension_installations e ON e.installation_id=t.installation_id
    WHERE t.studio_id=$1 AND (e.project_id=$2 OR (e.installation_id IS NULL AND u.enabled AND NOT c.enabled
        AND c.kind='web' AND NOT EXISTS (SELECT FROM psina.installations i WHERE i.id=t.installation_id)))
$$;

-- Replays carry only the caller's own still-visible result. A reset is
-- represented by two empty arrays, not an instruction to delete access.
CREATE FUNCTION psina.workspace_save(scope text,who text,proj text,body jsonb,req uuid) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    idem uuid;
    revision bigint;
    view_data jsonb;
    ids jsonb;
    requested jsonb:=body->'order';
    concealed jsonb:=body->'hidden';
    digest bytea:=sha256(convert_to(body::text,'UTF8'));
    prior psina.workspace_receipts;
    result jsonb;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['project','expected_version','order','hidden','idempotency_key'],
            ARRAY['expected_version','order','hidden'])
        OR jsonb_typeof(body->'expected_version') IS DISTINCT FROM 'number'
        OR (body->>'expected_version') !~ '^(0|[1-9][0-9]{0,15})$'
        OR (body->>'idempotency_key') !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        OR jsonb_typeof(requested) IS DISTINCT FROM 'array' OR jsonb_typeof(concealed) IS DISTINCT FROM 'array'
    THEN RETURN '{"error":"invalid_request"}'; END IF;
    IF EXISTS (SELECT FROM jsonb_array_elements(requested||concealed) x
            WHERE jsonb_typeof(x)<>'string' OR (x#>>'{}') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$')
        OR jsonb_array_length(requested)<>(SELECT count(DISTINCT value) FROM jsonb_array_elements(requested))
        OR jsonb_array_length(concealed)<>(SELECT count(DISTINCT value) FROM jsonb_array_elements(concealed))
        OR NOT requested @> concealed
    THEN RETURN '{"error":"invalid_request"}'; END IF;
    idem:=(body->>'idempotency_key')::uuid;
    -- Both a reused key across projects and concurrent first edits on a
    -- previously empty layout must serialize before reading the version.
    PERFORM pg_advisory_xact_lock(hashtextextended(who||idem::text,18042));
    PERFORM pg_advisory_xact_lock(hashtextextended(who||':'||proj,18043));
    view_data:=psina.workspace_view(scope,who,proj)->'preferences';
    ids:=view_data->'order';
    revision:=(view_data->>'version')::bigint;
    SELECT * INTO prior FROM psina.workspace_receipts r WHERE r.principal_id=who AND r.idempotency_key=idem;
    IF FOUND THEN
        IF prior.fingerprint<>digest THEN RETURN '{"error":"idempotency_mismatch"}'; END IF;
        IF NOT ids @> (prior.result->'order') THEN RETURN '{"error":"denied"}'; END IF;
        RETURN jsonb_build_object('request_id',prior.request_id,'operation','workspace/preferences','data',prior.result);
    END IF;
    IF NOT ids @> requested THEN RETURN '{"error":"denied"}'; END IF;
    IF revision<>(body->>'expected_version')::bigint OR (requested<>'[]' AND NOT requested @> ids)
    THEN RETURN '{"error":"stale_version"}'; END IF;
    INSERT INTO psina.workspace_layouts VALUES(scope,who,proj,revision+1)
        ON CONFLICT(studio_id,principal_id,project_id) DO UPDATE SET version=excluded.version;
    DELETE FROM psina.workspace_preferences WHERE studio_id=scope AND principal_id=who AND project_id=proj
        AND widget='service' AND (requested='[]' OR ids ? installation_id);
    INSERT INTO psina.workspace_preferences(studio_id,principal_id,project_id,installation_id,widget,rank,hidden)
        SELECT scope,who,proj,item,'service',pos::integer,concealed ? item
        FROM jsonb_array_elements_text(requested) WITH ORDINALITY AS entries(item,pos);
    result:=psina.workspace_view(scope,who,proj)->'preferences';
    INSERT INTO psina.workspace_receipts VALUES(who,idem,req,digest,result);
    INSERT INTO psina.extension_history(request_id,actor_id,operation,details)
        VALUES(req,who,'workspace/preferences',
               jsonb_build_object('studio',scope,'project',proj,'version',revision+1));
    INSERT INTO psina.auth_events(actor_id,action,reason)
        VALUES(who,'workspace.preferences','applied');
    INSERT INTO psina.extension_outbox(request_id) VALUES(req);
    RETURN jsonb_build_object('request_id',req,'operation','workspace/preferences','data',result);
END;
$$;

CREATE FUNCTION psina.workspace_call(credential bytea,op text,body jsonb,correlation text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    identity_row record;
    projects jsonb;
    proj text:=body->>'project';
    target text;
    result jsonb;
BEGIN
    SELECT * INTO identity_row FROM psina.workspace_session(credential);
    IF NOT FOUND OR identity_row.deadline<=clock_timestamp() THEN RETURN '{"error":"unauthenticated"}'; END IF;
    IF op IS NULL OR op NOT IN ('workspace','workspace/open','workspace/management','workspace/preferences')
        OR jsonb_typeof(body) IS DISTINCT FROM 'object'
        OR (op='workspace' AND body<>'{}' AND NOT psina.adapter_fields(body,ARRAY['project']))
        OR (op='workspace/management' AND NOT psina.adapter_fields(body,ARRAY['project']))
        OR (op='workspace/open' AND NOT psina.adapter_fields(body,ARRAY['project','installation']))
        OR (op<>'workspace' AND proj IS NULL)
    THEN RETURN '{"error":"invalid_request"}'; END IF;
    IF op='workspace/management' AND NOT identity_row.admin THEN RETURN '{"error":"denied"}'; END IF;

    -- Administration gives project selection for the connection wizard,
    -- never a project membership for cards, preferences or entry.
    SELECT coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name) ORDER BY p.id),'[]')
        INTO projects FROM psina.projects p
        WHERE p.studio_id=identity_row.studio AND p.status='active'
          AND (identity_row.admin OR psina.authorized(p.studio_id,identity_row.actor,p.id,'access.request'));
    IF proj IS NULL AND jsonb_array_length(projects)=1 THEN proj:=projects->0->>'id'; END IF;
    IF proj IS NOT NULL AND NOT EXISTS (SELECT FROM jsonb_array_elements(projects) p WHERE p->>'id'=proj)
    THEN RETURN '{"error":"denied"}'; END IF;
    IF op='workspace' THEN
        result:=jsonb_build_object('projects',projects,'project',proj,'admin',identity_row.admin,
            'person',jsonb_build_object('id',identity_row.actor,'name',identity_row.person_name))
            ||psina.workspace_view(identity_row.studio,identity_row.actor,proj);
    ELSIF op='workspace/management' THEN
        result:=psina.workspace_management(identity_row.studio,proj);
    ELSIF op='workspace/open' THEN
        SELECT v.home INTO target FROM psina.workspace_cards(identity_row.studio,identity_row.actor,proj) v
            WHERE v.installation_id=body->>'installation';
        IF target IS NULL THEN RETURN '{"error":"denied"}'; END IF;
        result:=jsonb_build_object('url',target);
    ELSE
        IF NOT psina.authorized(identity_row.studio,identity_row.actor,proj,'access.request')
        THEN RETURN '{"error":"denied"}'; END IF;
        IF identity_row.mfa NOT BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp()
        THEN RETURN '{"error":"mfa_required"}'; END IF;
        result:=psina.workspace_save(identity_row.studio,identity_row.actor,proj,body,correlation::uuid);
        -- Raising here rolls writes back if serialized edits waited too long.
        IF identity_row.mfa<clock_timestamp()-interval '5 minutes' THEN RAISE SQLSTATE 'P0421'; END IF;
        IF identity_row.deadline<=clock_timestamp() THEN RAISE SQLSTATE 'P0420'; END IF;
        IF NOT psina.authorized(identity_row.studio,identity_row.actor,proj,'access.request')
        THEN RAISE SQLSTATE 'P0422'; END IF;
        RETURN result;
    END IF;
    IF identity_row.deadline<=clock_timestamp() THEN RETURN '{"error":"unauthenticated"}'; END IF;
    RETURN jsonb_build_object('request_id',correlation::uuid,'operation',op,'data',result);
EXCEPTION
    WHEN SQLSTATE 'P0420' THEN RETURN '{"error":"unauthenticated"}';
    WHEN SQLSTATE 'P0421' THEN RETURN '{"error":"mfa_required"}';
    WHEN SQLSTATE 'P0422' THEN RETURN '{"error":"denied"}';
END;
$$;

-- Only installation management crosses this boundary. Registry publishing,
-- native API actions and the independent owner's approval remain on M17.
CREATE FUNCTION psina.workspace_extension(credential bytea,op text,body jsonb,correlation text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    identity_row record;
    result jsonb;
BEGIN
    SELECT * INTO identity_row FROM psina.workspace_session(credential);
    IF NOT FOUND OR identity_row.deadline<=clock_timestamp() THEN RETURN '{"error":"unauthenticated"}'; END IF;
    IF NOT identity_row.admin OR op IS NULL OR op NOT IN ('extensions/installations',
        'extensions/installations/{id}/plan','extensions/installations/{id}/apply',
        'extensions/installations/{id}/status')
    THEN RETURN '{"error":"denied"}'; END IF;
    result:=psina.extension_call(identity_row.verifier,identity_row.csrf,op,body,correlation);
    IF identity_row.deadline<=clock_timestamp() THEN RAISE SQLSTATE 'P0420'; END IF;
    IF NOT psina.extension_admin(identity_row.actor,identity_row.studio) THEN RAISE SQLSTATE 'P0422'; END IF;
    RETURN result;
EXCEPTION
    WHEN SQLSTATE 'P0420' THEN RETURN '{"error":"unauthenticated"}';
    WHEN SQLSTATE 'P0422' THEN RETURN '{"error":"denied"}';
END;
$$;

REVOKE ALL ON FUNCTION psina.workspace_client_guard(),psina.workspace_session(bytea),
    psina.workspace_cards(text,text,text),psina.workspace_view(text,text,text),
    psina.workspace_management(text,text),psina.workspace_save(text,text,text,jsonb,uuid),
    psina.workspace_call(bytea,text,jsonb,text),psina.workspace_extension(bytea,text,jsonb,text)
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.workspace_call(bytea,text,jsonb,text),
    psina.workspace_extension(bytea,text,jsonb,text) TO psina_app;
