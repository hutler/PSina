-- Authorization happens before projection, searching, pagination or checking
-- an optimistic version. These helpers are internal to the trusted dispatcher.
CREATE FUNCTION psina.api_request_visible(actor text,rid text) RETURNS boolean
LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.access_requests r JOIN psina.projects p ON p.id=r.project_id
        JOIN psina.principals h ON h.studio_id=p.studio_id
        JOIN psina.studios s ON s.id=h.studio_id
        WHERE r.id=rid AND p.status='active' AND h.id=actor AND h.kind='human'
          AND h.status='active' AND s.status='active'
          AND (r.principal_id=actor OR psina.authorized(s.id,actor,p.id,'membership.review')
            OR (r.lead_id IS NOT NULL AND psina.can_approve_product(actor,r.installation_id)))
    )
$$;

CREATE FUNCTION psina.api_grant_visible(actor text,gid text) RETURNS boolean
LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.machine_grants g JOIN psina.executors e ON e.executor_id=g.executor_id
        JOIN psina.principals h ON h.studio_id=e.studio_id JOIN psina.studios s ON s.id=h.studio_id
        WHERE g.grant_id::text=gid AND h.id=actor AND h.kind='human'
          AND h.status='active' AND s.status='active'
          AND ((g.kind='agent' AND g.owner_id=actor) OR psina.is_owner(actor))
    )
$$;

-- Project only public fields of a preview. Link IDs, target revisions, internal
-- assignment IDs and product-local roles remain private inputs to plan_hash.
CREATE FUNCTION psina.api_delta(packet jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT jsonb_object_agg(category,coalesce((
        SELECT jsonb_agg(jsonb_build_object('object_type',value->'object_type','object_id',value->'object_id',
            'operation',value->'operation','days',value->'days',
            'supported',value->>'local_role' IS NOT NULL) ORDER BY ordinality)
        FROM jsonb_array_elements(packet->category) WITH ORDINALITY
    ),'[]')) FROM unnest(ARRAY['added','removed','unchanged']) category
$$;

CREATE FUNCTION psina.api_requests(actor text,rid text DEFAULT NULL) RETURNS SETOF jsonb
LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    WITH visible AS MATERIALIZED (
        SELECT r.*,p.name AS project_name,h.display_name,i.product,
            psina.authorized(p.studio_id,actor,p.id,'membership.review') AS lead,
            r.lead_id IS NOT NULL AND psina.can_approve_product(actor,r.installation_id) AS product_owner,
            r.status IN ('draft','review','applying','confirmed') AND r.expires_at<=clock_timestamp() AS expired
        FROM psina.access_requests r JOIN psina.projects p ON p.id=r.project_id
        JOIN psina.principals h ON h.id=r.principal_id JOIN psina.installations i ON i.id=r.installation_id
        WHERE (rid IS NULL OR r.id=rid) AND psina.api_request_visible(actor,r.id)
    )
    SELECT psina.api_delta(r.preview)||jsonb_build_object(
        'id',r.id,'request_id',r.id,'batch_id',r.batch_id,'version',r.version,
        'principal_id',r.principal_id,'display_name',r.display_name,'project_id',r.project_id,
        'project_name',r.project_name,'product',r.product,'installation_id',r.installation_id,
        'profile_id',r.profile_id,'profile_version',r.profile_version,'team_ids',r.team_ids,
        'requested_by',r.requested_by,'lead_id',r.lead_id,'owner_id',r.owner_id,
        'expires_at',r.expires_at,'created_at',r.created_at,'checked_at',r.checked_at,
        'supported',r.preview->'supported','status',CASE WHEN r.expired THEN 'expired' ELSE r.status END,
        'reason',CASE WHEN r.expired THEN 'expired'
                      WHEN r.status='draft' AND r.preview->>'link_id' IS NULL THEN 'link_required'
                      WHEN r.status='unsupported' THEN 'scope_unsupported'
                      WHEN r.status IN ('review','draft') THEN 'pending_review'
                      WHEN r.status IN ('applying','revoking') THEN 'awaiting_confirmation'
                      WHEN r.status='confirmed' THEN 'applied'
                      WHEN r.status='unknown' THEN 'outcome_unknown' ELSE r.status END,
        'actions',array_remove(ARRAY[
            CASE WHEN r.status='review' AND NOT r.expired AND r.lead_id IS NULL
                AND r.lead AND actor<>r.principal_id THEN 'lead' END,
            CASE WHEN r.status='review' AND NOT r.expired AND r.product_owner
                AND actor<>r.principal_id AND actor<>r.lead_id THEN 'owner' END,
            CASE WHEN r.status='review' AND (r.lead OR r.product_owner) THEN 'deny' END,
            CASE WHEN r.status IN ('confirmed','unknown','applying')
                AND (r.lead OR r.product_owner) THEN 'revoke' END],NULL),
        'targets',coalesce((SELECT jsonb_agg(jsonb_build_object('object_type',f.object_type,
            'object_id',f.object_id,'operation',f.operation,'days',f.days)
            ORDER BY f.object_type,f.object_id,f.operation)
            FROM psina.profile_rules f WHERE f.project_id=r.project_id AND f.profile_id=r.profile_id
                AND f.version=r.profile_version AND f.installation_id=r.installation_id),'[]'),
        'decisions',coalesce((SELECT jsonb_agg(jsonb_build_object('decision_id',d.decision_id,
            'actor_id',d.actor_id,'occurred_at',d.occurred_at,'version',d.version,'outcome',d.outcome)
            ORDER BY d.version) FROM psina.access_decisions d WHERE d.request_id=r.id),'[]')
    ) FROM visible r
$$;

CREATE FUNCTION psina.api_safe_params(params jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF params='{}'::jsonb THEN RETURN true; END IF;
    IF jsonb_typeof(params) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
    IF params-'revision'<>'{}'::jsonb OR jsonb_typeof(params->'revision') IS DISTINCT FROM 'number'
       OR params->>'revision' !~ '^(0|[1-9][0-9]{0,15})$' THEN RETURN false; END IF;
    RETURN (params->>'revision')::bigint<=9007199254740991;
END;
$$;

CREATE FUNCTION psina.api_grants(actor text,gid text DEFAULT NULL) RETURNS SETOF jsonb
LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    WITH visible AS MATERIALIZED (
        SELECT g.*,i.product,psina.machine_deadline(g) AS deadline
        FROM psina.machine_grants g JOIN psina.installations i ON i.id=g.installation_id
        WHERE (gid IS NULL OR g.grant_id::text=gid) AND psina.api_grant_visible(actor,g.grant_id::text)
    )
    SELECT jsonb_build_object('id',g.grant_id,'grant_id',g.grant_id,'job_id',g.job_id,'kind',g.kind,
        'product',g.product,'executor_id',g.executor_id,'owner_id',g.owner_id,
        'project_id',g.scope->'project_id','installation_id',g.installation_id,
        'object_type',g.scope->'object_type','object_id',g.scope->'object_id','operation',g.scope->'operation',
        'generation',g.generation,'version',g.generation,'key_version',g.key_version,
        'available',g.uses<g.max_uses AND coalesce(g.deadline>clock_timestamp(),false),
        'status',CASE WHEN g.revoked_at IS NOT NULL THEN 'revoked'
            WHEN g.expires_at<=clock_timestamp() THEN 'expired' WHEN g.uses>=g.max_uses THEN 'exhausted'
            WHEN g.deadline IS NULL OR g.deadline<=clock_timestamp() THEN 'unavailable' ELSE 'active' END,
        'revoked',g.revoked_at IS NOT NULL,'uses',g.uses,'max_uses',g.max_uses,'expires_at',g.expires_at,
        'decisions',coalesce((SELECT jsonb_agg(jsonb_build_object('decision_id',d.decision_id,
            'request_id',d.request_id,'receipt_id',d.receipt_id,'outcome',coalesce(d.outcome,'unknown'),
            'late',d.late,'started_at',d.started_at,'reported_at',d.reported_at)
            ORDER BY d.started_at,d.decision_id) FROM psina.machine_decisions d WHERE d.grant_id=g.grant_id),'[]'),
        'history',coalesce((SELECT jsonb_agg(jsonb_build_object('event_id',a.event_id,'happened_at',a.happened_at,
            'actor_id',a.actor_id,'outcome',a.outcome,'generation',a.generation,
            'decision_id',a.decision_id,'request_id',a.request_id)
            ORDER BY a.happened_at,a.event_id) FROM psina.machine_events a WHERE a.grant_id=g.grant_id),'[]')
    ) || CASE WHEN gid IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('params',
        CASE WHEN psina.api_safe_params(g.scope->'params') AND ((g.kind='agent' AND g.owner_id=actor)
            OR EXISTS (SELECT FROM psina.machine_jobs j WHERE j.job_id=g.job_id AND j.issuer_id=actor))
            THEN g.scope->'params' END) END
    FROM visible g
$$;

-- The trusted dispatcher handles paging after the scoped array is built.
CREATE FUNCTION psina.api_items(actor text,sid uuid,studio text,op text,project text,subject text)
RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    owner boolean:=psina.is_owner(actor);
    admin boolean:=psina.authorized(studio,actor,NULL,'account.manage');
BEGIN
    IF op='people' THEN
        RETURN QUERY SELECT jsonb_build_object('id',h.id,'display_name',h.display_name,
            'status',h.status,'version',h.version)
        FROM psina.principals h WHERE h.studio_id=studio AND h.kind='human'
          AND (subject IS NULL OR subject=h.id)
          AND ((project IS NULL AND (owner OR admin OR h.id=actor))
            OR EXISTS (SELECT FROM psina.memberships m WHERE m.principal_id=h.id
                AND m.project_id IS NOT NULL AND (project IS NULL OR m.project_id=project)
                AND m.status='active' AND m.starts_at<=clock_timestamp()
                AND (m.ends_at IS NULL OR m.ends_at>clock_timestamp())
                AND psina.authorized(studio,actor,m.project_id,
                    CASE WHEN actor=h.id THEN 'access.request' ELSE 'membership.review' END)));
    ELSIF op='projects' THEN
        RETURN QUERY SELECT jsonb_build_object('id',p.id,'name',p.name,'version',p.version,
            'lead',psina.authorized(studio,actor,p.id,'membership.review'))
        FROM psina.projects p WHERE p.studio_id=studio AND p.status='active' AND (project IS NULL OR p.id=project)
          AND psina.authorized(studio,actor,p.id,'access.request')
          AND (subject IS NULL OR subject=actor OR (psina.authorized(studio,actor,p.id,'membership.review')
            AND psina.authorized(studio,subject,p.id,'access.request')));
    ELSIF op='teams' THEN
        RETURN QUERY SELECT jsonb_build_object('id',t.id,'project_id',t.project_id,'name',t.name,
            'version',t.version)
        FROM psina.teams t WHERE t.studio_id=studio AND t.status='active'
          AND (project IS NULL OR t.project_id=project)
          AND (psina.authorized(studio,actor,t.project_id,'membership.review')
            OR ((subject IS NULL OR subject=actor) AND t.id IN (SELECT psina.active_teams(actor))))
          AND (subject IS NULL OR t.id IN (SELECT psina.active_teams(subject)));
    ELSIF op='profiles' THEN
        RETURN QUERY SELECT jsonb_build_object('id',v.profile_id,'project_id',v.project_id,
            'profile_id',v.profile_id,'version',v.version,'author_id',v.author_id,
            'rules',psina.profile_payload(v.project_id,v.profile_id,v.version))
        FROM psina.profile_versions v JOIN psina.projects p ON p.id=v.project_id
        WHERE p.studio_id=studio AND (project IS NULL OR v.project_id=project)
          AND psina.authorized(studio,actor,p.id,'access.request')
          AND (subject IS NULL OR subject=actor OR (psina.authorized(studio,actor,p.id,'membership.review')
            AND psina.authorized(studio,subject,p.id,'access.request')));
    ELSIF op='requests' THEN
        RETURN QUERY SELECT x FROM psina.api_requests(actor) x
            WHERE (project IS NULL OR x->>'project_id'=project)
              AND (subject IS NULL OR x->>'principal_id'=subject);
    ELSIF op='rights' THEN
        RETURN QUERY SELECT value FROM jsonb_array_elements(psina.access_matrix(actor,project,subject)->'rights');
    ELSIF op='sessions' THEN
        IF project IS NOT NULL OR (subject IS NOT NULL AND actor<>subject) THEN RETURN; END IF;
        RETURN QUERY SELECT jsonb_build_object('id',s.id,'created',s.created,'last',s.seen,
            'current',s.id=sid,'method',coalesce(s.external_source,'local'),'source',s.source,
            'browser',CASE WHEN s.browser LIKE '%Firefox/%' THEN 'Firefox'
                WHEN s.browser LIKE '%Edg/%' THEN 'Edge' WHEN s.browser LIKE '%Chrome/%' THEN 'Chrome'
                WHEN s.browser LIKE '%Safari/%' THEN 'Safari' ELSE 'Other' END)
        FROM psina.sessions s WHERE s.principal_id=actor AND s.epoch=psina.live_epoch(actor)
          AND psina.session_allowed(s.id) AND s.created>clock_timestamp()-interval '8 hours'
          AND s.seen>clock_timestamp()-interval '30 minutes';
    ELSIF op IN ('installations','links') THEN
        IF subject IS NOT NULL AND actor<>subject THEN RETURN; END IF;
        RETURN QUERY
        WITH visible AS MATERIALIZED (
            SELECT i.id,i.product,i.adapter_version,i.status,i.version,
                s.last_contact,s.last_sync,s.mode,s.sequence,s.last_ack,s.pending_since,
                r.revoked,r.contract_version,l.id AS link_id,l.status AS link_status,
                CASE WHEN op='links' AND i.status='active' AND NOT r.revoked AND l.status='active'
                    AND s.sequence=s.last_ack AND (s.mode='managed' OR (s.mode='pilot' AND l.local_id=ANY(s.pilot)))
                    AND EXISTS (SELECT FROM psina.access_grants g JOIN psina.access_requests q ON q.id=g.request_id
                        WHERE g.link_id=l.id AND q.principal_id=actor AND q.installation_id=i.id
                        AND (project IS NULL OR project=q.project_id) AND psina.grant_live(g.id))
                    THEN (SELECT substring(c.redirect_uri FROM '^https://[a-zA-Z0-9.:-]+/') FROM psina.oidc_clients c
                        WHERE c.client_id=s.client_id AND c.kind='web' AND c.enabled) END AS home,
                (owner OR admin OR psina.can_approve_product(actor,i.id)) AS manage
            FROM psina.installations i LEFT JOIN psina.adapter_streams s ON s.installation_id=i.id
            LEFT JOIN psina.adapter_registry r ON r.installation_id=i.id
            LEFT JOIN psina.links l ON l.installation_id=i.id AND l.principal_id=actor AND l.status<>'revoked'
            WHERE i.studio_id=studio AND (
                (project IS NULL AND (owner OR admin OR l.id IS NOT NULL OR psina.can_approve_product(actor,i.id)))
                OR EXISTS (SELECT FROM psina.project_maps m WHERE m.installation_id=i.id AND m.status='active'
                    AND (project IS NULL OR m.project_id=project)
                    AND psina.authorized(studio,actor,m.project_id,'access.request')))
        )
        SELECT CASE WHEN op='links' THEN jsonb_build_object(
            'id',coalesce(v.link_id,v.id),'installation_id',v.id,'product',v.product,
            'status',coalesce(v.link_status,'missing'),'reason',CASE
                WHEN v.status<>'active' OR v.revoked THEN 'installation_disabled'
                WHEN v.link_status IS NULL THEN 'link_required'
                WHEN v.link_status<>'active' THEN 'link_inactive' ELSE 'linked' END)
                || CASE WHEN v.home IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('home',v.home) END
        ELSE jsonb_build_object('id',v.id,'product',v.product,'adapter_version',v.adapter_version,
            'status',v.status,'version',v.version) || CASE WHEN v.manage THEN jsonb_build_object(
            'last_contact',v.last_contact,'last_sync',v.last_sync,'mode',v.mode,
            'waiting',coalesce(v.sequence>v.last_ack,false),
            'overdue',coalesce(v.pending_since<=clock_timestamp()-interval '10 seconds',false),
            'reason',CASE WHEN v.revoked THEN 'certificate_revoked'
                WHEN v.contract_version IS NULL THEN 'not_registered'
                WHEN v.pending_since<=clock_timestamp()-interval '10 seconds' THEN 'ack_timeout'
                WHEN v.sequence>v.last_ack AND EXISTS (SELECT FROM psina.adapter_events a
                    WHERE a.installation_id=v.id AND a.sequence=v.sequence AND a.sent_at IS NOT NULL)
                    THEN 'outcome_unknown'
                WHEN v.sequence>v.last_ack THEN 'awaiting_poll' WHEN v.last_contact IS NULL THEN 'never_connected'
                WHEN v.last_contact<=clock_timestamp()-interval '10 seconds' THEN 'offline'
                ELSE 'synchronized' END) ELSE '{}'::jsonb END END
        FROM visible v;
    ELSIF op='executors' THEN
        IF project IS NOT NULL THEN RETURN; END IF;
        RETURN QUERY SELECT jsonb_build_object('id',e.executor_id,'executor_id',e.executor_id,
            'owner_id',e.owner_id,'kind',e.kind,'version',e.version,'active',e.active,
            'review_required',e.review_required OR (e.kind IN ('service','builder')
                AND e.reviewed_at<=clock_timestamp()-interval '30 days'),'reviewed_at',e.reviewed_at)
        FROM psina.executors e WHERE e.studio_id=studio AND (owner OR e.owner_id=actor)
          AND (subject IS NULL OR subject=e.owner_id);
    ELSIF op='grants' THEN
        RETURN QUERY SELECT x FROM psina.api_grants(actor) x WHERE (project IS NULL OR x->>'project_id'=project)
            AND (subject IS NULL OR x->>'owner_id'=subject);
    ELSIF op='audit' THEN
        RETURN QUERY SELECT jsonb_build_object('id',d.decision_id,'request_id',d.request_id,
            'project_id',r.project_id,'actor_id',d.actor_id,'action','access.'||d.outcome,
            'occurred_at',d.occurred_at,'version',d.version)
        FROM psina.access_decisions d JOIN psina.access_requests r ON r.id=d.request_id
        WHERE psina.api_request_visible(actor,r.id) AND (project IS NULL OR r.project_id=project)
            AND (subject IS NULL OR subject=r.principal_id)
        UNION ALL
        SELECT jsonb_build_object('id',a.event_id,'request_id',a.request_id,'grant_id',a.grant_id,
            'project_id',a.project_id,'actor_id',a.actor_id,'action','machine.'||a.outcome,
            'occurred_at',a.happened_at,'generation',a.generation)
        FROM psina.machine_audit a WHERE psina.api_grant_visible(actor,a.grant_id::text)
            AND (project IS NULL OR a.project_id=project) AND (subject IS NULL OR subject=a.owner_id)
        UNION ALL
        SELECT jsonb_build_object('id',e.id,'actor_id',e.actor_id,'action',e.action,
            'occurred_at',e.happened_at,'reason',e.reason)
        FROM psina.auth_events e JOIN psina.principals h ON h.id=coalesce(e.actor_id,e.target_id)
        WHERE project IS NULL AND h.studio_id=studio AND (e.actor_id=actor OR e.target_id=actor OR admin)
            AND (subject IS NULL OR e.actor_id=subject OR e.target_id=subject)
        UNION ALL
        SELECT jsonb_build_object('id',a.audit_id,'action',a.operation,'outcome',a.outcome,
            'actor_id',a.actor_id,'occurred_at',a.recorded_at,'project_id',a.project_id,'reason',a.reason)
        FROM psina.audit_log a WHERE a.studio_id=studio AND (project IS NULL OR project=a.project_id)
            AND (subject IS NULL OR subject=a.actor_id)
            AND ((a.project_id IS NULL AND (admin OR actor=a.actor_id))
               OR (a.project_id IS NOT NULL AND psina.authorized(studio,actor,a.project_id,'membership.review')));
    ELSE
        RAISE EXCEPTION 'invalid_request';
    END IF;
END;
$$;

-- Compare and apply the exact same snapshot. No draft or decision record is
-- written by preview. Include removals from products absent in the new version.
CREATE FUNCTION psina.api_plan(actor text,studio text,body jsonb,applying boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    project text:=body->>'project';
    profile text:=body->>'profile';
    who text:=body->>'subject';
    revision bigint;
    teams text[];
    deadline timestamptz;
    inst text;
    raw jsonb;
    private_inputs jsonb:='[]';
    results jsonb:='[]';
    plan_hash text;
    batch jsonb;
    draft jsonb;
    card jsonb;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['project','profile','version','subject','teams','expires']
        ||CASE WHEN applying THEN ARRAY['plan_hash'] ELSE ARRAY[]::text[] END,ARRAY['version','teams'])
       OR jsonb_typeof(body->'version') IS DISTINCT FROM 'number'
       OR body->>'version' !~ '^[1-9][0-9]{0,15}$'
       OR jsonb_typeof(body->'teams') IS DISTINCT FROM 'array'
       OR (applying AND body->>'plan_hash' !~ '^[0-9a-f]{64}$')
       OR body->>'expires' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
    THEN RAISE EXCEPTION 'invalid_request'; END IF;
    IF jsonb_array_length(body->'teams')>32 OR EXISTS (
        SELECT FROM jsonb_array_elements(body->'teams') x
        WHERE jsonb_typeof(x)<>'string' OR (x #>> '{}') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$')
    THEN RAISE EXCEPTION 'invalid_request'; END IF;
    SELECT ARRAY(SELECT DISTINCT value FROM jsonb_array_elements_text(body->'teams') ORDER BY value) INTO teams;
    deadline:=(body->>'expires')::timestamptz;
    IF deadline<=clock_timestamp() OR deadline>clock_timestamp()+interval '10 years'
       OR cardinality(teams)<>jsonb_array_length(body->'teams') THEN RAISE EXCEPTION 'invalid_request'; END IF;
    PERFORM FROM psina.projects WHERE id=project AND studio_id=studio AND status='active' FOR UPDATE;
    IF NOT FOUND OR NOT (psina.authorized(studio,actor,project,'membership.review')
            OR (who=actor AND psina.authorized(studio,actor,project,'access.request')))
       OR (who=actor AND EXISTS(SELECT t FROM unnest(teams) t EXCEPT SELECT psina.active_teams(who)))
    THEN RETURN NULL; END IF;
    SELECT max(v.version) INTO revision FROM psina.profile_versions v
        WHERE v.project_id=project AND v.profile_id=profile;
    IF revision IS NULL THEN RETURN NULL; END IF;
    IF revision<>(body->>'version')::bigint THEN RAISE EXCEPTION 'stale_version'; END IF;
    PERFORM FROM psina.teams t WHERE t.id=ANY(teams) AND t.project_id=project FOR SHARE;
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
        PERFORM FROM psina.access_targets WHERE installation_id=inst AND project_id=project FOR SHARE;
        raw:=psina.access_preview(who,project,profile,revision,inst,teams,NULL);
        private_inputs:=private_inputs||jsonb_build_object('installation',inst,'snapshot',raw);
        results:=results||(psina.api_delta(raw)||jsonb_build_object('installation_id',inst,'product',raw->'product',
            'supported',raw->'supported','reason',CASE WHEN raw->>'link_id' IS NULL THEN 'link_required'
            WHEN raw->'supported'='false' THEN 'scope_unsupported' ELSE 'ready' END));
    END LOOP;
    plan_hash:=encode(sha256(convert_to(jsonb_build_array(actor,body-'plan_hash',private_inputs)::text,'UTF8')),'hex');
    IF NOT applying THEN RETURN jsonb_build_object('plan_hash',plan_hash,'requests',results); END IF;
    IF plan_hash<>body->>'plan_hash' THEN RAISE EXCEPTION 'stale_version'; END IF;
    batch:=psina.draft_access(actor,who,project,profile,revision,teams,deadline);
    IF jsonb_array_length(batch->'requests')<>jsonb_array_length(private_inputs)
    THEN RAISE EXCEPTION 'stale_version'; END IF;
    results:='[]';
    FOR draft IN SELECT value FROM jsonb_array_elements(batch->'requests') LOOP
        -- A changed interval between preview and draft invalidates the batch.
        IF NOT EXISTS (SELECT FROM jsonb_array_elements(private_inputs) v
            WHERE v->>'installation'=draft->>'installation_id' AND v->'snapshot'=draft->'preview')
        THEN RAISE EXCEPTION 'stale_version'; END IF;
        IF draft->'preview'->>'link_id' IS NOT NULL THEN
            PERFORM psina.decide_access(actor,draft->>'id',1,'submit');
        END IF;
        SELECT x INTO STRICT card FROM psina.api_requests(actor,draft->>'id') x;
        results:=results||card;
    END LOOP;
    RETURN jsonb_build_object('batch_id',batch->'batch_id','requests',results);
END;
$$;

CREATE FUNCTION psina.api_policy(actor text,sid uuid,op text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    studio text;
    target text:=body->>'id';
    project text:=body->>'project';
    query text:=body->>'search';
    result jsonb;
    item jsonb;
    v bigint;
    choice text;
    machine psina.machine_grants;
    request psina.access_requests;
BEGIN
    SELECT p.studio_id INTO studio FROM psina.principals p JOIN psina.sessions s ON s.principal_id=p.id
        WHERE p.id=actor AND s.id=sid AND s.epoch=psina.live_epoch(actor) AND psina.session_allowed(sid)
          AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes';
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF jsonb_typeof(body) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'invalid_request'; END IF;

    IF op='whoami' AND body='{}' THEN
        RETURN (SELECT jsonb_build_object('id',actor,'studio_id',studio,'login',l.login,
            'display_name',p.display_name,'owner',psina.is_owner(actor),
            'admin',psina.authorized(studio,actor,NULL,'account.manage'),
            'lead',EXISTS(SELECT FROM psina.projects h WHERE h.studio_id=studio
                AND psina.authorized(studio,actor,h.id,'membership.review')),
            'product_owner',EXISTS(SELECT FROM psina.product_owners o WHERE o.principal_id=actor
                AND psina.can_approve_product(actor,o.installation_id)))
            FROM psina.local_accounts l JOIN psina.principals p ON p.id=l.principal_id WHERE p.id=actor);
    ELSIF op IN ('people','teams','projects','profiles','requests','installations','links',
                 'sessions','grants','audit','rights','executors') THEN
        IF body-ARRAY['project','subject','search']<>'{}' OR EXISTS (
            SELECT FROM jsonb_each(body) f WHERE jsonb_typeof(f.value)<>'string')
        THEN RAISE EXCEPTION 'invalid_request'; END IF;
        SELECT coalesce(jsonb_agg(x ORDER BY x->>'id' COLLATE "C",x->>'project_id' COLLATE "C",
            (x->>'version')::bigint DESC),'[]') INTO result
        FROM psina.api_items(actor,sid,studio,op,project,body->>'subject') x
        WHERE query IS NULL OR query='' OR EXISTS (SELECT FROM jsonb_each_text(x) f
            WHERE strpos(lower(f.value COLLATE pg_unicode_fast),lower(query COLLATE pg_unicode_fast))>0);
        RETURN result;
    ELSIF op IN ('requests/get','grants/get') THEN
        IF NOT psina.adapter_fields(body,ARRAY['id']) THEN RAISE EXCEPTION 'invalid_request'; END IF;
        IF op='requests/get' THEN SELECT x INTO result FROM psina.api_requests(actor,target) x;
        ELSE SELECT x INTO result FROM psina.api_grants(actor,target) x; END IF;
        RETURN result;
    ELSIF op IN ('requests/preview','requests/apply') THEN
        RETURN psina.api_plan(actor,studio,body,op='requests/apply');
    ELSIF op='projects/create' AND psina.adapter_fields(body,ARRAY['id','name']) THEN
        IF NOT psina.create_project(actor,target,body->>'name') THEN RETURN NULL; END IF;
        RETURN jsonb_build_object('id',target,'name',body->'name','version',1);
    ELSIF op='teams/create' AND psina.adapter_fields(body,ARRAY['id','name','project']) THEN
        IF NOT psina.create_team(actor,project,target,body->>'name') THEN RETURN NULL; END IF;
        RETURN jsonb_build_object('id',target,'project_id',project,'name',body->'name','version',1);
    ELSIF op='grants/issue' THEN
        IF NOT psina.adapter_fields(body,ARRAY['executor_id','version','targets','confirm','idempotency_key'],
                ARRAY['version','targets','confirm'])
           OR jsonb_typeof(body->'targets') IS DISTINCT FROM 'array'
           OR jsonb_typeof(body->'version') IS DISTINCT FROM 'number'
           OR body->>'version' !~ '^[1-9][0-9]{0,15}$'
        THEN RAISE EXCEPTION 'invalid_request'; END IF;
        IF EXISTS (SELECT FROM jsonb_array_elements(body->'targets') f WHERE NOT psina.api_safe_params(f->'params'))
        THEN RAISE EXCEPTION 'invalid_request'; END IF;
        SELECT e.version INTO v FROM psina.executors e
            WHERE e.executor_id=body->>'executor_id' AND e.studio_id=studio AND e.active
              AND ((e.kind='agent' AND e.owner_id=actor)
                OR (e.kind IN ('service','builder') AND psina.is_owner(actor))) FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
        IF v<>(body->>'version')::bigint THEN RAISE EXCEPTION 'stale_version'; END IF;
        result:=psina.delegation_command(actor,sid,body||jsonb_build_object('action','issue'));
        IF result IS NULL THEN RETURN NULL; END IF;
        SELECT jsonb_agg(g ORDER BY f.ordinality) INTO item
            FROM jsonb_array_elements(result->'grants') WITH ORDINALITY AS f
            CROSS JOIN LATERAL psina.api_grants(actor,f.value->>'grant_id') g;
        RETURN jsonb_build_object('job_id',result->'job_id','grants',item,'issued_at',result->'issued_at');
    END IF;

    IF jsonb_typeof(body->'expected_version') IS DISTINCT FROM 'number'
       OR body->>'expected_version' !~ '^(0|[1-9][0-9]{0,15})$'
    THEN RAISE EXCEPTION 'invalid_request'; END IF;
    v:=(body->>'expected_version')::bigint;
    IF v>9007199254740991 THEN RAISE EXCEPTION 'invalid_request'; END IF;
    IF op='profiles/publish' AND psina.adapter_fields(body,
        ARRAY['project','profile','expected_version','rules'],ARRAY['expected_version','rules']) THEN
        PERFORM FROM psina.projects WHERE id=project AND studio_id=studio AND status='active' FOR UPDATE;
        IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'team.manage') THEN RETURN NULL; END IF;
        IF v<>(SELECT coalesce(max(version),0) FROM psina.profile_versions
            WHERE project_id=project AND profile_id=body->>'profile') THEN RAISE EXCEPTION 'stale_version'; END IF;
        v:=psina.publish_profile(actor,project,body->>'profile',v,body->'rules');
        IF v IS NULL THEN RAISE EXCEPTION 'invalid_request'; END IF;
        RETURN jsonb_build_object('id',body->'profile','profile_id',body->'profile','project_id',project,'version',v);
    ELSIF op IN ('requests/approve','requests/deny','requests/revoke') THEN
        IF NOT psina.adapter_fields(body,ARRAY['id','expected_version'] ||
            CASE WHEN op='requests/approve' THEN ARRAY['stage'] ELSE ARRAY[]::text[] END,ARRAY['expected_version'])
           OR (op='requests/approve' AND body->>'stage' NOT IN ('lead','owner'))
        THEN RAISE EXCEPTION 'invalid_request'; END IF;
        IF NOT psina.api_request_visible(actor,target) THEN RETURN NULL; END IF;
        request:=psina.request_lock(target);
        IF NOT psina.api_request_visible(actor,target) THEN RETURN NULL; END IF;
        IF request.version<>v THEN RAISE EXCEPTION 'stale_version'; END IF;
        choice:=CASE op WHEN 'requests/approve' THEN body->>'stage'
            WHEN 'requests/deny' THEN 'deny' ELSE 'revoke' END;
        PERFORM psina.decide_access(actor,target,v,choice);
        SELECT x INTO STRICT result FROM psina.api_requests(actor,target) x;
        RETURN result;
    ELSIF op='grants/revoke' AND psina.adapter_fields(body,ARRAY['id','expected_version'],ARRAY['expected_version']) THEN
        IF NOT psina.api_grant_visible(actor,target) THEN RETURN NULL; END IF;
        SELECT * INTO STRICT machine FROM psina.machine_grants WHERE grant_id::text=target FOR UPDATE;
        IF machine.generation<>v THEN RAISE EXCEPTION 'stale_version'; END IF;
        IF psina.delegation_command(actor,sid,jsonb_build_object(
            'action','revoke','grant_id',target,'generation',v)) IS NULL THEN RETURN NULL; END IF;
        SELECT x INTO STRICT result FROM psina.api_grants(actor,target) x;
        RETURN result;
    END IF;
    RAISE EXCEPTION 'invalid_request';
EXCEPTION
    WHEN raise_exception THEN
        IF SQLERRM IN ('stale_version','invalid_request') THEN RAISE; END IF;
        IF SQLERRM IN ('stale access input','version conflict') THEN RAISE EXCEPTION 'stale_version'; END IF;
        RETURN NULL;
    WHEN no_data_found OR too_many_rows THEN RETURN NULL;
    WHEN data_exception OR check_violation THEN RAISE EXCEPTION 'invalid_request';
END;
$$;

REVOKE ALL ON FUNCTION psina.api_request_visible(text,text),psina.api_grant_visible(text,text),
    psina.api_delta(jsonb),psina.api_requests(text,text),psina.api_safe_params(jsonb),
    psina.api_grants(text,text),psina.api_items(text,uuid,text,text,text,text),
    psina.api_plan(text,text,jsonb,boolean),psina.api_policy(text,uuid,text,jsonb)
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
