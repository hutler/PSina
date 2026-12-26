-- One consent may name several targets. Each grant pins the exact authority
-- it was derived from. A new membership, key or mode is a different authority.
CREATE TABLE psina.machine_jobs (
    job_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    executor_id text COLLATE "C" NOT NULL REFERENCES psina.executors(executor_id),
    idempotency_key uuid NOT NULL,
    consent jsonb NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(issuer_id,idempotency_key)
);
CREATE SEQUENCE psina.grant_generation MAXVALUE 9007199254740991;
CREATE TABLE psina.machine_grants (
    grant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL REFERENCES psina.machine_jobs(job_id),
    ordinal integer NOT NULL,
    executor_id text COLLATE "C" NOT NULL REFERENCES psina.executors(executor_id),
    kind text NOT NULL CHECK(kind IN ('agent','service','builder')),
    owner_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    key_version bigint NOT NULL,
    session_id uuid,
    parent_id text COLLATE "C" REFERENCES psina.access_grants(id),
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.adapter_streams(installation_id),
    inventory_id uuid NOT NULL,
    map_id text COLLATE "C" NOT NULL REFERENCES psina.project_maps(id),
    map_version bigint NOT NULL,
    target_revision uuid NOT NULL,
    scope jsonb NOT NULL,
    generation bigint NOT NULL DEFAULT nextval('psina.grant_generation'),
    expires_at timestamptz NOT NULL,
    max_uses integer NOT NULL CHECK(max_uses>0),
    uses integer NOT NULL DEFAULT 0 CHECK(uses>=0 AND uses<=max_uses),
    revoked_at timestamptz,
    UNIQUE(job_id,ordinal),
    CHECK ((session_id IS NOT NULL)=(kind='agent') AND (parent_id IS NOT NULL)=(kind='agent'))
);
CREATE INDEX delegated_session ON psina.machine_grants(session_id) WHERE revoked_at IS NULL;
CREATE INDEX delegated_parent ON psina.machine_grants(parent_id) WHERE revoked_at IS NULL;
CREATE INDEX delegated_executor ON psina.machine_grants(executor_id) WHERE revoked_at IS NULL;
CREATE TABLE psina.machine_events (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    happened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    grant_id uuid NOT NULL REFERENCES psina.machine_grants(grant_id),
    decision_id uuid,
    request_id uuid,
    actor_id text COLLATE "C" REFERENCES psina.principals(id),
    outcome text NOT NULL,
    generation bigint NOT NULL
);
-- Neither raw parameters, public keys nor session IDs enter the audit view.
CREATE VIEW psina.machine_audit AS
    SELECT a.*,g.job_id,j.issuer_id,g.owner_id,g.executor_id,g.kind,g.installation_id,
        g.scope->>'project_id' AS project_id,g.scope->>'object_type' AS object_type,
        g.scope->>'object_id' AS object_id,g.scope->>'operation' AS operation
    FROM psina.machine_events a JOIN psina.machine_grants g USING(grant_id)
    JOIN psina.machine_jobs j USING(job_id);
REVOKE ALL ON psina.machine_jobs,psina.machine_grants,psina.machine_events,psina.machine_audit,
    psina.grant_generation FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT SELECT ON psina.machine_audit TO psina_auditor;

CREATE FUNCTION psina.machine_deadline(g psina.machine_grants) RETURNS timestamptz
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    mode_row psina.adapter_streams;
    deadline timestamptz;
BEGIN
    IF g.revoked_at IS NOT NULL OR g.expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
    SELECT s.* INTO mode_row FROM psina.adapter_streams s
    JOIN psina.adapter_registry c USING(installation_id)
    JOIN psina.installations i ON i.id=s.installation_id
    JOIN psina.executors x ON x.executor_id=g.executor_id AND x.studio_id=i.studio_id
    JOIN psina.principals p ON p.id=x.executor_id
    JOIN psina.project_maps m ON m.id=g.map_id AND m.version=g.map_version
    JOIN psina.projects q ON q.id=m.project_id
    JOIN psina.access_targets t ON t.project_id=q.id AND t.installation_id=i.id
    WHERE s.installation_id=g.installation_id AND s.inventory_id=g.inventory_id
        AND s.mode<>'standalone' AND s.last_ack=s.sequence
        AND NOT c.revoked AND i.status='active' AND p.status='active' AND q.status='active'
        AND m.status='active' AND m.installation_id=i.id AND m.project_id=g.scope->>'project_id'
        AND NOT EXISTS (SELECT FROM psina.project_maps other WHERE other.installation_id=i.id
            AND other.project_id=q.id AND other.status='active' AND other.id<>m.id)
        AND t.generation=g.target_revision AND t.local_role IS NOT NULL
        AND t.operation=g.scope->>'operation' AND t.object_id=g.scope->>'object_id'
        AND t.object_type=g.scope->>'object_type'
        AND x.kind=g.kind AND x.active AND x.version=g.key_version
        AND (x.kind<>'agent' OR x.owner_id=g.owner_id)
    FOR SHARE OF x,p,i,m,q,t,c;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF g.kind<>'agent' THEN
        IF mode_row.mode='managed' THEN RETURN g.expires_at; END IF;
        RETURN NULL;
    END IF;
    SELECT least(g.expires_at,a.ends_at,r.expires_at,b.ends_at,s.created+interval '8 hours',
        s.external_auth+interval '8 hours',s.seen+interval '30 minutes')
    INTO deadline FROM psina.access_grants a JOIN psina.access_requests r ON r.id=a.request_id
    JOIN psina.memberships b ON b.id=a.membership_id JOIN psina.links l ON l.id=a.link_id
    JOIN psina.sessions s ON s.id=g.session_id AND s.principal_id=r.principal_id
    WHERE a.id=g.parent_id AND a.map_id=g.map_id AND r.principal_id=g.owner_id
        AND psina.grant_live(a.id) AND psina.session_allowed(s.id) AND s.epoch=psina.live_epoch(g.owner_id)
        AND (mode_row.mode='managed' OR l.local_id=ANY(mode_row.pilot))
    FOR SHARE OF a,b,l,r,s;
    RETURN deadline;
END;
$$;

CREATE FUNCTION psina.issue_machine(actor text,sid uuid,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    e psina.executors;
    job psina.machine_jobs;
    g psina.machine_grants;
    target jsonb;
    scope_body jsonb;
    parent text;
    t record;
    n integer:=0;
    until_time timestamptz;
    max_seconds integer;
    seconds integer;
    limit_count integer;
    issue_key uuid;
    answer jsonb;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','executor_id','version','targets','confirm','idempotency_key'],
          ARRAY['version','targets','confirm']) OR body->'confirm' IS DISTINCT FROM 'true'::jsonb
       OR jsonb_typeof(body->'targets')<>'array' OR jsonb_array_length(body->'targets') NOT BETWEEN 1 AND 16
    THEN RETURN NULL; END IF;
    issue_key:=(body->>'idempotency_key')::uuid;
    SELECT x.* INTO STRICT e FROM psina.executors x JOIN psina.principals h ON h.studio_id=x.studio_id
        WHERE h.id=actor AND x.executor_id=body->>'executor_id' AND x.active
            AND to_jsonb(x.version)=body->'version' AND x.kind<>'installer' FOR SHARE OF x;
    IF e.kind='agent' THEN
        IF e.owner_id<>actor THEN RETURN NULL; END IF;
        max_seconds:=28800;
    ELSE
        IF NOT psina.is_owner(actor) OR e.review_required OR e.reviewed_at<=clock_timestamp()-interval '30 days'
        THEN RETURN NULL; END IF;
        max_seconds:=2592000;
    END IF;
    INSERT INTO psina.machine_jobs(issuer_id,executor_id,idempotency_key,consent)
        VALUES(actor,e.executor_id,issue_key,body) ON CONFLICT DO NOTHING RETURNING * INTO job;
    IF NOT FOUND THEN
        SELECT * INTO STRICT job FROM psina.machine_jobs WHERE issuer_id=actor AND idempotency_key=issue_key;
        IF job.consent<>body THEN RETURN NULL; END IF;
    ELSE
        FOR target IN SELECT value FROM jsonb_array_elements(body->'targets') LOOP
            n:=n+1;
            target:=jsonb_build_object('seconds',900,'max_uses',1)||target;
            IF NOT psina.adapter_fields(target,ARRAY['installation','project_id','object_type','object_id',
                'operation','params','seconds','max_uses'],ARRAY['params','seconds','max_uses'])
                OR jsonb_typeof(target->'params')<>'object'
                OR jsonb_typeof(target->'seconds')<>'number' OR jsonb_typeof(target->'max_uses')<>'number'
                OR target->>'seconds' !~ '^[1-9][0-9]{0,6}$' OR target->>'max_uses' !~ '^[1-9][0-9]{0,8}$'
            THEN RAISE EXCEPTION 'invalid target'; END IF;
            seconds:=(target->>'seconds')::integer;
            limit_count:=(target->>'max_uses')::integer;
            IF seconds>max_seconds OR (e.kind='builder')<>(target->>'operation'='channel.package')
            THEN RAISE EXCEPTION 'invalid authority'; END IF;
            scope_body:=target-ARRAY['seconds','max_uses'];
            SELECT m.id AS map_id,m.version AS map_version,a.generation,s.inventory_id INTO STRICT t
            FROM psina.access_targets a JOIN psina.installations i ON i.id=a.installation_id
            JOIN psina.project_maps m ON m.installation_id=i.id AND m.project_id=a.project_id
            JOIN psina.adapter_streams s ON s.installation_id=i.id
            WHERE i.studio_id=e.studio_id AND m.status='active'
                AND a.installation_id=target->>'installation' AND a.project_id=target->>'project_id'
                AND a.object_type=target->>'object_type' AND a.object_id=target->>'object_id'
                AND a.operation=target->>'operation' AND a.local_role IS NOT NULL
                AND psina.profile_operation(i.product,a.object_type,a.operation)
            FOR SHARE OF m,a,s;
            parent:=NULL;
            until_time:=job.issued_at+seconds*interval '1 second';
            IF e.kind='agent' THEN
                SELECT a.id,least(until_time,a.ends_at,b.ends_at,r.expires_at,s.created+interval '8 hours',
                    s.external_auth+interval '8 hours',s.seen+interval '30 minutes')
                INTO STRICT parent,until_time
                FROM psina.access_grants a JOIN psina.access_requests r ON r.id=a.request_id
                JOIN psina.memberships b ON b.id=a.membership_id JOIN psina.sessions s ON s.id=sid
                WHERE r.principal_id=actor AND r.installation_id=target->>'installation'
                    AND a.map_id=t.map_id AND a.target_revision=t.generation AND psina.grant_live(a.id)
                    AND a.object_type=target->>'object_type' AND a.object_id=target->>'object_id'
                    AND a.operation=target->>'operation'
                ORDER BY least(a.ends_at,b.ends_at,r.expires_at) DESC,a.id LIMIT 1 FOR SHARE OF a,b,r;
            ELSE
                until_time:=least(until_time,e.reviewed_at+interval '30 days');
            END IF;
            INSERT INTO psina.machine_grants(job_id,ordinal,executor_id,kind,owner_id,key_version,session_id,
                parent_id,installation_id,inventory_id,map_id,map_version,target_revision,scope,expires_at,max_uses)
            VALUES(job.job_id,n,e.executor_id,e.kind,e.owner_id,e.version,CASE WHEN e.kind='agent' THEN sid END,
                parent,target->>'installation',t.inventory_id,t.map_id,t.map_version,t.generation,
                scope_body,until_time,limit_count) RETURNING * INTO g;
            IF NOT coalesce(psina.machine_deadline(g)>clock_timestamp(),false)
            THEN RAISE EXCEPTION 'inactive target'; END IF;
            INSERT INTO psina.machine_events(grant_id,actor_id,outcome,generation)
                VALUES(g.grant_id,actor,'issued',g.generation);
        END LOOP;
    END IF;
    SELECT jsonb_agg(d.scope||jsonb_build_object('grant_id',d.grant_id,'generation',d.generation,
        'version',d.key_version,'executor_id',d.executor_id,
        'expires_at',d.expires_at,'max_uses',d.max_uses,'revoked',d.revoked_at IS NOT NULL)
        ORDER BY d.ordinal) INTO answer FROM psina.machine_grants d WHERE d.job_id=job.job_id;
    RETURN jsonb_build_object('ok',true,'job_id',job.job_id,'issued_at',job.issued_at,'grants',answer);
END;
$$;
REVOKE ALL ON FUNCTION psina.issue_machine(text,uuid,jsonb),psina.machine_deadline(psina.machine_grants)
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
