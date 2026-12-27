-- Local candidate for smelter.m10.v1. New roles are machine executors only.
-- No principal, target, key or grant is inferred from an existing installation.
ALTER TABLE psina.executors DROP CONSTRAINT executors_kind_check,
    ADD CHECK(kind IN ('agent','service','builder','installer','worker','publisher')),
    ADD COLUMN proof_installation text COLLATE "C" REFERENCES psina.installations(id);
ALTER TABLE psina.machine_grants DROP CONSTRAINT machine_grants_kind_check,
    ADD CHECK(kind IN ('agent','service','builder','worker','publisher'));

CREATE OR REPLACE FUNCTION psina.executor_owner_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.kind='human' THEN
        WITH affected AS (
            UPDATE psina.executors SET review_required=true
            WHERE owner_id=NEW.id AND kind IN ('service','builder','worker','publisher') AND disabled_at IS NULL
            RETURNING executor_id,owner_id
        )
        INSERT INTO psina.executor_reviews(executor_id,owner_id,reason)
            SELECT executor_id,owner_id,'owner_inactive' FROM affected;
    ELSE
        UPDATE psina.executors SET owner_id=NEW.owner_id,review_required=true
            WHERE executor_id=NEW.id AND kind IN ('service','builder','worker','publisher') AND disabled_at IS NULL;
        IF FOUND THEN
            INSERT INTO psina.executor_reviews(executor_id,owner_id,reason)
                VALUES(NEW.id,NEW.owner_id,'owner_changed');
        ELSIF EXISTS (SELECT FROM psina.executors WHERE executor_id=NEW.id) THEN
            RAISE EXCEPTION 'fixed executor owner' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION psina.executor_admin(actor text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    command text:=body->>'action';
    proposed_key text:=body->>'public_key';
    contact text:=body->>'owner';
    category text:=body->>'kind';
    studio text;
    id_new text;
    e psina.executors;
    approval_time timestamptz;
BEGIN
    SELECT p.studio_id INTO studio FROM psina.principals p JOIN psina.studios s ON s.id=p.studio_id
    WHERE p.id=actor AND p.kind='human' AND p.status='active' AND s.status='active' FOR SHARE OF p,s;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF command='register' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','kind','owner','public_key'])
           OR category NOT IN ('agent','service','builder','worker','publisher','installer')
           OR (category='agent' AND actor<>contact)
           OR (category<>'agent' AND NOT psina.is_owner(actor)) THEN RETURN NULL; END IF;
        PERFORM FROM psina.principals WHERE id=contact AND kind='human'
            AND studio_id=studio AND status='active' FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
        id_new:=gen_random_uuid()::text;
        INSERT INTO psina.principals(id,studio_id,display_name,kind,owner_id,status)
            VALUES(id_new,studio,category||'-'||id_new,
                CASE WHEN category='agent' THEN 'agent' ELSE 'service' END,contact,'pending');
        INSERT INTO psina.executor_keys(public_key,executor_id,version) VALUES(proposed_key,id_new,1);
        INSERT INTO psina.executors(executor_id,studio_id,kind,owner_id,public_key)
            VALUES(id_new,studio,category,contact,proposed_key) RETURNING * INTO e;
    ELSE
        IF jsonb_typeof(body->'version') IS DISTINCT FROM 'number' THEN RETURN NULL; END IF;
        SELECT * INTO e FROM psina.executors WHERE executor_id=body->>'executor_id'
            AND studio_id=studio AND disabled_at IS NULL AND to_jsonb(version)=body->'version' FOR UPDATE;
        IF NOT FOUND THEN RETURN NULL; END IF;
        IF e.kind='agent' THEN
            IF actor<>e.owner_id AND NOT (command='disable' AND psina.is_owner(actor)) THEN RETURN NULL; END IF;
        ELSIF NOT psina.is_owner(actor) THEN RETURN NULL; END IF;

        IF command='rotate' OR command='disable' THEN
            IF NOT psina.adapter_fields(body,ARRAY['action','executor_id','version'] ||
               CASE WHEN command='rotate' THEN ARRAY['public_key'] ELSE ARRAY[]::text[] END,
               ARRAY['version']) THEN RETURN NULL; END IF;
            UPDATE psina.executor_keys SET revoked_at=clock_timestamp()
                WHERE executor_id=e.executor_id AND version=e.version AND revoked_at IS NULL;
            IF NOT FOUND THEN RETURN NULL; END IF;
            IF command='rotate' THEN
                INSERT INTO psina.executor_keys(public_key,executor_id,version)
                    VALUES(proposed_key,e.executor_id,e.version+1);
                UPDATE psina.executors SET version=version+1,active=false,public_key=proposed_key,
                    challenge=gen_random_uuid(),challenge_expires_at=clock_timestamp()+interval '5 minutes'
                    WHERE executor_id=e.executor_id RETURNING * INTO e;
            ELSE
                UPDATE psina.executors SET version=version+1,active=false,disabled_at=clock_timestamp(),
                    challenge=NULL,challenge_expires_at=NULL WHERE executor_id=e.executor_id RETURNING * INTO e;
            END IF;
            UPDATE psina.principals SET version=version+1,epoch=epoch+1,
                status=CASE WHEN command='rotate' THEN 'pending' ELSE 'disabled' END
                WHERE id=e.executor_id;
        ELSIF command='transfer' AND e.kind IN ('service','builder','worker','publisher') AND e.owner_id<>contact
            AND psina.adapter_fields(body,ARRAY['action','executor_id','version','owner'],ARRAY['version']) THEN
            PERFORM FROM psina.principals WHERE id=contact AND kind='human'
                AND studio_id=studio AND status='active' FOR SHARE;
            IF NOT FOUND THEN RETURN NULL; END IF;
            UPDATE psina.principals SET owner_id=contact,version=version+1 WHERE id=e.executor_id;
        ELSIF command='review' AND e.kind IN ('service','builder','worker','publisher')
            AND psina.adapter_fields(body,ARRAY['action','executor_id','version'],ARRAY['version']) THEN
            PERFORM FROM psina.principals WHERE id=e.owner_id AND kind='human'
                AND studio_id=studio AND status='active' FOR SHARE;
            IF NOT FOUND THEN RETURN NULL; END IF;
            approval_time:=clock_timestamp();
            UPDATE psina.executor_reviews SET reviewed_at=approval_time,reviewed_by=actor
                WHERE executor_id=e.executor_id AND reviewed_at IS NULL;
            IF NOT FOUND THEN
                INSERT INTO psina.executor_reviews(executor_id,owner_id,reason,requested_at,reviewed_at,reviewed_by)
                    VALUES(e.executor_id,e.owner_id,'periodic',approval_time,approval_time,actor);
            END IF;
            UPDATE psina.executors SET reviewed_at=approval_time,review_required=false
                WHERE executor_id=e.executor_id;
        ELSE
            RETURN NULL;
        END IF;
    END IF;
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES(actor,e.executor_id,'executor.'||command);
    RETURN jsonb_build_object('ok',true,'executor_id',e.executor_id,'version',e.version) ||
        CASE WHEN command IN ('register','rotate') THEN jsonb_build_object('challenge',e.challenge)
             ELSE '{}'::jsonb END;
END;
$$;

CREATE OR REPLACE FUNCTION psina.executor_prove(body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e psina.executors;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','installation','executor_id','version',
        'challenge','public_key'],ARRAY['version']) OR body->>'action'<>'prove-key'
       OR jsonb_typeof(body->'version') IS DISTINCT FROM 'number' THEN RETURN NULL; END IF;
    SELECT x.* INTO e FROM psina.executors x
    JOIN psina.installations i ON i.studio_id=x.studio_id
    JOIN psina.adapter_registry r ON r.installation_id=i.id
    JOIN psina.studios s ON s.id=x.studio_id
    JOIN psina.principals p ON p.id=x.executor_id
    JOIN psina.principals h ON h.id=x.owner_id
    JOIN psina.executor_keys k ON k.executor_id=x.executor_id AND k.version=x.version
    WHERE x.executor_id=body->>'executor_id' AND i.id=body->>'installation'
        AND (x.kind NOT IN ('worker','publisher') OR (i.product='smelter' AND r.capability_version=1))
        AND i.status='active' AND NOT r.revoked AND s.status='active'
        AND p.status='pending' AND h.status='active' AND h.kind='human' AND p.owner_id=h.id
        AND k.revoked_at IS NULL AND x.public_key=k.public_key AND k.public_key=body->>'public_key'
        AND x.disabled_at IS NULL AND NOT x.active AND x.challenge::text=body->>'challenge'
        AND to_jsonb(x.version)=body->'version'
    FOR UPDATE OF x,p FOR SHARE OF h,i,r,s,k;
    IF NOT FOUND OR e.challenge_expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
    UPDATE psina.executors SET active=true,challenge=NULL,challenge_expires_at=NULL,
        proof_installation=CASE WHEN kind IN ('worker','publisher') THEN body->>'installation' END
        WHERE executor_id=e.executor_id;
    UPDATE psina.principals SET status='active',version=version+1 WHERE id=e.executor_id;
    INSERT INTO psina.auth_events(actor_id,target_id,action)
        VALUES(e.executor_id,e.executor_id,'executor.prove-key');
    RETURN jsonb_build_object('ok',true,'executor_id',e.executor_id,'version',e.version);
END;
$$;

-- Keep machine-only operations out of the service_operations FK for
-- human profile_rules. Only target mapping and machine issuance use these.
CREATE FUNCTION psina.smelter_m10_scope(product text,typ text,op text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT product='smelter' AND typ='project' AND op IN ('worker.claim','worker.submit','delivery.send')
$$;
REVOKE ALL ON FUNCTION psina.smelter_m10_scope(text,text,text) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;

CREATE OR REPLACE FUNCTION psina.adapter_admin_v1(actor text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    command text:=body->>'action';
    inst text:=body->>'installation';
    studio text;
    target jsonb;
    product_name text;
    revision bigint;
    device uuid;
    login_time timestamptz;
    secret text;
    attempt psina.adapter_links;
BEGIN
    IF command IS NULL OR inst IS NULL OR inst COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
       THEN RETURN NULL; END IF;
    IF command IN ('register','map','revoke-cert') THEN
        studio:=psina.enrollment_studio(actor);
        IF studio IS NULL THEN RETURN NULL; END IF;
    ELSE
        SELECT studio_id INTO studio FROM psina.principals
        WHERE id=actor AND status='active' AND kind='human' FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;

    IF command='register' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','installation','product','fingerprint','owner',
            'contract_version','capability_version','adapter_version'],ARRAY['contract_version','capability_version'])
           OR body->'contract_version' IS DISTINCT FROM '1'::jsonb
           OR jsonb_typeof(body->'capability_version') IS DISTINCT FROM 'number'
           OR body->>'capability_version' !~ '^[1-9][0-9]{0,15}$'
           OR (body->>'fingerprint') COLLATE "C" !~ '^[0-9a-f]{64}$'
           OR (body->>'adapter_version') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,95}$'
           OR body->>'product' NOT IN ('lode','potaskuha','shnir','smelter')
        THEN RETURN NULL; END IF;
        PERFORM FROM psina.principals WHERE id=body->>'owner' AND studio_id=studio
            AND kind='human' AND status='active' FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
        INSERT INTO psina.installations(id,studio_id,product,adapter_version,credential_ref,status)
            VALUES(inst,studio,body->>'product',body->>'adapter_version','adapter:'||inst,'active');
        INSERT INTO psina.adapter_registry(installation_id,fingerprint,contract_version,
            capability_version,registered_by)
            VALUES(inst,body->>'fingerprint',1,(body->>'capability_version')::bigint,actor);
        INSERT INTO psina.product_owners(installation_id,principal_id) VALUES(inst,body->>'owner');
        INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES(actor,body->>'owner','adapter.register');
        RETURN jsonb_build_object('ok',true);
    END IF;

    IF command='revoke-cert' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','installation']) THEN RETURN NULL; END IF;
        UPDATE psina.adapter_registry r SET revoked=true
            FROM psina.installations i WHERE i.id=inst AND i.studio_id=studio
              AND r.installation_id=i.id AND NOT r.revoked;
        IF NOT FOUND THEN RETURN NULL; END IF;
        UPDATE psina.installations SET status='disabled',version=version+1
            WHERE id=inst AND status='active';
        INSERT INTO psina.auth_events(actor_id,action) VALUES(actor,'adapter.revoke-cert');
        RETURN jsonb_build_object('ok',true);
    END IF;

    IF command='map' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','installation','project','local_project','targets'],
                                    ARRAY['targets'])
           OR jsonb_typeof(body->'targets') IS DISTINCT FROM 'array' THEN RETURN NULL; END IF;
        PERFORM FROM psina.projects WHERE id=body->>'project' AND studio_id=studio
            AND status='active' FOR UPDATE;
        IF NOT FOUND OR EXISTS (SELECT FROM psina.project_maps WHERE installation_id=inst
            AND project_id=body->>'project' AND status<>'revoked') THEN RETURN NULL; END IF;
    END IF;
    SELECT i.product,i.version INTO product_name,revision
    FROM psina.installations i JOIN psina.adapter_registry r ON i.id=r.installation_id
    WHERE i.id=inst AND i.studio_id=studio AND i.status='active' AND NOT r.revoked
      AND r.contract_version=1 FOR SHARE OF r,i;
    IF NOT FOUND THEN RETURN NULL; END IF;

    IF command='map' THEN
        FOR target IN SELECT value FROM jsonb_array_elements(body->'targets') LOOP
            IF NOT psina.adapter_fields(target,ARRAY['object_type','object_id','operation','local_role'],
                                        ARRAY['local_role'])
               OR (target->>'object_id') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
               OR NOT (psina.profile_operation(product_name,target->>'object_type',target->>'operation')
                    OR (psina.smelter_m10_scope(product_name,target->>'object_type',target->>'operation')
                      AND target->>'object_id'=body->>'local_project'
                      AND target->>'local_role' IS NOT DISTINCT FROM target->>'operation'))
               OR jsonb_typeof(target->'local_role') NOT IN ('null','string')
               OR (target->>'local_role') ~ '[[:cntrl:]]'
            THEN RETURN NULL; END IF;
        END LOOP;
        INSERT INTO psina.project_maps(id,studio_id,installation_id,project_id,local_id,status)
            VALUES(gen_random_uuid()::text,studio,inst,body->>'project',body->>'local_project','active');
        INSERT INTO psina.access_targets(installation_id,project_id,object_type,object_id,operation,local_role)
            SELECT inst,body->>'project',t.* FROM jsonb_to_recordset(body->'targets')
            AS t(object_type text,object_id text,operation text,local_role text);
        INSERT INTO psina.auth_events(actor_id,action) VALUES(actor,'adapter.map');
        RETURN jsonb_build_object('ok',true);
    END IF;

    device:=nullif(current_setting('psina.adapter_session',true),'')::uuid;
    login_time:=psina.adapter_mfa(actor,device);
    IF login_time IS NULL THEN RETURN NULL; END IF;
    IF command='begin-link' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','installation'])
           OR EXISTS (SELECT FROM psina.links WHERE installation_id=inst AND principal_id=actor
                      AND status<>'revoked') THEN RETURN NULL; END IF;
        -- A fresh browser attempt supersedes an uncompleted one.
        UPDATE psina.adapter_links SET status='cancelled' WHERE installation_id=inst
            AND principal_id=actor AND status IN ('pending','proven','consented');
        secret:=replace(gen_random_uuid()::text||gen_random_uuid()::text,'-','');
        INSERT INTO psina.adapter_links(installation_id,principal_id,installation_version,session_id,
            epoch,challenge_hash,mfa_at,expires_at,status)
            SELECT inst,actor,revision,device,epoch,sha256(convert_to(secret,'UTF8')),login_time,
                   login_time+interval '5 minutes','pending'
            FROM psina.principals WHERE id=actor RETURNING * INTO attempt;
        INSERT INTO psina.auth_events(actor_id,action) VALUES(actor,'adapter.begin-link');
        RETURN jsonb_build_object('ok',true,'id',attempt.id,'challenge',secret,'expires_at',attempt.expires_at);
    END IF;

    SELECT * INTO attempt FROM psina.adapter_links
        WHERE id=(body->>'id')::uuid AND installation_id=inst AND principal_id=actor
          AND installation_version=revision AND session_id=device FOR UPDATE;
    IF NOT FOUND OR attempt.status='cancelled' OR (attempt.status<>'active'
        AND (attempt.mfa_at<>login_time OR attempt.expires_at<=clock_timestamp())) THEN RETURN NULL; END IF;
    IF command='report' AND psina.adapter_fields(body,ARRAY['action','installation','id']) THEN
        RETURN jsonb_build_object('ok',true,'id',attempt.id,'installation',inst,'local_id',attempt.local_id,
            'status',attempt.status,'expires_at',attempt.expires_at);
    END IF;
    IF command='consent' AND psina.adapter_fields(body,
        ARRAY['action','installation','id','local_id','accept'],ARRAY['accept'])
       AND body->'accept'='true'::jsonb AND attempt.status='proven'
       AND attempt.local_id=body->>'local_id' THEN
        UPDATE psina.adapter_links SET status='consented',consented_at=clock_timestamp()
            WHERE id=attempt.id;
        INSERT INTO psina.auth_events(actor_id,action) VALUES(actor,'adapter.consent');
        RETURN jsonb_build_object('ok',true,'id',attempt.id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION psina.issue_machine(actor text,sid uuid,body jsonb) RETURNS jsonb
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
                AND (psina.profile_operation(i.product,a.object_type,a.operation)
                  OR (psina.smelter_m10_scope(i.product,a.object_type,a.operation)
                    AND e.proof_installation=i.id AND a.object_id=m.local_id AND a.local_role=a.operation))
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

-- Full consent is checked before either half can be persisted. The normal
-- M07 validator still checks every target, maximum, owner, and key version.
CREATE FUNCTION psina.smelter_m10_job() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    category text;
    targets jsonb:=NEW.consent->'targets';
    a jsonb:=targets->0;
    b jsonb:=targets->1;
    p jsonb:=a->'params';
    field text;
BEGIN
    SELECT kind INTO STRICT category FROM psina.executors WHERE executor_id=NEW.executor_id;
    IF category NOT IN ('worker','publisher') THEN RETURN NEW; END IF;
    IF NOT (a ?& ARRAY['seconds','max_uses']) THEN RAISE EXCEPTION 'missing quota'; END IF;
    IF category='worker' THEN
        IF jsonb_array_length(targets)<>2 OR a-'operation'<>b-'operation'
           OR NOT (ARRAY[a->>'operation',b->>'operation'] @> ARRAY['worker.claim','worker.submit'])
           OR p NOT IN ('{"isolation":"isolated"}'::jsonb,'{"isolation":"trusted"}'::jsonb)
        THEN RAISE EXCEPTION 'invalid worker pair'; END IF;
    ELSE
        IF jsonb_array_length(targets)<>1 OR a->>'operation'<>'delivery.send' OR a->'max_uses'<>'1'::jsonb
            OR NOT psina.adapter_fields(p,ARRAY['pipeline_id','run_id','attempt_id','channel',
                'assignment_id','path','size','sha256','target','revision','fingerprint'],ARRAY['size'])
            OR p->>'channel'<>'qa' OR jsonb_typeof(p->'size') IS DISTINCT FROM 'number'
            OR p->>'size' !~ '^(0|[1-9][0-9]{0,15})$' OR (p->>'size')::numeric>9007199254740991
            OR p->>'path' ~ '(^|/)([.]{1,2}|)(/|$)' OR p->>'path' ~ '[\\:]'
            OR p->>'target' !~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$'
        THEN RAISE EXCEPTION 'invalid delivery'; END IF;
        FOREACH field IN ARRAY ARRAY['pipeline_id','run_id','attempt_id','assignment_id'] LOOP
            IF (p->>field)::uuid::text<>p->>field THEN RAISE EXCEPTION 'invalid reference'; END IF;
        END LOOP;
        FOREACH field IN ARRAY ARRAY['sha256','revision','fingerprint'] LOOP
            IF p->>field !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'invalid digest'; END IF;
        END LOOP;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER smelter_job BEFORE INSERT ON psina.machine_jobs
    FOR EACH ROW EXECUTE FUNCTION psina.smelter_m10_job();

-- Separate from the M07 trigger, including any independently added denials.
CREATE FUNCTION psina.smelter_m10_grant() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    op text:=NEW.scope->>'operation';
BEGIN
    IF NEW.kind IN ('worker','publisher') OR op IN ('worker.claim','worker.submit','delivery.send') THEN
        IF NOT ((NEW.kind='worker' AND op IN ('worker.claim','worker.submit'))
             OR (NEW.kind='publisher' AND op='delivery.send' AND NEW.max_uses=1))
        THEN RAISE EXCEPTION 'invalid machine authority'; END IF;
        PERFORM FROM psina.installations i
          JOIN psina.adapter_registry r ON r.installation_id=i.id
          JOIN psina.adapter_streams s USING(installation_id)
          JOIN psina.project_maps m ON m.installation_id=i.id
          JOIN psina.executors x ON x.executor_id=NEW.executor_id AND x.studio_id=i.studio_id
          WHERE i.id=NEW.installation_id AND i.product='smelter' AND i.status='active'
            AND NOT r.revoked AND r.capability_version=1 AND r.contract_version=1
            AND s.mode='managed' AND s.last_ack=s.sequence AND s.client_id IS NOT NULL
            AND x.proof_installation=i.id AND x.active AND x.kind=NEW.kind AND NOT x.review_required
            AND m.id=NEW.map_id AND m.status='active' AND m.project_id=NEW.scope->>'project_id'
            AND NEW.scope->>'object_type'='project' AND m.local_id=NEW.scope->>'object_id'
          FOR SHARE OF i,r,s,m,x;
        IF NOT FOUND THEN RAISE EXCEPTION 'invalid machine binding'; END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER smelter_m10_grant BEFORE INSERT OR UPDATE OF scope,kind,installation_id ON psina.machine_grants
    FOR EACH ROW EXECUTE FUNCTION psina.smelter_m10_grant();

-- Existing signed payloads and lease accounting stay in machine_use_m07.
-- Evaluate both worker grants before reserving or extending either part.
ALTER FUNCTION psina.machine_use(text,jsonb) RENAME TO machine_use_m07;
CREATE FUNCTION psina.machine_use(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    g psina.machine_grants;
    paired psina.machine_grants;
BEGIN
    IF body->>'operation' IN ('worker.claim','worker.submit','delivery.send') THEN
        PERFORM FROM psina.adapter_streams s
          JOIN psina.adapter_registry r USING(installation_id)
          JOIN psina.installations i ON i.id=s.installation_id
          WHERE s.installation_id=inst AND i.product='smelter' AND r.capability_version=1
            AND s.mode='managed' AND s.sequence=s.last_ack AND s.client_id IS NOT NULL
          FOR UPDATE OF s;
        IF NOT FOUND THEN RETURN NULL; END IF;
        SELECT a.* INTO STRICT g FROM psina.machine_grants a
          JOIN psina.executors x USING(executor_id)
          JOIN psina.principals h ON h.id=x.owner_id
          WHERE a.installation_id=inst AND a.grant_id::text=body->>'grant_id'
            AND a.executor_id=body->>'executor_id' AND a.scope->>'operation'=body->>'operation'
            AND x.proof_installation=inst AND x.owner_id=a.owner_id AND NOT x.review_required
            AND h.status='active' AND a.kind=x.kind AND a.kind IN ('worker','publisher')
          FOR UPDATE OF a FOR SHARE OF x,h;
        IF g.kind='worker' THEN
            SELECT * INTO STRICT paired FROM psina.machine_grants
              WHERE job_id=g.job_id AND grant_id<>g.grant_id AND kind='worker'
                AND installation_id=inst AND executor_id=g.executor_id FOR SHARE;
            IF psina.machine_deadline(paired) IS NULL THEN
                RETURN jsonb_build_object('ok',false,'reason','denied');
            END IF;
        END IF;
    END IF;
    RETURN psina.machine_use_m07(inst,body);
END;
$$;
REVOKE ALL ON FUNCTION psina.smelter_m10_job(),psina.smelter_m10_grant(),psina.machine_use(text,jsonb),
    psina.machine_use_m07(text,jsonb) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;


-- Dedicated mTLS path. Never acknowledges an event or spends a use.
CREATE FUNCTION psina.smelter_m10_rpc(inst text,cert text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    stream psina.adapter_streams;
    g psina.machine_grants;
    deadline timestamptz;
    ttl integer;
BEGIN
    IF body->>'installation' IS DISTINCT FROM inst THEN RETURN NULL; END IF;
    SELECT s.* INTO STRICT stream FROM psina.adapter_streams s
      JOIN psina.adapter_registry r USING(installation_id)
      JOIN psina.installations i ON i.id=s.installation_id JOIN psina.studios studio ON studio.id=i.studio_id
      WHERE s.installation_id=inst AND i.product='smelter' AND r.fingerprint=cert
        AND NOT r.revoked AND r.contract_version=1 AND r.capability_version=1
        AND i.status='active' AND studio.status='active' AND s.client_id IS NOT NULL
      FOR SHARE OF s,r,i,studio;
    IF body->>'action'='capabilities' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','installation','extension','generation','sequence'],
             ARRAY['generation','sequence']) OR body->>'extension'<>'smelter.m10.v1'
           OR body->'generation' IS DISTINCT FROM to_jsonb(stream.generation)
           OR body->'sequence' IS DISTINCT FROM to_jsonb(stream.sequence)
        THEN RETURN NULL; END IF;
        RETURN body||jsonb_build_object('contract_version',1,'capability_version',1,
            'operation_matrix','{
              "human":["runs.read","logs.read","build.start","build.cancel","build.retry","build.publish","channel.package"],
              "agent":["runs.read"],"service":["runs.read","build.start"],"builder":["channel.package"],
              "worker":["worker.claim","worker.submit"],"publisher":["delivery.send"],"installer":[]
            }'::jsonb);
    END IF;
    IF body->>'action' IS DISTINCT FROM 'origin-check' OR stream.mode<>'managed'
       OR stream.last_ack<>stream.sequence OR NOT psina.adapter_fields(body,ARRAY[
         'action','installation','project_id','executor_id','grant_id','request_id','decision_id','receipt_id'])
    THEN RETURN NULL; END IF;
    SELECT a.* INTO STRICT g FROM psina.machine_grants a
      JOIN psina.machine_decisions d USING(grant_id,installation_id,generation)
      JOIN psina.executors x ON x.executor_id=a.executor_id
      JOIN psina.principals h ON h.id=x.owner_id
      JOIN psina.executor_keys k ON k.executor_id=x.executor_id AND k.version=x.version
      JOIN psina.project_maps m ON m.id=a.map_id
      WHERE a.grant_id::text=body->>'grant_id' AND a.installation_id=inst
        AND a.kind='service' AND x.kind='service' AND a.executor_id=body->>'executor_id'
        AND a.owner_id=x.owner_id AND NOT x.review_required AND h.status='active'
        AND k.revoked_at IS NULL AND k.public_key=x.public_key
        AND a.scope->>'operation'='build.start' AND a.scope->>'object_type'='project'
        AND a.scope->>'project_id'=body->>'project_id' AND a.scope->>'object_id'=m.local_id
        AND d.request_id::text=body->>'request_id' AND d.decision_id::text=body->>'decision_id'
        AND d.receipt_id::text=body->>'receipt_id' AND d.outcome='completed'
      FOR SHARE OF a,d,x,h,k,m;
    deadline:=psina.machine_deadline(g);
    IF deadline IS NULL THEN RETURN NULL; END IF;
    ttl:=least(5000,floor(extract(epoch FROM deadline-clock_timestamp())*1000));
    IF ttl<=0 THEN RETURN NULL; END IF;
    RETURN body||jsonb_build_object('allowed',true,'generation',g.generation,'ttl_ms',ttl);
END;
$$;
REVOKE ALL ON FUNCTION psina.smelter_m10_rpc(text,text,jsonb) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.smelter_m10_rpc(text,text,jsonb) TO psina_app;
