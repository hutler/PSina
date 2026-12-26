-- Registrations are explicit. Existing M05 installations do not acquire a
-- transport identity from their name, credential_ref or product membership.
CREATE TABLE psina.adapter_registry (
    installation_id text COLLATE "C" PRIMARY KEY REFERENCES psina.installations(id),
    fingerprint text COLLATE "C" NOT NULL UNIQUE CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    revoked boolean NOT NULL DEFAULT false,
    contract_version integer NOT NULL CHECK (contract_version=1),
    capability_version bigint NOT NULL CHECK (capability_version BETWEEN 1 AND 9007199254740991),
    registered_by text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- The MFA session must remain live through activation. Keep its opaque ID for
-- comparison without retaining a session FK that would prevent logout.
CREATE TABLE psina.adapter_links (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.adapter_registry(installation_id),
    principal_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    installation_version bigint NOT NULL,
    session_id uuid NOT NULL,
    epoch bigint NOT NULL,
    challenge_hash bytea NOT NULL UNIQUE CHECK (octet_length(challenge_hash)=32),
    mfa_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at=mfa_at+interval '5 minutes'),
    status text NOT NULL CHECK (status IN ('pending','proven','consented','active','cancelled')),
    local_id text COLLATE "C",
    proven_at timestamptz,
    consented_at timestamptz,
    activated_at timestamptz,
    receipt_id uuid,
    link_id text COLLATE "C" UNIQUE REFERENCES psina.links(id),
    UNIQUE (installation_id,receipt_id),
    CHECK ((status='active')=(receipt_id IS NOT NULL AND link_id IS NOT NULL)),
    CHECK ((status='active')=(activated_at IS NOT NULL)),
    CHECK (status IN ('pending','cancelled') OR (proven_at IS NOT NULL AND local_id IS NOT NULL)),
    CHECK (status NOT IN ('consented','active') OR consented_at IS NOT NULL)
);
CREATE UNIQUE INDEX one_adapter_link_request ON psina.adapter_links(installation_id,principal_id)
    WHERE status IN ('pending','proven','consented');
CREATE UNIQUE INDEX one_adapter_proof ON psina.adapter_links(installation_id,local_id)
    WHERE status IN ('proven','consented');
REVOKE ALL ON psina.adapter_registry,psina.adapter_links
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

-- All command fields are nonempty strings unless explicitly typed.
CREATE FUNCTION psina.adapter_fields(body jsonb, required text[], typed text[] DEFAULT ARRAY[]::text[])
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF jsonb_typeof(body) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
    RETURN body ?& required AND body-required='{}'::jsonb AND NOT EXISTS (
        SELECT FROM jsonb_each(body) f WHERE NOT (f.key=ANY(typed)) AND
          (jsonb_typeof(f.value)<>'string' OR btrim(f.value #>> '{}')=''
           OR (f.value #>> '{}') ~ '[[:cntrl:]]' OR octet_length(f.value #>> '{}')>512)
    );
END;
$$;

CREATE FUNCTION psina.adapter_mfa(actor text,device uuid) RETURNS timestamptz
LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT s.mfa FROM psina.sessions s
    WHERE s.id=device AND s.principal_id=actor AND s.epoch=psina.live_epoch(actor)
      AND psina.session_allowed(s.id) AND s.created>clock_timestamp()-interval '8 hours'
      AND s.mfa<=clock_timestamp() AND s.mfa>clock_timestamp()-interval '5 minutes'
    FOR SHARE OF s
$$;

CREATE FUNCTION psina.adapter_admin(actor text,body jsonb) RETURNS jsonb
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
               OR NOT psina.profile_operation(product_name,target->>'object_type',target->>'operation')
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

-- The trusted dispatcher checks the client certificate for the requested
-- installation on every call. No caller-supplied actor or subject is accepted.
CREATE FUNCTION psina.adapter_identity(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    command text:=body->>'action';
    local_account text:=body->>'local_id';
    studio text;
    revision bigint;
    attempt psina.adapter_links;
    login_time timestamptz;
    new_link text;
    receipt uuid;
    statuses jsonb;
BEGIN
    IF body->'schema_version' IS DISTINCT FROM '1'::jsonb THEN RETURN NULL; END IF;
    IF command='inspect' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','local_ids'],
                                    ARRAY['schema_version','local_ids'])
           OR jsonb_typeof(body->'local_ids') IS DISTINCT FROM 'array' THEN RETURN NULL; END IF;
        IF jsonb_array_length(body->'local_ids')=0 OR EXISTS (
            SELECT FROM jsonb_array_elements(body->'local_ids') x
            WHERE jsonb_typeof(x)<>'string' OR btrim(x #>> '{}')=''
               OR (x #>> '{}') ~ '[[:cntrl:]]' OR octet_length(x #>> '{}')>512
        ) THEN RETURN NULL; END IF;
    ELSIF command='prove' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','id','challenge','local_id','method'],
                                    ARRAY['schema_version'])
           OR body->>'method'<>'interactive'
           OR (body->>'challenge') COLLATE "C" !~ '^[0-9a-f]{64}$' THEN RETURN NULL; END IF;
    ELSIF command='activate' THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','id','local_id','receipt_id'],
                                    ARRAY['schema_version']) THEN RETURN NULL; END IF;
        receipt:=(body->>'receipt_id')::uuid;
        IF receipt::text<>body->>'receipt_id' THEN RETURN NULL; END IF;
    ELSE
        RETURN NULL;
    END IF;
    SELECT i.studio_id,i.version INTO studio,revision
    FROM psina.installations i JOIN psina.adapter_registry r ON i.id=r.installation_id
    WHERE i.id=inst AND i.status='active' AND NOT r.revoked AND r.contract_version=1 FOR SHARE OF r,i;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF command='inspect' THEN
        -- Positional results reveal neither another account nor any PSina ID.
        -- The report creates no reservation. Proof and activation check again.
        WITH candidates AS (
            SELECT value COLLATE "C" AS local_key,ordinality,
                count(*) OVER (PARTITION BY value COLLATE "C") AS copies
            FROM jsonb_array_elements_text(body->'local_ids') WITH ORDINALITY
        )
        SELECT jsonb_agg(CASE
            WHEN c.copies>1 OR l.status='active' THEN 'conflict'
            WHEN l.id IS NOT NULL OR EXISTS (
                SELECT FROM psina.adapter_links a WHERE a.installation_id=inst AND a.local_id=c.local_key
                  AND a.status IN ('proven','consented') AND a.expires_at>statement_timestamp()
            ) THEN 'reserved'
            ELSE 'available'
        END ORDER BY c.ordinality) INTO statuses
        FROM candidates c LEFT JOIN psina.links l ON l.installation_id=inst AND l.local_id=c.local_key;
        RETURN jsonb_build_object('ok',true,'statuses',statuses);
    END IF;
    SELECT a.* INTO attempt FROM psina.adapter_links a
    JOIN psina.principals p ON p.id=a.principal_id JOIN psina.studios s ON s.id=p.studio_id
    WHERE a.id=(body->>'id')::uuid AND a.installation_id=inst AND a.installation_version=revision
      AND s.id=studio AND s.status='active' AND p.status='active' AND p.kind='human'
    FOR SHARE OF p,s;
    IF NOT FOUND OR attempt.id::text<>body->>'id' THEN RETURN NULL; END IF;

    -- Lock the browser session before the pending request, matching consent.
    -- A committed receipt may still be read after the login window has closed.
    IF attempt.status<>'active' THEN
        login_time:=psina.adapter_mfa(attempt.principal_id,attempt.session_id);
    END IF;
    SELECT * INTO STRICT attempt FROM psina.adapter_links WHERE id=attempt.id FOR UPDATE;
    IF attempt.status='active' THEN
        IF command<>'activate' OR receipt<>attempt.receipt_id OR local_account<>attempt.local_id
            OR NOT EXISTS (SELECT FROM psina.links WHERE id=attempt.link_id AND status='active' FOR SHARE)
        THEN RETURN NULL; END IF;
    ELSE
        IF attempt.mfa_at IS DISTINCT FROM login_time OR attempt.expires_at<=clock_timestamp()
           OR attempt.epoch IS DISTINCT FROM psina.live_epoch(attempt.principal_id)
           OR EXISTS (SELECT FROM psina.links WHERE installation_id=inst
               AND (local_id=local_account OR (principal_id=attempt.principal_id AND status<>'revoked')))
        THEN RETURN NULL; END IF;

        IF command='prove' THEN
            IF attempt.status<>'pending'
               OR attempt.challenge_hash<>sha256(convert_to(body->>'challenge','UTF8'))
            THEN RETURN NULL; END IF;
            UPDATE psina.adapter_links SET status='cancelled'
                WHERE installation_id=inst AND local_id=local_account
                  AND status IN ('proven','consented') AND expires_at<=clock_timestamp();
            UPDATE psina.adapter_links SET status='proven',local_id=local_account,proven_at=clock_timestamp()
                WHERE id=attempt.id;
            INSERT INTO psina.auth_events(target_id,action) VALUES(attempt.principal_id,'adapter.prove');
            RETURN jsonb_build_object('ok',true,'id',attempt.id);
        END IF;

        IF attempt.status<>'consented' OR local_account<>attempt.local_id THEN RETURN NULL; END IF;
        INSERT INTO psina.links(id,studio_id,installation_id,principal_id,local_id,status)
            VALUES(gen_random_uuid()::text,studio,inst,attempt.principal_id,local_account,'active')
            RETURNING id INTO new_link;
        UPDATE psina.adapter_links SET status='active',receipt_id=receipt,link_id=new_link,
            activated_at=clock_timestamp() WHERE id=attempt.id RETURNING * INTO attempt;
        INSERT INTO psina.auth_events(target_id,action) VALUES(attempt.principal_id,'adapter.activate');
    END IF;
    RETURN jsonb_build_object('ok',true,'id',attempt.id,'link_id',attempt.link_id,
        'local_id',attempt.local_id,'receipt_id',attempt.receipt_id);
END;
$$;

REVOKE ALL ON FUNCTION psina.adapter_fields(jsonb,text[],text[]),psina.adapter_mfa(text,uuid),
    psina.adapter_admin(text,jsonb),psina.adapter_identity(text,jsonb)
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
