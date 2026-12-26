-- Historical public keys stay reserved across principals, kinds and studios.
-- Private key material never enters these functions or tables.
CREATE TABLE psina.executor_keys (
    public_key text COLLATE "C" PRIMARY KEY CHECK (public_key ~ '^[0-9a-f]{64}$'),
    executor_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    UNIQUE (executor_id,version)
);
CREATE UNIQUE INDEX one_executor_key ON psina.executor_keys(executor_id) WHERE revoked_at IS NULL;

CREATE TABLE psina.executors (
    executor_id text COLLATE "C" PRIMARY KEY,
    studio_id text COLLATE "C" NOT NULL,
    kind text NOT NULL CHECK (kind IN ('agent','service','builder','installer')),
    principal_kind text GENERATED ALWAYS AS (CASE WHEN kind='agent' THEN 'agent' ELSE 'service' END) STORED,
    owner_id text COLLATE "C" NOT NULL,
    public_key text COLLATE "C" NOT NULL UNIQUE REFERENCES psina.executor_keys(public_key),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    active boolean NOT NULL DEFAULT false,
    disabled_at timestamptz,
    challenge uuid UNIQUE DEFAULT gen_random_uuid(),
    challenge_expires_at timestamptz DEFAULT clock_timestamp()+interval '5 minutes',
    review_required boolean NOT NULL DEFAULT false,
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (studio_id,executor_id,principal_kind) REFERENCES psina.principals(studio_id,id,kind),
    FOREIGN KEY (studio_id,owner_id) REFERENCES psina.principals(studio_id,id),
    CHECK (NOT active OR disabled_at IS NULL),
    CHECK ((challenge IS NULL)=(challenge_expires_at IS NULL)),
    CHECK ((challenge IS NULL)=(active OR disabled_at IS NOT NULL))
);
CREATE INDEX executors_by_owner ON psina.executors(owner_id) WHERE disabled_at IS NULL;

CREATE TABLE psina.executor_reviews (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    executor_id text COLLATE "C" NOT NULL REFERENCES psina.executors(executor_id),
    owner_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    reason text NOT NULL CHECK (reason IN ('owner_inactive','owner_changed','periodic')),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reviewed_at timestamptz,
    reviewed_by text COLLATE "C" REFERENCES psina.principals(id),
    CHECK ((reviewed_by IS NULL)=(reviewed_at IS NULL))
);
CREATE INDEX open_executor_reviews ON psina.executor_reviews(executor_id) WHERE reviewed_at IS NULL;
REVOKE ALL ON psina.executors,psina.executor_keys,psina.executor_reviews
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT SELECT ON psina.executor_reviews TO psina_auditor;

-- Authority over an existing service assignment belongs to the service.
-- Changing its human contact neither reissues that assignment nor extends it.
CREATE FUNCTION psina.executor_owner_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.kind='human' THEN
        WITH affected AS (
            UPDATE psina.executors SET review_required=true
            WHERE owner_id=NEW.id AND kind IN ('service','builder') AND disabled_at IS NULL
            RETURNING executor_id,owner_id
        )
        INSERT INTO psina.executor_reviews(executor_id,owner_id,reason)
            SELECT executor_id,owner_id,'owner_inactive' FROM affected;
    ELSE
        UPDATE psina.executors SET owner_id=NEW.owner_id,review_required=true
            WHERE executor_id=NEW.id AND kind IN ('service','builder') AND disabled_at IS NULL;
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
CREATE TRIGGER executor_owner_change AFTER UPDATE OF owner_id,status ON psina.principals
    FOR EACH ROW WHEN ((NEW.kind='human' AND OLD.status='active' AND NEW.status<>'active')
        OR NEW.owner_id IS DISTINCT FROM OLD.owner_id)
    EXECUTE FUNCTION psina.executor_owner_change();

-- The caller authenticates the human session and checks fresh MFA.
CREATE FUNCTION psina.executor_admin(actor text,body jsonb) RETURNS jsonb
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
           OR category NOT IN ('agent','service','builder','installer')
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
        ELSIF command='transfer' AND e.kind IN ('service','builder') AND e.owner_id<>contact
            AND psina.adapter_fields(body,ARRAY['action','executor_id','version','owner'],ARRAY['version']) THEN
            PERFORM FROM psina.principals WHERE id=contact AND kind='human'
                AND studio_id=studio AND status='active' FOR SHARE;
            IF NOT FOUND THEN RETURN NULL; END IF;
            UPDATE psina.principals SET owner_id=contact,version=version+1 WHERE id=e.executor_id;
        ELSIF command='review' AND e.kind IN ('service','builder')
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

-- The caller verifies the signed bytes and the mTLS installation before
-- passing the decoded proof. A successful challenge is consumed exactly once.
CREATE FUNCTION psina.executor_prove(body jsonb) RETURNS jsonb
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
        AND i.status='active' AND NOT r.revoked AND s.status='active'
        AND p.status='pending' AND h.status='active' AND h.kind='human' AND p.owner_id=h.id
        AND k.revoked_at IS NULL AND x.public_key=k.public_key AND k.public_key=body->>'public_key'
        AND x.disabled_at IS NULL AND NOT x.active AND x.challenge::text=body->>'challenge'
        AND to_jsonb(x.version)=body->'version'
    FOR UPDATE OF x,p FOR SHARE OF h,i,r,s,k;
    IF NOT FOUND OR e.challenge_expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
    UPDATE psina.executors SET active=true,challenge=NULL,challenge_expires_at=NULL
        WHERE executor_id=e.executor_id;
    UPDATE psina.principals SET status='active',version=version+1 WHERE id=e.executor_id;
    INSERT INTO psina.auth_events(actor_id,target_id,action)
        VALUES(e.executor_id,e.executor_id,'executor.prove-key');
    RETURN jsonb_build_object('ok',true,'executor_id',e.executor_id,'version',e.version);
END;
$$;

REVOKE ALL ON FUNCTION psina.executor_owner_change(),psina.executor_admin(text,jsonb),
    psina.executor_prove(jsonb) FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
