-- Internal command boundary. Actor identity must come from the trusted service,
-- never from a browser form. An idempotency key is unique to one logical action.
CREATE TABLE psina.receipts (
    idempotency_key uuid PRIMARY KEY,
    receipt_id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    studio_id text COLLATE "C" NOT NULL,
    actor_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    operation text NOT NULL CHECK (operation='project.rename'),
    body_digest bytea NOT NULL CHECK (octet_length(body_digest)=32),
    audit_id uuid UNIQUE NOT NULL REFERENCES psina.audit_log(audit_id),
    event_id uuid UNIQUE NOT NULL REFERENCES psina.outbox(event_id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (studio_id,actor_id) REFERENCES psina.principals(studio_id,id),
    FOREIGN KEY (studio_id,project_id) REFERENCES psina.projects(studio_id,id)
);
REVOKE ALL ON psina.receipts FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;

CREATE FUNCTION psina.rename_project(
    p_studio text, p_actor text, p_project text, p_name text,
    p_expected bigint, p_key uuid, p_request uuid
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    original psina.receipts%ROWTYPE;
    decision uuid := gen_random_uuid();
    audit uuid;
    event uuid;
    receipt uuid;
    digest bytea;
    current_request uuid := p_request;
    new_version bigint;
    result text := 'denied';
    reason text := 'forbidden';
    replay boolean := false;
BEGIN
    IF p_key IS NULL OR p_request IS NULL THEN
        RETURN jsonb_build_object('result','denied','reason','invalid_input');
    END IF;
    -- Serialize only identical keys. A hash collision merely serializes unrelated calls.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_key::text,0));
    IF psina.authorized(p_studio,p_actor,p_project,'project.rename') THEN
        SELECT * INTO original FROM psina.receipts WHERE idempotency_key=p_key;
        digest := sha256(convert_to(jsonb_build_array('project.rename', p_studio,
                   p_actor, p_project, p_name, p_expected)::text,'UTF8'));
        IF original.receipt_id IS NOT NULL THEN
            IF original.studio_id<>p_studio OR original.actor_id<>p_actor THEN
                reason := 'forbidden';
            ELSIF original.project_id<>p_project OR original.body_digest<>digest THEN
                result := 'conflict';
                reason := 'idempotency_mismatch';
            ELSE
                SELECT a.request_id,a.decision_id,a.object_version
                  INTO STRICT current_request,decision,new_version
                  FROM psina.audit_log a WHERE a.audit_id=original.audit_id;
                event := original.event_id;
                receipt := original.receipt_id;
                replay := true;
                result := 'ok';
                reason := 'already_applied';
            END IF;
        ELSIF p_expected IS NULL OR p_expected NOT BETWEEN 1 AND 9007199254740991
              OR p_name IS NULL OR btrim(p_name)='' OR length(p_name)>160
              OR p_name ~ '[[:cntrl:]]' THEN
            reason := 'invalid_input';
        ELSE
            result := psina.rename_checked(p_studio,p_actor,p_project,p_name,p_expected);
            IF result='ok' THEN
                new_version := p_expected+1;
                reason := 'ok';
            ELSIF result='conflict' THEN
                reason := 'stale_version';
            END IF;
        END IF;
    END IF;

    -- Record only known internal identifiers. A denied target is never resolved
    -- for the response or written to the caller's audit scope.
    INSERT INTO psina.audit_log(request_id,decision_id,studio_id,actor_id,executor_id,
                                project_id,operation,outcome,reason,object_version)
    SELECT p_request,decision,actor.studio_id,actor.id,actor.id,
           CASE WHEN result<>'denied' THEN p_project END,'project.rename',
           CASE WHEN replay THEN 'replayed' WHEN result='ok' THEN 'applied' ELSE result END,
           reason,new_version
    FROM psina.principals actor WHERE actor.id=p_actor
    RETURNING audit_id INTO audit;

    IF result<>'ok' THEN
        RETURN jsonb_build_object('result',result,'reason',reason,'request_id',p_request,'decision_id',decision);
    END IF;
    IF NOT replay THEN
        INSERT INTO psina.outbox(audit_id) VALUES (audit) RETURNING event_id INTO event;
        INSERT INTO psina.receipts(idempotency_key,studio_id,actor_id,project_id,operation,
                                   body_digest,audit_id,event_id)
        VALUES (p_key,p_studio,p_actor,p_project,'project.rename',digest,audit,event)
        RETURNING receipt_id INTO receipt;
    END IF;
    RETURN jsonb_build_object('result','ok','request_id',current_request,'decision_id',decision,
                              'receipt_id',receipt,'event_id',event,'version',new_version);
END;
$$;

REVOKE ALL ON FUNCTION psina.rename_project(text,text,text,text,bigint,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.rename_project(text,text,text,text,bigint,uuid,uuid) TO psina_app;
