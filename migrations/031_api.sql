-- Native OIDC applications require explicit registration for the human API.
CREATE TABLE psina.api_clients (
    client_id text COLLATE "C" PRIMARY KEY REFERENCES psina.oidc_clients(client_id)
);
CREATE TABLE psina.api_receipts (
    actor_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    idempotency_key uuid NOT NULL,
    request_id uuid NOT NULL UNIQUE,
    operation text NOT NULL,
    fingerprint bytea NOT NULL,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(actor_id,idempotency_key)
);
REVOKE ALL ON psina.api_clients,psina.api_receipts FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

-- Recheck visibility even for a byte-for-byte retry. A status read uses
-- current resource state, whereas a retry returns the committed receipt.
CREATE FUNCTION psina.api_replay(actor text,sid uuid,r psina.api_receipts,refresh boolean)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    object_id text;
    item jsonb;
    items jsonb:='[]';
    is_grant boolean:=r.operation LIKE 'grants/%';
    collection text:=CASE WHEN is_grant THEN 'grants' ELSE 'requests' END;
    many boolean:=r.data ? collection;
BEGIN
    IF r.actor_id<>actor THEN RETURN NULL; END IF;
    IF r.operation IN ('projects/create','teams/create','profiles/publish') THEN
        IF NOT EXISTS (SELECT FROM jsonb_array_elements(psina.api_policy(actor,sid,'projects','{}')) x
            WHERE x->>'id'=r.data->>'project_id' AND (x->'lead'='true' OR psina.is_owner(actor)))
        THEN RETURN NULL; END IF;
        RETURN r.data;
    END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(
        CASE WHEN many THEN r.data->collection ELSE jsonb_build_array(r.data) END)
    LOOP
        object_id:=coalesce(item->>'grant_id',item->>'id');
        IF is_grant THEN
            IF NOT coalesce(psina.api_grant_visible(actor,object_id),false) THEN RETURN NULL; END IF;
        ELSE
            IF NOT coalesce(psina.api_request_visible(actor,object_id),false) THEN RETURN NULL; END IF;
        END IF;
        IF refresh THEN
            item:=psina.api_policy(actor,sid,collection||'/get',jsonb_build_object('id',object_id));
            IF item IS NULL THEN RETURN NULL; END IF;
        END IF;
        items:=items||jsonb_build_array(item);
    END LOOP;
    IF NOT refresh THEN RETURN r.data; END IF;
    IF many THEN RETURN jsonb_set(r.data,ARRAY[collection],items); END IF;
    RETURN items->0;
END;
$$;

-- The caller passes only digests of authenticated credentials. A missing
-- CSRF digest selects OAuth, never an unauthenticated browser session.
CREATE FUNCTION psina.api_call(credential bytea,csrf_hash bytea,op text,body jsonb,correlation text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    actor text;
    sid uuid;
    fresh boolean;
    data jsonb;
    token uuid;
    content_hash bytea;
    prior psina.api_receipts;
    req uuid:=correlation::uuid;
    writing boolean:=op IN ('projects/create','teams/create','profiles/publish','requests/apply',
        'requests/approve','requests/revoke','requests/deny','grants/issue','grants/revoke');
BEGIN
    PERFORM pg_advisory_xact_lock_shared(1347635534,4);
    IF csrf_hash IS NULL THEN
        SELECT g.session_id INTO sid FROM psina.oidc_grants g JOIN psina.oidc_clients c USING(client_id)
        JOIN psina.api_clients a USING(client_id)
        WHERE g.access_hash=credential AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
          AND c.kind='native' AND c.enabled FOR SHARE OF g,c;
    ELSE
        SELECT s.id INTO sid FROM psina.sessions s WHERE s.verifier=credential AND s.csrf=csrf_hash;
    END IF;
    SELECT s.principal_id,s.mfa>clock_timestamp()-interval '5 minutes' AND s.mfa<=clock_timestamp()
        INTO actor,fresh FROM psina.sessions s WHERE s.id=sid AND s.epoch=psina.live_epoch(s.principal_id)
        AND psina.session_allowed(s.id) AND s.created>clock_timestamp()-interval '8 hours'
        AND s.seen>clock_timestamp()-interval '30 minutes' FOR SHARE;
    IF NOT FOUND THEN RETURN '{"error":"unauthenticated"}'; END IF;
    IF writing AND NOT fresh THEN RETURN '{"error":"mfa_required"}'; END IF;
    IF op='status/get' THEN
        SELECT * INTO prior FROM psina.api_receipts WHERE request_id::text=body->>'id' AND actor_id=actor;
        IF NOT FOUND THEN RETURN '{"error":"denied"}'; END IF;
        data:=psina.api_replay(actor,sid,prior,true);
        req:=prior.request_id;
        op:=prior.operation;
    ELSE
        IF writing THEN
            token:=(body->>'idempotency_key')::uuid;
            content_hash:=sha256(convert_to(jsonb_build_array(op,body)::text,'UTF8'));
            PERFORM pg_advisory_xact_lock(hashtextextended(actor||token::text,0));
            SELECT * INTO prior FROM psina.api_receipts WHERE actor_id=actor AND idempotency_key=token;
            IF FOUND THEN
                IF prior.fingerprint<>content_hash THEN RETURN '{"error":"idempotency_mismatch"}'; END IF;
                data:=psina.api_replay(actor,sid,prior,false);
                IF data IS NULL THEN RETURN '{"error":"denied"}'; END IF;
                req:=prior.request_id;
            END IF;
        END IF;
        IF data IS NULL THEN
            data:=psina.api_policy(actor,sid,op,CASE WHEN op='grants/issue' THEN body ELSE body-'idempotency_key' END);
            IF data IS NULL THEN RAISE EXCEPTION 'denied'; END IF;
            IF writing THEN
                IF op IN ('projects/create','teams/create','profiles/publish') THEN
                    data:=data||jsonb_build_object('project_id',coalesce(body->>'project',body->>'id'));
                END IF;
                INSERT INTO psina.api_receipts(actor_id,idempotency_key,request_id,operation,fingerprint,data)
                    VALUES(actor,token,req,op,content_hash,data);
            END IF;
        END IF;
    END IF;
    IF data IS NULL THEN RETURN '{"error":"denied"}'; END IF;
    RETURN jsonb_build_object('request_id',req,'data',data,'operation',op);
EXCEPTION
    WHEN raise_exception THEN
        IF SQLERRM IN ('stale_version','version conflict','stale access input') THEN RETURN '{"error":"stale_version"}'; END IF;
        IF SQLERRM='invalid_request' THEN RETURN '{"error":"invalid_request"}'; END IF;
        RETURN '{"error":"denied"}';
    WHEN data_exception OR check_violation THEN RETURN '{"error":"invalid_request"}';
    WHEN no_data_found OR too_many_rows OR foreign_key_violation OR unique_violation THEN RETURN '{"error":"denied"}';
END;
$$;
REVOKE ALL ON FUNCTION psina.api_replay(text,uuid,psina.api_receipts,boolean),
    psina.api_call(bytea,bytea,text,jsonb,text) FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.api_call(bytea,bytea,text,jsonb,text) TO psina_app;
