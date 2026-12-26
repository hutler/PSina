-- Authenticated product channel, signed by the executor. Read scope is fixed
-- by the key and installation, never by a user ID supplied by the tool.
CREATE TABLE psina.agent_nonces(
    executor_id text COLLATE "C" REFERENCES psina.executors(executor_id),
    nonce uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY(executor_id,nonce)
);
CREATE INDEX agent_nonce_expiry ON psina.agent_nonces(expires_at);
REVOKE ALL ON psina.agent_nonces FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

CREATE FUNCTION psina.agent_scope(inst text,cert text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    e psina.executors;
    op text:=body->>'action';
    target text:=body->>'grant_id';
    fields text[]:=ARRAY['action','installation','executor_id','version','public_key','nonce','time'];
    result jsonb;
    stamp timestamptz;
BEGIN
    IF op IN ('agent/status','agent/execute','agent/result') THEN fields:=fields||ARRAY['grant_id']; END IF;
    IF op IN ('agent/execute','agent/result') THEN fields:=fields||ARRAY['request_id']; END IF;
    IF op NOT IN ('agent/whoami','agent/list','agent/status','agent/execute','agent/result')
        OR NOT psina.adapter_fields(body,fields,ARRAY['version','time'])
        OR jsonb_typeof(body->'time')<>'number' OR inst<>body->>'installation' THEN RETURN NULL; END IF;
    stamp:=to_timestamp((body->>'time')::double precision/1000);
    SELECT x.* INTO STRICT e FROM psina.executors x
      JOIN psina.installations i ON i.studio_id=x.studio_id
      JOIN psina.adapter_registry r ON r.installation_id=i.id
      JOIN psina.studios s ON s.id=x.studio_id
      JOIN psina.principals p ON p.id=x.executor_id
      WHERE i.id=inst AND i.status='active' AND r.fingerprint=cert AND NOT r.revoked AND r.contract_version=1
        AND s.status='active' AND x.kind='agent' AND x.active AND p.status='active'
        AND x.executor_id=body->>'executor_id' AND x.public_key=body->>'public_key'
        AND to_jsonb(x.version)=body->'version' AND psina.live_epoch(x.owner_id) IS NOT NULL
      FOR SHARE OF x,i,r,s,p;
    IF abs(extract(epoch FROM clock_timestamp()-stamp))>=30 THEN RETURN NULL; END IF;
    DELETE FROM psina.agent_nonces WHERE expires_at<=clock_timestamp();
    INSERT INTO psina.agent_nonces VALUES(e.executor_id,(body->>'nonce')::uuid,stamp+interval '30 seconds');
    IF op='agent/whoami' THEN
        RETURN jsonb_build_object('executor_id',e.executor_id,'kind',e.kind,'installation',inst,'version',e.version);
    END IF;
    -- The same projection and live deadline as GET /grants/{id}.
    IF op='agent/list' THEN
        SELECT coalesce(jsonb_agg(card-'history'-'decisions'-'owner_id' ORDER BY card->>'id'),'[]') INTO result
        FROM psina.api_grants(e.owner_id) card
        WHERE card->>'executor_id'=e.executor_id AND card->>'installation_id'=inst
            AND card->'available'='true' AND card->'key_version'=to_jsonb(e.version)
            AND EXISTS (SELECT FROM psina.machine_grants g WHERE g.grant_id=(card->>'id')::uuid
              AND psina.api_safe_params(g.scope->'params'));
        RETURN jsonb_build_object('items',result);
    END IF;
    SELECT card-'history'-'owner_id' INTO STRICT result FROM psina.api_grants(e.owner_id,target) card
        WHERE card->>'executor_id'=e.executor_id AND card->>'installation_id'=inst
            AND card->'key_version'=to_jsonb(e.version);
    IF op='agent/result' AND NOT EXISTS (SELECT FROM jsonb_array_elements(result->'decisions') d
        WHERE d->>'request_id'=body->>'request_id') THEN RETURN NULL; END IF;
    IF op IN ('agent/result','agent/execute') THEN
        result:=result||jsonb_build_object('request_id',body->'request_id');
    END IF;
    RETURN result;
END;
$$;
REVOKE ALL ON FUNCTION psina.agent_scope(text,text,jsonb) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.agent_scope(text,text,jsonb) TO psina_app;
