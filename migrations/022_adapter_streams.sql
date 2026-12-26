-- One strongly ordered stream per installation. A newer event supersedes
-- older unacknowledged snapshots, never their decision history.
CREATE TABLE psina.adapter_streams (
    installation_id text COLLATE "C" PRIMARY KEY REFERENCES psina.adapter_registry(installation_id),
    client_id text COLLATE "C" UNIQUE REFERENCES psina.oidc_clients(client_id),
    sequence bigint NOT NULL DEFAULT 0,
    generation bigint NOT NULL DEFAULT 1,
    last_contact timestamptz,
    last_ack bigint NOT NULL DEFAULT 0,
    last_sync timestamptz,
    pending_since timestamptz,
    mode text NOT NULL DEFAULT 'standalone' CHECK(mode IN ('standalone','pilot','managed')),
    pilot text[] NOT NULL DEFAULT '{}',
    inventory_id uuid,
    CHECK (last_ack<=sequence AND generation BETWEEN 1 AND 9007199254740991)
);
CREATE TABLE psina.adapter_events (
    installation_id text COLLATE "C" REFERENCES psina.adapter_streams(installation_id),
    sequence bigint NOT NULL,
    generation bigint NOT NULL,
    event_id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    reason text NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    deliveries integer NOT NULL DEFAULT 0,
    sent_at timestamptz,
    ack_at timestamptz,
    receipt jsonb,
    payload jsonb,
    PRIMARY KEY (installation_id,sequence)
);
CREATE TABLE psina.adapter_inventories (
    inventory_id uuid PRIMARY KEY,
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.adapter_streams(installation_id),
    sequence bigint NOT NULL,
    captured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    report jsonb NOT NULL,
    approved_by text COLLATE "C" REFERENCES psina.principals(id),
    approved_at timestamptz,
    target_mode text,
    cohort text[]
);
REVOKE ALL ON psina.adapter_streams,psina.adapter_events,psina.adapter_inventories
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT SELECT(installation_id,sequence,generation,event_id,reason,queued_at,sent_at,ack_at,deliveries)
    ON psina.adapter_events TO psina_auditor;

CREATE FUNCTION psina.queue_adapter(inst text,cause text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    WITH changed AS (
        UPDATE psina.adapter_streams SET sequence=sequence+1,generation=generation+1,
            pending_since=coalesce(pending_since,clock_timestamp()) WHERE installation_id=inst
            RETURNING installation_id,sequence,generation
    )
    INSERT INTO psina.adapter_events(installation_id,sequence,generation,reason)
        SELECT installation_id,sequence,generation,cause FROM changed;
END;
$$;

CREATE FUNCTION psina.adapter_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    inst text;
BEGIN
    IF TG_TABLE_NAME='adapter_registry' THEN
        INSERT INTO psina.adapter_streams(installation_id) VALUES(NEW.installation_id);
        RETURN NULL;
    ELSIF TG_TABLE_NAME='access_grants' THEN
        SELECT installation_id INTO inst FROM psina.access_requests WHERE id=NEW.request_id;
    ELSIF TG_TABLE_NAME='oidc_grants' THEN
        SELECT installation_id INTO inst FROM psina.adapter_streams WHERE client_id=NEW.client_id;
    ELSIF TG_OP='DELETE' THEN
        inst:=OLD.installation_id;
    ELSE
        inst:=NEW.installation_id;
    END IF;
    IF inst IS NOT NULL THEN PERFORM psina.queue_adapter(inst,TG_TABLE_NAME); END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER new_adapter AFTER INSERT ON psina.adapter_registry
    FOR EACH ROW EXECUTE FUNCTION psina.adapter_change();
INSERT INTO psina.adapter_streams(installation_id) SELECT installation_id FROM psina.adapter_registry;
CREATE TRIGGER push_request AFTER UPDATE OF status ON psina.access_requests
    FOR EACH ROW WHEN (OLD.status IN ('applying','unknown','revoking','confirmed')
        OR NEW.status IN ('applying','unknown','revoking','confirmed'))
    EXECUTE FUNCTION psina.adapter_change();
CREATE TRIGGER push_withdrawal AFTER UPDATE OF revoked_at ON psina.access_grants
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION psina.adapter_change();
CREATE TRIGGER push_logout AFTER UPDATE OF revoked_at ON psina.oidc_grants
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION psina.adapter_change();
CREATE TRIGGER push_link AFTER UPDATE ON psina.links
    FOR EACH ROW EXECUTE FUNCTION psina.adapter_change();
CREATE TRIGGER push_mapping AFTER UPDATE ON psina.project_maps
    FOR EACH ROW EXECUTE FUNCTION psina.adapter_change();
CREATE TRIGGER push_scope AFTER UPDATE OR DELETE ON psina.access_targets
    FOR EACH ROW EXECUTE FUNCTION psina.adapter_change();

-- The application supplies the verified session, never a body actor or sid.
CREATE FUNCTION psina.adapter_command(actor text,sid text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    inst text:=body->>'installation';
    result jsonb;
BEGIN
    PERFORM FROM psina.sessions s WHERE s.id=sid::uuid AND s.principal_id=actor
        AND s.epoch=psina.live_epoch(actor) AND psina.session_allowed(s.id)
        AND s.mfa>clock_timestamp()-interval '5 minutes'
        AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes'
        FOR SHARE;
    IF NOT FOUND OR body ?| ARRAY['actor','sid','actor_id'] THEN RAISE EXCEPTION 'adapter command denied'; END IF;
    PERFORM set_config('psina.adapter_session',sid,true);
    IF body->>'action' IN ('bind-client','status','inventory-report','mode') THEN
        IF NOT psina.is_owner(actor) THEN RAISE EXCEPTION 'owner required'; END IF;
        result:=psina.manage_adapter(actor,inst,body);
    ELSE
        result:=psina.adapter_admin(actor,body);
    END IF;
    IF result IS NULL THEN RAISE EXCEPTION 'adapter command denied'; END IF;
    RETURN result;
END;
$$;

-- Authentication is checked for every request, including retries. The
-- certificate fingerprint comes from the mTLS listener's validated leaf.
CREATE FUNCTION psina.adapter_rpc(inst text,cert text,body jsonb,token_hash bytea) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    cmd text:=body->>'action';
    ver bigint;
    result jsonb;
BEGIN
    SELECT r.capability_version INTO STRICT ver FROM psina.adapter_registry r
    JOIN psina.installations i ON i.id=r.installation_id
    JOIN psina.studios s ON s.id=i.studio_id
    WHERE r.installation_id=inst AND r.fingerprint=cert AND NOT r.revoked
      AND i.status='active' AND s.status='active' AND r.contract_version=1
      AND body->'schema_version'='1'::jsonb AND NOT body ? 'installation'
    FOR SHARE OF r,i,s;
    IF cmd='hello' THEN
        IF body-ARRAY['schema_version','action']<>'{}' THEN RAISE EXCEPTION 'unexpected fields'; END IF;
        result:=jsonb_build_object('installation',inst,'schema_version',1,'capability_version',ver);
    ELSIF cmd IN ('poll','snapshot','ack','inventory','check') THEN
        result:=psina.sync_adapter(inst,body,token_hash);
    ELSE
        result:=psina.adapter_identity(inst,body);
    END IF;
    IF result IS NULL THEN RAISE EXCEPTION 'adapter request denied'; END IF;
    UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id=inst;
    RETURN result;
END;
$$;
REVOKE ALL ON FUNCTION psina.queue_adapter(text,text),psina.adapter_change(),
    psina.adapter_command(text,text,jsonb),psina.adapter_rpc(text,text,jsonb,bytea)
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.adapter_command(text,text,jsonb),psina.adapter_rpc(text,text,jsonb,bytea)
    TO psina_app;
