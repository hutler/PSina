-- Authoritative full-state transfer. The event payload is immutable on
-- retry. A change to anything material produces another sequence number.
CREATE FUNCTION psina.adapter_plan(inst text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    r psina.access_requests;
    pending jsonb:='[]';
    assignments jsonb;
    desired jsonb;
BEGIN
    SELECT coalesce(jsonb_agg(to_jsonb(live) ORDER BY request_id,object_type,object_id,operation),'[]')
        INTO assignments FROM (
        SELECT a.id AS request_id,a.version,a.principal_id,l.local_id,a.project_id,m.local_id AS local_project,
            g.object_type,g.object_id,g.operation,g.local_role,max(least(g.ends_at,b.ends_at,a.expires_at)) AS expires_at
        FROM psina.access_requests a JOIN psina.access_grants g ON g.request_id=a.id
        JOIN psina.memberships b ON b.id=g.membership_id
        JOIN psina.links l ON l.id=g.link_id JOIN psina.project_maps m ON m.id=g.map_id
        WHERE a.installation_id=inst AND a.status='confirmed' AND psina.grant_live(g.id)
        GROUP BY a.id,l.local_id,m.local_id,g.object_type,g.object_id,g.operation,g.local_role
    ) live;
    FOR r IN SELECT * FROM psina.access_requests WHERE installation_id=inst
        AND status IN ('applying','revoking') ORDER BY id
    LOOP
        IF r.status='revoking' THEN
            pending:=pending||jsonb_build_object('request_id',r.id,'version',r.version,'action','revoke');
            CONTINUE;
        END IF;
        -- Never dispatch a stale approval. Cancellation is a withdrawal, even
        -- if the first response was lost and the product may have applied it.
        BEGIN
            PERFORM psina.validate_request(r);
        EXCEPTION WHEN raise_exception OR no_data_found OR too_many_rows THEN
            UPDATE psina.access_requests SET version=version+1,status='revoking'
                WHERE id=r.id AND version=r.version RETURNING * INTO STRICT r;
            pending:=pending||jsonb_build_object('request_id',r.id,'version',r.version,'action','revoke');
            CONTINUE;
        END;
        SELECT coalesce(jsonb_agg(jsonb_build_object(
            'request_id',r.id,'version',r.version,'principal_id',r.principal_id,'local_id',l.local_id,
            'project_id',r.project_id,'local_project',m.local_id,'object_type',f.object_type,'object_id',f.object_id,
            'operation',f.operation,'local_role',t.local_role,'expires_at',least(r.expires_at,
                r.created_at+f.days*interval '24 hours')) ORDER BY f.object_type,f.object_id,f.operation),'[]')
        INTO desired FROM psina.profile_rules f JOIN psina.access_targets t
            USING(installation_id,project_id,object_type,object_id,operation)
            JOIN psina.links l ON l.id=r.preview->>'link_id'
            JOIN psina.project_maps m ON m.id=r.preview->>'map_id'
        WHERE f.project_id=r.project_id AND f.profile_id=r.profile_id AND f.version=r.profile_version
            AND f.installation_id=inst;
        assignments:=assignments||desired;
        pending:=pending||jsonb_build_object('request_id',r.id,'version',r.version,'action','apply',
            'removal',desired='[]'::jsonb);
    END LOOP;
    RETURN jsonb_build_object('assignments',assignments,'pending',pending);
END;
$$;

CREATE FUNCTION psina.deliver_adapter(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    stream psina.adapter_streams;
    event psina.adapter_events;
    plan jsonb;
    full_sync boolean:=body->>'action'='snapshot';
BEGIN
    IF full_sync THEN
        IF NOT psina.adapter_fields(body,ARRAY['action','schema_version'],ARRAY['schema_version'])
        THEN RETURN NULL; END IF;
    ELSIF NOT psina.adapter_fields(body,ARRAY['action','schema_version','sequence','generation'],
            ARRAY['schema_version','sequence','generation'])
        OR jsonb_typeof(body->'sequence')<>'number' OR jsonb_typeof(body->'generation')<>'number'
        OR (body->>'sequence')::bigint<0 OR (body->>'generation')::bigint<0
    THEN RETURN NULL; END IF;
    PERFORM FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    plan:=psina.adapter_plan(inst);
    SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst;
    SELECT * INTO event FROM psina.adapter_events WHERE installation_id=inst AND sequence=stream.sequence;
    -- Includes expiry without an explicit UPDATE and changes to mapping or role.
    IF event.payload IS DISTINCT FROM plan AND (event.payload IS NOT NULL OR stream.sequence=0
        AND (plan->'pending'<>'[]'::jsonb OR plan->'assignments'<>'[]'::jsonb)) THEN
        PERFORM psina.queue_adapter(inst,'reconcile');
        SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst;
        SELECT * INTO STRICT event FROM psina.adapter_events WHERE installation_id=inst AND sequence=stream.sequence;
    END IF;
    full_sync:=full_sync OR (body->>'sequence')::bigint NOT IN (stream.sequence-1,stream.sequence)
        OR (body->>'generation')::bigint NOT IN (stream.generation-1,stream.generation);
    IF event.ack_at IS NULL AND event.event_id IS NOT NULL THEN
        UPDATE psina.adapter_events SET deliveries=deliveries+1,sent_at=clock_timestamp(),payload=plan
            WHERE event_id=event.event_id;
    ELSIF full_sync THEN
        UPDATE psina.adapter_streams SET last_sync=clock_timestamp() WHERE installation_id=inst;
    END IF;
    RETURN plan||jsonb_build_object('installation',inst,'schema_version',1,'sequence',stream.sequence,
        'generation',stream.generation,'event_id',CASE WHEN event.ack_at IS NULL THEN event.event_id END,
        'snapshot',full_sync,'pilot',stream.pilot,'mode',stream.mode,'inventory_id',stream.inventory_id);
END;
$$;

CREATE FUNCTION psina.ack_adapter(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    event psina.adapter_events;
    stream psina.adapter_streams;
    item jsonb;
    outcome text;
    response jsonb;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','event_id','sequence','generation','results'],
        ARRAY['schema_version','sequence','generation','results']) OR jsonb_typeof(body->'results')<>'array'
    THEN RETURN NULL; END IF;
    SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    SELECT * INTO STRICT event FROM psina.adapter_events WHERE installation_id=inst AND event_id=(body->>'event_id')::uuid
        AND to_jsonb(sequence)=body->'sequence' AND to_jsonb(generation)=body->'generation' AND sent_at IS NOT NULL FOR UPDATE;
    IF event.receipt=body THEN RETURN jsonb_build_object('ok',true); END IF;
    IF event.sequence<>stream.sequence OR event.ack_at IS NOT NULL OR event.payload IS NULL
        OR jsonb_array_length(event.payload->'pending')<>jsonb_array_length(body->'results')
    THEN RETURN NULL; END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(event.payload->'pending') LOOP
        SELECT value INTO STRICT response FROM jsonb_array_elements(body->'results')
            WHERE value->'request_id'=item->'request_id' AND value->'version'=item->'version';
        outcome:=response->>'outcome';
        IF NOT psina.adapter_fields(response,ARRAY['request_id','version','outcome'],ARRAY['version'])
            OR (item->>'action'='revoke' AND outcome<>'revoked')
            OR (item->>'action'='apply' AND outcome NOT IN ('confirmed','unsupported','denied'))
        THEN RAISE EXCEPTION 'inconsistent receipt'; END IF;
        PERFORM psina.product_result(item->>'request_id',(item->>'version')::bigint,outcome);
    END LOOP;
    UPDATE psina.adapter_events SET ack_at=clock_timestamp(),receipt=body WHERE event_id=event.event_id;
    UPDATE psina.adapter_streams SET last_ack=event.sequence,last_sync=clock_timestamp(),
        pending_since=CASE WHEN sequence>event.sequence THEN clock_timestamp() END WHERE installation_id=inst;
    RETURN jsonb_build_object('ok',true);
END;
$$;

-- Bind a decision to an active product client, not just a human identifier.
-- The local product must also check its actual permission on each use.
CREATE FUNCTION psina.check_adapter(inst text,body jsonb,token_hash bytea) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    stream psina.adapter_streams;
    until_time timestamptz;
    ttl bigint:=0;
    reading boolean:=body->>'operation' IN ('path.read','revision.read','summary.read');
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','principal_id','local_id','project_id',
        'object_type','object_id','operation','generation','sequence'],ARRAY['schema_version','generation','sequence'])
        OR token_hash IS NULL THEN RETURN NULL; END IF;
    SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    IF stream.mode='managed' OR (stream.mode='pilot' AND body->>'local_id'=ANY(stream.pilot)) THEN
        SELECT max(least(g.ends_at,r.expires_at,b.ends_at,o.expires_at,s.created+interval '8 hours',
            s.external_auth+interval '8 hours',s.seen+interval '30 minutes')) INTO until_time
        FROM psina.access_requests r JOIN psina.access_grants g ON g.request_id=r.id
        JOIN psina.memberships b ON b.id=g.membership_id JOIN psina.links l ON l.id=g.link_id
        JOIN psina.oidc_grants o ON o.principal_id=r.principal_id AND o.client_id=stream.client_id
        JOIN psina.oidc_clients c ON c.client_id=o.client_id AND c.enabled
        JOIN psina.sessions s ON s.id=o.session_id AND s.principal_id=o.principal_id
        WHERE stream.sequence=stream.last_ack AND to_jsonb(stream.sequence)=body->'sequence'
          AND to_jsonb(stream.generation)=body->'generation'
          AND r.installation_id=inst AND r.principal_id=body->>'principal_id' AND l.local_id=body->>'local_id'
          AND r.project_id=body->>'project_id' AND g.object_type=body->>'object_type'
          AND g.object_id=body->>'object_id' AND g.operation=body->>'operation'
          AND o.access_hash=token_hash AND o.revoked_at IS NULL AND psina.session_allowed(s.id)
          AND s.epoch=psina.live_epoch(s.principal_id) AND psina.grant_live(g.id);
        ttl:=greatest(0,floor(extract(epoch FROM until_time-clock_timestamp())*1000)::bigint);
    END IF;
    RETURN jsonb_build_object('allowed',ttl>0,'read',reading,'ttl_ms',CASE WHEN reading THEN least(60000,ttl) ELSE 0 END,
        'sequence',stream.sequence,'generation',stream.generation);
END;
$$;
REVOKE ALL ON FUNCTION psina.adapter_plan(text),psina.deliver_adapter(text,jsonb),
    psina.ack_adapter(text,jsonb),psina.check_adapter(text,jsonb,bytea) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
