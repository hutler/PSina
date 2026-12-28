CREATE OR REPLACE FUNCTION psina.check_adapter(inst text,body jsonb,token_hash bytea) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    stream psina.adapter_streams;
    until_time timestamptz;
    refresh_contact boolean;
    ttl bigint:=0;
    reading boolean:=body->>'operation' IN ('path.read','revision.read','summary.read');
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','principal_id','local_id','project_id',
        'object_type','object_id','operation','generation','sequence'],ARRAY['schema_version','generation','sequence'])
        OR token_hash IS NULL THEN RETURN NULL; END IF;
    -- A failed FOR SHARE predicate can retain a tuple lock after a concurrent
    -- update (EvalPlanQual). Never upgrade it. This unlocked timestamp is only
    -- a scheduling hint. Read every authority field from the locked row.
    SELECT last_contact IS NULL OR last_contact<=clock_timestamp()-interval '250 milliseconds'
        INTO STRICT refresh_contact FROM psina.adapter_streams WHERE installation_id=inst;
    IF refresh_contact THEN
        SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
        -- A peer may already have refreshed it while we waited.
        refresh_contact:=stream.last_contact IS NULL
            OR stream.last_contact<=clock_timestamp()-interval '250 milliseconds';
    ELSE
        SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR SHARE;
    END IF;
    IF stream.mode='managed' OR (stream.mode='pilot' AND body->>'local_id'=ANY(stream.pilot)) THEN
        -- Evaluate expensive per-row checks only after matching the complete
        -- subject, resource, token and stream. No decision survives this statement.
        WITH candidate AS MATERIALIZED (
        SELECT g.id AS grant_id,s.id AS sid,s.epoch,s.principal_id,
            least(g.ends_at,r.expires_at,b.ends_at,o.expires_at,s.created+interval '8 hours',
            s.external_auth+interval '8 hours',s.seen+interval '30 minutes') AS deadline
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
          AND o.access_hash=token_hash AND o.revoked_at IS NULL AND g.revoked_at IS NULL
        )
        SELECT max(deadline) INTO until_time FROM candidate
        WHERE psina.session_allowed(sid)
          AND epoch=psina.live_epoch(principal_id) AND psina.grant_live(grant_id);
        ttl:=greatest(0,floor(extract(epoch FROM until_time-clock_timestamp())*1000)::bigint);
    END IF;
    IF refresh_contact THEN
        UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id=inst;
    END IF;
    RETURN jsonb_build_object('allowed',ttl>0,'read',reading,'ttl_ms',CASE WHEN reading THEN least(60000,ttl) ELSE 0 END,
        'sequence',stream.sequence,'generation',stream.generation);
END;
$$;
