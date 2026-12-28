-- Coalesce the monitoring timestamp only. Every check holds a stream
-- lock through commit, including denials. FOR SHARE excludes all updates
-- to the cursor, client, mode or generation, and is compatible with peers.
-- Existing function identities, ACLs and grant predicates are preserved.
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
    -- Never upgrade a reader to a writer. Check freshness while locking
    -- the current row. A concurrent change is rechecked by PostgreSQL.
    SELECT * INTO stream FROM psina.adapter_streams
        WHERE installation_id=inst AND last_contact>clock_timestamp()-interval '250 milliseconds'
        FOR SHARE;
    refresh_contact:=NOT FOUND;
    IF refresh_contact THEN
        SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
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

CREATE OR REPLACE FUNCTION psina.adapter_rpc(inst text,cert text,body jsonb,token_hash bytea) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    cmd text:=body->>'action';
    ver bigint;
    result jsonb;
    product_name text;
    installation_status text;
    phase text;
    proven text;
BEGIN
    SELECT r.capability_version,i.product,i.status INTO STRICT ver,product_name,installation_status
    FROM psina.adapter_registry r JOIN psina.installations i ON i.id=r.installation_id
    JOIN psina.studios s ON s.id=i.studio_id
    WHERE r.installation_id=inst AND r.fingerprint=cert AND NOT r.revoked
      AND s.status='active' AND r.contract_version=1 AND body->'schema_version'='1'::jsonb
      AND NOT body ? 'installation' FOR SHARE OF r,i,s;
    IF position('.' IN product_name)>0 THEN
        SELECT e.state,t.peer_proven INTO STRICT phase,proven FROM psina.extension_installations e
        JOIN psina.extension_trust t ON t.installation_id=e.installation_id
          AND t.product=e.product AND t.revision=e.revision AND t.client_id=e.client_id AND t.origin=e.origin
        JOIN psina.adapter_streams a ON a.installation_id=e.installation_id AND a.client_id=e.client_id
        WHERE e.installation_id=inst AND t.fingerprint=cert FOR SHARE OF e;
        IF cmd='probe' AND phase IN ('draft','verified','paused')
           AND body=jsonb_build_object('action','probe','schema_version',1) THEN
            UPDATE psina.extension_trust SET peer_proven=cert WHERE installation_id=inst AND fingerprint=cert;
            IF NOT FOUND THEN RAISE EXCEPTION 'extension peer denied'; END IF;
            RETURN jsonb_build_object('ok',true);
        END IF;
        IF proven IS DISTINCT FROM cert OR NOT (
            (phase='paused' AND installation_status='disabled' AND cmd IN ('poll','snapshot','ack'))
            OR (phase='active' AND installation_status='active'
                AND cmd IN ('hello','poll','snapshot','ack','check','inspect','prove','activate')))
        THEN RAISE EXCEPTION 'extension peer denied'; END IF;
        IF cmd IN ('prove','activate') AND NOT EXISTS (
            SELECT FROM psina.adapter_links l WHERE l.id::text=body->>'id'
              AND l.installation_id=inst AND psina.extension_member(inst,l.principal_id)
        ) THEN RAISE EXCEPTION 'extension link denied'; END IF;
    ELSIF installation_status<>'active' THEN RAISE EXCEPTION 'inactive installation';
    END IF;
    IF cmd='hello' THEN
        IF body-ARRAY['schema_version','action']<>'{}' THEN RAISE EXCEPTION 'unexpected fields'; END IF;
        result:=jsonb_build_object('installation',inst,'schema_version',1,'capability_version',ver);
    ELSIF cmd IN ('poll','snapshot','ack','inventory','check') THEN
        result:=psina.sync_adapter(inst,body,token_hash);
    ELSE
        result:=psina.adapter_identity(inst,body);
    END IF;
    IF result IS NULL THEN RAISE EXCEPTION 'adapter request denied'; END IF;
    -- check_adapter owns the check heartbeat. Updating again here would
    -- turn concurrent readers into competing lock upgrades.
    IF cmd IS DISTINCT FROM 'check' THEN
        UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id=inst;
    END IF;
    RETURN result;
END;
$$;
