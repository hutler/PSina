-- The registered project ID names one *exact* local file namespace.
-- It never names a wildcard or grants access to arbitrary file bytes.
-- The file service must additionally authorize its immutable version,
-- owner, recipient, local share ID, deadline and revocation generation.
CREATE FUNCTION psina.file_basis(inst text,proj text,who text,op text)
RETURNS TABLE(grant_id text,interval_id text,deadline timestamptz)
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    SELECT g.id,m.id,least(g.ends_at,q.expires_at,m.ends_at,psina.extension_member_until($1,$3))
    FROM psina.access_requests q
    JOIN psina.access_grants g ON g.request_id=q.id
    JOIN psina.memberships m ON m.id=g.membership_id
    JOIN psina.links l ON l.id=g.link_id
    JOIN psina.project_maps a ON a.id=g.map_id
    WHERE q.installation_id=$1 AND q.project_id=$2 AND q.principal_id=$3
      AND q.status='confirmed' AND g.revoked_at IS NULL
      AND g.operation=$4 AND g.object_type=psina.extension_object_type($4)
      AND g.object_id=$2 AND g.local_role=$4 AND l.local_id=$3 AND a.local_id=$2
      AND psina.grant_live(g.id) AND psina.extension_member_until($1,$3)>clock_timestamp()
    -- Retain the original basis when another independent grant is issued.
    -- A replacement interval requires a fresh local share.
    ORDER BY g.starts_at,g.id LIMIT 1 FOR SHARE OF q,g,m,l,a
$$;

-- This RPC has its own strict shape. Generic installation checks and
-- software agents cannot authorize a pair of people. Only the digest of
-- the current caller's opaque token crosses the database boundary.
CREATE FUNCTION psina.files_rpc(inst text,cert text,body jsonb,token_hash bytea) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    op text:=body->>'operation';
    proj text:=body->>'project_id';
    actor text:=body->>'principal_id';
    sender text:=body->>'owner';
    reader text:=body->>'recipient';
    device record;
    first_basis record;
    second_basis record;
    stamp timestamptz;
    limit_at timestamptz;
    binding jsonb;
    result jsonb:='{}';
    needed text[]:=ARRAY['schema_version','action','operation','project_id','principal_id'];
BEGIN
    IF body->>'action' IS DISTINCT FROM 'files-check' OR body->'schema_version' IS DISTINCT FROM '1'
        OR token_hash IS NULL OR op IS NULL OR op NOT IN
            ('session','recipients','file.upload','share.revoke','share.create','file.read')
    THEN RETURN NULL; END IF;
    IF op NOT IN ('session','recipients') THEN
        needed:=array_append(needed,'owner');
        IF op IN ('share.create','file.read') THEN
            needed:=array_append(needed,'recipient');
            IF sender=reader THEN RETURN NULL; END IF;
        END IF;
        IF actor IS DISTINCT FROM (CASE WHEN op='file.read' THEN reader ELSE sender END)
        THEN RETURN NULL; END IF;
    END IF;
    IF NOT psina.adapter_fields(body,needed,ARRAY['schema_version']) THEN RETURN NULL; END IF;

    PERFORM pg_advisory_xact_lock_shared(1347635534,4);
    SELECT e.generation,e.client_id,p.display_name,p.epoch,s.mfa,
        least(o.expires_at,s.created+interval '8 hours',s.external_auth+interval '8 hours',
            s.seen+interval '30 minutes') AS deadline
    INTO device FROM psina.extension_installations e
    JOIN psina.extension_trust t ON t.installation_id=e.installation_id AND t.client_id=e.client_id
    JOIN psina.adapter_registry r ON r.installation_id=e.installation_id
    JOIN psina.adapter_streams a ON a.installation_id=e.installation_id AND a.client_id=e.client_id
    JOIN psina.oidc_clients c ON c.client_id=e.client_id
    JOIN psina.oidc_grants o ON o.client_id=c.client_id AND o.access_hash=token_hash
    JOIN psina.sessions s ON s.id=o.session_id AND s.principal_id=o.principal_id
    JOIN psina.principals p ON p.id=s.principal_id
    WHERE e.installation_id=inst AND e.project_id=proj AND e.product='studio.files' AND e.state='active'
      AND t.fingerprint=cert AND t.peer_proven=cert AND r.fingerprint=cert AND NOT r.revoked
      AND r.contract_version=1 AND a.mode='managed' AND c.kind='web' AND c.enabled
      AND o.revoked_at IS NULL AND o.expires_at>clock_timestamp() AND p.id=actor
      AND s.epoch=psina.live_epoch(actor) AND psina.session_allowed(s.id)
    FOR SHARE OF e,t,r,c,o,s,p;
    IF NOT FOUND OR device.deadline<=clock_timestamp()
        OR NOT psina.extension_member(inst,actor) THEN RETURN NULL; END IF;
    binding:=jsonb_build_array(inst,device.client_id,device.generation,proj);
    IF op='session' THEN
        limit_at:=least(device.deadline,psina.extension_member_until(inst,actor));
        result:=jsonb_build_object('name',device.display_name,
          'linked',EXISTS(SELECT FROM psina.links l WHERE l.installation_id=inst
            AND l.principal_id=actor AND l.local_id=actor AND l.status='active'),
          'attempt',(SELECT b.id FROM psina.adapter_links b WHERE b.installation_id=inst
            AND b.principal_id=actor AND b.epoch=device.epoch AND b.expires_at>clock_timestamp()
            AND b.status IN ('pending','proven','consented')));
        binding:=binding||jsonb_build_array(actor,device.epoch);
    ELSE
        SELECT * INTO first_basis FROM psina.file_basis(inst,proj,coalesce(sender,actor),
            CASE WHEN op IN ('share.create','file.read','recipients') THEN 'share.create' ELSE op END);
        IF NOT FOUND THEN RETURN NULL; END IF;
        limit_at:=first_basis.deadline;
        binding:=binding||jsonb_build_array(coalesce(sender,actor),first_basis.grant_id,first_basis.interval_id);
        IF op IN ('share.create','file.read') THEN
            SELECT * INTO second_basis FROM psina.file_basis(inst,proj,reader,'file.read');
            IF NOT FOUND THEN RETURN NULL; END IF;
            limit_at:=least(limit_at,second_basis.deadline);
            binding:=binding||jsonb_build_array(reader,second_basis.grant_id,second_basis.interval_id);
        ELSIF op='recipients' THEN
            SELECT jsonb_build_object('recipients',coalesce(jsonb_agg(
                jsonb_build_object('id',h.id,'name',h.display_name) ORDER BY h.id),'[]')) INTO result
            FROM psina.links l JOIN psina.principals h ON h.id=l.principal_id
            WHERE l.installation_id=inst AND l.status='active' AND h.kind='human' AND h.status='active'
              AND h.id<>actor AND EXISTS (SELECT FROM psina.file_basis(inst,proj,h.id,'file.read') b
                  WHERE b.deadline>clock_timestamp());
        END IF;
    END IF;
    UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id=inst;
    stamp:=clock_timestamp();
    IF limit_at IS NULL OR limit_at<=stamp OR device.deadline<=stamp
        OR (op IN ('file.upload','share.create','share.revoke')
            AND device.mfa NOT BETWEEN stamp-interval '5 minutes' AND stamp)
    THEN RETURN NULL; END IF;
    -- The session authorizes this single online call only. The lifetime
    -- of an addressed share depends on both grants, not an OAuth lifetime.
    RETURN result||jsonb_build_object('allowed',true,'ttl_ms',0,
        'checkedAt',floor(extract(epoch FROM stamp)*1000)::bigint,
        'expiresAt',floor(extract(epoch FROM limit_at)*1000)::bigint,
        'generation',encode(sha256(convert_to(binding::text,'UTF8')),'hex'));
END;
$$;
REVOKE ALL ON FUNCTION psina.file_basis(text,text,text,text),psina.files_rpc(text,text,jsonb,bytea)
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.files_rpc(text,text,jsonb,bytea) TO psina_app;
