-- Receipts are immutable results, never authority to access a resource.
CREATE TABLE psina.extension_receipts (
    actor_id text COLLATE "C" REFERENCES psina.principals,
    idempotency_key uuid,
    request_id uuid NOT NULL UNIQUE,
    operation text NOT NULL,
    fingerprint bytea NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (actor_id,idempotency_key)
);
CREATE TABLE psina.extension_proposals (
    installation_id text COLLATE "C" PRIMARY KEY REFERENCES psina.extension_installations,
    plan_digest text NOT NULL,
    actor_id text COLLATE "C" NOT NULL REFERENCES psina.principals,
    session_id uuid NOT NULL,
    request_id uuid NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE TABLE psina.extension_history (
    request_id uuid PRIMARY KEY,
    actor_id text COLLATE "C" NOT NULL REFERENCES psina.principals,
    operation text NOT NULL,
    installation_id text COLLATE "C",
    details jsonb NOT NULL,
    happened_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER freeze_extension_history BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.extension_history
    FOR EACH STATEMENT EXECUTE FUNCTION psina.immutable_service_record();
CREATE TABLE psina.extension_outbox (
    request_id uuid PRIMARY KEY REFERENCES psina.extension_history,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION psina.extension_admin(actor text,studio text) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF psina.enrollment_studio(actor)=studio THEN RETURN true; END IF;
    PERFORM FROM psina.extension_admins a JOIN psina.principals p ON p.id=a.principal_id
        JOIN psina.studios s ON s.id=p.studio_id
        WHERE p.id=actor AND s.id=studio AND p.kind='human' AND p.status='active'
        AND s.status='active' AND a.enabled AND a.epoch=p.epoch FOR SHARE OF a,p,s;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION psina.extension_register(actor text,studio text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    source psina.extension_staged;
    binding psina.extension_trust;
    inst text:=body->>'installation';
    proj text:=body->>'project';
    target jsonb;
BEGIN
    IF body ? 'digest' THEN
        SELECT s.* INTO STRICT source FROM psina.extension_staged s
            JOIN psina.extension_publishers p USING(publisher_id)
            WHERE s.digest=body->>'digest' AND p.enabled FOR UPDATE OF p;
        INSERT INTO psina.service_types(product,publisher_id) VALUES(source.product,source.publisher_id)
            ON CONFLICT DO NOTHING;
        IF EXISTS (SELECT FROM psina.service_revisions r WHERE r.product=source.product
            AND r.revision>=source.revision AND r.digest<>source.digest)
        THEN RAISE EXCEPTION 'obsolete revision' USING ERRCODE='23514'; END IF;
        INSERT INTO psina.service_revisions(product,revision,publisher_id,digest,manifest)
            VALUES(source.product,source.revision,source.publisher_id,source.digest,
                   convert_from(source.signed_bytes,'utf8')::jsonb) ON CONFLICT DO NOTHING;
        RETURN jsonb_build_object('product',source.product,'revision',source.revision,
            'publisher_id',source.publisher_id,'digest',source.digest);
    END IF;
    SELECT t.* INTO STRICT binding FROM psina.extension_trust t
        JOIN psina.service_revisions r USING(product,revision)
        JOIN psina.extension_publishers pub USING(publisher_id)
        JOIN psina.oidc_clients c USING(client_id)
        WHERE t.installation_id=inst AND t.studio_id=studio AND pub.enabled AND NOT c.enabled
        FOR UPDATE OF t FOR SHARE OF c,pub;
    PERFORM FROM psina.projects p JOIN psina.principals h USING(studio_id)
        WHERE p.id=proj AND p.studio_id=studio AND p.status='active'
        AND h.id=body->>'owner' AND h.kind='human' AND h.status='active' FOR SHARE;
    IF NOT FOUND OR jsonb_typeof(body->'targets') IS DISTINCT FROM 'array'
       OR jsonb_array_length(body->'targets')>64 OR body ? 'digest'
    THEN RAISE EXCEPTION 'invalid project' USING ERRCODE='23514'; END IF;
    INSERT INTO psina.installations(id,studio_id,product,adapter_version,credential_ref)
        VALUES(inst,studio,binding.product,'1','extension/'||inst);
    INSERT INTO psina.product_owners VALUES(inst,body->>'owner');
    INSERT INTO psina.project_maps(id,studio_id,installation_id,project_id,local_id,status)
        VALUES(gen_random_uuid()::text,studio,inst,proj,body->>'local_project','active');
    FOR target IN SELECT value FROM jsonb_array_elements(body->'targets') LOOP
        IF binding.fingerprint IS NULL
           OR NOT psina.adapter_fields(target,ARRAY['object_type','object_id','operation','local_role'],ARRAY['local_role'])
           OR (target->>'object_id') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
           OR psina.revision_operation(binding.product,binding.revision,target->>'object_type',target->>'operation') IS NOT TRUE
           OR jsonb_typeof(target->'local_role') NOT IN ('null','string')
           OR (target->>'local_role') ~ '[[:cntrl:]]'
        THEN RAISE EXCEPTION 'invalid target' USING ERRCODE='23514'; END IF;
        INSERT INTO psina.access_targets(installation_id,project_id,object_type,object_id,operation,local_role)
            VALUES(inst,proj,target->>'object_type',target->>'object_id',target->>'operation',target->>'local_role');
    END LOOP;
    IF binding.fingerprint IS NOT NULL THEN
        INSERT INTO psina.adapter_registry(installation_id,fingerprint,contract_version,capability_version,registered_by)
            VALUES(inst,binding.fingerprint,1,binding.revision,actor);
        UPDATE psina.adapter_streams SET client_id=binding.client_id,mode='managed' WHERE installation_id=inst;
    END IF;
    INSERT INTO psina.extension_installations(installation_id,product,revision,project_id,client_id,
        origin,audience,permissions,state,created_by)
        VALUES(inst,binding.product,binding.revision,proj,binding.client_id,binding.origin,
            body->>'audience','{}','draft',actor);
    RETURN jsonb_build_object('installation',inst,'project',proj,'owner',body->>'owner','product',binding.product,
        'revision',binding.revision,'version',1,'state','draft','audience',body->>'audience','permissions','[]'::jsonb);
END;
$$;

CREATE FUNCTION psina.extension_status(e psina.extension_installations) RETURNS jsonb
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    SELECT jsonb_build_object('installation',e.installation_id,'product',e.product,'revision',e.revision,
        'project',e.project_id,'state',e.state,'version',e.generation,'generation',e.generation,
        'permissions',e.permissions,'audience',e.audience,
        'waiting',EXISTS(SELECT FROM psina.adapter_streams s
            WHERE s.installation_id=e.installation_id AND s.last_ack<s.sequence)
        OR EXISTS(SELECT FROM psina.logout_queue q JOIN psina.oidc_grants g USING(sid)
            WHERE g.client_id=e.client_id AND q.ack_at IS NULL))
$$;

-- The plan covers both the proposed policy and its server-side inputs.
-- Independent confirmation rechecks that exact plan in the same transaction.
CREATE FUNCTION psina.extension_change(e psina.extension_installations, actor text, device uuid,
    studio text, admin boolean, body jsonb, req uuid, applying boolean) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    inst text:=e.installation_id;
    wanted text:=body->>'state';
    audience_next text:=body->>'audience';
    rights text[];
    before_state jsonb:=psina.extension_status(e);
    binding psina.extension_trust;
    proposal psina.extension_proposals;
    plan jsonb;
    checksum text;
    expansion boolean;
    evidence jsonb;
    summary jsonb;
BEGIN
    IF e.generation IS DISTINCT FROM (body->>'expected_version')::bigint
        THEN RETURN '{"error":"stale_version"}'; END IF;
    IF jsonb_typeof(body->'permissions') IS DISTINCT FROM 'array'
       OR audience_next IS NULL OR audience_next NOT IN ('team','leads')
       OR wanted IS NULL OR NOT (
        (e.state IN ('draft','paused') AND wanted='verified')
        OR (e.state IN ('active','verified') AND wanted IN ('active','paused'))
        OR (e.state='paused' AND wanted='disabled'))
    THEN RETURN '{"error":"invalid_request"}'; END IF;
    SELECT ARRAY(SELECT DISTINCT value COLLATE "C" FROM jsonb_array_elements_text(body->'permissions') ORDER BY 1)
        INTO rights;
    IF cardinality(rights)<>jsonb_array_length(body->'permissions')
        OR ((wanted IN ('paused','disabled') OR (e.state='verified' AND wanted='active'))
            AND (rights<>e.permissions OR audience_next<>e.audience))
        OR (e.state='active' AND wanted='active' AND rights=e.permissions AND audience_next=e.audience)
    THEN RETURN '{"error":"invalid_request"}'; END IF;
    expansion:=wanted='active' AND (e.state='verified' OR NOT rights<@e.permissions
        OR (e.audience='leads' AND audience_next='team'));
    IF NOT admin AND NOT expansion THEN RETURN '{"error":"denied"}'; END IF;
    SELECT * INTO STRICT binding FROM psina.extension_trust t WHERE t.installation_id=inst FOR SHARE;
    IF e.state='paused' AND (before_state->>'waiting')::boolean THEN RETURN '{"error":"denied"}'; END IF;
    IF wanted IN ('verified','active') THEN
        IF EXISTS(SELECT FROM unnest(rights) op WHERE NOT EXISTS(
            SELECT FROM psina.access_targets a WHERE a.installation_id=inst AND a.project_id=e.project_id
              AND a.operation=op AND a.local_role IS NOT NULL AND psina.revision_operation(e.product,e.revision,a.object_type,op)))
        THEN RETURN '{"error":"invalid_request"}'; END IF;
        PERFORM FROM psina.service_revisions r JOIN psina.extension_publishers pub USING(publisher_id)
            JOIN psina.projects p ON p.id=e.project_id AND p.status='active'
            JOIN psina.oidc_clients c ON c.client_id=e.client_id AND c.kind='web'
            WHERE r.product=e.product AND r.revision=e.revision AND pub.enabled
            AND (binding.studio_id,binding.product,binding.revision,binding.client_id,binding.origin)
                =(studio,e.product,e.revision,e.client_id,e.origin)
            AND starts_with(c.redirect_uri,e.origin||'/') AND starts_with(c.logout_uri,e.origin||'/') FOR SHARE;
        IF NOT FOUND THEN RETURN '{"error":"denied"}'; END IF;
        IF binding.fingerprint IS NOT NULL THEN
            PERFORM FROM psina.adapter_registry r JOIN psina.adapter_streams s USING(installation_id)
                WHERE r.installation_id=inst AND NOT r.revoked AND r.fingerprint=binding.peer_proven
                AND r.fingerprint=binding.fingerprint AND s.client_id=e.client_id AND s.mode='managed'
                FOR SHARE OF r;
            IF NOT FOUND THEN RETURN '{"error":"denied"}'; END IF;
        ELSIF cardinality(rights)>0 THEN RETURN '{"error":"invalid_request"}'; END IF;
    END IF;
    SELECT jsonb_build_array(binding.evidence,binding.fingerprint,r.digest,r.publisher_id,
        c.client_id,c.redirect_uri,c.logout_uri,pm.local_id,pm.version,
        (SELECT jsonb_agg(o.principal_id ORDER BY o.principal_id) FROM psina.product_owners o WHERE o.installation_id=inst),
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.generation) FROM psina.access_targets t WHERE t.installation_id=inst))
        INTO STRICT evidence FROM psina.service_revisions r,psina.oidc_clients c,psina.project_maps pm
        WHERE r.product=e.product AND r.revision=e.revision AND c.client_id=e.client_id
            AND pm.installation_id=inst AND pm.project_id=e.project_id;
    plan:=jsonb_build_object('before',before_state-'waiting','state',wanted,'audience',audience_next,
        'permissions',rights,'approval_required',expansion,
        'added',ARRAY(SELECT item FROM unnest(rights) item WHERE NOT item=ANY(e.permissions)),
        'removed',ARRAY(SELECT item FROM unnest(e.permissions) item WHERE NOT item=ANY(rights)),
        'withdraw_existing',e.state='active');
    checksum:=encode(sha256(convert_to(jsonb_build_array(plan,evidence)::text,'UTF8')),'hex');
    plan:=plan||jsonb_build_object('plan_digest',checksum);
    IF NOT applying THEN RETURN plan||jsonb_build_object('waiting',before_state->'waiting'); END IF;
    IF checksum IS DISTINCT FROM body->>'plan_digest' THEN RETURN '{"error":"stale_version"}'; END IF;
    IF expansion THEN
        SELECT * INTO proposal FROM psina.extension_proposals p
            WHERE p.installation_id=inst AND p.expires_at>clock_timestamp() FOR UPDATE;
        IF NOT FOUND OR proposal.plan_digest<>checksum THEN
            IF NOT admin THEN RETURN '{"error":"denied"}'; END IF;
            INSERT INTO psina.extension_proposals VALUES(inst,checksum,actor,device,req,clock_timestamp()+interval '5 minutes')
                ON CONFLICT(installation_id) DO UPDATE SET plan_digest=excluded.plan_digest,actor_id=excluded.actor_id,
                    session_id=excluded.session_id,request_id=excluded.request_id,expires_at=excluded.expires_at;
            RETURN plan||jsonb_build_object('pending',true,'version',e.generation,'installation',inst);
        END IF;
        IF proposal.actor_id=actor OR NOT psina.project_owner(actor,e.project_id)
            OR NOT psina.extension_admin(proposal.actor_id,studio)
        THEN RETURN '{"error":"denied"}'; END IF;
        PERFORM FROM psina.sessions s WHERE s.id=proposal.session_id AND s.principal_id=proposal.actor_id
            AND s.epoch=psina.live_epoch(s.principal_id) AND psina.session_allowed(s.id)
            AND s.mfa BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp()
            AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes' FOR SHARE;
        IF NOT FOUND THEN RETURN '{"error":"denied"}'; END IF;
    END IF;
    DELETE FROM psina.extension_proposals p WHERE p.installation_id=inst;
    PERFORM set_config('psina.request_actor',actor,true);
    IF e.state='active' THEN
        UPDATE psina.oidc_clients SET enabled=false WHERE client_id=e.client_id;
    END IF;
    UPDATE psina.installations SET version=version+1,status=CASE wanted
        WHEN 'active' THEN 'active' WHEN 'paused' THEN 'disabled' WHEN 'disabled' THEN 'revoked' ELSE 'pending' END
        WHERE id=inst;
    UPDATE psina.extension_installations SET generation=generation+1,state=wanted,
        permissions=rights,audience=audience_next WHERE installation_id=inst RETURNING * INTO STRICT e;
    IF wanted='active' THEN
        UPDATE psina.oidc_clients SET enabled=true WHERE client_id=e.client_id;
    ELSIF wanted='disabled' THEN
        UPDATE psina.adapter_registry SET revoked=true WHERE installation_id=inst;
    END IF;
    summary:=psina.extension_status(e)||jsonb_build_object('plan_digest',checksum,
        'proposal_id',proposal.request_id,'before',plan->'before');
    RETURN summary;
END;
$$;

CREATE FUNCTION psina.extension_call(credential bytea,csrf_hash bytea,op text,body jsonb,correlation text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    sid uuid;
    actor text;
    studio text;
    fresh boolean;
    admin boolean;
    inst text:=body->>'installation';
    e psina.extension_installations;
    token uuid;
    req uuid:=correlation::uuid;
    content_hash bytea;
    prior psina.extension_receipts;
    result jsonb;
    writing boolean:=op IN ('extensions/types','extensions/installations','extensions/installations/{id}/apply');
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
    SELECT s.principal_id,p.studio_id,s.mfa BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp()
        INTO actor,studio,fresh FROM psina.sessions s JOIN psina.principals p ON p.id=s.principal_id
        WHERE s.id=sid AND s.epoch=psina.live_epoch(s.principal_id) AND p.kind='human'
        AND psina.session_allowed(s.id) AND s.created>clock_timestamp()-interval '8 hours'
        AND s.seen>clock_timestamp()-interval '30 minutes' FOR SHARE;
    IF NOT FOUND THEN RETURN '{"error":"unauthenticated"}'; END IF;
    IF writing AND fresh IS NOT TRUE THEN RETURN '{"error":"mfa_required"}'; END IF;
    admin:=psina.extension_admin(actor,studio);
    IF op IN ('extensions/types','extensions/installations') THEN
        IF NOT admin THEN RETURN '{"error":"denied"}'; END IF;
        IF (op='extensions/types') IS DISTINCT FROM (body ? 'digest')
           OR (op='extensions/types') IS DISTINCT FROM (inst IS NULL)
        THEN RETURN '{"error":"invalid_request"}'; END IF;
    ELSIF op IN ('extensions/installations/{id}/apply','extensions/installations/{id}/plan',
                  'extensions/installations/{id}/status') THEN
        IF writing THEN
            PERFORM pg_advisory_xact_lock(hashtextextended(x.client_id,17041))
                FROM psina.extension_installations x JOIN psina.installations i ON i.id=x.installation_id
                WHERE x.installation_id=inst AND i.studio_id=studio;
        END IF;
        SELECT x.* INTO e FROM psina.extension_installations x JOIN psina.installations i ON i.id=x.installation_id
            WHERE i.studio_id=studio AND x.installation_id=inst FOR UPDATE OF x,i;
        IF NOT FOUND OR NOT (admin OR psina.project_owner(actor,e.project_id)) THEN RETURN '{"error":"denied"}'; END IF;
    ELSE RETURN '{"error":"denied"}'; END IF;
    IF writing THEN
        token:=(body->>'idempotency_key')::uuid;
        IF token IS NULL THEN RETURN '{"error":"invalid_request"}'; END IF;
        content_hash:=sha256(convert_to(jsonb_build_array(op,body)::text,'UTF8'));
        PERFORM pg_advisory_xact_lock(hashtextextended(actor||token::text,0));
        -- Lock acquisition may have outlasted the original MFA window.
        IF NOT EXISTS (SELECT FROM psina.sessions s WHERE s.id=sid AND psina.session_allowed(s.id)
            AND s.mfa BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp())
        THEN RETURN '{"error":"mfa_required"}'; END IF;
        IF admin AND NOT psina.extension_admin(actor,studio) THEN RETURN '{"error":"denied"}'; END IF;
        SELECT * INTO prior FROM psina.extension_receipts r WHERE r.actor_id=actor AND r.idempotency_key=token;
        IF FOUND THEN
            IF prior.fingerprint<>content_hash THEN RETURN '{"error":"idempotency_mismatch"}'; END IF;
            IF NOT admin AND prior.data->>'proposal_id' IS NULL THEN RETURN '{"error":"denied"}'; END IF;
            RETURN jsonb_build_object('request_id',prior.request_id,'operation',op,'data',prior.data);
        END IF;
    END IF;
    BEGIN
        IF op IN ('extensions/types','extensions/installations') THEN
            result:=psina.extension_register(actor,studio,body);
        ELSIF op='extensions/installations/{id}/status' THEN
            result:=psina.extension_status(e);
        ELSE
            result:=psina.extension_change(e,actor,sid,studio,admin,body,req,writing);
        END IF;
    EXCEPTION
        WHEN no_data_found OR too_many_rows THEN result:='{"error":"denied"}';
        WHEN integrity_constraint_violation OR data_exception THEN result:='{"error":"invalid_request"}';
    END;
    IF writing THEN
        INSERT INTO psina.extension_history(request_id,actor_id,operation,installation_id,details)
            VALUES(req,actor,op,inst,result);
        INSERT INTO psina.auth_events(actor_id,action,reason)
            VALUES(actor,'extension.'||regexp_replace(op,'^.*/',''),coalesce(result->>'error',
                CASE WHEN result ? 'pending' THEN 'pending' ELSE 'applied' END));
        IF NOT result ? 'error' THEN
            INSERT INTO psina.extension_receipts VALUES(actor,token,req,op,content_hash,result);
            INSERT INTO psina.extension_outbox(request_id) VALUES(req);
        END IF;
    END IF;
    IF result ? 'error' THEN RETURN result; END IF;
    RETURN jsonb_build_object('request_id',req,'operation',op,'data',result);
END;
$$;
REVOKE ALL ON psina.extension_receipts,psina.extension_proposals,psina.extension_history,
    psina.extension_outbox FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
REVOKE ALL ON FUNCTION psina.extension_admin(text,text),psina.extension_register(text,text,jsonb),
    psina.extension_status(psina.extension_installations),
    psina.extension_change(psina.extension_installations,text,uuid,text,boolean,jsonb,uuid,boolean),
    psina.extension_call(bytea,bytea,text,jsonb,text) FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.extension_call(bytea,bytea,text,jsonb,text) TO psina_app;

-- Emergency console action. A system withdrawal must not impersonate a
-- person, nor depend on an online peer. Normal acknowledgements still work.
CREATE TABLE psina.extension_withdrawals (
    request_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    publisher_id text COLLATE "C" NOT NULL REFERENCES psina.extension_publishers,
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.extension_installations,
    generation bigint NOT NULL,
    happened_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION psina.withdraw_publisher() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    e psina.extension_installations;
BEGIN
    FOR e IN SELECT x.* FROM psina.extension_installations x JOIN psina.service_types t USING(product)
        WHERE t.publisher_id=NEW.publisher_id AND x.state IN ('active','verified')
        ORDER BY x.installation_id FOR UPDATE OF x
    LOOP
        UPDATE psina.installations SET status='disabled',version=version+1 WHERE id=e.installation_id;
        UPDATE psina.extension_installations SET state='paused',generation=generation+1
            WHERE installation_id=e.installation_id;
        DELETE FROM psina.extension_proposals WHERE installation_id=e.installation_id;
        INSERT INTO psina.extension_withdrawals(publisher_id,installation_id,generation)
            VALUES(NEW.publisher_id,e.installation_id,e.generation+1);
    END LOOP;
    RETURN NULL;
END;
$$;
CREATE TRIGGER withdraw_publisher AFTER UPDATE OF enabled ON psina.extension_publishers
    FOR EACH ROW WHEN (OLD.enabled AND NOT NEW.enabled) EXECUTE FUNCTION psina.withdraw_publisher();
CREATE TRIGGER freeze_extension_withdrawals BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.extension_withdrawals
    FOR EACH STATEMENT EXECUTE FUNCTION psina.immutable_service_record();
REVOKE ALL ON psina.extension_withdrawals FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
REVOKE ALL ON FUNCTION psina.withdraw_publisher() FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
