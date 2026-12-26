-- All request transitions serialize on the project before locking the request.
-- Do not keep a transaction open across a product call.
CREATE FUNCTION psina.request_lock(rid text) RETURNS psina.access_requests LANGUAGE plpgsql
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    r psina.access_requests;
BEGIN
    PERFORM FROM psina.projects p JOIN psina.access_requests a ON a.project_id=p.id
        WHERE a.id=rid FOR UPDATE OF p;
    SELECT * INTO STRICT r FROM psina.access_requests WHERE id=rid FOR UPDATE;
    RETURN r;
END;
$$;

CREATE FUNCTION psina.can_approve_product(actor text,inst text) RETURNS boolean LANGUAGE sql
SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.product_owners o JOIN psina.installations i ON i.id=o.installation_id
        JOIN psina.principals p ON p.id=o.principal_id AND p.studio_id=i.studio_id
        JOIN psina.studios s ON s.id=p.studio_id
        WHERE o.principal_id=actor AND i.id=inst AND i.status='active'
          AND s.status='active' AND p.status='active' AND p.kind='human'
        FOR SHARE OF o,p,s,i
    )
$$;

CREATE FUNCTION psina.access_inbox(actor text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT jsonb_build_object('requests',coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.created_at,r.id),'[]'))
    FROM psina.access_requests r JOIN psina.projects p ON p.id=r.project_id
    WHERE p.status='active' AND r.expires_at>clock_timestamp() AND r.status IN ('draft','review','applying','unknown')
      AND EXISTS(SELECT FROM psina.principals a WHERE a.id=actor AND a.studio_id=p.studio_id
          AND a.kind='human' AND a.status='active')
      AND (actor=r.requested_by OR actor=r.principal_id
          OR psina.authorized(p.studio_id,actor,p.id,'membership.review')
          OR (r.lead_id IS NOT NULL AND psina.can_approve_product(actor,r.installation_id)))
$$;

CREATE FUNCTION psina.validate_request(r psina.access_requests) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
BEGIN
    SELECT studio_id INTO STRICT studio FROM psina.projects WHERE id=r.project_id AND status='active';
    PERFORM FROM psina.teams WHERE id=ANY(r.team_ids) FOR SHARE;
    PERFORM FROM psina.access_targets WHERE installation_id=r.installation_id AND project_id=r.project_id FOR SHARE;
    IF NOT psina.authorized(studio,r.requested_by,r.project_id,
        CASE WHEN r.requested_by=r.principal_id THEN 'access.request' ELSE 'membership.review' END)
       OR (r.lead_id IS NOT NULL AND NOT psina.authorized(studio,r.lead_id,r.project_id,'membership.review'))
       OR (r.owner_id IS NOT NULL AND NOT psina.can_approve_product(r.owner_id,r.installation_id))
       OR r.preview->>'link_id' IS NULL
       OR r.preview IS DISTINCT FROM psina.access_preview(r.principal_id,r.project_id,r.profile_id,
            r.profile_version,r.installation_id,r.team_ids,r.batch_id)
       OR r.expires_at<=clock_timestamp()
    THEN RAISE EXCEPTION 'stale access input'; END IF;
END;
$$;

CREATE FUNCTION psina.decide_access(actor text,rid text,expected bigint,choice text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    r psina.access_requests := psina.request_lock(rid);
    studio text;
    lead boolean;
    product boolean;
    next_status text;
BEGIN
    IF expected IS DISTINCT FROM r.version OR actor IS NULL THEN RAISE EXCEPTION 'version conflict'; END IF;
    SELECT studio_id INTO STRICT studio FROM psina.projects WHERE id=r.project_id AND status='active';
    PERFORM FROM psina.principals WHERE id=actor AND studio_id=studio AND kind='human' AND status='active' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'access denied'; END IF;
    lead:=psina.authorized(studio,actor,r.project_id,'membership.review');
    product:=psina.can_approve_product(actor,r.installation_id);
    IF choice='cancel' AND r.status IN ('draft','review') AND (actor=r.requested_by OR lead) THEN
        next_status:='cancelled';
    ELSIF choice='deny' AND r.status='review' AND (lead OR (product AND r.lead_id IS NOT NULL)) THEN
        next_status:='denied';
    ELSIF choice='revoke' AND r.status IN ('confirmed','unknown','applying') AND (lead OR product) THEN
        next_status:='revoking';
        UPDATE psina.access_grants SET revoked_at=clock_timestamp() WHERE request_id=rid AND revoked_at IS NULL;
    ELSIF choice='submit' AND actor=r.requested_by AND r.status='draft' THEN
        next_status:=CASE WHEN (r.preview->>'supported')::boolean THEN 'review' ELSE 'unsupported' END;
    ELSIF choice='lead' AND lead AND actor<>r.principal_id AND r.status='review' AND r.lead_id IS NULL THEN
        r.lead_id:=actor;
        next_status:='review';
    ELSIF choice='owner' AND product AND actor<>r.principal_id AND actor<>r.lead_id AND r.status='review' THEN
        r.owner_id:=actor;
        next_status:='applying';
    ELSE RAISE EXCEPTION 'decision denied'; END IF;
    IF choice IN ('submit','lead','owner') THEN PERFORM psina.validate_request(r); END IF;
    PERFORM set_config('psina.request_actor',actor,true);
    UPDATE psina.access_requests SET version=version+1,status=next_status,lead_id=r.lead_id,owner_id=r.owner_id
        WHERE id=rid RETURNING * INTO r;
    IF next_status='revoking' AND cardinality(r.team_ids)=0 THEN
        UPDATE psina.memberships SET status='revoked',version=version+1
            WHERE id IN (SELECT membership_id FROM psina.access_grants WHERE request_id=rid)
              AND status='active' AND basis='direct';
    END IF;
    RETURN to_jsonb(r);
END;
$$;

-- Freeze the membership interval in each grant. A later rehire creates
-- another interval and can never make grants of the old interval live.
CREATE FUNCTION psina.install_grants(r psina.access_requests) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    team text;
    mid text;
    until_time timestamptz;
    stamp timestamptz := clock_timestamp();
BEGIN
    SELECT studio_id INTO STRICT studio FROM psina.projects WHERE id=r.project_id;
    UPDATE psina.access_grants g SET revoked_at=stamp
    FROM psina.access_requests prior,psina.memberships m
    WHERE prior.id=g.request_id AND prior.profile_id=r.profile_id AND prior.project_id=r.project_id
      AND prior.principal_id=r.principal_id AND prior.installation_id=r.installation_id
      AND m.id=g.membership_id AND psina.same_basis(r.team_ids,m.basis) AND g.revoked_at IS NULL;
    UPDATE psina.access_requests a SET status='revoked',version=a.version+1,checked_at=stamp
        WHERE a.project_id=r.project_id AND a.principal_id=r.principal_id AND a.profile_id=r.profile_id
          AND a.installation_id=r.installation_id AND a.id<>r.id AND a.status='confirmed'
          AND EXISTS (SELECT FROM psina.access_grants WHERE request_id=a.id)
          AND NOT EXISTS (SELECT FROM psina.access_grants WHERE request_id=a.id AND revoked_at IS NULL);
    IF cardinality(r.team_ids)=0 THEN
        UPDATE psina.memberships m SET status='revoked',version=m.version+1
        FROM psina.access_grants g WHERE g.membership_id=m.id AND g.revoked_at=stamp
            AND m.project_id=r.project_id AND m.principal_id=r.principal_id
            AND m.basis='direct' AND m.status='active';
    END IF;
    -- Removing an entire installation creates a receipt but no new membership.
    IF NOT EXISTS (SELECT FROM psina.profile_rules WHERE profile_id=r.profile_id AND project_id=r.project_id
        AND version=r.profile_version AND installation_id=r.installation_id) THEN RETURN; END IF;
    FOREACH team IN ARRAY (CASE WHEN cardinality(r.team_ids)=0 THEN ARRAY[NULL::text] ELSE r.team_ids END) LOOP
        IF team IS NULL THEN
            INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role,basis,ends_at)
            VALUES(gen_random_uuid()::text,studio,r.principal_id,r.project_id,'member','direct',r.expires_at)
            RETURNING id,ends_at INTO mid,until_time;
        ELSE
            SELECT id,ends_at INTO mid,until_time FROM psina.team_members WHERE team_id=team
                AND principal_id=r.principal_id AND status='active' AND starts_at<=stamp
                AND (ends_at IS NULL OR ends_at>stamp) FOR UPDATE;
            IF NOT FOUND THEN
                IF r.requested_by=r.principal_id OR NOT psina.add_team_member(r.lead_id,team,r.principal_id,r.expires_at)
                THEN RAISE EXCEPTION 'membership denied'; END IF;
                SELECT id,ends_at INTO STRICT mid,until_time FROM psina.team_members
                    WHERE team_id=team AND principal_id=r.principal_id AND status='active';
                INSERT INTO psina.access_joins VALUES(mid,r.batch_id);
            END IF;
        END IF;
        INSERT INTO psina.access_grants(request_id,request_version,membership_id,object_type,object_id,
            operation,local_role,target_revision,starts_at,ends_at,link_id,map_id,link_version,map_version,installation_version)
        SELECT r.id,r.version,mid,f.object_type,f.object_id,f.operation,t.local_role,t.generation,stamp,
            least(until_time,r.expires_at,stamp+f.days*interval '24 hours'),
            r.preview->>'link_id',r.preview->>'map_id',(r.preview->>'link_version')::bigint,
            (r.preview->>'map_version')::bigint,(r.preview->>'installation_version')::bigint
        FROM psina.profile_rules f JOIN psina.access_targets t
          USING(installation_id,project_id,object_type,object_id,operation)
        WHERE f.profile_id=r.profile_id AND f.project_id=r.project_id AND f.version=r.profile_version
            AND f.installation_id=r.installation_id;
        IF NOT FOUND THEN RAISE EXCEPTION 'unsupported grant'; END IF;
    END LOOP;
END;
$$;

-- Trusted local receipt boundary for M05. No web role can acknowledge an
-- adapter effect. M06 supplies delivery, reconciliation and peer identity.
CREATE FUNCTION psina.product_result(rid text,expected bigint,result text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    r psina.access_requests := psina.request_lock(rid);
BEGIN
    IF r.version=expected+1 AND r.status=result AND r.checked_at IS NOT NULL THEN RETURN to_jsonb(r); END IF;
    IF r.version IS DISTINCT FROM expected OR result IS NULL OR NOT (
        (r.status IN ('applying','unknown') AND result IN ('confirmed','unknown','denied','unsupported'))
        OR (r.status='revoking' AND result='revoked'))
    THEN RAISE EXCEPTION 'invalid receipt'; END IF;
    IF result='confirmed' THEN
        IF r.lead_id IS NULL OR r.owner_id IS NULL THEN RAISE EXCEPTION 'missing approval'; END IF;
        PERFORM psina.validate_request(r);
    END IF;
    PERFORM set_config('psina.request_actor','',true);
    UPDATE psina.access_requests SET status=result,version=version+1,checked_at=clock_timestamp()
        WHERE id=rid RETURNING * INTO r;
    IF result='confirmed' THEN PERFORM psina.install_grants(r); END IF;
    RETURN to_jsonb(r);
END;
$$;

-- A directory change affects only grants tied to that interval. Pending
-- confirmations cannot re-create a team membership removed during approval.
CREATE FUNCTION psina.close_access_interval() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE psina.access_grants SET revoked_at=clock_timestamp()
        WHERE membership_id=OLD.id AND revoked_at IS NULL;
    UPDATE psina.access_requests r SET status=CASE WHEN status IN ('draft','review') THEN 'cancelled' ELSE 'revoking' END,
        version=version+1
    WHERE r.project_id=OLD.project_id AND r.principal_id=OLD.principal_id AND
        ((r.status IN ('draft','review','applying','unknown') AND OLD.basis LIKE 'team:%'
          AND substring(OLD.basis FROM 6)=ANY(r.team_ids))
        OR (r.status='confirmed' AND EXISTS (SELECT FROM psina.access_grants WHERE request_id=r.id AND membership_id=OLD.id)
            AND NOT EXISTS (SELECT FROM psina.access_grants WHERE request_id=r.id AND revoked_at IS NULL)));
    RETURN NULL;
END;
$$;
CREATE TRIGGER close_access AFTER UPDATE OF status ON psina.memberships
    FOR EACH ROW WHEN (OLD.status='active' AND NEW.status<>'active')
    EXECUTE FUNCTION psina.close_access_interval();

CREATE FUNCTION psina.close_person_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE psina.memberships SET status='revoked',version=version+1
        WHERE principal_id=NEW.id AND project_id IS NOT NULL AND status='active';
    UPDATE psina.access_requests SET status=CASE WHEN status IN ('draft','review') THEN 'cancelled' ELSE 'revoking' END,
        version=version+1 WHERE principal_id=NEW.id AND status IN ('draft','review','applying','unknown','confirmed');
    RETURN NULL;
END;
$$;
CREATE TRIGGER close_person_access AFTER UPDATE OF status ON psina.principals
    FOR EACH ROW WHEN (OLD.status='active' AND NEW.status<>'active')
    EXECUTE FUNCTION psina.close_person_access();

CREATE FUNCTION psina.exclude_access(actor text,project text,who text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
BEGIN
    SELECT studio_id INTO studio FROM psina.projects WHERE id=project AND status='active' FOR UPDATE;
    IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'membership.review')
       OR EXISTS(SELECT FROM psina.memberships WHERE project_id=project AND principal_id=who
           AND basis='project_owner' AND status='active')
       OR NOT (EXISTS(SELECT FROM psina.memberships WHERE project_id=project AND principal_id=who AND status='active')
          OR EXISTS(SELECT FROM psina.access_requests WHERE project_id=project AND principal_id=who
               AND status IN ('draft','review','applying','unknown','confirmed')))
    THEN RETURN false; END IF;
    PERFORM set_config('psina.request_actor',actor,true);
    UPDATE psina.team_members m SET status='revoked',version=m.version+1 FROM psina.teams t
        WHERE m.team_id=t.id AND t.project_id=project AND m.principal_id=who AND m.status='active';
    UPDATE psina.memberships SET status='revoked',version=version+1
        WHERE project_id=project AND principal_id=who AND status='active';
    UPDATE psina.access_requests SET status=CASE WHEN status IN ('draft','review') THEN 'cancelled' ELSE 'revoking' END,
        version=version+1 WHERE project_id=project AND principal_id=who
            AND status IN ('draft','review','applying','unknown','confirmed');
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES(actor,who,'project.exclude');
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION psina.request_lock(text),psina.can_approve_product(text,text),psina.access_inbox(text),
    psina.validate_request(psina.access_requests),psina.decide_access(text,text,bigint,text),
    psina.install_grants(psina.access_requests),psina.product_result(text,bigint,text),psina.close_access_interval(),
    psina.close_person_access(),psina.exclude_access(text,text,text) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.decide_access(text,text,bigint,text),psina.access_inbox(text),
    psina.exclude_access(text,text,text) TO psina_app;
