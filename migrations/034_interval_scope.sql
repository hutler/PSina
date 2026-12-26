-- Restore 018 draft semantics. The statement trigger on team_members takes
-- the exclusive login-policy lock even when UPDATE matches zero rows.
-- API clients already hold the shared lock while serializing duplicate keys.
-- Leave the directory untouched until an authorized product receipt.
CREATE OR REPLACE FUNCTION psina.draft_access(actor text,who text,project text,profile text,revision bigint,
    teams text[],deadline timestamptz) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    batch text := gen_random_uuid()::text;
    inst text;
    result jsonb := '[]';
    item psina.access_requests;
BEGIN
    SELECT studio_id INTO STRICT studio FROM psina.projects WHERE id=project AND status='active' FOR UPDATE;
    IF NOT (psina.authorized(studio,actor,project,'membership.review')
            OR (actor=who AND psina.authorized(studio,actor,project,'access.request')))
       OR deadline<=clock_timestamp() OR deadline>clock_timestamp()+interval '10 years'
       OR teams IS NULL OR cardinality(teams)>32 OR array_position(teams,NULL) IS NOT NULL
       OR (actor=who AND EXISTS(SELECT t FROM unnest(teams) t EXCEPT SELECT psina.active_teams(who)))
    THEN RAISE EXCEPTION 'access denied'; END IF;
    PERFORM set_config('psina.request_actor',actor,true);
    FOR inst IN
        SELECT installation_id FROM psina.profile_rules
            WHERE project_id=project AND profile_id=profile AND version=revision
        UNION
        SELECT r.installation_id FROM psina.access_requests r JOIN psina.access_grants g ON g.request_id=r.id
            JOIN psina.memberships m ON m.id=g.membership_id
            WHERE r.project_id=project AND r.principal_id=who AND r.profile_id=profile
                AND psina.same_basis(teams,m.basis) AND psina.grant_live(g.id)
        ORDER BY 1
    LOOP
        INSERT INTO psina.access_requests(batch_id,project_id,principal_id,profile_id,profile_version,
            installation_id,team_ids,requested_by,expires_at,preview)
        VALUES(batch,project,who,profile,revision,inst,teams,actor,deadline,
            psina.access_preview(who,project,profile,revision,inst,teams,batch))
        RETURNING * INTO item;
        result:=result||to_jsonb(item);
    END LOOP;
    IF NOT EXISTS (SELECT FROM psina.access_requests WHERE batch_id=batch AND preview->>'link_id' IS NOT NULL)
    THEN RAISE EXCEPTION 'missing profile or link'; END IF;
    RETURN jsonb_build_object('batch_id',batch,'requests',result);
END;
$$;

CREATE OR REPLACE FUNCTION psina.close_access_interval() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE psina.access_grants SET revoked_at=clock_timestamp()
        WHERE membership_id=OLD.id AND revoked_at IS NULL;
    UPDATE psina.access_requests r SET status=CASE WHEN status IN ('draft','review') THEN 'cancelled' ELSE 'revoking' END,
        version=version+1
    WHERE r.project_id=OLD.project_id AND r.principal_id=OLD.principal_id AND
        ((r.status IN ('draft','review','applying','unknown') AND OLD.basis LIKE 'team:%'
          AND substring(OLD.basis FROM 6)=ANY(r.team_ids)
          -- add_team_member retires the elapsed interval on the first
          -- receipt. A sibling drafted after expiry never depended on it.
          -- Still cancel a live removal, any request predating expiry,
          -- and requests that joined or captured this exact interval.
          AND (OLD.ends_at IS NULL OR r.created_at<OLD.ends_at
               OR r.preview->'intervals' ? OLD.id
               OR EXISTS (SELECT FROM psina.access_joins j
                   WHERE j.membership_id=OLD.id AND j.batch_id=r.batch_id)))
        OR (r.status='confirmed' AND EXISTS (SELECT FROM psina.access_grants WHERE request_id=r.id AND membership_id=OLD.id)
            AND NOT EXISTS (SELECT FROM psina.access_grants WHERE request_id=r.id AND revoked_at IS NULL)));
    RETURN NULL;
END;
$$;
