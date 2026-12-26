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
    -- Close elapsed intervals before inserting the first item of this batch.
    -- Otherwise add_team_member during the first receipt cancels its siblings
    -- via close_access_interval. A later explicit removal must still cancel
    -- every pending request for the team. The project lock serializes drafts.
    UPDATE psina.team_members tm SET status='revoked',version=tm.version+1
        FROM psina.teams t
        WHERE tm.team_id=t.id AND t.project_id=project AND tm.team_id=ANY(teams)
          AND tm.principal_id=who AND tm.status='active' AND tm.ends_at<=clock_timestamp();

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
