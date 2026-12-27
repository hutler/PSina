-- The registry is authoritative only for typed extensions. Never use a
-- missing extension record as a reason to grant legacy product privileges.
-- Bound credentials by the last currently qualifying basis. An unbounded
-- basis yields infinity. No qualifying basis yields NULL.
CREATE FUNCTION psina.extension_member_until(inst text,actor text) RETURNS timestamptz
LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT max(coalesce(m.ends_at,'infinity'::timestamptz))
        FROM psina.extension_installations e
        JOIN psina.installations i ON i.id=e.installation_id AND i.product=e.product
        JOIN psina.studios s ON s.id=i.studio_id
        JOIN psina.projects p ON p.studio_id=s.id AND p.id=e.project_id
        JOIN psina.principals h ON h.studio_id=s.id AND h.id=$2
        JOIN psina.memberships m ON m.principal_id=h.id AND m.project_id=p.id
        JOIN psina.extension_trust t ON t.installation_id=i.id AND t.studio_id=s.id
          AND t.product=e.product AND t.revision=e.revision AND t.client_id=e.client_id AND t.origin=e.origin
        JOIN psina.service_revisions r ON r.product=e.product AND r.revision=e.revision
        JOIN psina.extension_publishers u ON u.publisher_id=r.publisher_id AND u.enabled
        WHERE i.id=$1 AND e.state='active' AND i.status='active' AND s.status='active'
          AND p.status='active' AND h.status='active' AND h.kind='human'
          AND m.status='active' AND m.starts_at<=statement_timestamp()
          AND (m.ends_at IS NULL OR m.ends_at>statement_timestamp())
          AND (m.role='lead' OR (e.audience='team' AND m.role='member'))
          AND (m.basis IN ('direct','project_owner') OR (m.basis LIKE 'team:%'
               AND substring(m.basis FROM 6) IN (SELECT psina.active_teams(h.id))))
$$;

CREATE FUNCTION psina.extension_member(inst text,actor text) RETURNS boolean
LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT psina.extension_member_until($1,$2) IS NOT NULL
$$;

-- Only expose the bound for a matching live session during code exchange.
-- Legacy clients and indefinite memberships retain the standard lifetime.
CREATE FUNCTION psina.extension_expiry(client text,actor text,session uuid) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    inst text;
    deadline timestamptz;
BEGIN
    SELECT installation_id INTO inst FROM psina.extension_trust WHERE client_id=$1;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF NOT EXISTS (SELECT FROM psina.sessions s WHERE s.id=$3 AND s.principal_id=$2
          AND s.epoch=psina.live_epoch(s.principal_id) AND psina.session_allowed(s.id)
          AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes')
    THEN RETURN 0; END IF;
    deadline:=psina.extension_member_until(inst,$2);
    IF deadline IS NULL OR deadline<=clock_timestamp() THEN RETURN 0; END IF;
    IF NOT isfinite(deadline) THEN RETURN NULL; END IF;
    RETURN floor(extract(epoch FROM deadline))::bigint;
END;
$$;
REVOKE ALL ON FUNCTION psina.extension_expiry(text,text,uuid) FROM PUBLIC,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.extension_expiry(text,text,uuid) TO psina_app;

-- Recheck time-limited membership even if no row changed at expiry.
CREATE FUNCTION psina.extension_token_allowed(verifier bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (SELECT FROM psina.oidc_grants g
        LEFT JOIN psina.extension_trust t ON t.client_id=g.client_id
        WHERE g.access_hash=$1 AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
          AND (t.client_id IS NULL OR psina.extension_member(t.installation_id,g.principal_id)))
$$;
REVOKE ALL ON FUNCTION psina.extension_token_allowed(bytea) FROM PUBLIC,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.extension_token_allowed(bytea) TO psina_app;

-- Both authorization and redemption must still be in the same live audience.
-- The session and OIDC client are independently locked and validated by 012.
CREATE FUNCTION psina.extension_login() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    inst text;
    actor text;
    deadline timestamptz;
BEGIN
    SELECT installation_id INTO inst FROM psina.extension_trust WHERE client_id=NEW.client_id;
    IF NOT FOUND THEN RETURN NEW; END IF;
    SELECT principal_id INTO STRICT actor FROM psina.sessions WHERE id=NEW.session_id FOR SHARE;
    PERFORM FROM psina.extension_installations e
    JOIN psina.memberships m ON m.project_id=e.project_id AND m.principal_id=actor
    WHERE e.installation_id=inst AND e.client_id=NEW.client_id AND m.status='active'
    FOR SHARE OF e,m;
    IF NOT FOUND THEN RAISE EXCEPTION 'extension login denied' USING ERRCODE='42501'; END IF;
    deadline:=psina.extension_member_until(inst,actor);
    IF deadline IS NULL OR deadline<=clock_timestamp()
    THEN RAISE EXCEPTION 'extension login denied' USING ERRCODE='42501'; END IF;
    NEW.expires_at:=least(NEW.expires_at,deadline);
    RETURN NEW;
END;
$$;
CREATE TRIGGER validate_extension_login BEFORE INSERT ON psina.oidc_codes
    FOR EACH ROW EXECUTE FUNCTION psina.extension_login();
CREATE TRIGGER validate_extension_login BEFORE INSERT ON psina.oidc_grants
    FOR EACH ROW EXECUTE FUNCTION psina.extension_login();

-- Removing the last qualifying membership ends this product session alone.
-- A later membership must not reactivate an outstanding code or bearer.
CREATE FUNCTION psina.extension_membership_end() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    target record;
BEGIN
    FOR target IN SELECT e.client_id,e.installation_id,e.audience,
            psina.extension_member_until(e.installation_id,OLD.principal_id) AS deadline
        FROM psina.extension_installations e
        WHERE e.state='active' AND e.project_id=OLD.project_id
    LOOP
        IF target.deadline>clock_timestamp() THEN
            -- Removing one of several bases can shorten the remaining
            -- lifetime. Never extend a credential on a subsequent change.
            IF isfinite(target.deadline) THEN
                UPDATE psina.oidc_codes c SET expires_at=target.deadline FROM psina.sessions s
                    WHERE c.client_id=target.client_id AND s.id=c.session_id AND s.principal_id=OLD.principal_id
                        AND c.expires_at>target.deadline;
                UPDATE psina.oidc_grants SET expires_at=target.deadline
                    WHERE client_id=target.client_id AND principal_id=OLD.principal_id
                        AND revoked_at IS NULL AND expires_at>target.deadline;
            END IF;
            CONTINUE;
        END IF;
        DELETE FROM psina.oidc_codes c USING psina.sessions s
            WHERE c.client_id=target.client_id AND s.id=c.session_id AND s.principal_id=OLD.principal_id;
        UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
            WHERE client_id=target.client_id AND principal_id=OLD.principal_id AND revoked_at IS NULL;
        -- 019 creates a separate direct member interval for an assignment.
        -- 034 alone would only revoke grants on the lead interval itself.
        IF target.audience='leads' AND OLD.role='lead' THEN
            UPDATE psina.access_grants g SET revoked_at=clock_timestamp()
            FROM psina.access_requests r WHERE g.request_id=r.id AND g.revoked_at IS NULL
                AND r.installation_id=target.installation_id AND r.principal_id=OLD.principal_id;
            UPDATE psina.access_requests SET version=version+1,
                status=CASE WHEN status IN ('draft','review') THEN 'cancelled' ELSE 'revoking' END
                WHERE installation_id=target.installation_id AND principal_id=OLD.principal_id
                    AND status IN ('draft','review','applying','confirmed','unknown');
            UPDATE psina.memberships m SET status='revoked',version=m.version+1
                WHERE m.basis='direct' AND m.role='member' AND m.status='active'
                  AND m.principal_id=OLD.principal_id AND m.project_id=OLD.project_id
                  AND EXISTS (SELECT FROM psina.access_grants g JOIN psina.access_requests r ON r.id=g.request_id
                      WHERE g.membership_id=m.id AND r.installation_id=target.installation_id)
                  AND NOT EXISTS (SELECT FROM psina.access_grants other
                      WHERE other.membership_id=m.id AND other.revoked_at IS NULL);
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;
CREATE TRIGGER extension_membership_end AFTER UPDATE OF status,starts_at,ends_at ON psina.memberships
    FOR EACH ROW WHEN (OLD.project_id IS NOT NULL AND OLD.status='active')
    EXECUTE FUNCTION psina.extension_membership_end();

-- A timed lead role can expire without a directory update. Pin both the
-- pending request and all subsequent receipts to its original time limit.
CREATE FUNCTION psina.extension_lead_limit() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    deadline timestamptz;
BEGIN
    IF EXISTS (SELECT FROM psina.extension_installations e
        WHERE e.installation_id=NEW.installation_id AND e.audience='leads') THEN
        deadline:=psina.extension_member_until(NEW.installation_id,NEW.principal_id);
        IF deadline IS NULL OR deadline<=clock_timestamp()
        THEN RAISE EXCEPTION 'stale access input'; END IF;
        NEW.expires_at:=least(NEW.expires_at,deadline);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER extension_lead_limit BEFORE INSERT ON psina.access_requests
    FOR EACH ROW EXECUTE FUNCTION psina.extension_lead_limit();

-- Check a service's current revision and approved subset, not the historical
-- union used by the profile FK. A declared exact target with NULL local_role
-- reaches 018's "unsupported" result. It cannot satisfy grant_live's
-- equality on the non-null grant role. Unknown targets never reach planning.
CREATE FUNCTION psina.extension_target(inst text,project text,kind text,object_key text,op text)
RETURNS boolean LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.extension_installations e
        JOIN psina.installations i ON i.id=e.installation_id AND i.status='active'
        JOIN psina.extension_trust t ON t.installation_id=i.id AND t.studio_id=i.studio_id
          AND t.product=e.product AND t.revision=e.revision AND t.client_id=e.client_id AND t.origin=e.origin
        JOIN psina.adapter_registry r ON r.installation_id=i.id AND NOT r.revoked
          AND r.fingerprint=t.fingerprint AND t.peer_proven=t.fingerprint AND r.contract_version=1
        JOIN psina.adapter_streams s ON s.installation_id=i.id AND s.mode='managed' AND s.client_id=e.client_id
        JOIN psina.oidc_clients c ON c.client_id=e.client_id AND c.enabled AND c.kind='web'
        JOIN psina.access_targets a ON a.installation_id=i.id AND a.project_id=e.project_id
        WHERE i.id=$1 AND e.project_id=$2 AND e.state='active' AND a.object_type=$3
          AND a.object_id=$4 AND a.operation=$5
          AND a.operation=ANY(e.permissions) AND psina.revision_operation(e.product,e.revision,$3,$5)
    )
$$;

ALTER FUNCTION psina.profile_targets(text,jsonb) RENAME TO profile_targets_v1;
CREATE FUNCTION psina.profile_targets(project text,rules jsonb) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT psina.profile_targets_v1(project,rules) THEN RETURN false; END IF;
    RETURN NOT EXISTS (
        SELECT FROM jsonb_array_elements(rules) f WHERE position('.' IN f->>'product')>0
        AND psina.extension_target(f->>'installation_id',project,f->>'object_type',
            f->>'object_id',f->>'operation') IS NOT TRUE
    );
END;
$$;

-- The same snapshot participates in plan hashes, voting, dispatch and ACK.
-- A plan or an ACK from an earlier activation cannot create new authority.
-- Reappointment as lead gets a new directory ID. Only intervals present
-- when the request was made can sustain the original grant.
CREATE FUNCTION psina.extension_leads(project text,actor text) RETURNS text[]
LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT ARRAY(SELECT m.id FROM psina.memberships m
        WHERE m.project_id=$1 AND m.principal_id=$2 AND m.role='lead'
          AND m.status='active' AND m.starts_at<=statement_timestamp()
          AND (m.ends_at IS NULL OR m.ends_at>statement_timestamp())
          AND (m.basis IN ('direct','project_owner') OR (m.basis LIKE 'team:%'
               AND substring(m.basis FROM 6) IN (SELECT psina.active_teams($2))))
        ORDER BY m.id)
$$;

ALTER FUNCTION psina.access_preview(text,text,text,bigint,text,text[],text) RENAME TO access_preview_v1;
CREATE FUNCTION psina.access_preview(who text,project text,profile text,revision bigint,
    inst text,teams text[],batch text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    snapshot jsonb;
    policy bigint;
    leads_only boolean;
BEGIN
    snapshot:=psina.access_preview_v1(who,project,profile,revision,inst,teams,batch);
    IF position('.' IN snapshot->>'product')=0 THEN RETURN snapshot; END IF;
    SELECT e.generation,e.audience='leads' INTO policy,leads_only FROM psina.extension_installations e
        WHERE e.installation_id=inst AND e.project_id=project AND e.state='active' FOR SHARE;
    IF NOT FOUND OR psina.extension_member(inst,who) IS NOT TRUE OR EXISTS (
        SELECT FROM psina.profile_rules f WHERE f.installation_id=inst AND f.project_id=project
          AND f.profile_id=profile AND f.version=revision
          AND psina.extension_target(inst,project,f.object_type,f.object_id,f.operation) IS NOT TRUE
    ) THEN RAISE EXCEPTION 'stale access input'; END IF;
    IF leads_only THEN
        snapshot:=snapshot||jsonb_build_object('registry_leads',psina.extension_leads(project,who));
    END IF;
    RETURN snapshot||jsonb_build_object('registry_generation',policy);
END;
$$;

CREATE OR REPLACE FUNCTION psina.grant_live(gid text) RETURNS boolean LANGUAGE sql STABLE
SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM psina.access_grants g JOIN psina.access_requests r ON r.id=g.request_id
        JOIN psina.memberships m ON m.id=g.membership_id AND m.project_id=r.project_id AND m.principal_id=r.principal_id
        JOIN psina.studios s ON s.id=m.studio_id
        JOIN psina.projects p ON p.id=m.project_id
        JOIN psina.principals h ON h.id=m.principal_id
        JOIN psina.installations i ON i.id=r.installation_id AND i.version=g.installation_version
        JOIN psina.links l ON l.id=g.link_id AND l.version=g.link_version AND l.principal_id=h.id AND l.installation_id=i.id
        JOIN psina.project_maps a ON a.id=g.map_id AND a.version=g.map_version AND a.project_id=p.id AND a.installation_id=i.id
        JOIN psina.access_targets t ON t.project_id=p.id AND t.installation_id=i.id AND t.object_id=g.object_id
            AND t.object_type=g.object_type AND t.operation=g.operation AND t.local_role=g.local_role
            AND t.generation=g.target_revision
        WHERE g.id=gid AND r.status='confirmed' AND g.revoked_at IS NULL
          AND s.status='active' AND p.status='active' AND h.status='active' AND h.kind='human'
          AND m.status='active' AND i.status='active' AND l.status='active' AND a.status='active'
          AND CASE WHEN position('.' IN i.product)>0 THEN
              psina.extension_member(i.id,h.id)
              AND psina.extension_target(i.id,p.id,g.object_type,g.object_id,g.operation)
              AND EXISTS (SELECT FROM psina.extension_installations e WHERE e.installation_id=i.id
                   AND r.preview->'registry_generation'=to_jsonb(e.generation)
                   AND (e.audience='team' OR (r.preview->'registry_leads') ?| psina.extension_leads(p.id,h.id)))
              ELSE true END
          AND NOT EXISTS (SELECT FROM psina.project_maps other WHERE other.project_id=p.id
              AND other.installation_id=i.id AND other.status='active' AND other.id<>a.id)
          AND psina.access_now()>=greatest(m.starts_at,g.starts_at)
          AND psina.access_now()<least(m.ends_at,g.ends_at,r.expires_at)
          AND (cardinality(r.team_ids)=0 OR EXISTS (
              SELECT FROM psina.team_members tm JOIN psina.teams team ON team.id=tm.team_id
              WHERE tm.id=m.id AND tm.team_id=ANY(r.team_ids) AND team.status='active' AND tm.status='active'
                AND tm.starts_at<=psina.access_now() AND (tm.ends_at IS NULL OR tm.ends_at>psina.access_now())))
    )
$$;

-- Diagnostic listing of installations and actual entry into a product
-- remain distinct. A leadership role in the studio confers no project login.
CREATE FUNCTION psina.extension_rules_visible(actor text,rules jsonb) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT NOT EXISTS (SELECT FROM jsonb_array_elements($2) f
        WHERE position('.' IN f->>'product')>0
          AND psina.extension_member(f->>'installation_id',$1) IS NOT TRUE)
$$;

ALTER FUNCTION psina.api_items(text,uuid,text,text,text,text) RENAME TO api_items_v1;
CREATE FUNCTION psina.api_items(actor text,sid uuid,studio text,op text,project text,subject text)
RETURNS SETOF jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF op NOT IN ('profiles','links','installations') THEN
        RETURN QUERY SELECT * FROM psina.api_items_v1(actor,sid,studio,op,project,subject);
        RETURN;
    END IF;
    RETURN QUERY SELECT item FROM psina.api_items_v1(actor,sid,studio,op,project,subject) item
    WHERE CASE WHEN op='profiles' THEN psina.extension_rules_visible(actor,item->'rules')
        WHEN position('.' IN item->>'product')>0 THEN
            psina.extension_member(coalesce(item->>'installation_id',item->>'id'),actor)
            OR (op='installations' AND (psina.is_owner(actor) OR psina.can_approve_product(actor,item->>'id')
              OR EXISTS (SELECT FROM psina.extension_admins a WHERE a.principal_id=actor AND a.enabled
                  AND a.epoch=psina.live_epoch(actor))))
        ELSE true END;
END;
$$;

ALTER FUNCTION psina.profile_catalog(text,text) RENAME TO profile_catalog_v1;
ALTER FUNCTION psina.preview_profile(text,text,text,bigint,bigint) RENAME TO preview_profile_v1;
CREATE FUNCTION psina.profile_catalog(actor text,project text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    catalogue jsonb:=psina.profile_catalog_v1(actor,project);
BEGIN
    RETURN jsonb_set(catalogue,'{versions}',(SELECT coalesce(jsonb_agg(v ORDER BY pos),'[]')
        FROM jsonb_array_elements(catalogue->'versions') WITH ORDINALITY AS entries(v,pos)
        WHERE psina.extension_rules_visible(actor,v->'rules')));
END;
$$;
CREATE FUNCTION psina.preview_profile(actor text,project text,profile text,old_version bigint,new_version bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    delta jsonb:=psina.preview_profile_v1(actor,project,profile,old_version,new_version);
BEGIN
    IF psina.extension_rules_visible(actor,(delta->'added')||(delta->'removed')||(delta->'unchanged'))
    THEN RETURN delta; END IF;
    RETURN NULL;
END;
$$;

-- An operator may not reclaim a staged credential through the old
-- registration, bind, map or mode endpoints. Ordinary proof and consent
-- still run the unmodified checks from 021.
ALTER FUNCTION psina.adapter_admin(text,jsonb) RENAME TO adapter_admin_v1;
CREATE FUNCTION psina.adapter_admin(actor text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    inst text:=body->>'installation';
BEGIN
    IF body->>'action'='register' AND EXISTS (
        SELECT FROM psina.extension_trust t WHERE t.installation_id=inst OR t.fingerprint=body->>'fingerprint'
    ) THEN RETURN NULL; END IF;
    IF EXISTS (SELECT FROM psina.installations WHERE id=inst AND position('.' IN product)>0)
        AND (body->>'action' NOT IN ('begin-link','report','consent')
             OR psina.extension_member(inst,actor) IS NOT TRUE)
    THEN RETURN NULL; END IF;
    RETURN psina.adapter_admin_v1(actor,body);
END;
$$;
ALTER FUNCTION psina.manage_adapter(text,text,jsonb) RENAME TO manage_adapter_v1;
CREATE FUNCTION psina.manage_adapter(actor text,inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF (body->>'action'<>'status' AND EXISTS (
        SELECT FROM psina.installations WHERE id=inst AND position('.' IN product)>0))
        OR (body->>'action'='bind-client' AND EXISTS (
            SELECT FROM psina.extension_trust WHERE client_id=body->>'client_id'))
    THEN RETURN NULL; END IF;
    RETURN psina.manage_adapter_v1(actor,inst,body);
END;
$$;

-- The historical delegation path also tests profile_operation(). Publishing
-- a human permission cannot make it a machine capability.
CREATE FUNCTION psina.reject_extension_grant() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM psina.installations WHERE id=NEW.installation_id AND position('.' IN product)>0)
    THEN RAISE EXCEPTION 'machine authority denied' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER reject_extension_grant BEFORE INSERT OR UPDATE OF installation_id ON psina.machine_grants
    FOR EACH ROW EXECUTE FUNCTION psina.reject_extension_grant();

ALTER FUNCTION psina.machine_rpc(text,text,jsonb,boolean) RENAME TO machine_rpc_v1;
ALTER FUNCTION psina.agent_scope(text,text,jsonb) RENAME TO agent_scope_v1;
CREATE FUNCTION psina.machine_rpc(inst text,cert text,body jsonb,signed_proof boolean) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM psina.installations WHERE id=inst AND position('.' IN product)>0)
    THEN RAISE EXCEPTION 'machine request denied'; END IF;
    RETURN psina.machine_rpc_v1(inst,cert,body,signed_proof);
END;
$$;
CREATE FUNCTION psina.agent_scope(inst text,cert text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM psina.installations WHERE id=inst AND position('.' IN product)>0)
    THEN RETURN NULL; END IF;
    RETURN psina.agent_scope_v1(inst,cert,body);
END;
$$;

-- Rotation through 036 is allowed on a paused installation even if the old
-- peer cannot acknowledge the withdrawal. The new peer must prove its leaf.
CREATE FUNCTION psina.rotate_extension_peer() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM psina.installations WHERE id=NEW.installation_id AND position('.' IN product)>0) THEN
        PERFORM FROM psina.extension_installations
            WHERE installation_id=NEW.installation_id AND state='paused' FOR UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION 'rotation requires pause'; END IF;
        UPDATE psina.extension_trust SET fingerprint=NEW.fingerprint,peer_proven=NULL
            WHERE installation_id=NEW.installation_id AND fingerprint=OLD.fingerprint
              AND tls_fingerprint<>NEW.fingerprint;
        IF NOT FOUND THEN RAISE EXCEPTION 'invalid rotation'; END IF;
    ELSIF EXISTS (SELECT FROM psina.extension_trust WHERE fingerprint=NEW.fingerprint)
    THEN RAISE EXCEPTION 'reserved credential'; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER rotate_extension_peer BEFORE UPDATE OF fingerprint ON psina.adapter_registry
    FOR EACH ROW WHEN (OLD.fingerprint<>NEW.fingerprint) EXECUTE FUNCTION psina.rotate_extension_peer();

-- Never cut off the trusted receipt channel while a withdrawal is pending.
-- 022 may enqueue multiple events. The last full snapshot supersedes them.
CREATE FUNCTION psina.pause_extension() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.state<>'active' THEN
        UPDATE psina.oidc_clients SET enabled=false WHERE client_id=NEW.client_id AND enabled;
    END IF;
    DELETE FROM psina.oidc_codes WHERE client_id=NEW.client_id;
    UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
        WHERE client_id=NEW.client_id AND revoked_at IS NULL;
    UPDATE psina.adapter_links SET status='cancelled'
        WHERE installation_id=NEW.installation_id AND status IN ('pending','proven','consented');
    UPDATE psina.access_grants g SET revoked_at=clock_timestamp()
        FROM psina.access_requests a WHERE g.request_id=a.id AND a.installation_id=NEW.installation_id
          AND g.revoked_at IS NULL;
    UPDATE psina.access_requests SET version=version+1,
        status=CASE WHEN status IN ('draft','review') THEN 'cancelled' ELSE 'revoking' END
        WHERE installation_id=NEW.installation_id AND status IN ('draft','review','applying','confirmed','unknown');
    -- 019 creates a distinct direct interval for each receipt. Close only
    -- the intervals owned by this installation, never a shared team basis.
    UPDATE psina.memberships m SET status='revoked',version=m.version+1
        WHERE m.basis='direct' AND m.status='active' AND EXISTS (
            SELECT FROM psina.access_grants g JOIN psina.access_requests a ON a.id=g.request_id
            WHERE g.membership_id=m.id AND a.installation_id=NEW.installation_id
              AND a.status='revoking')
          AND NOT EXISTS (SELECT FROM psina.access_grants other
              WHERE other.membership_id=m.id AND other.revoked_at IS NULL);
    PERFORM psina.queue_adapter(NEW.installation_id,
        CASE WHEN NEW.state='active' THEN 'extension_policy' ELSE 'extension_pause' END);
    RETURN NULL;
END;
$$;
CREATE TRIGGER pause_extension AFTER UPDATE ON psina.extension_installations
    FOR EACH ROW WHEN (OLD.state='active' AND NEW.generation<>OLD.generation)
    EXECUTE FUNCTION psina.pause_extension();

-- Authenticate every message by the actual leaf. Only the matching staged
-- peer can prove possession, without opening login or permitting assignments.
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
    UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id=inst;
    RETURN result;
END;
$$;

-- Preserve exactly the previous application surface. Renaming a function
-- retains its ACL, so remove public access to every implementation helper.
REVOKE ALL ON FUNCTION psina.extension_member_until(text,text),psina.extension_member(text,text),
    psina.extension_lead_limit(),psina.extension_leads(text,text),psina.extension_login(),
    psina.extension_membership_end(),psina.extension_target(text,text,text,text,text),
    psina.profile_targets_v1(text,jsonb),psina.profile_targets(text,jsonb),
    psina.access_preview_v1(text,text,text,bigint,text,text[],text),
    psina.access_preview(text,text,text,bigint,text,text[],text),psina.extension_rules_visible(text,jsonb),
    psina.api_items_v1(text,uuid,text,text,text,text),psina.api_items(text,uuid,text,text,text,text),
    psina.profile_catalog_v1(text,text),psina.preview_profile_v1(text,text,text,bigint,bigint),
    psina.profile_catalog(text,text),psina.preview_profile(text,text,text,bigint,bigint),
    psina.adapter_admin_v1(text,jsonb),psina.adapter_admin(text,jsonb),
    psina.manage_adapter_v1(text,text,jsonb),psina.manage_adapter(text,text,jsonb),
    psina.machine_rpc_v1(text,text,jsonb,boolean),psina.agent_scope_v1(text,text,jsonb),
    psina.machine_rpc(text,text,jsonb,boolean),psina.agent_scope(text,text,jsonb),
    psina.reject_extension_grant(),psina.rotate_extension_peer(),psina.pause_extension()
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.machine_rpc(text,text,jsonb,boolean),psina.agent_scope(text,text,jsonb),
    psina.profile_catalog(text,text),psina.preview_profile(text,text,text,bigint,bigint)
    TO psina_app;
