-- Serialize membership changes that could remove the final permanent local owner.
-- The write barrier also detects a stale snapshot at REPEATABLE READ/SERIALIZABLE.
CREATE TABLE psina.owner_barrier (
    studio_id text COLLATE "C" PRIMARY KEY REFERENCES psina.studios(id)
);
REVOKE ALL ON psina.owner_barrier FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

CREATE FUNCTION psina.protect_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    person text;
BEGIN
    IF TG_TABLE_NAME='principals' THEN
        IF OLD.status<>'active' OR NEW.status='active' THEN RETURN NULL; END IF;
        person := OLD.id;
    ELSE
        IF OLD.role<>'owner' OR OLD.status<>'active' THEN RETURN NULL; END IF;
        person := OLD.principal_id;
    END IF;
    IF NOT EXISTS (SELECT FROM psina.local_accounts WHERE principal_id=person) THEN
        RETURN NULL;
    END IF;

    INSERT INTO psina.owner_barrier(studio_id) VALUES (OLD.studio_id)
        ON CONFLICT (studio_id) DO UPDATE SET studio_id=excluded.studio_id;
    IF NOT EXISTS (
        SELECT FROM psina.memberships m
        JOIN psina.local_accounts a ON a.principal_id=m.principal_id
        JOIN psina.principals p ON p.id=a.principal_id
        WHERE m.studio_id=OLD.studio_id AND m.role='owner' AND m.project_id IS NULL
          AND p.status='active' AND p.kind='human' AND m.status='active'
          AND m.starts_at<=clock_timestamp() AND m.ends_at IS NULL
    ) THEN
        RAISE EXCEPTION 'a permanent local owner is required' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION psina.protect_owner() FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

CREATE TRIGGER protect_owner AFTER UPDATE OF status ON psina.principals
    FOR EACH ROW EXECUTE FUNCTION psina.protect_owner();
CREATE TRIGGER protect_owner AFTER UPDATE OF status,starts_at,ends_at ON psina.memberships
    FOR EACH ROW EXECUTE FUNCTION psina.protect_owner();

-- Each proof and each issued ticket is bounded independently. Used verifier
-- digests remain unique. Password/factor rotation advances principals.epoch.
CREATE TABLE psina.reset_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    principal_id text COLLATE "C" NOT NULL REFERENCES psina.local_accounts(principal_id),
    epoch bigint NOT NULL,
    reason text NOT NULL CHECK (reason IN ('in_person','staff_record','emergency_mfa')),
    status text NOT NULL CHECK (status IN ('identified','issued','cancelled','consumed')),
    approver_id text COLLATE "C" REFERENCES psina.local_accounts(principal_id),
    approver_epoch bigint,
    token_hash bytea UNIQUE CHECK (octet_length(token_hash)=32),
    expires_at timestamptz NOT NULL,
    CHECK ((approver_id IS NULL) = (approver_epoch IS NULL)),
    CHECK (approver_id IS DISTINCT FROM principal_id),
    CHECK (status NOT IN ('issued','consumed') OR
        (token_hash IS NOT NULL AND (reason='emergency_mfa')=(approver_id IS NULL)))
);
CREATE UNIQUE INDEX one_open_reset ON psina.reset_requests(principal_id)
    WHERE status IN ('identified','issued');
REVOKE ALL ON psina.reset_requests FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

-- The console verifies identity without receiving a credential or reset ticket.
CREATE FUNCTION psina.identify(p_login text,p_reason text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    person text;
    generation bigint;
BEGIN
    SELECT principal_id INTO person FROM psina.local_accounts WHERE login=p_login FOR UPDATE;
    generation := psina.live_epoch(person);
    IF generation IS NULL OR psina.is_owner(person)
       OR p_reason IS NULL OR p_reason NOT IN ('in_person','staff_record') THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('identify','denied');
        RETURN false;
    END IF;
    UPDATE psina.reset_requests SET status='cancelled'
        WHERE principal_id=person AND status IN ('identified','issued');
    INSERT INTO psina.reset_requests(principal_id,epoch,reason,status,expires_at)
        VALUES (person,generation,p_reason,'identified',clock_timestamp()+interval '15 minutes');
    INSERT INTO psina.auth_events(target_id,action,reason) VALUES (person,'identify',p_reason);
    RETURN true;
END;
$$;

CREATE FUNCTION psina.approve_reset(p_owner text,p_login text,p_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    person text;
    generation bigint;
    owner_generation bigint;
    proof_reason text;
BEGIN
    SELECT principal_id INTO person FROM psina.local_accounts WHERE login=p_login FOR UPDATE;
    generation := psina.live_epoch(person);
    owner_generation := psina.live_epoch(p_owner);
    IF generation IS NOT NULL AND owner_generation IS NOT NULL AND p_owner<>person
       AND NOT psina.is_owner(person)
       AND psina.enrollment_studio(p_owner)=(SELECT studio_id FROM psina.principals WHERE id=person)
       AND octet_length(p_hash)=32
       AND NOT EXISTS (SELECT FROM psina.reset_requests WHERE token_hash=p_hash) THEN
        UPDATE psina.reset_requests SET status='issued',token_hash=p_hash,approver_id=p_owner,
            approver_epoch=owner_generation,expires_at=clock_timestamp()+interval '15 minutes'
        WHERE principal_id=person AND status='identified' AND epoch=generation
          AND expires_at>clock_timestamp()
        RETURNING reason INTO proof_reason;
        IF FOUND THEN
            INSERT INTO psina.auth_events(actor_id,target_id,action,reason)
                VALUES (p_owner,person,'approve_reset',proof_reason);
            RETURN true;
        END IF;
    END IF;
    INSERT INTO psina.auth_events(action,reason) VALUES ('approve_reset','denied');
    RETURN false;
END;
$$;

-- The server verifies the separate emergency profile and MFA in this transaction.
-- Its only effect on the target is to authorize one reset of an existing owner.
CREATE FUNCTION psina.rescue_owner(p_login text,p_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    person text;
    generation bigint;
BEGIN
    SELECT principal_id INTO person FROM psina.local_accounts WHERE login=p_login FOR UPDATE;
    generation := psina.live_epoch(person);
    IF generation IS NULL OR NOT psina.is_owner(person)
       OR octet_length(p_hash) IS DISTINCT FROM 32
       OR EXISTS (SELECT FROM psina.reset_requests WHERE token_hash=p_hash) THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('rescue_owner','denied');
        RETURN false;
    END IF;
    UPDATE psina.reset_requests SET status='cancelled'
        WHERE principal_id=person AND status IN ('identified','issued');
    INSERT INTO psina.reset_requests(principal_id,epoch,reason,status,token_hash,expires_at)
        VALUES (person,generation,'emergency_mfa','issued',p_hash,clock_timestamp()+interval '15 minutes');
    INSERT INTO psina.auth_events(target_id,action,reason) VALUES (person,'rescue_owner','emergency_mfa');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.recover(p_studio text,p_login text,p_hash bytea,p_new_phc text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    person text;
    ticket psina.reset_requests%ROWTYPE;
BEGIN
    SELECT a.principal_id INTO person FROM psina.local_accounts a
    JOIN psina.principals p ON p.id=a.principal_id
    WHERE a.login=p_login AND p.studio_id=p_studio FOR UPDATE OF a,p;
    SELECT * INTO ticket FROM psina.reset_requests
        WHERE principal_id=person AND status='issued' AND token_hash=p_hash FOR UPDATE;
    IF NOT FOUND OR ticket.epoch IS DISTINCT FROM psina.live_epoch(person)
       OR p_new_phc IS NULL OR p_new_phc NOT LIKE '$argon2id$%' OR length(p_new_phc) NOT BETWEEN 32 AND 512
       OR (ticket.reason='emergency_mfa') IS DISTINCT FROM psina.is_owner(person)
       OR (ticket.approver_id IS NOT NULL AND (
           ticket.approver_epoch IS DISTINCT FROM psina.live_epoch(ticket.approver_id)
           OR psina.enrollment_studio(ticket.approver_id) IS DISTINCT FROM p_studio)) THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('recover','denied');
        RETURN NULL;
    END IF;

    UPDATE psina.reset_requests SET status='consumed'
        WHERE id=ticket.id AND expires_at>clock_timestamp();
    IF NOT FOUND THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('recover','denied');
        RETURN NULL;
    END IF;
    UPDATE psina.local_accounts SET password_hash=p_new_phc WHERE principal_id=person;
    IF psina.bump_epoch(person) IS NULL THEN
        RAISE EXCEPTION 'reset target unavailable' USING ERRCODE='23514';
    END IF;
    INSERT INTO psina.auth_events(actor_id,target_id,action,reason)
        VALUES (person,person,'recover',ticket.reason);
    RETURN person;
END;
$$;

REVOKE ALL ON FUNCTION psina.identify(text,text),psina.approve_reset(text,text,bytea),
    psina.rescue_owner(text,bytea),psina.recover(text,text,bytea,text)
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.approve_reset(text,text,bytea),psina.rescue_owner(text,bytea),
    psina.recover(text,text,bytea,text) TO psina_app;
