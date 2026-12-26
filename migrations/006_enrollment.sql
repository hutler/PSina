-- Owner activation and address-bound invitations. Store only one-way verifiers.
CREATE TABLE psina.local_accounts (
    principal_id text COLLATE "C" PRIMARY KEY REFERENCES psina.principals(id),
    login text COLLATE "C" NOT NULL UNIQUE CHECK (login ~ '^[a-z0-9._-]{3,64}$'),
    password_hash text NOT NULL CHECK (password_hash LIKE '$argon2id$%' AND length(password_hash) BETWEEN 32 AND 512)
);

CREATE TABLE psina.auth_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id text COLLATE "C" REFERENCES psina.principals(id),
    target_id text COLLATE "C" REFERENCES psina.principals(id),
    action text COLLATE "C" NOT NULL CHECK (action ~ '^[a-z0-9._-]{1,64}$'),
    happened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reason text COLLATE "C" CHECK (reason ~ '^[a-z0-9._-]{1,64}$')
);

-- A NULL issuer denotes the console bootstrap. The studio does not exist until
-- redemption. Retain the verifier after retirement to prohibit accidental reuse.
CREATE TABLE psina.enrollments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    studio_id text COLLATE "C" NOT NULL CHECK (studio_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    login text COLLATE "C" NOT NULL CHECK (login ~ '^[a-z0-9._-]{3,64}$'),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    issuer_id text COLLATE "C",
    issuer_epoch bigint,
    principal_id text COLLATE "C" UNIQUE,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'issued' CHECK (status IN ('issued','cancelled','consumed','confirmed')),
    CHECK (expires_at > issued_at AND expires_at <= issued_at +
        CASE WHEN issuer_id IS NULL THEN interval '15 minutes' ELSE interval '48 hours' END),
    CHECK ((status IN ('consumed','confirmed')) = (principal_id IS NOT NULL)),
    CHECK ((issuer_id IS NULL) = (issuer_epoch IS NULL)),
    FOREIGN KEY (studio_id,issuer_id) REFERENCES psina.principals(studio_id,id),
    FOREIGN KEY (studio_id,principal_id) REFERENCES psina.principals(studio_id,id)
);
CREATE UNIQUE INDEX one_bootstrap ON psina.enrollments ((true))
    WHERE issuer_id IS NULL AND status <> 'cancelled';
CREATE UNIQUE INDEX one_issued_invite ON psina.enrollments (login) WHERE status = 'issued';

REVOKE ALL ON psina.local_accounts, psina.auth_events, psina.enrollments
    FROM PUBLIC, psina_app, psina_dispatch, psina_auditor;
GRANT SELECT, UPDATE(password_hash) ON psina.local_accounts TO psina_app;
GRANT INSERT(actor_id,target_id,action,reason) ON psina.auth_events TO psina_app;
GRANT SELECT ON psina.auth_events TO psina_auditor;

-- Non-public helper. Hold the authorization evidence until this command commits.
CREATE FUNCTION psina.enrollment_studio(p_owner text) RETURNS text
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    studio text;
    until_time timestamptz;
BEGIN
    SELECT s.id, m.ends_at INTO studio, until_time
    FROM psina.studios s JOIN psina.principals p ON p.studio_id=s.id
    JOIN psina.memberships m ON m.studio_id=s.id AND m.principal_id=p.id
    WHERE s.status='active' AND p.id=p_owner AND p.kind='human' AND p.status='active'
      AND m.project_id IS NULL AND m.role='owner' AND m.status='active'
      AND m.starts_at <= clock_timestamp() AND (m.ends_at IS NULL OR m.ends_at > clock_timestamp())
    ORDER BY m.ends_at DESC NULLS FIRST, m.id LIMIT 1 FOR SHARE OF s,p,m;
    IF until_time <= clock_timestamp() THEN RETURN NULL; END IF;
    RETURN studio;
END;
$$;

-- One short transaction lock per node covers first issuance, reissue, activation
-- and cancellation. The application calculates Argon2 before entering this lock.
CREATE FUNCTION psina.bootstrap(p_studio text, p_login text, p_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    issued timestamptz;
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,2);
    IF p_studio IS NULL OR p_studio COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
       OR p_login IS NULL OR p_login COLLATE "C" !~ '^[a-z0-9._-]{3,64}$'
       OR octet_length(p_hash) IS DISTINCT FROM 32
       OR EXISTS (SELECT 1 FROM psina.studios)
       OR EXISTS (SELECT 1 FROM psina.enrollments WHERE token_hash=p_hash) THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('bootstrap','denied');
        RETURN false;
    END IF;
    UPDATE psina.enrollments SET status='cancelled' WHERE issuer_id IS NULL AND status='issued';
    issued := clock_timestamp();
    INSERT INTO psina.enrollments(studio_id,login,token_hash,issued_at,expires_at)
        VALUES (p_studio,p_login,p_hash,issued,issued+interval '15 minutes');
    INSERT INTO psina.auth_events(action) VALUES ('bootstrap');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.invite(p_owner text, p_login text, p_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    studio text;
    issued timestamptz;
    owner_epoch bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,2);
    studio := psina.enrollment_studio(p_owner);
    SELECT epoch INTO owner_epoch FROM psina.principals WHERE id=p_owner;
    issued := clock_timestamp();
    IF studio IS NULL OR p_login IS NULL OR p_login COLLATE "C" !~ '^[a-z0-9._-]{3,64}$'
       OR octet_length(p_hash) IS DISTINCT FROM 32
       OR EXISTS (SELECT 1 FROM psina.local_accounts WHERE login=p_login)
       OR EXISTS (SELECT 1 FROM psina.enrollments WHERE token_hash=p_hash
          OR (login=p_login AND status='issued' AND expires_at>issued
              AND (issuer_id<>p_owner OR issuer_epoch=owner_epoch))) THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('invite','denied');
        RETURN false;
    END IF;
    UPDATE psina.enrollments SET status='cancelled' WHERE login=p_login AND status='issued';
    INSERT INTO psina.enrollments(studio_id,login,token_hash,issuer_id,issuer_epoch,issued_at,expires_at)
        VALUES (studio,p_login,p_hash,p_owner,owner_epoch,issued,issued+interval '48 hours');
    INSERT INTO psina.auth_events(actor_id,action) VALUES (p_owner,'invite');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.cancel_invite(p_owner text, p_login text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    studio text;
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,2);
    studio := psina.enrollment_studio(p_owner);
    UPDATE psina.enrollments SET status='cancelled'
        WHERE studio_id=studio AND issuer_id=p_owner AND login=p_login AND status='issued';
    IF NOT FOUND THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('cancel_invite','denied');
        RETURN false;
    END IF;
    INSERT INTO psina.auth_events(actor_id,action) VALUES (p_owner,'cancel_invite');
    RETURN true;
END;
$$;

CREATE FUNCTION psina.activate(p_studio text, p_login text, p_hash bytea, p_password_hash text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    ticket psina.enrollments%ROWTYPE;
    new_id text;
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,2);
    SELECT * INTO ticket FROM psina.enrollments
        WHERE token_hash=p_hash AND studio_id=p_studio AND login=p_login AND status='issued'
        FOR UPDATE;
    IF NOT FOUND OR p_password_hash IS NULL OR p_password_hash NOT LIKE '$argon2id$%'
       OR length(p_password_hash) NOT BETWEEN 32 AND 512
       OR EXISTS (SELECT 1 FROM psina.local_accounts WHERE login=p_login)
       OR (ticket.issuer_id IS NULL AND EXISTS (SELECT 1 FROM psina.studios))
       OR (ticket.issuer_id IS NOT NULL AND psina.enrollment_studio(ticket.issuer_id) IS DISTINCT FROM p_studio) THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('activate','denied');
        RETURN NULL;
    END IF;
    -- Lock acquisition and the issuer check may have crossed the deadline.
    IF ticket.expires_at <= clock_timestamp()
       OR (ticket.issuer_id IS NOT NULL AND ticket.issuer_epoch IS DISTINCT FROM
           (SELECT epoch FROM psina.principals WHERE id=ticket.issuer_id)) THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('activate','denied');
        RETURN NULL;
    END IF;
    new_id := gen_random_uuid()::text;
    IF ticket.issuer_id IS NULL THEN
        INSERT INTO psina.studios(id,name) VALUES (p_studio,p_studio);
    END IF;
    INSERT INTO psina.principals(id,studio_id,display_name,status)
        VALUES (new_id,p_studio,p_login,CASE WHEN ticket.issuer_id IS NULL THEN 'active' ELSE 'pending' END);
    INSERT INTO psina.local_accounts(principal_id,login,password_hash) VALUES (new_id,p_login,p_password_hash);
    IF ticket.issuer_id IS NULL THEN
        INSERT INTO psina.memberships(id,studio_id,principal_id,role,basis)
            VALUES (gen_random_uuid()::text,p_studio,new_id,'owner','bootstrap');
    END IF;
    UPDATE psina.enrollments SET principal_id=new_id,
        status=CASE WHEN ticket.issuer_id IS NULL THEN 'confirmed' ELSE 'consumed' END
        WHERE id=ticket.id;
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES (new_id,new_id,'activate');
    RETURN new_id;
END;
$$;

CREATE FUNCTION psina.confirm_account(p_owner text, p_login text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    studio text;
    target text;
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,2);
    studio := psina.enrollment_studio(p_owner);
    UPDATE psina.principals AS p SET status='active',version=p.version+1
        FROM psina.enrollments AS ticket
        WHERE ticket.studio_id=studio AND ticket.issuer_id=p_owner AND ticket.login=p_login
          AND ticket.status='consumed' AND p.id=ticket.principal_id AND p.status='pending'
        RETURNING p.id INTO target;
    IF NOT FOUND THEN
        INSERT INTO psina.auth_events(action,reason) VALUES ('confirm_account','denied');
        RETURN false;
    END IF;
    UPDATE psina.enrollments SET status='confirmed' WHERE principal_id=target;
    INSERT INTO psina.auth_events(actor_id,target_id,action) VALUES (p_owner,target,'confirm_account');
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION psina.enrollment_studio(text), psina.bootstrap(text,text,bytea),
    psina.invite(text,text,bytea), psina.cancel_invite(text,text),
    psina.activate(text,text,bytea,text), psina.confirm_account(text,text)
    FROM PUBLIC, psina_app, psina_dispatch, psina_auditor;
GRANT EXECUTE ON FUNCTION psina.invite(text,text,bytea), psina.cancel_invite(text,text),
    psina.activate(text,text,bytea,text), psina.confirm_account(text,text) TO psina_app;
