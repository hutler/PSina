-- Earlier sessions do not attest which factor was used.
ALTER TABLE psina.sessions ADD COLUMN login_factor text NOT NULL DEFAULT 'unknown'
    CHECK (login_factor IN ('otp','recovery','unknown'));
GRANT UPDATE(login_factor) ON psina.sessions TO psina_app;

-- OIDC clients are provisioned by the operator. Rust validates the URLs before
-- registration. Equality in the database uses the original, case-sensitive text.
CREATE TABLE psina.oidc_clients (
    client_id text COLLATE "C" PRIMARY KEY CHECK (length(client_id) BETWEEN 1 AND 128),
    kind text NOT NULL CHECK (kind IN ('web','native')),
    redirect_uri text COLLATE "C" NOT NULL,
    secret_hash bytea,
    logout_uri text COLLATE "C" CHECK (logout_uri ~ '^https://[^#[:space:]]+$'),
    enabled boolean NOT NULL DEFAULT true,
    CHECK ((kind='web' AND redirect_uri ~ '^https://[^#[:space:]]+$'
            AND secret_hash IS NOT NULL AND octet_length(secret_hash)=32)
        OR (kind='native' AND redirect_uri='http://127.0.0.1/callback' AND secret_hash IS NULL))
);

CREATE TABLE psina.oidc_codes (
    verifier bytea PRIMARY KEY CHECK (octet_length(verifier)=32),
    client_id text COLLATE "C" NOT NULL REFERENCES psina.oidc_clients(client_id),
    session_id uuid NOT NULL REFERENCES psina.sessions(id) ON DELETE CASCADE,
    redirect_uri text COLLATE "C" NOT NULL,
    nonce text NOT NULL CHECK (length(nonce) BETWEEN 1 AND 1024),
    challenge text COLLATE "C" NOT NULL CHECK (challenge ~ '^[A-Za-z0-9_-]{43}$'),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '60 seconds'
);
CREATE INDEX oidc_code_session ON psina.oidc_codes(session_id);
CREATE INDEX oidc_code_client ON psina.oidc_codes(client_id);
CREATE INDEX oidc_code_expiry ON psina.oidc_codes(expires_at);

-- session_id deliberately outlives the login session. Each product session
-- has a separate sid. Expiry of its access token is not proof of logout.
CREATE TABLE psina.oidc_grants (
    sid uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id text COLLATE "C" NOT NULL REFERENCES psina.oidc_clients(client_id),
    session_id uuid NOT NULL,
    principal_id text COLLATE "C" NOT NULL REFERENCES psina.local_accounts(principal_id),
    kid text COLLATE "C" NOT NULL CHECK (length(kid) BETWEEN 1 AND 256),
    access_hash bytea UNIQUE NOT NULL CHECK (octet_length(access_hash)=32),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '300 seconds',
    revoked_at timestamptz
);
CREATE INDEX oidc_active_session ON psina.oidc_grants(session_id) WHERE revoked_at IS NULL;
CREATE INDEX oidc_active_client ON psina.oidc_grants(client_id) WHERE revoked_at IS NULL;
CREATE INDEX oidc_active_person ON psina.oidc_grants(principal_id) WHERE revoked_at IS NULL;

CREATE TABLE psina.logout_queue (
    sid uuid PRIMARY KEY REFERENCES psina.oidc_grants(sid),
    jti uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts>=0),
    next_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ack_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX logout_due ON psina.logout_queue(next_at) WHERE ack_at IS NULL;

REVOKE ALL ON psina.oidc_clients,psina.oidc_codes,psina.oidc_grants,psina.logout_queue
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT SELECT ON psina.oidc_clients TO psina_app;
GRANT SELECT,INSERT,DELETE ON psina.oidc_codes TO psina_app;
GRANT SELECT,INSERT,UPDATE(revoked_at) ON psina.oidc_grants TO psina_app;
GRANT SELECT,UPDATE(attempts,next_at,ack_at) ON psina.logout_queue TO psina_app;

-- Hold the client, session, principal and studio until issuance commits. A
-- concurrent logout either prevents issuance or sees the newly committed grant.
CREATE FUNCTION psina.check_oidc_issue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    client psina.oidc_clients%ROWTYPE;
    login psina.sessions%ROWTYPE;
    loopback_port text;
    generation bigint;
    stamp timestamptz;
BEGIN
    SELECT * INTO client FROM psina.oidc_clients WHERE client_id=NEW.client_id AND enabled FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'inactive OIDC client' USING ERRCODE='23514';
    END IF;
    SELECT * INTO login FROM psina.sessions WHERE id=NEW.session_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'inactive OIDC session' USING ERRCODE='23514';
    END IF;
    generation := psina.live_epoch(login.principal_id);
    stamp := clock_timestamp();
    IF generation IS DISTINCT FROM login.epoch OR login.created<=stamp-interval '8 hours'
       OR login.seen<=stamp-interval '30 minutes' THEN
        RAISE EXCEPTION 'inactive OIDC session' USING ERRCODE='23514';
    END IF;

    IF TG_TABLE_NAME='oidc_codes' THEN
        IF client.kind='native' THEN
            loopback_port := substring(NEW.redirect_uri FROM '^http://127[.]0[.]0[.]1:([1-9][0-9]{0,4})/callback$');
            IF loopback_port IS NULL OR loopback_port::integer>65535 THEN
                RAISE EXCEPTION 'invalid loopback callback' USING ERRCODE='23514';
            END IF;
        ELSIF NEW.redirect_uri IS DISTINCT FROM client.redirect_uri THEN
            RAISE EXCEPTION 'callback mismatch' USING ERRCODE='23514';
        END IF;
        IF NEW.expires_at>stamp+interval '60 seconds' THEN
            RAISE EXCEPTION 'code lifetime exceeded' USING ERRCODE='23514';
        END IF;
    ELSE
        IF NEW.principal_id IS DISTINCT FROM login.principal_id OR NEW.revoked_at IS NOT NULL
           OR NEW.expires_at>stamp+interval '300 seconds' THEN
            RAISE EXCEPTION 'invalid OIDC grant' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER validate_issue BEFORE INSERT ON psina.oidc_codes
    FOR EACH ROW EXECUTE FUNCTION psina.check_oidc_issue();
CREATE TRIGGER validate_issue BEFORE INSERT ON psina.oidc_grants
    FOR EACH ROW EXECUTE FUNCTION psina.check_oidc_issue();

-- Revocation is terminal. Multiple causes for the same sid share one notification.
CREATE FUNCTION psina.oidc_logout() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='sessions' THEN
        UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
            WHERE session_id=OLD.id AND revoked_at IS NULL;
    ELSIF TG_TABLE_NAME='principals' THEN
        DELETE FROM psina.oidc_codes c USING psina.sessions s
            WHERE s.id=c.session_id AND s.principal_id=OLD.id;
        UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
            WHERE principal_id=OLD.id AND revoked_at IS NULL;
    ELSIF TG_TABLE_NAME='oidc_clients' THEN
        DELETE FROM psina.oidc_codes WHERE client_id=OLD.client_id;
        UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
            WHERE client_id=OLD.client_id AND revoked_at IS NULL;
    ELSIF TG_OP IN ('DELETE','TRUNCATE') THEN
        RAISE EXCEPTION 'OIDC grants are retained' USING ERRCODE='23514';
    ELSIF OLD.revoked_at IS DISTINCT FROM NEW.revoked_at THEN
        IF OLD.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'OIDC revocation is terminal' USING ERRCODE='23514';
        END IF;
        INSERT INTO psina.logout_queue(sid)
            SELECT NEW.sid FROM psina.oidc_clients
            WHERE client_id=NEW.client_id AND logout_uri IS NOT NULL
            ON CONFLICT (sid) DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER revoke_session AFTER DELETE ON psina.sessions
    FOR EACH ROW EXECUTE FUNCTION psina.oidc_logout();
CREATE TRIGGER revoke_principal AFTER UPDATE ON psina.principals
    FOR EACH ROW WHEN (OLD.epoch<>NEW.epoch OR OLD.status<>NEW.status)
    EXECUTE FUNCTION psina.oidc_logout();
CREATE TRIGGER disable_client AFTER UPDATE OF enabled ON psina.oidc_clients
    FOR EACH ROW WHEN (OLD.enabled AND NOT NEW.enabled) EXECUTE FUNCTION psina.oidc_logout();
CREATE TRIGGER notify_logout AFTER UPDATE OF revoked_at ON psina.oidc_grants
    FOR EACH ROW EXECUTE FUNCTION psina.oidc_logout();
CREATE TRIGGER retain_grants BEFORE DELETE ON psina.oidc_grants
    FOR EACH ROW EXECUTE FUNCTION psina.oidc_logout();
CREATE TRIGGER retain_grants_truncate BEFORE TRUNCATE ON psina.oidc_grants
    FOR EACH STATEMENT EXECUTE FUNCTION psina.oidc_logout();

REVOKE ALL ON FUNCTION psina.check_oidc_issue(),psina.oidc_logout()
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
