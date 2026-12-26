-- The console pins a profile. Only an owner who completed the staged flow may attest it.
CREATE TABLE psina.external_sources (
    id text COLLATE "C" PRIMARY KEY CHECK(id ~ '^[a-z0-9_-]{1,64}$' AND id<>'local'),
    issuer text COLLATE "C" UNIQUE NOT NULL CHECK(octet_length(issuer) BETWEEN 1 AND 1024),
    fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
    status text NOT NULL DEFAULT 'staged' CHECK(status IN ('staged','enabled','disabled')),
    tested boolean NOT NULL DEFAULT false,
    CHECK(status<>'enabled' OR tested)
);
-- PKCE verifier never enters storage. Keep the digest of the browser cookie.
CREATE TABLE psina.external_attempts (
    state_hash bytea PRIMARY KEY CHECK(octet_length(state_hash)=32),
    proof bytea NOT NULL CHECK(octet_length(proof)=32),
    provider text COLLATE "C" NOT NULL REFERENCES psina.external_sources(id),
    fingerprint bytea NOT NULL,
    purpose text NOT NULL CHECK(purpose IN ('login','link','test')),
    session_id uuid REFERENCES psina.sessions(id) ON DELETE CASCADE,
    nonce text NOT NULL,
    phase text NOT NULL DEFAULT 'start' CHECK(phase IN ('start','exchange','verified','review')),
    subject text COLLATE "C" CHECK(octet_length(subject) BETWEEN 1 AND 255),
    auth_time bigint,
    mfa boolean,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
    CHECK((purpose='login')=(session_id IS NULL))
);
CREATE INDEX external_expiry ON psina.external_attempts(expires_at);
CREATE INDEX external_session ON psina.external_attempts(session_id);
REVOKE ALL ON psina.external_attempts,psina.external_sources FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT SELECT,INSERT,DELETE,UPDATE(phase,subject,auth_time,mfa) ON psina.external_attempts TO psina_app;
GRANT SELECT,UPDATE(tested) ON psina.external_sources TO psina_app;

-- One studio per node (see bootstrap). Only exact, live pairs may resolve a person.
CREATE VIEW psina.external_links AS
    SELECT i.principal_id,p.id,p.issuer,i.subject FROM psina.identities i
    JOIN psina.external_sources p ON p.issuer=i.issuer WHERE i.status='active';
GRANT SELECT ON psina.external_links TO psina_app;

CREATE FUNCTION psina.link_external(who text,provider text,external_sub text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    source text;
BEGIN
    PERFORM pg_advisory_xact_lock(1347635534,4);
    SELECT issuer INTO STRICT source FROM psina.external_sources WHERE id=provider AND status='enabled';
    IF psina.live_epoch(who) IS NULL OR EXISTS (SELECT FROM psina.external_links WHERE principal_id=who AND id=provider)
    THEN RAISE EXCEPTION 'identity conflict'; END IF;
    -- The unique key arbitrates competing claims. A disabled pair is reserved
    -- for its original owner. Revoked pairs are terminal.
    INSERT INTO psina.identities(id,studio_id,principal_id,issuer,subject,status)
        SELECT gen_random_uuid()::text,studio_id,who,source,external_sub,'active'
        FROM psina.principals WHERE id=who
        ON CONFLICT(studio_id,issuer,subject) DO UPDATE SET status='active',version=identities.version+1
        WHERE identities.principal_id=who AND identities.status='disabled';
    IF NOT FOUND THEN RAISE EXCEPTION 'identity conflict'; END IF;
END;
$$;
REVOKE ALL ON FUNCTION psina.link_external(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.link_external(text,text,text) TO psina_app;
