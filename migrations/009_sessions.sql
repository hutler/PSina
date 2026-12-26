CREATE TABLE psina.sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    verifier bytea NOT NULL UNIQUE CHECK(octet_length(verifier)=32),
    csrf bytea NOT NULL CHECK(octet_length(csrf)=32),
    principal_id text NOT NULL REFERENCES psina.local_accounts(principal_id),
    epoch bigint NOT NULL,
    browser text NOT NULL,
    source text NOT NULL,
    created timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    mfa timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX session_owner ON psina.sessions(principal_id,epoch);
REVOKE ALL ON psina.sessions FROM PUBLIC;
GRANT SELECT,INSERT,DELETE,UPDATE(seen,mfa) ON psina.sessions TO psina_app;
