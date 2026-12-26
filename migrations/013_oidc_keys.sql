-- kid is the lowercase SHA-256 digest of the 32 public bytes. No private
-- material, file names or paths are stored in the database.
CREATE TABLE psina.oidc_keys (
    kid text COLLATE "C" PRIMARY KEY,
    public_key bytea UNIQUE NOT NULL CHECK (octet_length(public_key) = 32),
    state text COLLATE "C" NOT NULL CHECK (state IN ('staged','active','retiring','revoked')),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    activated_at timestamptz,
    verify_until timestamptz,
    revoked_at timestamptz,
    CHECK (kid = encode(sha256(public_key), 'hex')),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL)),
    CHECK ((state = 'retiring') = (verify_until IS NOT NULL)),
    CHECK (state = 'revoked' OR (state = 'staged') = (activated_at IS NULL))
);
CREATE UNIQUE INDEX oidc_signing_slot ON psina.oidc_keys(state)
    WHERE state IN ('active', 'staged');
CREATE INDEX oidc_live_grants_by_key ON psina.oidc_grants(kid) WHERE revoked_at IS NULL;
REVOKE ALL ON psina.oidc_keys FROM PUBLIC, psina_app, psina_dispatch, psina_auditor;
GRANT SELECT ON psina.oidc_keys TO psina_app;
