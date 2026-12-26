-- Studio roles use a NULL project. Project roles require a project in the same studio.
CREATE TABLE psina.memberships (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL REFERENCES psina.studios (id),
    principal_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C",
    role text NOT NULL,
    basis text NOT NULL DEFAULT 'direct' CHECK (btrim(basis) <> ''),
    starts_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ends_at timestamptz,
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    CHECK (ends_at IS NULL OR ends_at > starts_at),
    CHECK ((project_id IS NULL AND role IN ('owner', 'admin'))
        OR (project_id IS NOT NULL AND role IN ('lead', 'member'))),
    FOREIGN KEY (studio_id, principal_id) REFERENCES psina.principals (studio_id, id),
    FOREIGN KEY (studio_id, project_id) REFERENCES psina.projects (studio_id, id)
);
CREATE INDEX memberships_by_principal
    ON psina.memberships (studio_id, principal_id, project_id, role) WHERE status = 'active';

-- Exact pairs are reserved even after revocation. They cannot be moved to another person.
CREATE TABLE psina.identities (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    issuer text COLLATE "C" NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 1024),
    subject text COLLATE "C" NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 255),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    UNIQUE (studio_id, issuer, subject),
    FOREIGN KEY (studio_id, principal_id) REFERENCES psina.principals (studio_id, id)
);

CREATE TABLE psina.installations (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL REFERENCES psina.studios (id),
    product text NOT NULL CHECK (product IN ('lode', 'potaskuha', 'smelter', 'shnir')),
    adapter_version text NOT NULL CHECK (btrim(adapter_version) <> ''),
    credential_ref text NOT NULL CHECK (btrim(credential_ref) <> ''),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    UNIQUE (studio_id, id)
);

CREATE TABLE psina.links (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL,
    installation_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    local_id text COLLATE "C" NOT NULL CHECK (octet_length(local_id) BETWEEN 1 AND 512),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    FOREIGN KEY (studio_id, installation_id) REFERENCES psina.installations (studio_id, id),
    FOREIGN KEY (studio_id, principal_id) REFERENCES psina.principals (studio_id, id),
    UNIQUE (installation_id, local_id)
);
CREATE UNIQUE INDEX one_active_link_per_account
    ON psina.links (installation_id, principal_id) WHERE status = 'active';

CREATE TABLE psina.project_maps (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL,
    installation_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    local_id text COLLATE "C" NOT NULL CHECK (octet_length(local_id) BETWEEN 1 AND 512),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    FOREIGN KEY (studio_id, installation_id) REFERENCES psina.installations (studio_id, id),
    FOREIGN KEY (studio_id, project_id) REFERENCES psina.projects (studio_id, id),
    UNIQUE (installation_id, local_id)
);

CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.memberships
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id', 'principal_id', 'project_id', 'role', 'basis');
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.identities
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id', 'principal_id', 'issuer', 'subject');
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.installations
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id', 'product');
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.links
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id', 'installation_id', 'principal_id', 'local_id');
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.project_maps
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id', 'installation_id', 'project_id', 'local_id');

CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.memberships
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.identities
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.installations
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.links
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.project_maps
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();

REVOKE ALL ON psina.memberships, psina.identities, psina.installations, psina.links,
    psina.project_maps FROM PUBLIC, psina_app;
