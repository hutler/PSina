-- Only the operator's console can pin a key or stage signed material.
-- User-facing registration later references the verified digest, never a URL.
CREATE TABLE psina.extension_publishers (
    publisher_id text COLLATE "C" PRIMARY KEY CHECK (publisher_id ~ '^[a-z][a-z0-9_-]{0,62}$'),
    public_key text COLLATE "C" NOT NULL UNIQUE CHECK (public_key ~ '^[0-9a-f]{64}$'),
    enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE psina.extension_staged (
    digest text COLLATE "C" PRIMARY KEY CHECK (digest ~ '^[0-9a-f]{64}$'),
    publisher_id text COLLATE "C" NOT NULL REFERENCES psina.extension_publishers,
    product text COLLATE "C" NOT NULL,
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    signed_bytes bytea NOT NULL CHECK (octet_length(signed_bytes) BETWEEN 1 AND 65536),
    signature bytea NOT NULL CHECK (octet_length(signature)=64),
    CHECK (digest=encode(sha256(signed_bytes),'hex')),
    UNIQUE (publisher_id,product,revision)
);
CREATE TABLE psina.extension_trust (
    installation_id text COLLATE "C" PRIMARY KEY CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL REFERENCES psina.studios,
    product text COLLATE "C" NOT NULL,
    revision bigint NOT NULL,
    origin text COLLATE "C" NOT NULL,
    client_id text COLLATE "C" NOT NULL UNIQUE REFERENCES psina.oidc_clients,
    fingerprint text COLLATE "C" UNIQUE CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    evidence text NOT NULL CHECK (evidence ~ '^[0-9a-f]{64}$'),
    ip text NOT NULL,
    tls_fingerprint text NOT NULL CHECK (tls_fingerprint ~ '^[0-9a-f]{64}$'),
    ca_pem bytea NOT NULL CHECK (octet_length(ca_pem) BETWEEN 1 AND 1048576),
    peer_proven text CHECK (peer_proven ~ '^[0-9a-f]{64}$'),
    FOREIGN KEY(product,revision) REFERENCES psina.service_revisions(product,revision)
);
CREATE TABLE psina.extension_admins (
    principal_id text COLLATE "C" PRIMARY KEY REFERENCES psina.principals,
    epoch bigint NOT NULL,
    enabled boolean NOT NULL
);
REVOKE ALL ON psina.extension_publishers,psina.extension_staged,psina.extension_admins,
    psina.extension_trust FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT SELECT(client_id,origin,ip,tls_fingerprint,ca_pem) ON psina.extension_trust TO psina_app;
