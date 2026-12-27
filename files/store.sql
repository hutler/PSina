-- Install in a dedicated database as files_owner. The runtime has no DDL or
-- maintenance rights and cannot reset the restore fence or erase evidence.
CREATE SCHEMA files;
REVOKE ALL ON SCHEMA files FROM PUBLIC;
GRANT USAGE ON SCHEMA files TO files_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA files REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE files.control (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  installation uuid NOT NULL,
  epoch bigint NOT NULL CHECK (epoch > 0),
  verified boolean NOT NULL
);
CREATE FUNCTION files.lock_control() RETURNS SETOF files.control
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT * FROM files.control FOR SHARE
$$;
REVOKE ALL ON FUNCTION files.lock_control() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION files.lock_control() TO files_app;

CREATE TABLE files.objects (
  file_id uuid PRIMARY KEY,
  project text NOT NULL,
  owner text NOT NULL,
  UNIQUE (file_id, project, owner)
);
CREATE TABLE files.versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  file_id uuid NOT NULL,
  project text NOT NULL,
  owner text NOT NULL,
  FOREIGN KEY (file_id, project, owner) REFERENCES files.objects(file_id, project, owner),
  idempotency_key uuid NOT NULL,
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  UNIQUE (owner, idempotency_key),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 255),
  media_type text NOT NULL CHECK (media_type IN ('application/pdf','image/png','image/jpeg')),
  size bigint NOT NULL CHECK (size BETWEEN 1 AND 26214400),
  storage_key uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'receiving'
    CHECK (status IN ('receiving','quarantine','ready','rejected','deleted')),
  policy_version int NOT NULL CHECK (policy_version > 0),
  created_at bigint NOT NULL,
  upload_until bigint NOT NULL CHECK (upload_until > created_at),
  expires_at bigint NOT NULL CHECK (expires_at > created_at),
  deleted_at bigint,
  receipt uuid UNIQUE,
  purged_at bigint,
  CHECK (status IN ('receiving','deleted') OR sha256 IS NOT NULL),
  CHECK ((status = 'deleted') = (deleted_at IS NOT NULL)),
  CHECK ((status = 'deleted') = (receipt IS NOT NULL)),
  CHECK (purged_at IS NULL OR status = 'deleted')
);
CREATE INDEX unpurged ON files.versions(project,owner) INCLUDE (size) WHERE purged_at IS NULL;
CREATE INDEX owner_history ON files.versions(project,owner,created_at DESC);

CREATE TABLE files.events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  action text NOT NULL,
  actor text NOT NULL,
  version_id uuid REFERENCES files.versions(id),
  happened_at bigint NOT NULL,
  policy_version int NOT NULL,
  reason text
);
-- This ledger is intentionally outside the set replaced by a restore.
CREATE TABLE files.deletions (
  version_id uuid PRIMARY KEY,
  deleted_at bigint NOT NULL,
  receipt uuid NOT NULL UNIQUE
);
-- Only previously catalogued opaque names may be retired by the operator.
CREATE TABLE files.retired (
  epoch bigint NOT NULL CHECK (epoch > 0),
  storage_key uuid NOT NULL,
  PRIMARY KEY(epoch,storage_key)
);
CREATE FUNCTION files.version_guard() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF OLD.purged_at IS NOT NULL
     OR (NEW.sha256 IS DISTINCT FROM OLD.sha256 AND
         NOT (OLD.status = 'receiving' AND NEW.status = 'quarantine'))
     OR (OLD.status = 'deleted' AND (OLD.receipt, OLD.deleted_at, OLD.name)
         IS DISTINCT FROM (NEW.receipt, NEW.deleted_at, NEW.name))
     OR NOT (OLD.status = NEW.status
             OR NEW.status = 'deleted'
             OR (OLD.status = 'receiving' AND NEW.status = 'quarantine')
             OR (OLD.status = 'quarantine' AND NEW.status IN ('ready','rejected'))) THEN
    RAISE EXCEPTION 'forbidden version transition' USING ERRCODE='23514';
  END IF;
  IF NEW.status = 'deleted' AND OLD.status <> 'deleted' THEN
    INSERT INTO files.deletions VALUES (NEW.id, NEW.deleted_at, NEW.receipt)
      ON CONFLICT (version_id) DO NOTHING;
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION files.version_guard() FROM PUBLIC;
CREATE TRIGGER guard_version BEFORE UPDATE ON files.versions
FOR EACH ROW EXECUTE FUNCTION files.version_guard();

GRANT SELECT, INSERT ON files.objects TO files_app;
GRANT SELECT, INSERT(file_id, project, owner, idempotency_key, request_hash, name,
                     media_type, size, policy_version, created_at, upload_until, expires_at),
      UPDATE(name, status, sha256, deleted_at, receipt, purged_at) ON files.versions TO files_app;
GRANT SELECT, INSERT ON files.events TO files_app;
