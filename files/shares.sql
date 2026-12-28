-- Run after store.sql as files_owner. No application role can set a new
-- recipient, change an expiry, clear a withdrawal or erase audit receipts.
CREATE TABLE files.shares (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version_id uuid NOT NULL REFERENCES files.versions,
  owner text NOT NULL,
  recipient text NOT NULL CHECK (recipient<>owner),
  project text NOT NULL,
  generation text NOT NULL CHECK (generation ~ '^[0-9a-f]{64}$'),
  epoch bigint NOT NULL CHECK (epoch>0),
  created_at bigint NOT NULL,
  expires_at bigint NOT NULL CHECK (expires_at>created_at),
  revoked_at bigint,
  policy_version int NOT NULL,
  idempotency_key uuid NOT NULL,
  hours int NOT NULL CHECK (hours IN (1,24,168)),
  UNIQUE(owner,idempotency_key)
);
CREATE INDEX inbox ON files.shares(project,recipient,expires_at) WHERE revoked_at IS NULL;
CREATE INDEX version_shares ON files.shares(version_id);
CREATE TABLE files.share_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  share_id uuid NOT NULL REFERENCES files.shares,
  action text NOT NULL,
  actor text NOT NULL,
  happened_at bigint NOT NULL,
  policy_version int NOT NULL
);
-- Not replaced by a restore. Together with the external epoch this also
-- prevents a pre-withdrawal backup from granting access on a fresh machine.
CREATE TABLE files.withdrawals (share_id uuid PRIMARY KEY,revoked_at bigint NOT NULL);

CREATE FUNCTION files.share_audit() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF TG_OP='UPDATE' THEN
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
      RAISE EXCEPTION 'immutable withdrawal';
    END IF;
    INSERT INTO files.withdrawals VALUES (NEW.id,NEW.revoked_at) ON CONFLICT DO NOTHING;
  END IF;
  -- When importing a snapshot the events are restored separately.
  IF TG_OP='UPDATE' OR (SELECT verified FROM files.control) THEN
    INSERT INTO files.share_events(share_id,action,actor,happened_at,policy_version)
    VALUES(NEW.id,CASE WHEN TG_OP='INSERT' THEN 'share.created'
      WHEN NEW.revoked_at>=NEW.expires_at THEN 'share.expired' ELSE 'share.revoked' END,
      CASE WHEN TG_OP='UPDATE' AND (NEW.epoch<>(SELECT epoch FROM files.control)
          OR NEW.revoked_at>=NEW.expires_at)
        THEN 'maintenance' ELSE NEW.owner END,
      coalesce(NEW.revoked_at,NEW.created_at),NEW.policy_version);
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER record_share AFTER INSERT OR UPDATE ON files.shares
FOR EACH ROW EXECUTE FUNCTION files.share_audit();

CREATE FUNCTION files.close_shares() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  UPDATE files.shares SET revoked_at=NEW.deleted_at
    WHERE version_id=NEW.id AND revoked_at IS NULL;
  RETURN NEW;
END $$;
CREATE TRIGGER remove_shares AFTER UPDATE OF status ON files.versions
FOR EACH ROW WHEN (NEW.status='deleted' AND OLD.status<>'deleted')
EXECUTE FUNCTION files.close_shares();
REVOKE ALL ON FUNCTION files.share_audit(),files.close_shares() FROM PUBLIC;
GRANT SELECT, INSERT(version_id,owner,recipient,project,generation,epoch,created_at,
  expires_at,policy_version,idempotency_key,hours),UPDATE(revoked_at) ON files.shares TO files_app;
GRANT SELECT ON files.withdrawals TO files_app;
