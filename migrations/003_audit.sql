-- Only typed identifiers and fixed codes can enter the audit and delivery records.
CREATE TABLE psina.audit_log (
    audit_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id uuid NOT NULL,
    decision_id uuid NOT NULL,
    studio_id text COLLATE "C" NOT NULL,
    actor_id text COLLATE "C" NOT NULL,
    executor_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C",
    operation text NOT NULL CHECK (operation IN ('project.rename')),
    outcome text NOT NULL CHECK (outcome IN ('applied','denied','conflict','replayed')),
    reason text NOT NULL CHECK (reason IN ('ok','forbidden','stale_version','idempotency_mismatch','already_applied','invalid_input')),
    object_version bigint CHECK (object_version > 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (studio_id,actor_id) REFERENCES psina.principals(studio_id,id),
    FOREIGN KEY (studio_id,executor_id) REFERENCES psina.principals(studio_id,id),
    FOREIGN KEY (studio_id,project_id) REFERENCES psina.projects(studio_id,id)
);
CREATE INDEX audit_by_request ON psina.audit_log (request_id, recorded_at);
CREATE INDEX audit_by_decision ON psina.audit_log (decision_id);

CREATE TABLE psina.outbox (
    event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    audit_id uuid UNIQUE NOT NULL REFERENCES psina.audit_log(audit_id),
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempts bigint NOT NULL DEFAULT 0 CHECK (attempts>=0),
    lease_id uuid,
    lease_until timestamptz,
    acknowledged_at timestamptz,
    CHECK ((lease_id IS NULL) = (lease_until IS NULL)),
    CHECK (acknowledged_at IS NULL OR lease_id IS NULL)
);
CREATE INDEX outbox_pending ON psina.outbox (queued_at,event_id)
    WHERE acknowledged_at IS NULL;

REVOKE ALL ON psina.audit_log,psina.outbox FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT USAGE ON SCHEMA psina TO psina_dispatch,psina_auditor;
GRANT SELECT ON psina.audit_log TO psina_auditor;

-- This is a local handoff to a trusted worker, not a public adapter API.
-- Do not hold a database transaction while waiting for delivery.
CREATE FUNCTION psina.take_event() RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    WITH candidate AS (
        SELECT event_id FROM psina.outbox
        WHERE acknowledged_at IS NULL AND (lease_until IS NULL OR lease_until<=clock_timestamp())
        ORDER BY queued_at,event_id
        FOR UPDATE SKIP LOCKED LIMIT 1
    ), claimed AS (
        UPDATE psina.outbox o SET lease_id=gen_random_uuid(),
            lease_until=clock_timestamp()+interval '10 seconds', attempts=attempts+1
        FROM candidate c WHERE o.event_id=c.event_id
        RETURNING o.*
    )
    SELECT jsonb_build_object('event_id',c.event_id,'lease_id',c.lease_id,
        'request_id',a.request_id,'decision_id',a.decision_id,'operation',a.operation,
        'studio_id',a.studio_id,'project_id',a.project_id,'version',a.object_version)
    FROM claimed c JOIN psina.audit_log a USING (audit_id)
$$;

CREATE FUNCTION psina.ack_event(p_event uuid,p_lease uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    WITH confirmed AS (
        UPDATE psina.outbox SET acknowledged_at=clock_timestamp(),lease_id=NULL,lease_until=NULL
        WHERE event_id=p_event AND lease_id=p_lease AND lease_until>clock_timestamp()
            AND acknowledged_at IS NULL RETURNING event_id
    ) SELECT EXISTS (SELECT 1 FROM confirmed)
$$;

REVOKE ALL ON FUNCTION psina.take_event(),psina.ack_event(uuid,uuid) FROM PUBLIC,psina_app,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.take_event(),psina.ack_event(uuid,uuid) TO psina_dispatch;
