-- Rotation is an operator operation, never available to a running adapter.
CREATE TABLE psina.rotation_history (
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.adapter_registry(installation_id),
    old_fingerprint text COLLATE "C" PRIMARY KEY,
    new_fingerprint text COLLATE "C" NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION psina.protect_peer() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM psina.rotation_history WHERE old_fingerprint=NEW.fingerprint)
    THEN RAISE EXCEPTION 'retired credential'; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER retired_peer AFTER INSERT OR UPDATE OF fingerprint ON psina.adapter_registry
    FOR EACH ROW EXECUTE FUNCTION psina.protect_peer();

CREATE FUNCTION psina.rotate_adapter(inst text,expected text,replacement text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    LOCK TABLE psina.adapter_registry IN SHARE ROW EXCLUSIVE MODE;
    UPDATE psina.adapter_registry SET fingerprint=replacement
        WHERE installation_id=inst AND fingerprint=expected AND NOT revoked AND expected<>replacement;
    IF NOT FOUND THEN RAISE EXCEPTION 'rotation rejected'; END IF;
    INSERT INTO psina.rotation_history(installation_id,old_fingerprint,new_fingerprint)
        VALUES(inst,expected,replacement);
    UPDATE psina.adapter_streams SET last_contact=NULL WHERE installation_id=inst;
    PERFORM psina.queue_adapter(inst,'rotation');
END;
$$;

-- An acknowledged newer snapshot supersedes older undelivered events.
-- A pending grant does not count as a pending withdrawal.
CREATE FUNCTION psina.operational_metrics() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    WITH streams AS (
        SELECT s.* FROM psina.adapter_streams s JOIN psina.adapter_registry r USING(installation_id)
        WHERE NOT r.revoked AND s.mode<>'standalone'
    ), withdrawals AS (
        SELECT d.occurred_at AS since FROM psina.access_requests a
            JOIN psina.access_decisions d ON d.request_id=a.id AND d.version=a.version
            WHERE a.status='revoking'
        UNION ALL
        SELECT e.queued_at FROM psina.adapter_events e JOIN streams s USING(installation_id)
            WHERE e.sequence>s.last_ack AND e.reason IN ('access_grants','oidc_grants')
    )
    SELECT jsonb_build_object(
        'logins',(SELECT count(*) FROM psina.auth_events WHERE action='login'),
        'login_failures_15m',(SELECT count(*) FROM psina.login_attempts
            WHERE reserved_at>statement_timestamp()-interval '15 minutes'
            AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE pid=backend AND backend_start<=reserved_at)),
        'decisions',(SELECT count(*) FROM psina.access_decisions),
        'machine_events',(SELECT count(*) FROM psina.machine_events),
        'adapters',(SELECT count(*) FROM streams),
        'offline',(SELECT count(*) FROM streams WHERE last_contact IS NULL
            OR last_contact<=statement_timestamp()-interval '10 seconds'),
        'pending',(SELECT count(*) FROM streams WHERE last_ack<sequence),
        'withdrawal_ms',(SELECT greatest(0,floor(extract(epoch FROM statement_timestamp()-min(since))*1000)) FROM withdrawals),
        'logout_pending',(SELECT count(*) FROM psina.logout_queue WHERE ack_at IS NULL),
        'logout_ms',(SELECT greatest(0,floor(extract(epoch FROM statement_timestamp()-min(created_at))*1000))
            FROM psina.logout_queue WHERE ack_at IS NULL),
        'rotations',(SELECT count(*) FROM psina.rotation_history)
    )
$$;
REVOKE ALL ON psina.rotation_history FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
REVOKE ALL ON FUNCTION psina.operational_metrics(),psina.protect_peer(),psina.rotate_adapter(text,text,text)
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.operational_metrics() TO psina_auditor;
