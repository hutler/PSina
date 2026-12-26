-- Withdrawal and its audit event commit together. Service grants deliberately
-- have neither a user session nor a membership parent. A contact change opens
-- a review (025) without shortening or extending their existing term.
CREATE FUNCTION psina.withdraw_machine() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    sid uuid;
    parent text;
    executor text;
    person text;
    map_key text;
    mode_key uuid;
    revision uuid;
BEGIN
    CASE TG_TABLE_NAME
        WHEN 'sessions' THEN sid:=OLD.id;
        WHEN 'access_grants' THEN parent:=OLD.id;
        WHEN 'executors' THEN executor:=OLD.executor_id;
        WHEN 'principals' THEN person:=OLD.id;
        WHEN 'project_maps' THEN map_key:=OLD.id;
        WHEN 'adapter_streams' THEN mode_key:=OLD.inventory_id;
        WHEN 'access_targets' THEN revision:=OLD.generation;
    END CASE;
    WITH withdrawn AS (
        UPDATE psina.machine_grants SET revoked_at=clock_timestamp(),generation=nextval('psina.grant_generation')
        WHERE revoked_at IS NULL AND (session_id=sid OR parent_id=parent OR executor_id=executor
            OR (kind='agent' AND owner_id=person) OR map_id=map_key OR inventory_id=mode_key
            OR target_revision=revision)
        RETURNING grant_id,generation
    )
    INSERT INTO psina.machine_events(grant_id,generation,outcome)
        SELECT grant_id,generation,'withdrawn.'||TG_TABLE_NAME FROM withdrawn;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION psina.withdraw_machine() FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
CREATE TRIGGER machine_session AFTER DELETE ON psina.sessions
    FOR EACH ROW EXECUTE FUNCTION psina.withdraw_machine();
CREATE TRIGGER machine_parent AFTER UPDATE OF revoked_at ON psina.access_grants
    FOR EACH ROW WHEN(OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION psina.withdraw_machine();
CREATE TRIGGER machine_key AFTER UPDATE OF version ON psina.executors
    FOR EACH ROW WHEN(NEW.version<>OLD.version) EXECUTE FUNCTION psina.withdraw_machine();
CREATE TRIGGER machine_owner AFTER UPDATE ON psina.principals
    FOR EACH ROW WHEN(OLD.kind='human' AND NEW.epoch<>OLD.epoch) EXECUTE FUNCTION psina.withdraw_machine();
CREATE TRIGGER machine_mapping AFTER UPDATE ON psina.project_maps
    FOR EACH ROW EXECUTE FUNCTION psina.withdraw_machine();
CREATE TRIGGER machine_mode AFTER UPDATE OF inventory_id ON psina.adapter_streams
    FOR EACH ROW WHEN(OLD.inventory_id IS NOT NULL AND NEW.inventory_id IS DISTINCT FROM OLD.inventory_id)
    EXECUTE FUNCTION psina.withdraw_machine();
CREATE TRIGGER machine_scope AFTER UPDATE OR DELETE ON psina.access_targets
    FOR EACH ROW EXECUTE FUNCTION psina.withdraw_machine();
