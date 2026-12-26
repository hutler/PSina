-- Keep installed profile snapshots valid. New scopes require explicit target mappings.
CREATE OR REPLACE FUNCTION psina.profile_operation(product text, object_type text, operation text)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT (product,object_type,operation) IN (
        ('lode','path','path.read'),('lode','path','path.write'),
        ('lode','revision','revision.read'),('lode','revision','shelf.propose'),
        ('potaskuha','team','team.tasks'),('potaskuha','task','task.propose'),
        ('shnir','summary','summary.read'),('shnir','project','operator'),('shnir','project','raw.read'),
        ('smelter','channel','channel.package'),('smelter','project','runs.read'),
        ('smelter','project','logs.read'),('smelter','project','build.start'),
        ('smelter','project','build.cancel'),('smelter','project','build.retry'),
        ('smelter','project','build.publish')
    )
$$;

-- Check the actual grant in the same transaction as the job and audit record.
CREATE FUNCTION psina.check_machine_operation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    op text:=NEW.scope->>'operation';
BEGIN
    IF op IN ('operator','raw.read','logs.read','build.cancel','build.retry','build.publish')
        OR (op='build.start' AND NEW.kind<>'service')
        OR (NEW.kind='builder')<>(op='channel.package')
    THEN RAISE EXCEPTION 'invalid authority'; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION psina.check_machine_operation() FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
CREATE TRIGGER machine_operation BEFORE INSERT OR UPDATE OF scope,kind ON psina.machine_grants
    FOR EACH ROW EXECUTE FUNCTION psina.check_machine_operation();
