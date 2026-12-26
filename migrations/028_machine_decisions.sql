CREATE TABLE psina.machine_decisions (
    decision_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    grant_id uuid NOT NULL REFERENCES psina.machine_grants(grant_id),
    request_id uuid NOT NULL,
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.adapter_streams(installation_id),
    generation bigint NOT NULL,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_until timestamptz NOT NULL,
    receipt_id uuid,
    outcome text CHECK(outcome IN ('completed','cancelled')),
    late boolean,
    reported_at timestamptz,
    UNIQUE(installation_id,request_id),
    UNIQUE(installation_id,receipt_id)
);
CREATE INDEX decisions_by_grant ON psina.machine_decisions(grant_id);
REVOKE ALL ON psina.machine_decisions FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;

-- Serialize on the grant before deciding the last use. Never return an
-- unreported use to the pool. A lost response may conceal a committed effect.
CREATE FUNCTION psina.machine_use(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    g psina.machine_grants;
    d psina.machine_decisions;
    rid uuid;
    deadline timestamptz;
    moment timestamptz;
    granting boolean:=false;
    replay boolean:=false;
    continuing boolean:=body->>'action'='continue';
    ttl integer;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','installation','executor_id','version','public_key',
        'grant_id','generation','request_id','project_id','object_type','object_id','operation','params'],
        ARRAY['version','generation','params']) THEN RETURN NULL; END IF;
    rid:=(body->>'request_id')::uuid;
    IF rid::text<>body->>'request_id' THEN RETURN NULL; END IF;
    PERFORM FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    SELECT a.* INTO STRICT g FROM psina.machine_grants a JOIN psina.executors x USING(executor_id)
        WHERE a.grant_id=(body->>'grant_id')::uuid AND a.installation_id=inst
          AND x.executor_id=body->>'executor_id' AND x.public_key=body->>'public_key'
          AND x.active AND to_jsonb(x.version)=body->'version' AND x.version=a.key_version
        FOR UPDATE OF a FOR SHARE OF x;
    IF body->>'grant_id'=g.grant_id::text AND body->'generation'=to_jsonb(g.generation)
        AND body-ARRAY['action','executor_id','version','public_key','grant_id','generation','request_id']=g.scope
    THEN
        deadline:=psina.machine_deadline(g);
        SELECT * INTO d FROM psina.machine_decisions
            WHERE installation_id=inst AND request_id=rid FOR UPDATE;
        replay:=FOUND;
        moment:=clock_timestamp();
        IF deadline>moment+interval '1 millisecond' THEN
            IF NOT replay AND NOT continuing AND g.uses<g.max_uses THEN
                UPDATE psina.machine_grants SET uses=uses+1 WHERE grant_id=g.grant_id;
                INSERT INTO psina.machine_decisions(grant_id,request_id,installation_id,generation,lease_until)
                    VALUES(g.grant_id,rid,inst,g.generation,least(deadline,moment+interval '5 seconds'))
                    RETURNING * INTO d;
                granting:=true;
            ELSIF replay AND d.grant_id=g.grant_id AND d.receipt_id IS NULL AND d.generation=g.generation
                AND d.lease_until>moment+interval '1 millisecond' THEN
                IF continuing THEN
                    UPDATE psina.machine_decisions SET lease_until=least(deadline,moment+interval '5 seconds')
                        WHERE decision_id=d.decision_id RETURNING * INTO d;
                END IF;
                granting:=true;
            END IF;
        END IF;
    END IF;
    IF NOT granting THEN
        INSERT INTO psina.machine_events(grant_id,request_id,actor_id,outcome,generation)
            VALUES(g.grant_id,rid,g.executor_id,'denied',g.generation);
        RETURN jsonb_build_object('ok',false,'reason','denied');
    END IF;
    INSERT INTO psina.machine_events(grant_id,decision_id,request_id,actor_id,outcome,generation)
        VALUES(g.grant_id,d.decision_id,rid,g.executor_id,
            CASE WHEN continuing THEN 'continued' WHEN replay THEN 'replayed' ELSE 'reserved' END,g.generation);
    ttl:=greatest(0,floor(extract(epoch FROM least(d.lease_until,deadline)-clock_timestamp())*1000)::integer);
    RETURN jsonb_build_object('ok',true,'decision_id',d.decision_id,'job_id',g.job_id,'kind',g.kind,
        'owner_id',g.owner_id,'generation',g.generation,'ttl_ms',ttl,'payload',body);
END;
$$;

-- A result is a statement by the registered product, never by the executor.
-- Preserve the actual outcome even after expiry, revocation or key rotation.
CREATE FUNCTION psina.machine_result(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    g psina.machine_grants;
    d psina.machine_decisions;
    stamp timestamptz;
    deadline timestamptz;
BEGIN
    IF NOT psina.adapter_fields(body,ARRAY['action','schema_version','decision_id','request_id','outcome','receipt_id'],
        ARRAY['schema_version']) OR body->'schema_version'<>'1'::jsonb
        OR body->>'outcome' NOT IN ('completed','cancelled')
        OR (body->>'receipt_id')::uuid::text<>body->>'receipt_id' THEN RETURN NULL; END IF;
    PERFORM FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    SELECT * INTO STRICT d FROM psina.machine_decisions
        WHERE decision_id::text=body->>'decision_id' AND request_id::text=body->>'request_id'
          AND installation_id=inst FOR UPDATE;
    IF d.receipt_id IS NOT NULL THEN
        IF d.receipt_id::text<>body->>'receipt_id' OR d.outcome<>body->>'outcome' THEN RETURN NULL; END IF;
    ELSE
        SELECT * INTO STRICT g FROM psina.machine_grants WHERE grant_id=d.grant_id FOR SHARE;
        deadline:=psina.machine_deadline(g);
        stamp:=clock_timestamp();
        UPDATE psina.machine_decisions SET receipt_id=(body->>'receipt_id')::uuid,outcome=body->>'outcome',
            reported_at=stamp,late=(deadline IS NULL OR deadline<=stamp OR d.lease_until<=stamp)
            WHERE decision_id=d.decision_id RETURNING * INTO d;
        INSERT INTO psina.machine_events(grant_id,decision_id,request_id,outcome,generation)
            VALUES(d.grant_id,d.decision_id,d.request_id,d.outcome,d.generation);
        IF d.late THEN
            INSERT INTO psina.machine_events(grant_id,decision_id,request_id,outcome,generation)
                VALUES(d.grant_id,d.decision_id,d.request_id,'late_result',d.generation);
        END IF;
    END IF;
    RETURN jsonb_build_object('ok',true,'late',d.late);
END;
$$;

CREATE FUNCTION psina.delegation_command(actor text,sid uuid,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    g psina.machine_grants;
    history jsonb;
BEGIN
    IF body->>'action'='issue' THEN RETURN psina.issue_machine(actor,sid,body); END IF;
    SELECT a.* INTO STRICT g FROM psina.machine_grants a
        JOIN psina.executors e ON e.executor_id=a.executor_id
        JOIN psina.principals h ON h.studio_id=e.studio_id
        WHERE h.id=actor AND a.grant_id::text=body->>'grant_id'
            AND (psina.is_owner(actor) OR (a.kind='agent' AND a.owner_id=actor))
        FOR UPDATE OF a;
    IF body->>'action'='revoke' AND psina.adapter_fields(body,ARRAY['action','grant_id','generation'],ARRAY['generation'])
        AND body->'generation'=to_jsonb(g.generation) AND g.revoked_at IS NULL THEN
        UPDATE psina.machine_grants SET revoked_at=clock_timestamp(),generation=nextval('psina.grant_generation')
            WHERE grant_id=g.grant_id RETURNING * INTO g;
        INSERT INTO psina.machine_events(grant_id,actor_id,outcome,generation)
            VALUES(g.grant_id,actor,'revoked',g.generation);
    ELSIF body->>'action'<>'status' OR NOT psina.adapter_fields(body,ARRAY['action','grant_id']) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('decision_id',decision_id,'request_id',request_id,
        'receipt_id',receipt_id,'outcome',coalesce(outcome,'unknown'),'late',late) ORDER BY started_at),'[]')
        INTO history FROM psina.machine_decisions WHERE grant_id=g.grant_id;
    RETURN jsonb_build_object('ok',true,'grant_id',g.grant_id,'job_id',g.job_id,'generation',g.generation,
        'revoked',g.revoked_at IS NOT NULL,'uses',g.uses,'max_uses',g.max_uses,'expires_at',g.expires_at,
        'available',g.uses<g.max_uses AND coalesce(psina.machine_deadline(g)>clock_timestamp(),false),
        'decisions',history);
END;
$$;
REVOKE ALL ON FUNCTION psina.machine_use(text,jsonb),psina.machine_result(text,jsonb),
    psina.delegation_command(text,uuid,jsonb) FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
