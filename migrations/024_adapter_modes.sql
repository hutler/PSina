CREATE FUNCTION psina.save_inventory(inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    stream psina.adapter_streams;
    k text;
    item jsonb;
BEGIN
    SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    IF stream.sequence<>stream.last_ack OR NOT psina.adapter_fields(body,
        ARRAY['action','schema_version','inventory_id','users','sessions','keys','exceptions','authorship','recovery_verified'],
        ARRAY['schema_version','users','sessions','keys','exceptions','authorship','recovery_verified'])
        OR jsonb_typeof(body->'recovery_verified')<>'boolean' THEN RETURN NULL; END IF;
    FOREACH k IN ARRAY ARRAY['users','exceptions','authorship','sessions','keys'] LOOP
        IF jsonb_typeof(body->k)<>'array' THEN RETURN NULL; END IF;
        FOR item IN SELECT value FROM jsonb_array_elements(body->k) LOOP
            IF k IN ('sessions','keys') THEN
                IF NOT psina.adapter_fields(item,ARRAY['id','local_id','revoked'],ARRAY['local_id','revoked'])
                    OR jsonb_typeof(item->'revoked')<>'boolean'
                    OR (NOT (body->'users' @> jsonb_build_array(item->'local_id'))
                        AND NOT (k='keys' AND item->'local_id'='null'::jsonb))
                THEN RETURN NULL; END IF;
            ELSIF jsonb_typeof(item)<>'string' OR length(item#>>'{}') NOT BETWEEN 1 AND 512
                OR item#>>'{}' ~ '[[:cntrl:]]' THEN RETURN NULL;
            END IF;
        END LOOP;
    END LOOP;
    IF (SELECT count(DISTINCT value) FROM jsonb_array_elements(body->'users'))<>jsonb_array_length(body->'users')
    THEN RETURN NULL; END IF;
    INSERT INTO psina.adapter_inventories(inventory_id,installation_id,sequence,report)
        VALUES((body->>'inventory_id')::uuid,inst,stream.sequence,body-ARRAY['action','schema_version']);
    RETURN jsonb_build_object('ok',true);
END;
$$;

CREATE FUNCTION psina.manage_adapter(actor text,inst text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE
    stream psina.adapter_streams;
    audit psina.adapter_inventories;
    cmd text:=body->>'action';
    target text:=body->>'mode';
    participants text[];
    disabled boolean;
    conflicts jsonb;
    latest psina.adapter_events;
BEGIN
    SELECT r.revoked INTO STRICT disabled FROM psina.adapter_registry r JOIN psina.installations i ON i.id=r.installation_id
        WHERE r.installation_id=inst AND i.studio_id=psina.enrollment_studio(actor) FOR SHARE OF r,i;
    SELECT * INTO STRICT stream FROM psina.adapter_streams WHERE installation_id=inst FOR UPDATE;
    IF cmd='status' AND psina.adapter_fields(body,ARRAY['action','installation']) THEN
        SELECT * INTO latest FROM psina.adapter_events WHERE installation_id=inst AND sequence=stream.sequence;
        RETURN to_jsonb(stream)||jsonb_build_object('revoked',disabled,'event_id',latest.event_id,
            'waiting',stream.sequence>stream.last_ack,'deliveries',latest.deliveries,
            'overdue',coalesce(stream.pending_since<=clock_timestamp()-interval '10 seconds',false),
            'reason',CASE WHEN disabled THEN 'certificate_revoked'
                WHEN stream.pending_since<=clock_timestamp()-interval '10 seconds' THEN 'ack_timeout'
                WHEN stream.sequence>stream.last_ack AND latest.sent_at IS NOT NULL THEN 'outcome_unknown'
                WHEN stream.sequence>stream.last_ack THEN 'awaiting_poll'
                WHEN stream.last_contact IS NULL THEN 'never_connected'
                WHEN stream.last_contact<=clock_timestamp()-interval '10 seconds' THEN 'offline'
                ELSE 'synchronized' END);
    END IF;
    IF disabled THEN RETURN NULL; END IF;
    IF cmd='bind-client' AND psina.adapter_fields(body,ARRAY['action','installation','client_id']) THEN
        UPDATE psina.adapter_streams SET client_id=body->>'client_id' WHERE installation_id=inst
            AND client_id IS NULL AND EXISTS (SELECT FROM psina.oidc_clients
                WHERE client_id=body->>'client_id' AND enabled AND kind='web');
        IF NOT FOUND THEN RETURN NULL; END IF;
        INSERT INTO psina.auth_events(actor_id,action) VALUES(actor,'adapter.bind');
        RETURN jsonb_build_object('ok',true);
    END IF;
    SELECT * INTO STRICT audit FROM psina.adapter_inventories
        WHERE installation_id=inst AND inventory_id=(body->>'inventory_id')::uuid FOR UPDATE;
    IF cmd='inventory-report' AND psina.adapter_fields(body,ARRAY['action','installation','inventory_id']) THEN
        SELECT coalesce(jsonb_agg(entry),'[]') INTO conflicts FROM (
            SELECT 'key' AS kind,value->>'id' AS id,value->>'local_id' AS local_id
                FROM jsonb_array_elements(audit.report->'keys') WHERE value->'revoked'='false'::jsonb
            UNION ALL
            SELECT 'session',value->>'id',value->>'local_id'
                FROM jsonb_array_elements(audit.report->'sessions') WHERE value->'revoked'='false'::jsonb
        ) entry;
        RETURN audit.report||jsonb_build_object('conflicts',conflicts,'sequence',audit.sequence,
            'captured_at',audit.captured_at,'approved_at',audit.approved_at);
    END IF;
    IF cmd<>'mode' OR NOT psina.adapter_fields(body,
        ARRAY['action','installation','inventory_id','mode','pilot','confirm'],ARRAY['pilot','confirm'])
        OR target NOT IN ('standalone','pilot','managed') OR jsonb_typeof(body->'pilot')<>'array'
        OR body->'confirm' IS DISTINCT FROM 'true'::jsonb OR audit.approved_at IS NOT NULL
        OR audit.report->'recovery_verified' IS DISTINCT FROM 'true'::jsonb
        OR audit.captured_at<=clock_timestamp()-interval '5 minutes'
        OR audit.sequence<>stream.sequence OR stream.sequence<>stream.last_ack
        OR (target<>'standalone' AND NOT EXISTS (SELECT FROM psina.oidc_clients WHERE client_id=stream.client_id AND enabled))
        OR (target='managed' AND stream.mode<>'pilot')
        OR (target='standalone' AND stream.last_sync IS NULL)
        OR NOT ((audit.report->'users') @> (body->'pilot'))
    THEN RETURN NULL; END IF;
    SELECT coalesce(array_agg(DISTINCT value ORDER BY value),'{}') INTO participants
        FROM jsonb_array_elements_text(body->'pilot');
    IF (target='pilot')<>(cardinality(participants)>0)
        OR cardinality(participants)<>jsonb_array_length(body->'pilot')
        OR (target=stream.mode AND participants=stream.pilot)
        OR EXISTS(SELECT FROM unnest(participants) u WHERE NOT EXISTS(
            SELECT FROM psina.links WHERE installation_id=inst AND local_id=u AND status='active'))
    THEN RETURN NULL; END IF;
    UPDATE psina.adapter_inventories SET approved_at=clock_timestamp(),approved_by=actor,
        target_mode=target,cohort=participants WHERE inventory_id=audit.inventory_id;
    UPDATE psina.adapter_streams SET mode=target,pilot=participants,inventory_id=audit.inventory_id
        WHERE installation_id=inst;
    PERFORM psina.queue_adapter(inst,'mode');
    INSERT INTO psina.auth_events(actor_id,action) VALUES(actor,'adapter.mode.'||target);
    RETURN jsonb_build_object('ok',true,'waiting',true);
END;
$$;

CREATE FUNCTION psina.sync_adapter(inst text,body jsonb,token_hash bytea) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    CASE body->>'action'
        WHEN 'poll','snapshot' THEN RETURN psina.deliver_adapter(inst,body);
        WHEN 'ack' THEN RETURN psina.ack_adapter(inst,body);
        WHEN 'inventory' THEN RETURN psina.save_inventory(inst,body);
        WHEN 'check' THEN RETURN psina.check_adapter(inst,body,token_hash);
        ELSE RETURN NULL;
    END CASE;
END;
$$;
REVOKE ALL ON FUNCTION psina.save_inventory(text,jsonb),psina.manage_adapter(text,text,jsonb),
    psina.sync_adapter(text,jsonb,bytea) FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
