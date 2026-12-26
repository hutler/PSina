-- HTTP authenticates humans with a live MFA session. Only the mTLS listener
-- verifies executor signatures. An installation alone can only report results.
CREATE FUNCTION psina.machine_command(actor text,sid text,body jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    result jsonb;
BEGIN
    IF psina.adapter_mfa(actor,sid::uuid) IS NULL OR NOT psina.session_allowed(sid::uuid)
       OR body ?| ARRAY['sid','actor','actor_id'] THEN RAISE EXCEPTION 'machine command denied'; END IF;
    IF body->>'action' IN ('register','rotate','transfer','review','disable') THEN
        result:=psina.executor_admin(actor,body);
    ELSE
        result:=psina.delegation_command(actor,sid::uuid,body);
    END IF;
    IF result IS NULL THEN RAISE EXCEPTION 'machine command denied'; END IF;
    RETURN result;
END;
$$;

CREATE FUNCTION psina.machine_rpc(inst text,cert text,body jsonb,signed_proof boolean) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    result jsonb;
BEGIN
    PERFORM FROM psina.adapter_registry r JOIN psina.installations i ON i.id=r.installation_id
        JOIN psina.studios s ON s.id=i.studio_id
        WHERE r.installation_id=inst AND r.fingerprint=cert AND NOT r.revoked
          AND r.contract_version=1 AND i.status='active' AND s.status='active' FOR SHARE OF r,i,s;
    IF NOT FOUND THEN RAISE EXCEPTION 'unknown peer'; END IF;
    IF signed_proof AND body->>'installation'=inst THEN
        IF body->>'action'='prove-key' THEN
            result:=psina.executor_prove(body);
        ELSIF body->>'action' IN ('reserve','continue') THEN
            result:=psina.machine_use(inst,body);
        END IF;
    ELSIF NOT signed_proof AND body->>'action'='machine-result' THEN
        result:=psina.machine_result(inst,body);
    END IF;
    IF result IS NULL THEN RAISE EXCEPTION 'machine request denied'; END IF;
    UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id=inst;
    RETURN result;
END;
$$;
REVOKE ALL ON FUNCTION psina.machine_command(text,text,jsonb),psina.machine_rpc(text,text,jsonb,boolean)
    FROM PUBLIC,psina_app,psina_dispatch,psina_auditor;
GRANT EXECUTE ON FUNCTION psina.machine_command(text,text,jsonb),psina.machine_rpc(text,text,jsonb,boolean)
    TO psina_app;
