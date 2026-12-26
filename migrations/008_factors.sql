-- The factor encryption key is held by the HTTPS service, never in PostgreSQL.
CREATE TABLE psina.factors (
    principal_id text PRIMARY KEY REFERENCES psina.local_accounts(principal_id),
    sealed bytea NOT NULL CHECK(octet_length(sealed)=48),
    last_step bigint NOT NULL
);
CREATE TABLE psina.backup_codes (
    principal_id text REFERENCES psina.factors(principal_id),
    verifier bytea NOT NULL CHECK(octet_length(verifier)=32),
    PRIMARY KEY (principal_id,verifier)
);
REVOKE ALL ON psina.factors,psina.backup_codes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON psina.factors TO psina_app;
GRANT SELECT, INSERT, DELETE ON psina.backup_codes TO psina_app;

CREATE FUNCTION psina.live_epoch(who text) RETURNS bigint LANGUAGE sql
SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT p.epoch FROM psina.principals p JOIN psina.studios s ON s.id=p.studio_id
    JOIN psina.local_accounts l ON l.principal_id=p.id
    WHERE p.id=who AND p.status='active' AND p.kind='human' AND s.status='active'
    FOR SHARE OF p,s
$$;
CREATE FUNCTION psina.bump_epoch(who text) RETURNS bigint LANGUAGE sql
SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE psina.principals SET epoch=epoch+1,version=version+1
    WHERE id=who AND status='active' AND EXISTS (
        SELECT FROM psina.local_accounts WHERE principal_id=who)
    RETURNING epoch
$$;
CREATE FUNCTION psina.is_owner(who text) RETURNS boolean LANGUAGE sql
SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT psina.enrollment_studio(who) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION psina.live_epoch(text),psina.bump_epoch(text),psina.is_owner(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.live_epoch(text),psina.bump_epoch(text),psina.is_owner(text) TO psina_app;
