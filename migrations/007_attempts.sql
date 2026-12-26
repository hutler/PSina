-- One dedicated backend per login. Reserve in a separate READ COMMITTED
-- transaction before verifying the password. A lost connection counts as failure.
CREATE TABLE psina.login_attempts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login text COLLATE "C" NOT NULL,
    source text COLLATE "C" NOT NULL,
    reserved_at timestamptz NOT NULL,
    backend integer NOT NULL DEFAULT pg_backend_pid()
);
CREATE INDEX attempts_by_login ON psina.login_attempts(login, reserved_at);
CREATE INDEX attempts_by_source ON psina.login_attempts(source, reserved_at);
CREATE INDEX attempts_by_age ON psina.login_attempts(reserved_at);
REVOKE ALL ON psina.login_attempts FROM PUBLIC, psina_app, psina_dispatch, psina_auditor;

CREATE FUNCTION psina.try_login(p_login text, p_source text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    stamp timestamptz;
    cutoff timestamptz;
    reservation bigint;
BEGIN
    PERFORM set_config('psina.attempt', '', false);
    IF p_login IS NULL OR (p_login <> '!node' AND p_login COLLATE "C" !~ '^[a-z0-9._-]{3,64}$')
       OR p_source IS NULL OR octet_length(p_source) NOT BETWEEN 1 AND 128
       OR current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN false;
    END IF;
    -- Lock both dimensions in a fixed order. A hash collision only serializes
    -- unrelated calls. The actual sliding-window counts use the full keys.
    PERFORM pg_advisory_xact_lock(1347635535, hashtext(p_login));
    PERFORM pg_advisory_xact_lock(1347635536, hashtext(p_source));
    stamp := clock_timestamp();
    cutoff := stamp - interval '15 minutes';
    IF EXISTS (
        SELECT FROM (
            SELECT count(*) AS n, max(reserved_at) AS latest
              FROM psina.login_attempts WHERE login = p_login AND reserved_at > cutoff
            UNION ALL
            SELECT count(*), max(reserved_at)
              FROM psina.login_attempts WHERE source = p_source AND reserved_at > cutoff
        ) AS failures
        WHERE n >= 5 AND stamp < latest +
            make_interval(secs => least(900, 1 << least(10, (n - 5)::int)))
    ) THEN
        RETURN false;
    END IF;

    -- Bound cleanup cost. Expiry is enforced by the query even with a backlog.
    DELETE FROM psina.login_attempts WHERE id IN (
        SELECT id FROM psina.login_attempts WHERE reserved_at <= cutoff
        ORDER BY reserved_at LIMIT 64 FOR UPDATE SKIP LOCKED
    );
    INSERT INTO psina.login_attempts(login, source, reserved_at)
        VALUES (p_login, p_source, stamp) RETURNING id INTO reservation;
    PERFORM set_config('psina.attempt', reservation::text, false);
    RETURN true;
END;
$$;

CREATE FUNCTION psina.login_ok(p_login text, p_source text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    reservation bigint := nullif(current_setting('psina.attempt', true), '')::bigint;
BEGIN
    -- A success cannot clear another account on a shared IP, another IP for
    -- the same account, or attempts reserved after this request started.
    DELETE FROM psina.login_attempts a
    USING psina.login_attempts own
    WHERE own.id = reservation AND own.backend = pg_backend_pid()
      AND own.login = p_login AND own.source = p_source
      AND a.login = own.login AND a.source = own.source AND a.id <= own.id;
    PERFORM set_config('psina.attempt', '', false);
END;
$$;
REVOKE ALL ON FUNCTION psina.try_login(text,text), psina.login_ok(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.try_login(text,text), psina.login_ok(text,text) TO psina_app;
