-- A node-only recovery credential has no principal, membership or interactive session.
CREATE TABLE psina.emergency (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    ticket bytea CHECK(octet_length(ticket)=32),
    expires timestamptz,
    phc text,
    sealed bytea CHECK(octet_length(sealed)=48),
    last_step bigint,
    CHECK ((ticket IS NOT NULL AND expires IS NOT NULL AND phc IS NULL AND sealed IS NULL AND last_step IS NULL)
        OR (ticket IS NULL AND expires IS NULL AND phc IS NOT NULL AND sealed IS NOT NULL AND last_step IS NOT NULL))
);
REVOKE ALL ON psina.emergency FROM PUBLIC;
GRANT SELECT,UPDATE(ticket,expires,phc,sealed,last_step) ON psina.emergency TO psina_app;

CREATE FUNCTION psina.live_ticket(operation text, proof bytea) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE operation
      WHEN 'activate' THEN EXISTS (SELECT FROM psina.enrollments
          WHERE token_hash=proof AND status='issued' AND expires_at>clock_timestamp())
      WHEN 'recover' THEN EXISTS (SELECT FROM psina.reset_requests
          WHERE token_hash=proof AND status='issued' AND expires_at>clock_timestamp())
      WHEN 'emergency-enroll' THEN EXISTS (SELECT FROM psina.emergency
          WHERE ticket=proof AND expires>clock_timestamp())
      ELSE false END
$$;
REVOKE ALL ON FUNCTION psina.live_ticket(text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION psina.live_ticket(text,bytea) TO psina_app;
