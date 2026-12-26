-- The runner owns the transaction and schema version. No application DML.
CREATE TABLE psina.studios (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    name text NOT NULL CHECK (btrim(name) <> ''),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'archived'))
);

CREATE TABLE psina.principals (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL REFERENCES psina.studios (id),
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    kind text NOT NULL DEFAULT 'human' CHECK (kind IN ('human', 'agent', 'service')),
    owner_id text COLLATE "C",
    owner_kind text GENERATED ALWAYS AS (CASE WHEN owner_id IS NOT NULL THEN 'human' END) STORED,
    epoch bigint NOT NULL DEFAULT 1 CHECK (epoch BETWEEN 1 AND 9007199254740991),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'active'
        CHECK (status IN ('pending', 'active', 'blocked', 'disabled', 'retired')),
    UNIQUE (studio_id, id),
    UNIQUE (studio_id, id, kind),
    CHECK ((kind = 'human') = (owner_id IS NULL)),
    FOREIGN KEY (studio_id, owner_id, owner_kind)
        REFERENCES psina.principals (studio_id, id, kind)
);

CREATE TABLE psina.projects (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    studio_id text COLLATE "C" NOT NULL REFERENCES psina.studios (id),
    name text NOT NULL CHECK (btrim(name) <> ''),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'archived')),
    UNIQUE (studio_id, id)
);

-- Trigger arguments specify the additional immutable fields for each table.
-- Retain terminal rows so that a former identity cannot acquire a new owner.
CREATE FUNCTION psina.guard_record() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    field_name text;
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'historical rows cannot be removed' USING ERRCODE = '23514';
    END IF;
    IF OLD.status IN ('retired', 'revoked', 'archived')
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.version IS DISTINCT FROM OLD.version + 1 THEN
        RAISE EXCEPTION 'invalid record transition' USING ERRCODE = '23514';
    END IF;
    FOREACH field_name IN ARRAY coalesce(TG_ARGV, ARRAY[]::text[]) LOOP
        IF to_jsonb(NEW) -> field_name IS DISTINCT FROM to_jsonb(OLD) -> field_name THEN
            RAISE EXCEPTION 'immutable reference' USING ERRCODE = '23514';
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;

CREATE FUNCTION psina.guard_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.epoch < OLD.epoch THEN
        RAISE EXCEPTION 'epoch cannot decrease' USING ERRCODE = '23514';
    END IF;
    IF NEW.status <> OLD.status OR NEW.owner_id IS DISTINCT FROM OLD.owner_id THEN
        NEW.epoch := greatest(NEW.epoch, OLD.epoch + 1);
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.studios
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.principals
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id', 'kind');
CREATE TRIGGER guard_epoch BEFORE UPDATE ON psina.principals
    FOR EACH ROW EXECUTE FUNCTION psina.guard_epoch();
CREATE TRIGGER guard_row BEFORE UPDATE OR DELETE ON psina.projects
    FOR EACH ROW EXECUTE FUNCTION psina.guard_record('studio_id');
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.studios
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.principals
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();
CREATE TRIGGER guard_truncate BEFORE TRUNCATE ON psina.projects
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_record();

REVOKE ALL ON psina.studios, psina.principals, psina.projects FROM PUBLIC, psina_app;
REVOKE ALL ON FUNCTION psina.guard_record(), psina.guard_epoch() FROM PUBLIC, psina_app;
