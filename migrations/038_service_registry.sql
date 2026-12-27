-- Preserve all pre-038 installation identities, historical profile rules and
-- delivery streams. Only the new registry gets initial data. No clock or
-- random values are part of the baseline checked by disaster recovery.
CREATE FUNCTION psina.builtin_operations() RETURNS TABLE(product text,object_type text,operation text)
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    VALUES
        ('lode','path','path.read'),('lode','path','path.write'),
        ('lode','revision','revision.read'),('lode','revision','shelf.propose'),
        ('potaskuha','team','team.tasks'),('potaskuha','task','task.propose'),
        ('shnir','summary','summary.read'),('shnir','project','operator'),('shnir','project','raw.read'),
        ('smelter','channel','channel.package'),('smelter','project','runs.read'),
        ('smelter','project','logs.read'),('smelter','project','build.start'),
        ('smelter','project','build.cancel'),('smelter','project','build.retry'),
        ('smelter','project','build.publish')
$$;

-- Built-ins describe the exact 035 vocabulary. Their digest covers the
-- deterministic local JSONB representation, not an external signed document.
CREATE FUNCTION psina.builtin_revisions()
RETURNS TABLE(product text,revision bigint,publisher_id text,digest text,manifest jsonb)
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    WITH docs AS (
        SELECT o.product,jsonb_build_object('schema_major',1,'service_type',o.product,'revision',1,
            'capabilities',jsonb_build_object('login','oidc',
                'permissions',jsonb_agg(o.operation ORDER BY o.operation COLLATE "C"))) AS doc
        FROM psina.builtin_operations() o GROUP BY o.product
    )
    SELECT d.product,1::bigint,'psina.builtin'::text,
        encode(sha256(convert_to(d.doc::text,'UTF8')),'hex'),d.doc FROM docs d
$$;

CREATE TABLE psina.service_types (
    product text COLLATE "C" PRIMARY KEY,
    publisher_id text COLLATE "C" NOT NULL CHECK (btrim(publisher_id)<>'' AND length(publisher_id)<=128),
    UNIQUE(product,publisher_id),
    CHECK ((publisher_id='psina.builtin' AND product IN ('lode','potaskuha','smelter','shnir'))
        OR (publisher_id<>'psina.builtin' AND length(product)<=96
            AND product ~ '^[a-z][a-z0-9]*([.][a-z][a-z0-9]*)+$'))
);
CREATE TABLE psina.service_revisions (
    product text COLLATE "C" NOT NULL,
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    publisher_id text COLLATE "C" NOT NULL,
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    manifest jsonb NOT NULL,
    PRIMARY KEY (product,revision),
    FOREIGN KEY (product,publisher_id) REFERENCES psina.service_types(product,publisher_id),
    CHECK (publisher_id<>'psina.builtin' OR revision=1)
);

-- Append-only union of all published triples, so a newer revision cannot
-- invalidate a CHECK on a historical profile. Not a grant of any authority.
CREATE TABLE psina.service_operations (
    product text COLLATE "C" NOT NULL REFERENCES psina.service_types(product),
    object_type text COLLATE "C" NOT NULL,
    operation text COLLATE "C" NOT NULL,
    PRIMARY KEY (product,object_type,operation)
);

INSERT INTO psina.service_types(product,publisher_id) SELECT product,publisher_id FROM psina.builtin_revisions();
INSERT INTO psina.service_revisions SELECT * FROM psina.builtin_revisions();
INSERT INTO psina.service_operations SELECT * FROM psina.builtin_operations();

-- Only the operator of a new, empty target uses this test. Check both
-- directions, including exact documents and digests, before allowing replay.
CREATE FUNCTION psina.registry_pristine() RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT NOT EXISTS (
        SELECT FROM psina.service_types t FULL JOIN psina.builtin_revisions() b USING(product,publisher_id)
        WHERE t.product IS NULL OR b.product IS NULL
    ) AND NOT EXISTS (
        SELECT FROM psina.service_revisions r FULL JOIN psina.builtin_revisions() b USING(product,revision)
        WHERE r.product IS NULL OR b.product IS NULL OR r.publisher_id<>b.publisher_id
           OR r.digest<>b.digest OR r.manifest<>b.manifest
    ) AND NOT EXISTS (
        SELECT FROM psina.service_operations o FULL JOIN psina.builtin_operations() b USING(product,object_type,operation)
        WHERE o.product IS NULL OR b.product IS NULL
    )
$$;

CREATE FUNCTION psina.immutable_service_record() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'immutable service record' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER freeze_service_types BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.service_types
    FOR EACH STATEMENT EXECUTE FUNCTION psina.immutable_service_record();
CREATE TRIGGER freeze_service_revisions BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.service_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION psina.immutable_service_record();
CREATE TRIGGER freeze_service_operations BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.service_operations
    FOR EACH STATEMENT EXECUTE FUNCTION psina.immutable_service_record();

-- The object kind is defined by the reviewed protocol, never by a publisher.
CREATE FUNCTION psina.extension_object_type(op text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE op COLLATE "C"
        WHEN 'file.upload' THEN 'project'
        WHEN 'file.read' THEN 'file'
        WHEN 'share.create' THEN 'file'
        WHEN 'share.revoke' THEN 'share'
        WHEN 'article.read' THEN 'article'
    END
$$;

-- T174 verifies signatures, publisher pins and the digest of the original
-- UTF-8 bytes before registration. JSONB cannot reconstruct those bytes.
CREATE FUNCTION psina.index_service_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc jsonb:=NEW.manifest;
    caps jsonb:=doc->'capabilities';
    field text;
    names text[];
BEGIN
    IF NEW.publisher_id='psina.builtin'
       OR jsonb_typeof(doc) IS DISTINCT FROM 'object'
       OR doc-ARRAY['service_type','schema_major','revision','capabilities']<>'{}'::jsonb
       OR doc->'schema_major' IS DISTINCT FROM '1'::jsonb
       OR doc->'revision' IS DISTINCT FROM to_jsonb(NEW.revision)
       OR doc->'service_type' IS DISTINCT FROM to_jsonb(NEW.product)
       OR jsonb_typeof(caps) IS DISTINCT FROM 'object'
       OR caps-ARRAY['login','permissions','activity','widgets']<>'{}'::jsonb
       OR caps->'login' IS DISTINCT FROM '"oidc"'::jsonb
       OR (caps ? 'widgets' AND NOT caps ? 'activity')
    THEN RAISE EXCEPTION 'invalid service revision' USING ERRCODE='23514'; END IF;
    FOREACH field IN ARRAY ARRAY['permissions','activity','widgets'] LOOP
        IF NOT caps ? field THEN CONTINUE; END IF;
        IF jsonb_typeof(caps->field)<>'array' THEN
            RAISE EXCEPTION 'invalid service capability' USING ERRCODE='23514';
        END IF;
        SELECT ARRAY(SELECT DISTINCT value FROM jsonb_array_elements_text(caps->field)) INTO names;
        IF cardinality(names)=0 OR cardinality(names)<>jsonb_array_length(caps->field)
           OR array_position(names,NULL) IS NOT NULL
           OR (field='permissions' AND EXISTS (
               SELECT FROM unnest(names) op WHERE psina.extension_object_type(op) IS NULL))
           OR (field='activity' AND NOT names<@ARRAY['article.updated','share.created','share.revoked','share.expired'])
           OR (field='widgets' AND NOT names<@ARRAY['recent-items'])
        THEN RAISE EXCEPTION 'unsupported service capability' USING ERRCODE='23514'; END IF;
        IF field='permissions' THEN
            INSERT INTO psina.service_operations(product,object_type,operation)
                SELECT NEW.product,psina.extension_object_type(op),op FROM unnest(names) op
                ON CONFLICT DO NOTHING;
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;
CREATE TRIGGER index_service_revision AFTER INSERT ON psina.service_revisions
    FOR EACH ROW EXECUTE FUNCTION psina.index_service_revision();

-- Add validated FKs before removing the old closed lists. Any conflict
-- aborts the same migration transaction as the journal entry.
ALTER TABLE psina.installations
    ADD FOREIGN KEY (product) REFERENCES psina.service_types(product),
    ADD UNIQUE (id,product),
    DROP CONSTRAINT installations_product_check;
ALTER TABLE psina.profile_rules
    ADD FOREIGN KEY (installation_id,product) REFERENCES psina.installations(id,product),
    ADD FOREIGN KEY (product,object_type,operation)
        REFERENCES psina.service_operations(product,object_type,operation),
    DROP CONSTRAINT profile_rules_check;

CREATE OR REPLACE FUNCTION psina.profile_operation(product text,object_type text,operation text)
RETURNS boolean LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (SELECT FROM psina.service_operations o
        WHERE o.product=$1 AND o.object_type=$2 AND o.operation=$3)
$$;

CREATE FUNCTION psina.revision_operation(product text,revision bigint,object_type text,operation text)
RETURNS boolean LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT psina.profile_operation($1,$3,$4) AND EXISTS (
        SELECT FROM psina.service_revisions r WHERE r.product=$1 AND r.revision=$2
          AND (r.manifest->'capabilities'->'permissions') ? $4)
$$;

CREATE TABLE psina.extension_installations (
    installation_id text COLLATE "C" PRIMARY KEY REFERENCES psina.installations(id),
    product text COLLATE "C" NOT NULL CHECK (position('.' IN product)>0),
    revision bigint NOT NULL,
    project_id text COLLATE "C" NOT NULL REFERENCES psina.projects(id),
    client_id text COLLATE "C" NOT NULL UNIQUE REFERENCES psina.oidc_clients(client_id),
    origin text COLLATE "C" NOT NULL CHECK (origin ~ '^https://[^/@?#[:space:]]+$'),
    audience text COLLATE "C" NOT NULL CHECK (audience IN ('team','leads')),
    permissions text[] NOT NULL,
    state text COLLATE "C" NOT NULL CHECK (state IN ('draft','verified','active','paused','disabled')),
    generation bigint NOT NULL DEFAULT 1 CHECK (generation BETWEEN 1 AND 9007199254740991),
    created_by text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    FOREIGN KEY (installation_id,product) REFERENCES psina.installations(id,product),
    FOREIGN KEY (product,revision) REFERENCES psina.service_revisions(product,revision)
);

CREATE FUNCTION psina.validate_extension_installation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='UPDATE' AND (
        (OLD.installation_id,OLD.product,OLD.project_id,OLD.client_id,OLD.created_by)
        IS DISTINCT FROM (NEW.installation_id,NEW.product,NEW.project_id,NEW.client_id,NEW.created_by)
        OR NEW.generation<>OLD.generation+1 OR OLD.state='disabled')
    THEN RAISE EXCEPTION 'immutable installation reference' USING ERRCODE='23514'; END IF;
    IF NOT EXISTS (
        SELECT FROM psina.installations i
        JOIN psina.projects p ON p.studio_id=i.studio_id
        JOIN psina.principals h ON h.studio_id=i.studio_id
        JOIN psina.oidc_clients c ON c.client_id=NEW.client_id AND c.kind='web'
        WHERE i.id=NEW.installation_id AND p.id=NEW.project_id AND h.id=NEW.created_by AND h.kind='human'
    ) OR EXISTS (SELECT FROM psina.adapter_streams s
        WHERE s.client_id=NEW.client_id AND s.installation_id<>NEW.installation_id)
    THEN RAISE EXCEPTION 'invalid installation binding' USING ERRCODE='23514'; END IF;
    IF coalesce(array_ndims(NEW.permissions),1)<>1 OR cardinality(NEW.permissions)<>(
        SELECT count(DISTINCT op) FROM unnest(NEW.permissions) op
        WHERE psina.revision_operation(NEW.product,NEW.revision,psina.extension_object_type(op),op))
    THEN RAISE EXCEPTION 'invalid installation permission' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER validate_extension_installation BEFORE INSERT OR UPDATE ON psina.extension_installations
    FOR EACH ROW EXECUTE FUNCTION psina.validate_extension_installation();
CREATE TRIGGER retain_extension_installation BEFORE DELETE OR TRUNCATE ON psina.extension_installations
    FOR EACH STATEMENT EXECUTE FUNCTION psina.immutable_service_record();

REVOKE ALL ON psina.service_types,psina.service_revisions,psina.service_operations,
    psina.extension_installations FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
REVOKE ALL ON FUNCTION psina.builtin_operations(),psina.builtin_revisions(),psina.registry_pristine(),
    psina.immutable_service_record(),psina.extension_object_type(text),psina.index_service_revision(),
    psina.profile_operation(text,text,text),psina.revision_operation(text,bigint,text,text),
    psina.validate_extension_installation() FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
