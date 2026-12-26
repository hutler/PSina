-- A profile version is a complete snapshot. No implicit "latest" reference
-- is used for assignments. Target identity includes the specific installation.
CREATE FUNCTION psina.profile_operation(product text, object_type text, operation text)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT (product,object_type,operation) IN (
        ('lode','path','path.read'),('lode','path','path.write'),
        ('lode','revision','revision.read'),('lode','revision','shelf.propose'),
        ('potaskuha','team','team.tasks'),('potaskuha','task','task.propose'),
        ('shnir','summary','summary.read'),('smelter','channel','channel.package')
    )
$$;

CREATE TABLE psina.profile_versions (
    project_id text COLLATE "C" NOT NULL REFERENCES psina.projects(id),
    profile_id text COLLATE "C" NOT NULL CHECK (profile_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    author_id text COLLATE "C" NOT NULL REFERENCES psina.principals(id),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    rule_count integer NOT NULL CHECK (rule_count BETWEEN 1 AND 64),
    PRIMARY KEY (project_id,profile_id,version)
);
CREATE TABLE psina.profile_rules (
    project_id text COLLATE "C" NOT NULL,
    profile_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL,
    product text COLLATE "C" NOT NULL,
    installation_id text COLLATE "C" NOT NULL REFERENCES psina.installations(id),
    object_type text COLLATE "C" NOT NULL,
    object_id text COLLATE "C" NOT NULL CHECK (object_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
    operation text COLLATE "C" NOT NULL,
    days integer NOT NULL CHECK (days BETWEEN 1 AND 3650),
    PRIMARY KEY (project_id,profile_id,version,product,installation_id,object_type,object_id,operation),
    FOREIGN KEY (project_id,profile_id,version)
        REFERENCES psina.profile_versions(project_id,profile_id,version),
    CHECK (psina.profile_operation(product,object_type,operation))
);
REVOKE ALL ON psina.profile_versions,psina.profile_rules
    FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;

-- Even the table owner cannot append rules to an already published snapshot
-- through ordinary DML. Publication fills every slot within one transaction.
CREATE FUNCTION psina.guard_profile() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP='INSERT' AND EXISTS (
        SELECT FROM psina.profile_versions v
        WHERE (v.project_id,v.profile_id,v.version)=(NEW.project_id,NEW.profile_id,NEW.version)
          AND v.rule_count > (SELECT count(*) FROM psina.profile_rules r WHERE
              (r.project_id,r.profile_id,r.version)=(v.project_id,v.profile_id,v.version))
    ) THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'immutable profile' USING ERRCODE='23514';
END;
$$;
CREATE TRIGGER freeze_version BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.profile_versions
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_profile();
CREATE TRIGGER freeze_rule BEFORE UPDATE OR DELETE OR TRUNCATE ON psina.profile_rules
    FOR EACH STATEMENT EXECUTE FUNCTION psina.guard_profile();
CREATE TRIGGER limit_rules BEFORE INSERT ON psina.profile_rules
    FOR EACH ROW EXECUTE FUNCTION psina.guard_profile();

-- Lock the active mapping and installation until the transaction ends.
-- A missing or ambiguous local project is never resolved by picking one.
CREATE FUNCTION psina.profile_targets(project text, rules jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    target record;
    matches integer;
BEGIN
    FOR target IN SELECT DISTINCT r->>'installation_id' AS installation,r->>'product' AS product
        FROM jsonb_array_elements(rules) r ORDER BY 1,2
    LOOP
        PERFORM FROM psina.installations i
        JOIN psina.project_maps m ON m.installation_id=i.id
        WHERE i.id=target.installation AND i.product=target.product AND i.status='active'
          AND m.project_id=project AND m.status='active' FOR SHARE OF i,m;
        GET DIAGNOSTICS matches=ROW_COUNT;
        IF matches<>1 THEN RETURN false; END IF;
    END LOOP;
    RETURN true;
END;
$$;

CREATE FUNCTION psina.publish_profile(actor text,project text,profile text,expected bigint,rules jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    current_version bigint;
    item jsonb;
    fields CONSTANT text[] := ARRAY['product','installation_id','object_type','object_id','operation','days'];
BEGIN
    IF profile IS NULL OR profile COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
       OR expected IS NULL OR expected NOT BETWEEN 0 AND 9007199254740990
       OR jsonb_typeof(rules) IS DISTINCT FROM 'array' THEN RETURN NULL; END IF;
    IF jsonb_array_length(rules) NOT BETWEEN 1 AND 64 THEN RETURN NULL; END IF;

    -- Serialize the first publication too, when there is no version row to lock.
    SELECT studio_id INTO studio FROM psina.projects
        WHERE id=project AND status='active' FOR UPDATE;
    IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'team.manage') THEN RETURN NULL; END IF;
    SELECT coalesce(max(v.version),0) INTO current_version FROM psina.profile_versions v
        WHERE v.project_id=project AND v.profile_id=profile;
    IF current_version<>expected THEN RETURN NULL; END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(rules) LOOP
        IF jsonb_typeof(item)<>'object' THEN RETURN NULL; END IF;
        IF NOT (item ?& fields) OR item-fields<>'{}'::jsonb
            OR EXISTS (SELECT FROM jsonb_each(item) e
                WHERE e.key<>'days' AND jsonb_typeof(e.value)<>'string')
            OR jsonb_typeof(item->'days')<>'number' OR item->>'days' !~ '^[1-9][0-9]{0,3}$'
            OR (item->>'object_id') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
            OR NOT psina.profile_operation(item->>'product',item->>'object_type',item->>'operation')
        THEN RETURN NULL; END IF;
        IF (item->>'days')::integer>3650 THEN RETURN NULL; END IF;
    END LOOP;
    IF EXISTS (SELECT FROM jsonb_array_elements(rules) r GROUP BY r-'days' HAVING count(*)>1)
       OR NOT psina.profile_targets(project,rules)
       OR NOT psina.authorized(studio,actor,project,'team.manage') THEN RETURN NULL; END IF;

    INSERT INTO psina.profile_versions(project_id,profile_id,version,author_id,rule_count)
        VALUES (project,profile,expected+1,actor,jsonb_array_length(rules));
    INSERT INTO psina.profile_rules(project_id,profile_id,version,product,installation_id,
                                    object_type,object_id,operation,days)
        SELECT project,profile,expected+1,r.* FROM jsonb_to_recordset(rules)
        AS r(product text,installation_id text,object_type text,object_id text,operation text,days integer);
    INSERT INTO psina.auth_events(actor_id,action) VALUES (actor,'profile.publish');
    RETURN expected+1;
END;
$$;

CREATE FUNCTION psina.profile_payload(project text,profile text,revision bigint)
RETURNS jsonb LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT jsonb_agg(to_jsonb(r)-ARRAY['project_id','profile_id','version']
                     ORDER BY product,installation_id,object_type,object_id,operation)
    FROM psina.profile_rules r WHERE r.project_id=project AND r.profile_id=profile AND r.version=revision
$$;

CREATE FUNCTION psina.preview_profile(actor text,project text,profile text,old_version bigint,new_version bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    prior jsonb;
    candidate jsonb;
BEGIN
    SELECT studio_id INTO studio FROM psina.projects WHERE id=project AND status='active' FOR SHARE;
    IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'access.request') THEN RETURN NULL; END IF;
    prior := CASE WHEN old_version=0 THEN '[]'::jsonb
                  ELSE psina.profile_payload(project,profile,old_version) END;
    candidate := psina.profile_payload(project,profile,new_version);
    IF prior IS NULL OR candidate IS NULL OR NOT psina.profile_targets(project,candidate)
       OR NOT psina.authorized(studio,actor,project,'access.request') THEN RETURN NULL; END IF;

    -- Compare the whole rule. Changing its lifetime removes the old rule and
    -- adds the new one. There is no mutation of a previously accepted version.
    RETURN (
        SELECT jsonb_build_object(
            'added',coalesce(jsonb_agg(b ORDER BY b) FILTER (WHERE a IS NULL),'[]'),
            'removed',coalesce(jsonb_agg(a ORDER BY a) FILTER (WHERE b IS NULL),'[]'),
            'unchanged',coalesce(jsonb_agg(a ORDER BY a) FILTER (WHERE a=b),'[]'))
        FROM jsonb_array_elements(prior) a FULL JOIN jsonb_array_elements(candidate) b ON a=b
    );
END;
$$;

CREATE FUNCTION psina.profile_catalog(actor text,project text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    studio text;
    versions jsonb;
    -- Suggestions deliberately omit installation_id and object_id.
    templates CONSTANT jsonb := '[
      {"profile_id":"developer","name":"Разработчик","rules":[
        {"product":"lode","object_type":"path","operation":"path.write","days":90},
        {"product":"lode","object_type":"revision","operation":"revision.read","days":90},
        {"product":"potaskuha","object_type":"task","operation":"task.propose","days":90}]},
      {"profile_id":"artist3d","name":"3D-художник","rules":[
        {"product":"lode","object_type":"path","operation":"path.write","days":90},
        {"product":"potaskuha","object_type":"team","operation":"team.tasks","days":90},
        {"product":"shnir","object_type":"summary","operation":"summary.read","days":90},
        {"product":"smelter","object_type":"channel","operation":"channel.package","days":90}]},
      {"profile_id":"qa","name":"QA","rules":[
        {"product":"smelter","object_type":"channel","operation":"channel.package","days":30},
        {"product":"shnir","object_type":"summary","operation":"summary.read","days":30}]},
      {"profile_id":"contractor","name":"Подрядчик","rules":[
        {"product":"lode","object_type":"path","operation":"path.read","days":14}]}
    ]';
BEGIN
    SELECT studio_id INTO studio FROM psina.projects WHERE id=project AND status='active' FOR SHARE;
    IF NOT FOUND OR NOT psina.authorized(studio,actor,project,'access.request') THEN RETURN NULL; END IF;
    SELECT jsonb_agg(jsonb_build_object('profile_id',v.profile_id,'version',v.version,
        'author_id',v.author_id,'rules',psina.profile_payload(project,v.profile_id,v.version))
        ORDER BY v.profile_id,v.version DESC)
    INTO versions FROM psina.profile_versions v WHERE v.project_id=project;
    RETURN jsonb_build_object('templates',templates,'versions',coalesce(versions,'[]'));
END;
$$;

REVOKE ALL ON FUNCTION psina.profile_operation(text,text,text),psina.guard_profile(),
    psina.profile_targets(text,jsonb),psina.profile_payload(text,text,bigint),
    psina.publish_profile(text,text,text,bigint,jsonb),psina.preview_profile(text,text,text,bigint,bigint),
    psina.profile_catalog(text,text) FROM PUBLIC,psina_app,psina_auditor,psina_dispatch;
GRANT EXECUTE ON FUNCTION psina.publish_profile(text,text,text,bigint,jsonb),
    psina.preview_profile(text,text,text,bigint,bigint),psina.profile_catalog(text,text) TO psina_app;
