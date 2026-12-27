-- Run only against the fresh, private lab-pg cluster. Keep every business
-- trigger enabled. Ten distinct object grants per human, across 20 projects.
INSERT INTO psina.studios(id,name) VALUES ('load','Synthetic load');
INSERT INTO psina.principals(id,studio_id,display_name,kind)
  SELECT 'person'||i,'load','Person '||i,'human' FROM generate_series(0,999) i;
INSERT INTO psina.principals(id,studio_id,display_name,kind,owner_id)
  SELECT 'executor'||i,'load','Executor '||i,CASE WHEN i<100 THEN 'agent' ELSE 'service' END,
    'person'||i FROM generate_series(0,119) i;
INSERT INTO psina.executor_keys(public_key,executor_id,version)
  SELECT public_key,id,1 FROM fixture_keys;
INSERT INTO psina.executors(executor_id,studio_id,kind,owner_id,public_key,active,challenge,challenge_expires_at)
  SELECT p.id,'load',p.kind,p.owner_id,k.public_key,true,NULL,NULL FROM psina.principals p
  JOIN psina.executor_keys k ON p.id=k.executor_id;
INSERT INTO psina.projects(id,studio_id,name)
  SELECT 'project'||i,'load','Project '||i FROM generate_series(0,19) i;
INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role)
  SELECT 'member'||i,'load','person'||i,'project'||(i%20),'member' FROM generate_series(0,999) i;
INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role)
  SELECT 'lead'||i,'load','person'||((i+1)%20),'project'||i,'lead' FROM generate_series(0,19) i;
INSERT INTO psina.memberships(id,studio_id,principal_id,role) VALUES ('owner','load','person999','owner');
INSERT INTO psina.installations(id,studio_id,product,adapter_version,credential_ref,status)
  VALUES ('load','load','lode','1.0','load','active');
INSERT INTO psina.product_owners(installation_id,principal_id) VALUES ('load','person21'),('load','person22');
INSERT INTO psina.links(id,studio_id,installation_id,principal_id,local_id,status)
  SELECT 'link'||i,'load','load','person'||i,'local'||i,'active' FROM generate_series(0,999) i;
INSERT INTO psina.project_maps(id,studio_id,installation_id,project_id,local_id,status)
  SELECT 'map'||i,'load','load','project'||i,'localproject'||i,'active' FROM generate_series(0,19) i;
INSERT INTO psina.access_targets(installation_id,project_id,object_type,object_id,operation,local_role)
  SELECT 'load',p.id,'path','asset'||i,'path.read','read'
  FROM psina.projects p CROSS JOIN generate_series(0,9) i WHERE p.studio_id='load';
INSERT INTO psina.profile_versions(project_id,profile_id,version,author_id,rule_count)
  SELECT project_id,'reader',1,principal_id,10 FROM psina.memberships WHERE role='lead' AND studio_id='load';
INSERT INTO psina.profile_rules(project_id,profile_id,version,product,installation_id,object_type,object_id,operation,days)
  SELECT project_id,'reader',1,'lode',installation_id,object_type,object_id,operation,2 FROM psina.access_targets
    WHERE installation_id='load';
INSERT INTO psina.access_requests(id,batch_id,project_id,principal_id,profile_id,profile_version,installation_id,
    team_ids,requested_by,lead_id,owner_id,status,expires_at,preview)
  SELECT 'request'||i,'batch'||i,'project'||(i%20),'person'||i,'reader',1,'load','{}',
    'person'||i,'person'||((i+1)%20),CASE WHEN i=21 THEN 'person22' ELSE 'person21' END,
    'confirmed',now()+interval '2 days','{}' FROM generate_series(0,999) i;
INSERT INTO psina.access_grants(request_id,request_version,membership_id,object_type,object_id,operation,local_role,
    target_revision,starts_at,ends_at,link_id,map_id,link_version,map_version,installation_version)
  SELECT 'request'||i,1,'member'||i,t.object_type,t.object_id,t.operation,t.local_role,
    t.generation,now(),now()+interval '2 days','link'||i,'map'||(i%20),1,1,1
    FROM generate_series(0,999) i JOIN psina.access_targets t ON t.project_id='project'||(i%20) AND t.installation_id='load';
ANALYZE psina.access_requests;
ANALYZE psina.access_grants;
ANALYZE psina.memberships;
