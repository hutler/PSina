// Generate the served contract from the catalog used by the Rust router.
import {readFileSync,writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const {http:routes,mcp} = JSON.parse(readFileSync('schemas/v1/operations.json','utf8'));
assert.deepEqual(mcp.map(r=>r.name),['whoami','list','status','execute','result']);
const id = {type:'string',pattern:'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'};
const uuid = {type:'string',format:'uuid'};
const revision = {type:'integer',minimum:0,maximum:9007199254740991};
const fields = {id,uuid,revision,version:{...revision,minimum:1},text:{type:'string',minLength:1,maxLength:512},
  time:{type:'string',format:'date-time',pattern:'Z$'},hash:{type:'string',pattern:'^[0-9a-f]{64}$'},
  stage:{type:'string',enum:['lead','owner']},yes:{type:'boolean',const:true},
  audience:{type:'string',enum:['team','leads']},
  extension_state:{type:'string',enum:['verified','active','paused','disabled']},
  permissions:{type:'array',items:{type:'string'},maxItems:64,uniqueItems:true},
  targets:{type:'array',maxItems:64,items:{type:'object',additionalProperties:false,
    required:['object_type','object_id','operation','local_role'],properties:{
      object_type:{type:'string'},object_id:{type:'string'},operation:{type:'string'},
      local_role:{type:['string','null'],maxLength:256}}}},
  array:{type:'array',items:{type:'object'},minItems:1,maxItems:64},
  layout:{type:'array',items:id,uniqueItems:true,maxItems:512},
  ids:{type:'array',items:id,maxItems:32}};
const envelope = {type:'object',additionalProperties:false,required:['schema_version','request_id','state','reason','data'],
  properties:{schema_version:{type:'integer',const:1},request_id:uuid,state:{type:'string',
    enum:['ok','pending','unauthenticated','denied','conflict','invalid','limited','unavailable']},
  reason:{type:'string'},data:{type:'object'}}};
const paths = {};
for (const r of routes) {
  assert.ok(r.channels.includes('rest') && !r.channels.includes('mcp'));
  assert.equal(r.effect==='write',r.step_up);
  assert.equal(r.step_up,Boolean(r.fields?.idempotency_key));
  assert.equal(r.replay,r.step_up?'receipt':'safe');
  if(r.version_field)assert.ok(r.fields[r.version_field]);
  const operationId = r.path.replace('/{id}','/get').replaceAll('/','_');
  const op = {operationId,summary:r.permission,'x-policy':{permission:r.permission,effect:r.effect,
    step_up:r.step_up,replay:r.replay,channels:r.channels,version_field:r.version_field},
    responses:Object.fromEntries(Object.entries({200:'OK',202:'Pending',400:'Invalid request',401:'Login required',
      403:'Denied',409:'Conflict',429:'Limited',503:'Unavailable'})
      .map(([code,description])=>[code,{description,content:{'application/json':{schema:{$ref:'#/components/schemas/Envelope'}}}}]))};
  if (r.list) op.parameters=Object.entries({limit:{type:'integer',default:50,minimum:1,maximum:100},
    offset:{type:'integer',default:0,minimum:0,maximum:2147483647},project:id,subject:id,search:{type:'string',maxLength:128}})
    .map(([name,schema])=>({name,in:'query',schema}));
  if (r.path.includes('/{id}')) op.parameters=[{name:'id',in:'path',required:true,schema:r.path.includes('extensions/')?id:uuid}];
  if (r.channels.includes('workspace')) {
    op.security=[{workspace:[]}];
    if(r.method==='get')op.parameters=[{name:'project',in:'query',required:r.path!=='workspace',schema:id}];
  }
  if (r.fields) {
    const properties = Object.fromEntries(Object.entries(r.fields).map(([k,t])=>{
      assert.ok(fields[t]); return [k,fields[t]];
    }));
    op.requestBody={required:true,content:{'application/json':{schema:{type:'object',
      additionalProperties:false,required:Object.keys(properties),properties:{...properties,schema_version:{type:'integer',const:1}}}}}};
  }
  assert.ok(!paths['/'+r.path]);
  paths['/'+r.path]={[r.method]:op};
}
const document = {openapi:'3.1.0',info:{title:'PSina',version:'1.0.0'},servers:[{url:'/api/v1'}],paths,
  security:[{cli:[]},{session:[],csrf:[],client:[]}],
  components:{schemas:{Envelope:envelope},securitySchemes:{cli:{type:'http',scheme:'bearer'},
    workspace:{type:'http',scheme:'bearer',description:'Dedicated server-side workspace client'},
    session:{type:'apiKey',in:'cookie',name:'__Host-psina'},csrf:{type:'apiKey',in:'header',name:'X-CSRF'},
    client:{type:'apiKey',in:'header',name:'X-PSina',description:'1'}}}};
const out = 'schemas/v1/openapi.json';
const compiled = JSON.stringify(document)+'\n';
if(process.argv.includes('--write'))writeFileSync(out,compiled);
else assert.ok(readFileSync(out,'utf8').replaceAll('\r\n','\n')===compiled,'Regenerate OpenAPI with --write');
