import assert from 'node:assert/strict';
import {exchange} from './account-lab.mjs';

export function api(lab,actor) {
  return async (op,body,expected=200,extra={})=>{
    const method=body===undefined?'GET':'POST';
    const headers={'Content-Type':'application/json','X-PSina':'1',...(extra.Authorization?{}:{Origin:lab.base}),
      ...(actor && {Cookie:actor.client.cookie,'X-CSRF':actor.client.csrf}),...extra};
    const url=lab.base+(op.startsWith('/')?op:'/api/v1/'+op);
    const r=await exchange(url,lab.ca,method,headers,typeof body==='string'?body:JSON.stringify(body));
    const reply=JSON.parse(r.raw);
    assert.equal(r.status,expected,op+' / '+r.status+' / '+reply.reason);
    assert.equal(reply.schema_version,1);
    assert.match(reply.request_id,/^[0-9a-f-]{36}$/);
    assert.equal(r.headers['cache-control'],'no-store');
    if(expected>=400)assert.deepEqual(reply.data,{});
    return reply;
  };
}
