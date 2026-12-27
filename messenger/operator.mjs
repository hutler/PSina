// Trusted operator process only. The dedicated RP verifies the ID token and
// current PSina session before passing claims. Never expose this as a JSON API.
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {request} from 'node:http';

const provider = 'oidc-psina';
const sha = value => createHash('sha256').update(value).digest('hex');
const serial = new WeakMap();
const code = v => typeof v === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(v);
const token = v => typeof v === 'string' && /^[\x21-\x7e]{1,8192}$/.test(v);
const uuid = v => typeof v === 'string' &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(v);
const userPath = mxid => '/_synapse/admin/v2/users/'+encodeURIComponent(mxid);
const who = '/_matrix/client/v3/account/whoami';
const signout = '/_matrix/client/v3/logout/all';
const rejected = r => r.status === 401 && r.body.errcode === 'M_UNKNOWN_TOKEN';
function need(condition,message='denied') { if (!condition) throw Error(message); }

function transport(base,admin) {
  const match = typeof base === 'string' && /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/.exec(base);
  need(match && Number(match[1]) <= 65535 && token(admin));
  return async (method,path,data,credential=admin) => {
    const payload = data === undefined ? undefined : Buffer.from(JSON.stringify(data));
    const headers = {Accept:'application/json'};
    if (credential !== null) {
      need(token(credential));
      headers.Authorization = 'Bearer '+credential;
    }
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    }
    try {
      return await new Promise((ok,fail) => {
        const req = request({hostname:'127.0.0.1',port:Number(match[1]),method,path,
          agent:false,headers,signal:AbortSignal.timeout(6000)},async res => {
          try {
            const parts = [];
            let size = 0;
            for await (const part of res) {
              need((size+=part.length) <= 1024*1024);
              parts.push(part);
            }
            const body = JSON.parse(Buffer.concat(parts).toString('utf8'));
            need(body && typeof body === 'object' && !Array.isArray(body));
            ok({status:res.statusCode,body});
          } catch { fail(Error('unavailable')); }
        });
        req.on('error',fail);
        req.end(payload);
      });
    } catch { throw Error('unavailable'); }
  };
}

export function operator({base,admin,issuer,installation,clientId,db,serverName='chat.test'}) {
  const api = transport(base,admin);
  need(typeof issuer === 'string' && issuer.startsWith('https://') && new URL(issuer).origin === issuer
    && code(installation) && typeof clientId === 'string' && /^[A-Za-z0-9_-]{43}$/.test(clientId));
  need(typeof serverName === 'string' && serverName.length <= 253 && serverName.includes('.')
    && /\.[a-z][a-z0-9-]*$/.test(serverName) && serverName.split('.').every(part =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)));
  const local = v => typeof v === 'string' && v.length <= 255 && v.endsWith(':'+serverName) &&
    /^@[a-z0-9._=+/-]+$/.test(v.slice(0,-serverName.length-1));
  const scope = sha(JSON.stringify([issuer,installation,provider,clientId,serverName]));
  const kind = db.prepare('PRAGMA application_id').get().application_id;
  if (kind === 0) {
    need(!db.prepare("SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1").get(),'conflict');
  } else {
    need(kind === 0x50534d31 && db.prepare('SELECT binding FROM matrix_scope WHERE singleton=1').get()?.binding
      === scope,'conflict');
  }
  db.exec(`
    PRAGMA busy_timeout=5000;
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS matrix_scope(singleton INTEGER PRIMARY KEY CHECK(singleton=1),binding TEXT NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS matrix_attempt(
      id TEXT PRIMARY KEY, subject TEXT NOT NULL, session TEXT NOT NULL, challenge TEXT,
      expires INTEGER NOT NULL, stage TEXT NOT NULL, mxid TEXT, receipt TEXT UNIQUE
    ) STRICT;
    CREATE TABLE IF NOT EXISTS matrix_link(
      mxid TEXT PRIMARY KEY, subject TEXT NOT NULL UNIQUE, attempt TEXT NOT NULL UNIQUE,
      job TEXT, unlinked INTEGER NOT NULL DEFAULT 0, unlocked INTEGER NOT NULL DEFAULT 0
    ) STRICT;
    CREATE TABLE IF NOT EXISTS matrix_revoke(
      id TEXT PRIMARY KEY, mxid TEXT NOT NULL, reason TEXT NOT NULL, samples TEXT NOT NULL,
      started INTEGER NOT NULL, confirmed INTEGER, checked INTEGER NOT NULL DEFAULT 0
    ) STRICT;
    CREATE TABLE IF NOT EXISTS matrix_log(
      id TEXT NOT NULL, step TEXT NOT NULL, at INTEGER NOT NULL
    ) STRICT;
  `);
  const one = (sql,...args) => db.prepare(sql).get(...args);
  const exec = (sql,...args) => db.prepare(sql).run(...args);
  tx(() => {
    exec('INSERT OR IGNORE INTO matrix_scope VALUES(1,?)',scope);
    need(one('SELECT binding FROM matrix_scope').binding === scope,'conflict');
    db.exec('PRAGMA application_id='+0x50534d31);
  });
  const log = (id,step) => exec('INSERT INTO matrix_log VALUES(?,?,?)',id,step,Date.now());
  function tx(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  }
  // Serialize all remote state transitions, even across instances sharing a
  // DB connection. Run a single operator per installation.
  function exclusive(fn) {
    return input => {
      const action = (serial.get(db) ?? Promise.resolve()).then(() => fn(input));
      serial.set(db,action.then(()=>{},()=>{}));
      return action;
    };
  }
  function proof(claims) {
    need(claims?.iss === issuer && claims.aud === clientId && claims.azp === clientId
      && code(claims.sub) && uuid(claims.sid) && claims.acr === 'urn:psina:mfa');
    const {auth_time,iat,exp,amr,sub,sid} = claims;
    const at = Date.now();
    need([auth_time,iat,exp].every(Number.isSafeInteger) && auth_time <= iat && claims.nbf === iat
      && iat*1000 <= at && exp > iat && exp-iat <= 300 && at < exp*1000 && at < (auth_time+300)*1000);
    need(Array.isArray(amr) && amr.length === 2 &&
      ((amr[0] === 'pwd' && ['otp','recovery'].includes(amr[1])) ||
       (amr[0] === 'federated' && amr[1] === 'mfa')));
    return {subject:sub,session:sha(JSON.stringify([scope,sub,sid,iat,auth_time,exp])),
      expiresAt:Math.min(exp,auth_time+300)*1000};
  }
  const link = mxid => one('SELECT * FROM matrix_link WHERE mxid=?',mxid);
  function vacant(subject,mxid=null) {
    need(!one('SELECT 1 FROM matrix_link WHERE subject=? OR mxid=?',subject,mxid),'conflict');
  }
  function attempt(id,stages,claims) {
    need(code(id));
    const row = one('SELECT * FROM matrix_attempt WHERE id=?',id);
    need(row && stages.includes(row.stage),'conflict');
    if (claims !== undefined) need(row.session === proof(claims).session);
    need(Date.now() < row.expires);
    return row;
  }
  function begin(claims) {
    const {subject,session,expiresAt} = proof(claims);
    const id = randomUUID(), challenge = randomBytes(16).toString('hex');
    return tx(() => {
      vacant(subject);
      exec(`UPDATE matrix_attempt SET stage='cancelled',challenge=NULL WHERE subject=?
        AND stage IN ('pending','proven','consented')`,subject);
      exec("INSERT INTO matrix_attempt VALUES(?,?,?,?,?,'pending',NULL,NULL)",
        id,subject,session,sha(challenge),expiresAt);
      log(id,'begin');
      return {id,challenge,expiresAt};
    });
  }
  async function account(mxid) {
    need(local(mxid));
    const {status,body} = await api('GET',userPath(mxid));
    if (status === 404 && body.errcode === 'M_NOT_FOUND') return null;
    need(status === 200,'unavailable');
    need(body.name === mxid && !body.admin && !body.deactivated && !body.is_guest &&
      !body.erased && !body.appservice_id && !body.user_type && Array.isArray(body.external_ids));
    return body;
  }
  async function patch(mxid,data) {
    const {status} = await api('PUT',userPath(mxid),data);
    need(status === 200,status === 409 || status === 201 ? 'conflict' : 'unavailable');
  }
  async function reverse(subject) {
    const {status,body} = await api('GET','/_synapse/admin/v1/auth_providers/'+provider+'/users/'+encodeURIComponent(subject));
    if (status === 404 && body.errcode === 'M_NOT_FOUND') return null;
    need(status === 200 && local(body.user_id),'unavailable');
    return body.user_id;
  }
  function assigned(user) {
    const links = user.external_ids.filter(pair => pair.auth_provider === provider);
    need(links.length <= 1,'conflict');
    return links.length ? links[0].external_id : null;
  }
  async function devices(mxid) {
    const {status,body} = await api('GET',userPath(mxid)+'/devices');
    need(status === 200 && Array.isArray(body.devices) && body.total === body.devices.length,'unavailable');
    return body.devices.map(d => {
      need(token(d.device_id) && (!d.user_id || d.user_id === mxid),'unavailable');
      return d.device_id;
    });
  }
  async function drain(mxid) {
    const ids = await devices(mxid);
    if (ids.length) {
      const result = await api('POST',userPath(mxid)+'/delete_devices',{devices:ids});
      need(result.status === 200,'unavailable');
    }
    need(!(await devices(mxid)).length,'unavailable');
  }
  async function prove({id,token:access}) {
    const row = attempt(id,['pending']);
    need(token(access) && access !== admin);
    const {status,body} = await api('GET',who,undefined,access);
    need(status === 200 && !body.is_guest && token(body.device_id)
      && sha(body.device_id) === row.challenge && local(body.user_id));
    const mxid = body.user_id;
    const user = await account(mxid);
    need(user && !user.locked && !user.suspended);
    need(assigned(user) === null && await reverse(row.subject) === null,'conflict');
    return tx(() => {
      attempt(id,['pending']);
      vacant(row.subject,mxid);
      need(!one(`SELECT 1 FROM matrix_attempt WHERE mxid=? AND expires>?
        AND stage IN ('proven','consented')`,mxid,Date.now()),'conflict');
      exec("UPDATE matrix_attempt SET mxid=?,stage='proven' WHERE id=?",mxid,id);
      log(id,'prove');
      return {mxid};
    });
  }
  function consent({id,claims,mxid,accept}) {
    need(claims && accept === true);
    return tx(() => {
      const row = attempt(id,['proven'],claims);
      need(row.mxid === mxid);
      vacant(row.subject,mxid);
      const receipt = randomUUID();
      exec("UPDATE matrix_attempt SET stage='consented',receipt=? WHERE id=?",receipt,id);
      log(id,'consent');
      return {receipt};
    });
  }
  function cancel({id,claims}) {
    need(claims);
    return tx(() => {
      attempt(id,['pending','proven','consented','cancelled'],claims);
      exec("UPDATE matrix_attempt SET stage='cancelled',challenge=NULL WHERE id=?",id);
      log(id,'cancel');
      return {state:'cancelled'};
    });
  }

  async function activate({id,receipt,claims}) {
    need(claims && code(receipt));
    const row = attempt(id,['consented','locking','linking','active'],claims);
    need(receipt === row.receipt,'conflict');
    const {mxid,subject} = row;
    let user = await account(mxid);
    need(user && !user.suspended);
    if (row.stage === 'consented') {
      need(!user.locked);
      need(assigned(user) === null && await reverse(subject) === null,'conflict');
      need((await devices(mxid)).some(device => sha(device) === row.challenge));
      tx(() => {
        attempt(id,['consented'],claims);
        vacant(subject,mxid);
        exec('INSERT INTO matrix_link(mxid,subject,attempt) VALUES(?,?,?)',mxid,subject,id);
        exec("UPDATE matrix_attempt SET stage='locking' WHERE id=?",id);
        log(id,'reserve');
      });
    }
    const current = link(mxid);
    need(current && current.subject === subject && current.attempt === id && !current.job);
    if (row.stage === 'consented' || row.stage === 'locking') {
      attempt(id,['locking'],claims);
      if (!user.locked) await patch(mxid,{locked:true});
      user = await account(mxid);
      need(user?.locked && assigned(user) === null);
      await drain(mxid);
      exec("UPDATE matrix_attempt SET stage='linking',challenge=NULL WHERE id=?",id);
    }
    const match = await reverse(subject);
    if (row.stage !== 'active') {
      attempt(id,['linking'],claims);
      if (assigned(user) === null) {
        need(user.locked && match === null,'conflict');
        const pair = {auth_provider:provider,external_id:subject};
        await patch(mxid,{external_ids:[...user.external_ids,pair]});
        user = await account(mxid);
        need(user?.locked && assigned(user) === subject && await reverse(subject) === mxid,'conflict');
      } else need(assigned(user) === subject && match === mxid,'conflict');
      attempt(id,['linking'],claims);
      if (user.locked) await patch(mxid,{locked:false});
      user = await account(mxid);
    }
    need(user && !user.locked && assigned(user) === subject && await reverse(subject) === mxid,'conflict');
    if (row.stage !== 'active') tx(() => {
      exec("UPDATE matrix_attempt SET stage='active' WHERE id=?",id);
      log(id,'active');
    });
    return {mxid,receipt,state:'active'};
  }
  async function provision({mxid,claims}) {
    need(local(mxid));
    const {subject,session,expiresAt} = proof(claims);
    const previous = link(mxid);
    if (previous) {
      const row = one('SELECT * FROM matrix_attempt WHERE id=?',previous.attempt);
      need(row?.session === session && !previous.job && ['locking','linking','active'].includes(row.stage),'conflict');
      return activate({id:row.id,receipt:row.receipt,claims});
    }
    vacant(subject,mxid);
    need(await account(mxid) === null && await reverse(subject) === null,'conflict');
    // Synapse PUT is an upsert. An empty first PUT cannot attach an identity
    // to an account concurrently created by someone else. Require creation.
    const created = await api('PUT',userPath(mxid),{});
    need(created.status === 201,created.status === 200 ? 'conflict' : 'unavailable');
    const id = randomUUID(), receipt = randomUUID();
    tx(() => {
      vacant(subject,mxid);
      exec("INSERT INTO matrix_attempt VALUES(?,?,?,NULL,?,'locking',?,?)",
        id,subject,session,expiresAt,mxid,receipt);
      exec('INSERT INTO matrix_link(mxid,subject,attempt) VALUES(?,?,?)',mxid,subject,id);
      log(id,'provision');
    });
    return activate({id,receipt,claims});
  }

  function status(mxid) {
    need(local(mxid));
    const r = one(`SELECT r.*,l.unlinked,l.unlocked FROM matrix_link l
      JOIN matrix_revoke r ON r.id=l.job WHERE l.mxid=?`,mxid);
    if (!r) return null;
    return {id:r.id,mxid:r.mxid,reason:r.reason,state:r.confirmed === null ? 'pending' : 'confirmed',
      startedAt:r.started,confirmedAt:r.confirmed,checked:r.checked,
      unlinked:Boolean(r.unlinked),unlocked:Boolean(r.unlocked)};
  }
  async function revoke({mxid,id,reason,tokens=[]}) {
    need(local(mxid) && code(id) && ['blocked','access_removed','integration_off'].includes(reason));
    need(Array.isArray(tokens) && tokens.every(t => token(t?.access_token)
      && t.access_token !== admin && (t.refresh_token == null || token(t.refresh_token))));
    const samples = sha(JSON.stringify(tokens.map(t => [t.access_token,t.refresh_token ?? null])));
    const current = link(mxid);
    need(current);
    const old = one('SELECT * FROM matrix_revoke WHERE id=?',id);
    if (old) {
      need(old.mxid === mxid && current.job === id && old.reason === reason && old.samples === samples,'conflict');
      if (old.confirmed !== null) return status(mxid);
    } else {
      const prior = status(mxid);
      // A shutdown order can never supersede a block or a removed entitlement.
      need(!prior || (prior.reason === 'integration_off' && reason !== 'integration_off'),'conflict');
      tx(() => {
        exec('INSERT INTO matrix_revoke(id,mxid,reason,samples,started) VALUES(?,?,?,?,?)',
          id,mxid,reason,samples,Date.now());
        exec('UPDATE matrix_link SET job=?,unlocked=0 WHERE mxid=?',id,mxid);
        log(id,'pending');
      });
    }
    try {
      const user = await account(mxid);
      need(user);
      // Use a logout-all credential only after Matrix attests its owner.
      // An already expired probe must not stand in the way of the lock.
      let logout;
      if (!user.locked && tokens.length) {
        const access = tokens[0].access_token;
        const r = await api('GET',who,undefined,access).catch(() => null);
        if (r?.status === 200 && r.body.user_id === mxid) logout = access;
      }
      if (!user.locked) await patch(mxid,{locked:true});
      need((await account(mxid))?.locked);
      if (logout) {
        const result = await api('POST',signout,{},logout);
        need(result.status === 200 || rejected(result));
      }
      await drain(mxid);
      for (const {access_token,refresh_token} of tokens) {
        need(rejected(await api('GET',who,undefined,access_token)));
        if (refresh_token) {
          const result = await api('POST','/_matrix/client/v3/refresh',{refresh_token},null);
          if (result.status === 200 && token(result.body.access_token))
            await api('POST','/_matrix/client/v3/logout',{},result.body.access_token);
          need(rejected(result));
        }
      }
      need((await account(mxid))?.locked && !(await devices(mxid)).length);
      tx(() => {
        exec('UPDATE matrix_revoke SET confirmed=?,checked=? WHERE id=?',Date.now(),tokens.length,id);
        log(id,'confirmed');
      });
    } catch { log(id,'retry_required'); }
    return status(mxid);
  }

  async function unlink({mxid,id}) {
    const state = status(mxid);
    need(state?.id === id && state.state === 'confirmed' && !state.unlocked);
    const user = await account(mxid);
    need(user?.locked);
    const {subject} = link(mxid);
    if (assigned(user) !== null) {
      need(assigned(user) === subject && await reverse(subject) === mxid,'conflict');
      await patch(mxid,{external_ids:user.external_ids.filter(pair => pair.auth_provider !== provider)});
    }
    const after = await account(mxid);
    need(after?.locked && assigned(after) === null && await reverse(subject) === null,'conflict');
    tx(() => {
      exec('UPDATE matrix_link SET unlinked=1 WHERE mxid=?',mxid);
      log(id,'unlink');
    });
    return status(mxid);
  }
  async function unlock({mxid,id}) {
    const state = status(mxid);
    need(state?.id === id && state.reason === 'integration_off' && state.state === 'confirmed' && state.unlinked);
    const user = await account(mxid);
    need(user && !user.suspended && assigned(user) === null && await reverse(link(mxid).subject) === null);
    if (state.unlocked) {
      need(!user.locked);
      return state;
    }
    need(user.locked && !(await devices(mxid)).length);
    await patch(mxid,{locked:false});
    const after = await account(mxid);
    need(after && !after.locked && assigned(after) === null);
    tx(() => {
      exec('UPDATE matrix_link SET unlocked=1 WHERE mxid=?',mxid);
      log(id,'unlock');
    });
    return status(mxid);
  }
  return Object.freeze({begin,prove:exclusive(prove),consent,cancel,activate:exclusive(activate),
    provision:exclusive(provision),status,revoke:exclusive(revoke),unlink:exclusive(unlink),unlock:exclusive(unlock)});
}
