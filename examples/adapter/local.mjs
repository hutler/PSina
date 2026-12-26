import { randomBytes, randomUUID } from 'node:crypto';
import { digest, requireValid, text } from './store.mjs';

export const managed = (state, localId) => state.mode === 'managed' ||
  (state.mode === 'pilot' && (localId === null || state.pilot.includes(localId)));

export function issue(state, kind, localId, now, lifetime) {
  requireValid(kind === 'session' || kind === 'key');
  requireValid((kind === 'key' && localId === null) || state.users.includes(localId));
  requireValid(!managed(state, localId) && !state.reconcile && !state.modePending &&
    Number.isSafeInteger(lifetime) && lifetime > 0 && Number.isSafeInteger(now + lifetime));
  const token = randomBytes(32).toString('base64url');
  state[kind === 'key' ? 'keys' : 'sessions'].push({
    id:randomUUID(), local_id:localId, verifier:digest(token), revoked:false, expires:now + lifetime
  });
  return token;
}

export function credential(state, token) {
  if (!text(token)) return undefined;
  const verifier = digest(token);
  return state.sessions.find(row => row.verifier === verifier) || state.keys.find(row => row.verifier === verifier);
}

// These are inventory identifiers, never reusable bearer credentials.
export function inventoryFields(state, now) {
  const view = ({id, local_id, revoked, expires}) => ({id, local_id, revoked:revoked || expires <= now});
  return {
    users:state.users, sessions:state.sessions.map(view), keys:state.keys.map(view),
    exceptions:state.exceptions, authorship:state.authorship
  };
}

export function changedMode(state, next) {
  return state.mode !== next.mode || digest(state.pilot) !== digest(next.pilot);
}

export function applyMode(state, next, now) {
  if (!changedMode(state, next)) {
    requireValid(state.inventory_id === next.inventory_id);
    return;
  }
  const saved = state.inventory;
  requireValid(next.snapshot && saved && saved.id === next.inventory_id &&
    (next.mode !== 'managed' || state.mode === 'pilot') &&
    saved.created <= now && now - saved.created < 300000 &&
    saved.digest === digest(inventoryFields(state, now)));
  state.mode = next.mode;
  state.pilot = next.pilot;
  state.inventory_id = saved.id;
  state.inventory = null;
  state.modePending = true;
  // A rollback permits new local logins. It never restores an old bearer,
  // even a shared key that had no individual owner.
  for (const row of [...state.keys, ...state.sessions]) {
    if (managed(state, row.local_id)) row.revoked = true;
  }
}
