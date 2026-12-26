// The executor owns the key. An adapter forwards only the signed envelope.
import {KeyObject,createPublicKey,generateKeyPairSync,sign} from 'node:crypto';

const domain = Buffer.from('PSina/machine/v1\0','ascii');
const limit = 16 * 1024;
const identifier = /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/;
function requireValid(value) {
  if (!value) throw new TypeError('Invalid machine proof input');
}
function text(value) {
  return typeof value === 'string' && value.isWellFormed() && !value.includes('\0');
}

// Snapshot plain JSON data before serialization. Reject lossy conversions,
// accessors, sparse arrays, custom toJSON methods and non-JSON values.
function snapshot(value,depth=0) {
  if (value === null || typeof value === 'boolean' || text(value)) return value;
  if (typeof value === 'number') {
    requireValid(Number.isSafeInteger(value) && !Object.is(value,-0));
    return value;
  }
  requireValid(typeof value === 'object' && depth < 16);
  const array = Array.isArray(value);
  const proto = Object.getPrototypeOf(value);
  requireValid(array ? proto === Array.prototype : proto === Object.prototype || proto === null);
  const result = array ? [] : Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    if (array && key === 'length') continue;
    requireValid(text(key) && (!array || key === String(result.length)));
    const field = Object.getOwnPropertyDescriptor(value,key);
    requireValid(field?.enumerable && Object.hasOwn(field,'value'));
    result[key] = snapshot(field.value,depth+1);
  }
  if (array) requireValid(result.length === value.length);
  return result;
}

export function signerFromKey(privateKey) {
  requireValid(privateKey instanceof KeyObject && privateKey.type === 'private' &&
    privateKey.asymmetricKeyType === 'ed25519');
  const {x} = createPublicKey(privateKey).export({format:'jwk'});
  const public_key = Buffer.from(x,'base64url').toString('hex');
  return Object.freeze({
    public_key,
    sign(payload) {
      const data = snapshot(payload);
      requireValid(data && typeof data === 'object' && !Array.isArray(data) &&
        !Object.hasOwn(data,'public_key') &&
        [data.installation,data.executor_id].every(v => text(v) && identifier.test(v)) &&
        text(data.action) && data.action.length > 0 &&
        Number.isSafeInteger(data.version) && data.version > 0);
      data.public_key = public_key;
      const bytes = Buffer.from(JSON.stringify(data),'utf8');
      requireValid(bytes.length <= limit);
      const signature = sign(null,Buffer.concat([domain,bytes]),privateKey);
      return {payload:bytes.toString('base64url'),signature:signature.toString('base64url')};
    }
  });
}

export function createSigner() {
  return signerFromKey(generateKeyPairSync('ed25519').privateKey);
}
