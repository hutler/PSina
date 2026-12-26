// AXA mock server owns code generation, S256 verification, nonce, token signing
// and JWKS. Its default open client model is narrowed to PSina's registered RP.
import assert from 'node:assert/strict';
import { timingSafeEqual } from 'node:crypto';
import { Events, OAuth2Issuer, OAuth2Service } from 'oauth2-mock-server';

export async function betaHandler({config, secret, callback, user}) {
  const issuer = new OAuth2Issuer();
  issuer.url = config.issuer;
  await issuer.keys.generate('RS256');
  const service = new OAuth2Service(issuer);
  const credentials = Buffer.from('Basic ' + Buffer.from(config.client_id + ':' + secret).toString('base64'));
  const codes = new Map();

  service.on(Events.BeforeWellKnownOpenIdConfiguration, ({body}) => {
    Object.assign(body, {
      token_endpoint_auth_methods_supported:['client_secret_basic'],
      code_challenge_methods_supported:['S256'], grant_types_supported:['authorization_code'],
      scopes_supported:['openid'], authorization_response_iss_parameter_supported:true,
      acr_values_supported:['urn:psina:mfa', 'urn:psina:pwd']
    });
    for (const key of ['revocation_endpoint','introspection_endpoint','end_session_endpoint','userinfo_endpoint']) {
      delete body[key];
    }
  });
  service.on(Events.BeforeAuthorizeRedirect, ({url}) => {
    for (const [code, row] of codes) if (row.until <= Date.now()) codes.delete(code);
    url.searchParams.set('iss', config.issuer);
    codes.set(url.searchParams.get('code'), {identity:user(), until:Date.now() + 60000});
  });
  service.on(Events.BeforeTokenSigning, ({payload}, req) => {
    // The library performs the S256 comparison when code_verifier is present.
    // Assertion errors are translated by its HTTP layer into a 400 response.
    const {code, grant_type, redirect_uri, code_verifier} = req.body;
    const entry = codes.get(code);
    assert.ok(entry && entry.until > Date.now() && grant_type === 'authorization_code' &&
      redirect_uri === callback && code_verifier, 'invalid_grant');
    const {identity} = entry;
    payload.exp = payload.iat + 300;
    payload.sub = identity.sub;
    if (payload.nonce) {
      Object.assign(payload, {
        email:identity.email, email_verified:true, auth_time:identity.authTime,
        amr:identity.amr, acr:identity.acr
      });
    }
  });
  service.on(Events.BeforeResponse, (response, req) => {
    codes.delete(req.body.code);
    delete response.body.refresh_token;
    response.body.expires_in = 300;
    response.body.scope = 'openid';
  });

  return (req, res) => {
    if (req.method === 'POST' && req.url === '/token') {
      const basic = Buffer.from(req.headers.authorization ?? '');
      if (basic.length !== credentials.length || !timingSafeEqual(credentials, basic)) {
        return res.writeHead(401).end();
      }
    } else if (req.method === 'GET' && req.url.startsWith('/authorize?')) {
      const params = new URLSearchParams(req.url.slice('/authorize?'.length));
      if (params.get('client_id') !== config.client_id || params.get('redirect_uri') !== callback ||
          params.get('response_type') !== 'code' || params.get('scope') !== 'openid' ||
          !params.get('state') || !params.get('nonce') || params.get('code_challenge_method') !== 'S256' ||
          !/^[A-Za-z0-9_-]{43}$/.test(params.get('code_challenge')) ||
          params.size !== new Set(params.keys()).size) return res.writeHead(400).end();
    } else if (req.method !== 'GET' || !['/.well-known/openid-configuration','/jwks'].includes(req.url)) {
      return res.writeHead(404).end();
    }
    return service.requestHandler(req, res);
  };
}
