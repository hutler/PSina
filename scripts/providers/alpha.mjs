// Real oidc-provider transactions, with login and consent automated for the lab.
import { randomBytes } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';
import Provider from 'oidc-provider';

const random = () => randomBytes(32).toString('base64url');

export async function alphaHandler({config, secret, callback, user}) {
  const {privateKey} = await generateKeyPair('RS256', {extractable:true});
  const signing = {...await exportJWK(privateKey), kid:random(), alg:'RS256', use:'sig'};
  const accounts = new Map();
  const provider = new Provider(config.issuer, {
    jwks:{keys:[signing]},
    clients:[{
      client_id:config.client_id, client_secret:secret, redirect_uris:[callback],
      token_endpoint_auth_method:'client_secret_basic', id_token_signed_response_alg:'RS256',
      grant_types:['authorization_code'], response_types:['code'], require_auth_time:true
    }],
    cookies:{keys:[random()]},
    claims:{openid:['sub','email','email_verified','acr','amr','auth_time']},
    acrValues:['urn:psina:mfa', 'urn:psina:pwd'],
    features:{devInteractions:{enabled:false}},
    interactions:{url:(_ctx, interaction) => '/interaction/' + interaction.uid},
    ttl:{IdToken:300, AccessToken:300, AuthorizationCode:60, Interaction:300, Session:600, Grant:600},
    pkce:{required:() => true},
    responseTypes:['code'],
    clientAuthMethods:['client_secret_basic'],
    findAccount:async (_ctx, sub) => {
      const account = accounts.get(sub);
      if (!account) return undefined;
      return {accountId:sub, claims:async () => ({sub, email:account.email, email_verified:true})};
    }
  });
  const route = provider.callback();
  return async (req, res) => {
    // Each authorization starts with an empty provider session so changing the
    // selected synthetic account in a browser never needs a logout form.
    if (req.headers.cookie) {
      req.headers.cookie = req.headers.cookie.split(';').map(value => value.trim())
        .filter(value => !/^_session(?:\.sig)?=/.test(value)).join('; ');
    }
    if (req.method !== 'GET' || !req.url.startsWith('/interaction/')) return route(req, res);
    const interaction = await provider.interactionDetails(req, res);
    if (interaction.prompt.name !== 'login' || req.url !== '/interaction/' + interaction.uid) {
      return res.writeHead(400).end();
    }
    const identity = user();
    accounts.set(identity.sub, identity);
    const grant = new provider.Grant({accountId:identity.sub, clientId:config.client_id});
    grant.addOIDCScope('openid');
    return provider.interactionFinished(req, res, {
      login:{accountId:identity.sub, ts:identity.authTime, amr:identity.amr, acr:identity.acr},
      consent:{grantId:await grant.save()}
    }, {mergeWithLastSubmission:false});
  };
}
