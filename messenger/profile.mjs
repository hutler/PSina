// Synapse 1.167.1. Return just the federated login settings.
// Supply client_secret_path in production, outside the document root.
export function profile({issuer,clientId,secretPath,element}){
  for(const origin of [issuer,element]){
    const url=new URL(origin);
    if(url.protocol!=='https:' || origin!==url.origin)throw Error('origin');
  }
  if(!/^[A-Za-z0-9_-]{43}$/.test(clientId) || !secretPath)throw Error('client');
  return {
    enable_registration:false,allow_guest_access:false,
    // Synapse 1.167.1 invalidates newly written keys on external_ids PUT
    // but can retain a removed reverse lookup. Always consult the store.
    caches:{per_cache_factors:{get_user_by_external_id:0}},
    sso:{client_whitelist:[element+'/']},
    oidc_providers:[{
      idp_id:'psina',idp_name:'PSina',issuer,client_id:clientId,client_secret_path:secretPath,
      discover:true,skip_verification:false,scopes:['openid'],pkce_method:'always',
      client_auth_method:'client_secret_basic',id_token_signing_alg_values_supported:['EdDSA'],
      user_profile_method:'auto',allow_existing_users:false,enable_registration:false,
      backchannel_logout_enabled:true,backchannel_logout_ignore_sub:false,
      additional_authorization_parameters:{max_age:'300'},
      attribute_requirements:[
        {attribute:'iss',value:issuer},{attribute:'aud',value:clientId},
        {attribute:'azp',value:clientId},{attribute:'acr',value:'urn:psina:mfa'},
        {attribute:'auth_time'},{attribute:'sid'}
      ],
      user_mapping_provider:{config:{subject_claim:'sub',localpart_template:'p_{{ user.sub }}'}}
    }]
  };
}
