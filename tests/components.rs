use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{Duration, Utc};
use openidconnect::{
    Audience, AuthUrl, ClientId, EmptyAdditionalClaims, EmptyAdditionalProviderMetadata, IssuerUrl,
    JsonWebKeyId, JsonWebKeySetUrl, Nonce, PrivateSigningKey, ResponseTypes, StandardClaims,
    SubjectIdentifier, TokenUrl, core::*,
};
use rcgen::{KeyPair, PKCS_ED25519, generate_simple_self_signed};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    pki_types::PrivatePkcs8KeyDer,
};
use std::time::Instant;

#[test]
fn web_is_local_and_versioned() {
    let html = psina_lab::LAB_PAGE;
    assert!(html.contains(env!("CARGO_PKG_VERSION")));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("{{version}}"));
    assert!(!html.contains("http://") && !html.contains("https://"));
}

#[test]
fn oidc_provider_and_client_round_trip() {
    // All material lives in this test. Simulate the JSON boundary between issuer and client.
    let issuer = IssuerUrl::new("https://id.example.test".into()).unwrap();
    let alg = CoreJwsSigningAlgorithm::EdDsa;
    let metadata = CoreProviderMetadata::new(
        issuer.clone(),
        AuthUrl::new("https://id.example.test/authorize".into()).unwrap(),
        JsonWebKeySetUrl::new("https://id.example.test/keys".into()).unwrap(),
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        vec![CoreSubjectIdentifierType::Public],
        vec![alg.clone()],
        EmptyAdditionalProviderMetadata {},
    )
    .set_token_endpoint(Some(
        TokenUrl::new("https://id.example.test/token".into()).unwrap(),
    ));
    let wire = serde_json::to_vec(&metadata).unwrap();
    let client_metadata: CoreProviderMetadata = serde_json::from_slice(&wire).unwrap();
    assert_eq!(client_metadata.issuer(), &issuer);
    let ephemeral = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let key = CoreEdDsaPrivateSigningKey::from_ed25519_pem(
        &ephemeral.serialize_pem(),
        Some(JsonWebKeyId::new("lab".into())),
    )
    .unwrap();
    let public = CoreJsonWebKeySet::new(vec![key.as_verification_key()]);
    let jwks = serde_json::to_value(public).unwrap();
    assert!(jwks["keys"][0].get("d").is_none());
    let now = Utc::now();
    let nonce = Nonce::new_random();
    let claims = CoreIdTokenClaims::new(
        issuer.clone(),
        vec![Audience::new("lode".into())],
        now + Duration::seconds(300),
        now,
        StandardClaims::new(SubjectIdentifier::new("studio-user-1".into())),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(nonce.clone()));
    let signed = CoreIdToken::new(claims, &key, alg.clone(), None, None).unwrap();
    let token: CoreIdToken = signed.to_string().parse().unwrap();
    let verifier = |name: &str| {
        CoreIdTokenVerifier::new_public_client(
            ClientId::new(name.into()),
            issuer.clone(),
            serde_json::from_value(jwks.clone()).unwrap(),
        )
        .set_allowed_algs([alg.clone()])
    };
    assert_eq!(
        token
            .claims(&verifier("lode"), &nonce)
            .unwrap()
            .subject()
            .as_str(),
        "studio-user-1"
    );
    assert!(token.claims(&verifier("shnir"), &nonce).is_err());
    assert!(
        token
            .claims(&verifier("lode"), &Nonce::new_random())
            .is_err()
    );
}

fn handshake(name: &'static str) -> Result<(), rustls::Error> {
    let identity = generate_simple_self_signed(vec!["psina.test".into()]).unwrap();
    let cert = identity.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone())?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    // Test-only provider for this in-memory certificate fixture, never a service default.
    #[expect(deprecated, reason = "M00 probes the ring backend used by rcgen")]
    let provider = rustls::crypto::ring::default_provider();
    let server = ServerConfig::builder_with_provider(provider.clone().into())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    let client = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = ServerConnection::new(server.into())?;
    let mut client = ClientConnection::new(client.into(), name.try_into().unwrap())?;
    for _ in 0..8 {
        let mut to_server = Vec::new();
        client.write_tls(&mut to_server).unwrap();
        server.read_tls(&mut &to_server[..]).unwrap();
        server.process_new_packets()?;
        let mut to_client = Vec::new();
        server.write_tls(&mut to_client).unwrap();
        client.read_tls(&mut &to_client[..]).unwrap();
        client.process_new_packets()?;
        if !server.is_handshaking() && !client.is_handshaking() {
            return Ok(());
        }
    }
    panic!("TLS exchange did not finish")
}

#[test]
fn tls_uses_only_ephemeral_test_trust() {
    handshake("psina.test").unwrap();
    assert!(matches!(
        handshake("other.test"),
        Err(rustls::Error::InvalidCertificate(_))
    ));
}

#[test]
fn measure_argon2id_lab_profile() {
    const MAX_JOBS: usize = 4;
    for jobs in [1, MAX_JOBS] {
        let start = Instant::now();
        std::thread::scope(|scope| {
            for _ in 0..jobs {
                scope.spawn(|| {
                    let params = Params::new(65536, 3, 1, None).unwrap();
                    let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                    let mut result = [0; 32];
                    kdf.hash_password_into(
                        b"synthetic lab input",
                        b"fixed timing fixture",
                        &mut result,
                    )
                    .unwrap();
                    std::hint::black_box(result);
                });
            }
        });
        println!(
            "argon2id m=65536 t=3 p=1 jobs={jobs} batch_ms={}",
            start.elapsed().as_millis()
        );
    }
}
