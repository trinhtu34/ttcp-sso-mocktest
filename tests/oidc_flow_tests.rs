use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::{Digest, Sha256};
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tower::ServiceExt;
use ttcp_sso_mock::build_router;
use ttcp_sso_mock::config::{AppConfig, UserinfoMode};
use ttcp_sso_mock::crypto::KeyMaterial;
use ttcp_sso_mock::store::AppState;
use url::Url;

static SHARED_KEYS: OnceLock<KeyMaterial> = OnceLock::new();

fn test_keys() -> KeyMaterial {
    SHARED_KEYS
        .get_or_init(|| KeyMaterial::load_or_generate(None, Some("test-kid-1")).expect("keygen"))
        .clone()
}

fn load_example_config() -> AppConfig {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let cfg_path = Path::new(manifest_dir).join("config.example.yaml");
    AppConfig::from_path(&cfg_path).expect("load config.example.yaml")
}

fn make_app(mutate: impl FnOnce(&mut AppConfig)) -> (Arc<AppState>, Router) {
    let mut cfg = load_example_config();
    mutate(&mut cfg);
    let state = AppState::new(cfg, test_keys());
    let router = build_router(Arc::clone(&state));
    (state, router)
}

async fn read_body_bytes(res: axum::response::Response) -> Vec<u8> {
    res.into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes()
        .to_vec()
}

async fn read_json(res: axum::response::Response) -> Value {
    let bytes = read_body_bytes(res).await;
    serde_json::from_slice(&bytes).expect("valid JSON response")
}

fn pkce_pair(verifier: &str) -> (String, String) {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier.to_string(), challenge)
}

fn extract_query_param(location: &str, key: &str) -> Option<String> {
    let url = Url::parse(location).expect("valid redirect location");
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie key=value")
        .trim()
        .to_string()
}

fn decode_and_verify_rs256(jwt: &str, jwks: &Value) -> (Value, Value) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 segments");

    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64");
    let header_val: Value = serde_json::from_slice(&header_bytes).expect("header json");
    assert_eq!(header_val["alg"], "RS256");

    let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("payload b64");
    let payload_val: Value = serde_json::from_slice(&payload_bytes).expect("payload json");

    let kid = header_val["kid"].as_str().expect("kid");
    let jwk = jwks["keys"]
        .as_array()
        .expect("keys array")
        .iter()
        .find(|k| k["kid"].as_str() == Some(kid))
        .expect("matching jwk");

    let n = BigUint::from_bytes_be(&URL_SAFE_NO_PAD.decode(jwk["n"].as_str().unwrap()).unwrap());
    let e = BigUint::from_bytes_be(&URL_SAFE_NO_PAD.decode(jwk["e"].as_str().unwrap()).unwrap());
    let pub_key = RsaPublicKey::new(n, e).expect("valid RSA public key");
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key);

    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig b64");
    let signature = Signature::try_from(sig_bytes.as_slice()).expect("valid RSA signature shape");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .expect("RS256 signature must verify against JWKS public key");

    (header_val, payload_val)
}

async fn login_and_get_code(
    router: &Router,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state_val: &str,
    nonce: &str,
    code_challenge: &str,
    username: &str,
    password: &str,
) -> (String, String) {
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", scope)
        .append_pair("state", state_val)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("username", username)
        .append_pair("password", password)
        .finish();

    let req = Request::builder()
        .method("POST")
        .uri("/oauth2/sps/oauth/oauth20/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form_body))
        .unwrap();

    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .expect("SSO session cookie set")
        .to_str()
        .unwrap()
        .to_string();
    let location = res
        .headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some(state_val)
    );
    let code = extract_query_param(&location, "code").expect("code query param");
    (code, extract_cookie_pair(&set_cookie))
}

#[tokio::test]
async fn discovery_and_both_jwks_paths_match_ttcp_spec() {
    let (_state, router) = make_app(|_| {});

    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/sps/oauth/oauth20/metadata/ttcp-oidc-provider")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let doc = read_json(res).await;
    assert_eq!(doc["issuer"], "http://localhost:8090/oauth2");
    assert_eq!(doc["scopes_supported"], serde_json::json!(["openid"]));
    assert!(doc.get("end_session_endpoint").is_none());

    for jwks_path in [
        "/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider",
        "/oauth2/sps/oauth/oauth20/jwks/sso-gov",
    ] {
        let jwks_res = router
            .clone()
            .oneshot(Request::builder().uri(jwks_path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(jwks_res.status(), StatusCode::OK);
        let jwks = read_json(jwks_res).await;
        assert_eq!(jwks["keys"][0]["alg"], "RS256");
        assert_eq!(jwks["keys"][0]["kty"], "RSA");
    }
}

#[tokio::test]
async fn full_web_confidential_flow_pkce_rs256_refresh_introspect_userinfo_revoke() {
    let (_state, router) = make_app(|_| {});

    let jwks_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let jwks = read_json(jwks_res).await;

    let (verifier, challenge) = pkce_pair("web-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let nonce = "nonce-web-123";
    let (code, sso_cookie) = login_and_get_code(
        &router,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid profile personal_id vneid_pid",
        "state-web-123",
        nonce,
        &challenge,
        "canbo01",
        "Password@123",
    )
    .await;

    // 1. Exchange authorization code for tokens
    let token_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", &verifier)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let tok_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let tok_json = read_json(tok_res).await;
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();
    let id_token = tok_json["id_token"].as_str().unwrap().to_string();

    // access_token must be opaque (not a 3-segment JWT)
    assert_ne!(access_token.split('.').count(), 3);

    // Verify RS256 id_token against JWKS
    let (_hdr, claims) = decode_and_verify_rs256(&id_token, &jwks);
    assert_eq!(claims["iss"], "http://localhost:8090/oauth2");
    assert_eq!(claims["aud"], "ttcp-web-local");
    assert_eq!(claims["sub"], "001090000001");
    assert_eq!(claims["nonce"], nonce);
    assert_eq!(claims["personal_id"], "001090000001");
    assert_eq!(claims["citizen_pid"], "001090000001");
    assert_eq!(claims["name"], "Nguyễn Văn An");
    assert_eq!(claims["acting_as"], "ca_nhan");

    // 2. Replaying same authorization code must fail (invalid_grant)
    let replay_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_res.status(), StatusCode::BAD_REQUEST);
    let replay_err = read_json(replay_res).await;
    assert_eq!(replay_err["error"], "invalid_grant");

    // 3. Introspection with owning client returns active=true & integer exp
    let introspect_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &access_token)
        .append_pair("token_type_hint", "access_token")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let intro_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/introspect")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(introspect_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(intro_res.status(), StatusCode::OK);
    let intro_json = read_json(intro_res).await;
    assert_eq!(intro_json["active"], true);
    assert_eq!(intro_json["client_id"], "ttcp-web-local");
    assert!(intro_json["exp"].is_u64());

    // 4. Cross-client introspection (different client_id) MUST return active=false
    let basic_other = STANDARD.encode("other-app-client:other-app-secret");
    let cross_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &access_token)
        .finish();
    let cross_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/introspect")
                .header(header::AUTHORIZATION, format!("Basic {basic_other}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(cross_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_res.status(), StatusCode::OK);
    let cross_json = read_json(cross_res).await;
    assert_eq!(cross_json["active"], false);

    // 5. Introspecting id_token returns active=false; UserInfo rejects id_token with 401
    let ui_id_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/sps/oauth/oauth20/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {id_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_id_res.status(), StatusCode::UNAUTHORIZED);

    // 6. UserInfo with access_token in sub_only mode returns only {sub} and NO CORS header
    let ui_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth2/sps/oauth/oauth20/userinfo")
                .header(header::ORIGIN, "http://localhost:4200")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_res.status(), StatusCode::OK);
    assert!(ui_res
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());
    let ui_json = read_json(ui_res).await;
    assert_eq!(ui_json, serde_json::json!({ "sub": "001090000001" }));

    // 7. Refresh token omits profile claims from new id_token (TTCP spec Section 6)
    let refresh_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", &refresh_token)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let ref_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(refresh_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_res.status(), StatusCode::OK);
    let ref_json = read_json(ref_res).await;
    let new_access = ref_json["access_token"].as_str().unwrap().to_string();
    let new_refresh = ref_json["refresh_token"].as_str().unwrap().to_string();
    let (_, ref_claims) = decode_and_verify_rs256(ref_json["id_token"].as_str().unwrap(), &jwks);
    assert_eq!(ref_claims["sub"], "001090000001");
    assert_eq!(ref_claims["acting_as"], "ca_nhan");
    assert!(ref_claims.get("citizen_pid").is_none());
    assert!(ref_claims.get("personal_id").is_none());
    assert!(ref_claims.get("name").is_none());

    // 8. Revoke new access_token & refresh_token, then verify introspect returns active=false
    for (tok, hint) in [
        (new_access.as_str(), "access_token"),
        (new_refresh.as_str(), "refresh_token"),
    ] {
        let rev_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", tok)
            .append_pair("token_type_hint", hint)
            .append_pair("client_id", "ttcp-web-local")
            .append_pair("client_secret", "ttcp-web-local-secret")
            .finish();
        let rev_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth2/sps/oauth/oauth20/revoke")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(rev_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rev_res.status(), StatusCode::OK);
    }

    let after_revoke_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &new_access)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let after_revoke = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/introspect")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(after_revoke_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_json(after_revoke).await["active"], false);

    // 9. Existing SSO cookie triggers instant code redirect; /pkmslogout invalidates it
    let (_v2, ch2) = pkce_pair("second-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let auth_with_cookie_uri = format!(
        "/oauth2/sps/oauth/oauth20/authorize?response_type=code&client_id=ttcp-web-local&redirect_uri={}&scope=openid&state=s2&nonce=n2&code_challenge={ch2}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(b"http://localhost:8080/callback").collect::<String>()
    );
    let sso_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_with_cookie_uri)
                .header(header::COOKIE, &sso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sso_res.status(), StatusCode::SEE_OTHER);

    // Bad logout redirect_uri rejected
    let bad_logout = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/pkmslogout?redirect_uri=https://evil.example.com")
                .header(header::COOKIE, &sso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_logout.status(), StatusCode::BAD_REQUEST);

    // Allowed logout redirect_uri succeeds and removes session
    let ok_logout = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/pkmslogout?redirect_uri=http://localhost:4200/")
                .header(header::COOKIE, &sso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        ok_logout.headers().get(header::LOCATION).unwrap(),
        "http://localhost:4200/"
    );

    let after_logout_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_with_cookie_uri)
                .header(header::COOKIE, &sso_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout_res.status(), StatusCode::OK);
}

#[tokio::test]
async fn mobile_public_client_custom_scheme_pkce_succeeds_without_secret() {
    let (_state, router) = make_app(|_| {});
    let (verifier, challenge) = pkce_pair("mobile-verifier-0123456789abcdefghijklmnopqrstuvwxyz");

    let (code, _) = login_and_get_code(
        &router,
        "ttcp-mobile-local",
        "vn.ttcp.demo:/oauth2redirect",
        "openid vneid_pid vneid_assurance",
        "mob-state-1",
        "mob-nonce-1",
        &challenge,
        "vneid_canhan",
        "Password@123",
    )
    .await;

    let token_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "vn.ttcp.demo:/oauth2redirect")
        .append_pair("code_verifier", &verifier)
        .append_pair("client_id", "ttcp-mobile-local")
        .finish();
    let res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = read_json(res).await;
    assert!(body["access_token"].as_str().is_some());
    assert!(body["id_token"].as_str().is_some());
}

#[tokio::test]
async fn strict_authorize_and_pkce_validations_emit_ttcp_error_codes() {
    let (_state, router) = make_app(|_| {});
    let (_v, ch) = pkce_pair("valid-verifier-0123456789abcdefghijklmnopqrstuvwxyz");

    // 1. Trailing slash mismatch on redirect_uri
    let mismatch = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth2/sps/oauth/oauth20/authorize?response_type=code&client_id=ttcp-web-local&redirect_uri={}&scope=openid&state=s1&nonce=n1&code_challenge={ch}&code_challenge_method=S256",
                    url::form_urlencoded::byte_serialize(b"http://localhost:8080/callback/").collect::<String>()
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);

    // 2. Missing state -> FBTOAU202E
    let missing_state = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth2/sps/oauth/oauth20/authorize?response_type=code&client_id=ttcp-web-local&redirect_uri={}&scope=openid&nonce=n1&code_challenge={ch}&code_challenge_method=S256",
                    url::form_urlencoded::byte_serialize(b"http://localhost:8080/callback").collect::<String>()
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_state.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        missing_state.headers().get("X-TTCP-Error-Code").unwrap(),
        "FBTOAU202E"
    );

    // 3. prompt=login -> FBTAUT022E
    let prompt_login = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth2/sps/oauth/oauth20/authorize?response_type=code&client_id=ttcp-web-local&redirect_uri={}&scope=openid&state=s1&nonce=n1&prompt=login&code_challenge={ch}&code_challenge_method=S256",
                    url::form_urlencoded::byte_serialize(b"http://localhost:8080/callback").collect::<String>()
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prompt_login.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        prompt_login.headers().get("X-TTCP-Error-Code").unwrap(),
        "FBTAUT022E"
    );

    // 4. Bad PKCE code_verifier at /token
    let (_good_v, ch_good) = pkce_pair("good-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let (code, _) = login_and_get_code(
        &router,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid",
        "s-pkce",
        "n-pkce",
        &ch_good,
        "canbo01",
        "Password@123",
    )
    .await;
    let bad_pkce_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", "wrong-verifier-0123456789abcdefghijklmnopqrstuvwxyz")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let bad_pkce = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bad_pkce_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_pkce.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(bad_pkce).await["error"], "invalid_grant");
}

#[tokio::test]
async fn api_gateway_prefix_enforces_ibm_headers_and_simulated_errors() {
    let (_state, router) = make_app(|_| {});

    // Missing IBM headers -> 401
    let no_gw = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ttcp/oauth2/sps/oauth/oauth20/introspect")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("token=abc&client_id=ttcp-web-local&client_secret=ttcp-web-local-secret"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_gw.status(), StatusCode::UNAUTHORIZED);

    // Valid IBM headers -> passes through to introspect (200 active: false)
    let ok_gw = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ttcp/oauth2/sps/oauth/oauth20/introspect")
                .header("X-IBM-Client-Id", "mock-apigw-client-id")
                .header("X-IBM-Client-Secret", "mock-apigw-client-secret")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("token=unknown&client_id=ttcp-web-local&client_secret=ttcp-web-local-secret"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_gw.status(), StatusCode::OK);
    assert_eq!(read_json(ok_gw).await["active"], false);

    // Simulated 503 for fallback testing
    let (_state2, router_503) = make_app(|cfg| {
        cfg.api_gateway.simulate_error_status = Some(503);
    });
    let sim_res = router_503
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ttcp/oauth2/sps/oauth/oauth20/introspect")
                .header("X-IBM-Client-Id", "mock-apigw-client-id")
                .header("X-IBM-Client-Secret", "mock-apigw-client-secret")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("token=unknown"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sim_res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn synthetic_perf_user_minimal_user_org_user_and_extended_userinfo() {
    let (_state, router) = make_app(|cfg| {
        cfg.tokens.userinfo_mode = UserinfoMode::Extended;
    });
    let jwks = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    let mut subs: HashMap<&str, String> = HashMap::new();
    for (uname, pass, scope) in [
        ("perf_0042", "PerfTest@123", "openid profile personal_id"),
        ("minimal_user", "Password@123", "openid profile personal_id"),
        ("vneid_canhan", "Password@123", "openid vneid_pid vneid_assurance"),
        ("vneid_tochuc", "Password@123", "openid vneid_org"),
    ] {
        let (verifier, challenge) = pkce_pair(&format!("verifier-for-{uname}-0123456789abcdefghijk"));
        let (code, _) = login_and_get_code(
            &router,
            "ttcp-web-local",
            "http://localhost:8080/callback",
            scope,
            "st",
            "nn",
            &challenge,
            uname,
            pass,
        )
        .await;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", "http://localhost:8080/callback")
            .append_pair("code_verifier", &verifier)
            .append_pair("client_id", "ttcp-web-local")
            .append_pair("client_secret", "ttcp-web-local-secret")
            .finish();
        let tok_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth2/sps/oauth/oauth20/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json = read_json(tok_res).await;
        let (_, claims) = decode_and_verify_rs256(tok_json["id_token"].as_str().unwrap(), &jwks);
        subs.insert(uname, claims["sub"].as_str().unwrap().to_string());

        if uname == "minimal_user" {
            assert!(claims.get("name").is_none());
            assert!(claims.get("citizen_pid").is_none());
        } else if uname == "vneid_tochuc" {
            assert_eq!(claims["acting_as"], "to_chuc");
            assert_eq!(claims["org_tax_code"], "0101234567");
        } else if uname == "perf_0042" {
            let ui = read_json(
                router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/oauth2/sps/oauth/oauth20/userinfo")
                            .header(
                                header::AUTHORIZATION,
                                format!("Bearer {}", tok_json["access_token"].as_str().unwrap()),
                            )
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(ui["sub"], "001090000042");
            assert_eq!(ui["preferred_username"], "perf_0042");
        }
    }

    assert_eq!(subs["perf_0042"], "001090000042");
    assert_ne!(subs["vneid_canhan"], subs["vneid_tochuc"]);
}

#[tokio::test]
async fn tampered_id_token_rejected_basic_auth_urlencoded_wrong_password_and_misc_endpoints() {
    let (_state, router) = make_app(|_| {});
    let jwks = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    // Wrong password returns 401
    let (_v, ch) = pkce_pair("wrong-pass-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let bad_login = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("scope", "openid")
        .append_pair("state", "st-bad")
        .append_pair("nonce", "nn-bad")
        .append_pair("code_challenge", &ch)
        .append_pair("code_challenge_method", "S256")
        .append_pair("username", "canbo01")
        .append_pair("password", "WrongPass!")
        .finish();
    let bad_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bad_login))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_res.status(), StatusCode::UNAUTHORIZED);

    // Valid login + URL-encoded Basic Auth + tampered id_token verification
    let (v, ch2) = pkce_pair("basic-auth-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let (code, _) = login_and_get_code(
        &router,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid profile",
        "st-basic",
        "nn-basic",
        &ch2,
        "canbo01",
        "Password@123",
    )
    .await;
    let tok_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", &v)
        .finish();
    let encoded_basic = STANDARD.encode("ttcp-web%2Dlocal:ttcp-web%2Dlocal-secret");
    let tok_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::AUTHORIZATION, format!("Basic {encoded_basic}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let tok_json = read_json(tok_res).await;
    let id_token = tok_json["id_token"].as_str().unwrap();

    // Tampering payload breaks RSA verification
    let parts: Vec<&str> = id_token.split('.').collect();
    let jwk = &jwks["keys"][0];
    let n = BigUint::from_bytes_be(&URL_SAFE_NO_PAD.decode(jwk["n"].as_str().unwrap()).unwrap());
    let e = BigUint::from_bytes_be(&URL_SAFE_NO_PAD.decode(jwk["e"].as_str().unwrap()).unwrap());
    let vk = VerifyingKey::<Sha256>::new(RsaPublicKey::new(n, e).unwrap());
    let sig = Signature::try_from(URL_SAFE_NO_PAD.decode(parts[2]).unwrap().as_slice()).unwrap();
    let tampered_payload = format!("{}A", &parts[1][..parts[1].len() - 1]);
    let tampered_input = format!("{}.{tampered_payload}", parts[0]);
    assert!(vk.verify(tampered_input.as_bytes(), &sig).is_err());

    // Healthz, metrics, and self-service password endpoints
    for (path, expected_status) in [
        ("/healthz", StatusCode::OK),
        ("/metrics", StatusCode::OK),
        ("/mga/sps/authsvc/policy/ttcpPwChange", StatusCode::OK),
        ("/mga/sps/authsvc/policy/ttcpPwReset", StatusCode::OK),
    ] {
        let r = router
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), expected_status, "path {path}");
    }
}

struct TempFileCleanup(std::path::PathBuf);

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn standalone_html_registration_sets_matching_claims_and_logs_in_via_oidc() {
    let (_state, router) = make_app(|_| {});
    let jwks = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    let get_reg = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/register")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_reg.status(), StatusCode::OK);
    let get_html = String::from_utf8(read_body_bytes(get_reg).await).unwrap();
    assert!(get_html.contains("action='/register'"));

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", "001099123456")
        .append_pair("name", "Nguyễn Văn Test")
        .append_pair("birthday", "1993-07-20")
        .append_pair("email", "test@thanhtra.gov.vn")
        .append_pair("password", "")
        .finish();
    let post_reg = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/register")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_reg.status(), StatusCode::CREATED);
    let post_html = String::from_utf8(read_body_bytes(post_reg).await).unwrap();
    assert!(post_html.contains("001099123456"));
    assert!(post_html.contains("1993-07-20"));
    assert!(post_html.contains("internal"));

    let metrics = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(metrics["registrations_succeeded"], 1);
    assert_eq!(metrics["registered_users"], 1);

    let (verifier, challenge) = pkce_pair("reg-standalone-verifier-0123456789abcdefghijk");
    let (code, _) = login_and_get_code(
        &router,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid profile personal_id vneid_pid vneid_assurance",
        "st-reg-1",
        "nn-reg-1",
        &challenge,
        "001099123456",
        "Password@123",
    )
    .await;

    let tok_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", &verifier)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let tok_res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let tok_json = read_json(tok_res).await;
    let (_, claims) = decode_and_verify_rs256(tok_json["id_token"].as_str().unwrap(), &jwks);

    assert_eq!(claims["sub"], "001099123456");
    assert_eq!(claims["citizen_pid"], "001099123456");
    assert_eq!(claims["personal_id"], "001099123456");
    assert_eq!(claims["preferred_username"], "001099123456");
    assert_eq!(claims["name"], "Nguyễn Văn Test");
    assert_eq!(claims["birthdate"], "1993-07-20");
    assert_eq!(claims["email"], "test@thanhtra.gov.vn");
    assert_eq!(claims["auth_method"], "internal");
    assert_eq!(claims["acting_as"], "ca_nhan");
    assert_eq!(claims["account_type"], "internal");
    assert_eq!(claims["account_level"], "2");
}

#[tokio::test]
async fn in_oauth_flow_registration_logs_in_immediately_and_honors_custom_password() {
    let (_state, router) = make_app(|_| {});
    let jwks = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    let (verifier, challenge) = pkce_pair("reg-flow-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let encoded_redir =
        url::form_urlencoded::byte_serialize(b"http://localhost:8080/callback").collect::<String>();
    let auth_qs = format!(
        "response_type=code&client_id=ttcp-web-local&redirect_uri={encoded_redir}&scope=openid+profile+personal_id+vneid_pid&state=reg-st&nonce=reg-nn&code_challenge={challenge}&code_challenge_method=S256"
    );

    let auth_page = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth2/sps/oauth/oauth20/authorize?{auth_qs}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_page.status(), StatusCode::OK);
    let auth_html = String::from_utf8(read_body_bytes(auth_page).await).unwrap();
    assert!(auth_html.contains("/register?"));

    let reg_page = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/register?{auth_qs}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_page.status(), StatusCode::OK);
    let reg_html = String::from_utf8(read_body_bytes(reg_page).await).unwrap();
    assert!(reg_html.contains("Quay lại trang đăng nhập"));
    assert!(reg_html.contains("name='code_challenge'"));

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("scope", "openid profile personal_id vneid_pid")
        .append_pair("state", "reg-st")
        .append_pair("nonce", "reg-nn")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("username", "canbo_reg01")
        .append_pair("name", "Lê Thị Đăng Ký")
        .append_pair("birthday", "1998-02-28")
        .append_pair("email", "dk01@thanhtra.gov.vn")
        .append_pair("password", "CustomPass!99")
        .finish();
    let reg_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/register")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_res.status(), StatusCode::SEE_OTHER);
    assert!(reg_res.headers().get(header::SET_COOKIE).is_some());
    let location = reg_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("reg-st")
    );
    let code = extract_query_param(&location, "code").expect("code after registration");

    let tok_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", &verifier)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let tok_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let tok_json = read_json(tok_res).await;
    let (_, claims) = decode_and_verify_rs256(tok_json["id_token"].as_str().unwrap(), &jwks);
    assert_eq!(claims["sub"], "canbo_reg01");
    assert_eq!(claims["citizen_pid"], "canbo_reg01");
    assert_eq!(claims["personal_id"], "canbo_reg01");
    assert_eq!(claims["preferred_username"], "canbo_reg01");
    assert_eq!(claims["name"], "Lê Thị Đăng Ký");
    assert_eq!(claims["birthdate"], "1998-02-28");
    assert_eq!(claims["email"], "dk01@thanhtra.gov.vn");
    assert_eq!(claims["auth_method"], "internal");

    // Default password must fail; custom password must succeed
    let (_v2, ch2) = pkce_pair("reg-pw-check-verifier-0123456789abcdefghijklmnop");
    let bad_pw_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("scope", "openid")
        .append_pair("state", "st-pw")
        .append_pair("nonce", "nn-pw")
        .append_pair("code_challenge", &ch2)
        .append_pair("code_challenge_method", "S256")
        .append_pair("username", "canbo_reg01")
        .append_pair("password", "Password@123")
        .finish();
    let bad_pw_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bad_pw_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_pw_res.status(), StatusCode::UNAUTHORIZED);

    let (_good_code, _) = login_and_get_code(
        &router,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid",
        "st-pw2",
        "nn-pw2",
        &ch2,
        "canbo_reg01",
        "CustomPass!99",
    )
    .await;

    // Newly registered user appears in quick-login section
    let auth_after = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/oauth2/sps/oauth/oauth20/authorize?{auth_qs}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let auth_after_html = String::from_utf8(read_body_bytes(auth_after).await).unwrap();
    assert!(auth_after_html.contains("Tài khoản đã đăng ký:"));
    assert!(auth_after_html.contains("value='canbo_reg01'"));

    // Invalid OAuth2 redirect_uri in POST /register is rejected BEFORE creating user
    let evil_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("redirect_uri", "https://evil.example.com/callback")
        .append_pair("scope", "openid")
        .append_pair("state", "st-evil")
        .append_pair("nonce", "nn-evil")
        .append_pair("code_challenge", &ch2)
        .append_pair("code_challenge_method", "S256")
        .append_pair("username", "should_not_exist")
        .append_pair("name", "Blocked")
        .append_pair("birthday", "1995-05-05")
        .append_pair("email", "blocked@thanhtra.gov.vn")
        .finish();
    let evil_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/register")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(evil_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evil_res.status(), StatusCode::BAD_REQUEST);

    let users_after = read_json(
        router
            .oneshot(
                Request::builder()
                    .uri("/api/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(users_after["registered_count"], 1);
}

#[tokio::test]
async fn api_register_and_list_users_validate_fields_conflicts_and_disabled_flag() {
    let (_state, router) = make_app(|_| {});

    // 1. JSON registration with "birthday" & omitted password
    let res1 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "user_api_1",
                        "name": "Người Dùng API 1",
                        "birthday": "1991-11-05",
                        "email": "api1@thanhtra.gov.vn"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res1.status(), StatusCode::CREATED);
    let body1 = read_json(res1).await;
    assert_eq!(body1["status"], "created");
    assert_eq!(body1["default_password_used"], true);
    assert!(body1["user"].get("password").is_none());
    assert_eq!(body1["user"]["username"], "user_api_1");
    assert_eq!(body1["user"]["sub"], "user_api_1");
    assert_eq!(body1["user"]["citizen_pid"], "user_api_1");
    assert_eq!(body1["user"]["personal_id"], "user_api_1");
    assert_eq!(body1["user"]["preferred_username"], "user_api_1");
    assert_eq!(body1["user"]["birthdate"], "1991-11-05");
    assert_eq!(body1["user"]["auth_method"], "internal");

    // 2. JSON registration with "birthdate" alias + leap year + custom password
    let res2 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "user_api_2",
                        "name": "Người Dùng API 2",
                        "birthdate": "2000-02-29",
                        "email": "api2@thanhtra.gov.vn",
                        "password": "ApiSecret@1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res2.status(), StatusCode::CREATED);
    let body2 = read_json(res2).await;
    assert_eq!(body2["default_password_used"], false);
    assert!(body2["user"].get("password").is_none());

    // 3. GET /api/users omits passwords
    let list = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list["registered_count"], 2);
    for entry in list["registered_users"].as_array().unwrap() {
        assert!(entry.get("password").is_none());
    }

    // 4. Case-insensitive conflicts (static ADMIN, registered USER_API_1, synthetic perf_123)
    for conflicting_username in ["ADMIN", "USER_API_1", "perf_123"] {
        let conflict_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "username": conflicting_username,
                            "name": "Conflict User",
                            "birthday": "1990-01-01",
                            "email": "conflict@thanhtra.gov.vn"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            conflict_res.status(),
            StatusCode::CONFLICT,
            "username {conflicting_username}"
        );
    }

    // 5. Validation errors -> 400
    for (uname, bday, mail) in [
        ("ok_user", "2021-02-29", "ok@thanhtra.gov.vn"),
        ("ok_user", "1990/01/01", "ok@thanhtra.gov.vn"),
        ("ok_user", "1990-01-01", "bad-email"),
        ("bad user", "1990-01-01", "ok@thanhtra.gov.vn"),
    ] {
        let bad_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "username": uname,
                            "name": "Bad Input",
                            "birthday": bday,
                            "email": mail
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);
    }

    // 6. Registration disabled -> 403 on all registration endpoints
    let (_disabled_state, disabled_router) = make_app(|cfg| {
        cfg.server.allow_registration = false;
    });
    let dis_get = disabled_router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/register")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dis_get.status(), StatusCode::FORBIDDEN);

    let dis_post = disabled_router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/register")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "username=u1&name=N1&birthday=1990-01-01&email=u1@thanhtra.gov.vn",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dis_post.status(), StatusCode::FORBIDDEN);

    let dis_api = disabled_router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "u1",
                        "name": "N1",
                        "birthday": "1990-01-01",
                        "email": "u1@thanhtra.gov.vn"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dis_api.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn registered_users_persist_across_restart_and_never_duplicate_on_reload() {
    let tmp_path = std::env::temp_dir().join(format!(
        "ttcp_sso_mocktest_reg_{}.json",
        ttcp_sso_mock::crypto::random_opaque_token(8)
    ));
    let _cleanup = TempFileCleanup(tmp_path.clone());

    let mut cfg = load_example_config();
    cfg.server.registered_users_path = Some(tmp_path.display().to_string());

    {
        let state = AppState::try_new(cfg.clone(), test_keys()).expect("first startup");
        let router = build_router(state);
        let reg = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "username": "persist_user_01",
                            "name": "Cán Bộ Bền Vững",
                            "birthday": "1992-12-15",
                            "email": "persist01@thanhtra.gov.vn",
                            "password": "PersistPass!1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::CREATED);
    }

    assert!(tmp_path.exists(), "persisted JSON file should exist");

    let state2 = AppState::try_new(cfg, test_keys()).expect("restart load");
    let router2 = build_router(state2);

    let list = read_json(
        router2
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list["registered_count"], 1);
    assert_eq!(list["registered_users"][0]["username"], "persist_user_01");

    let (verifier, challenge) = pkce_pair("persist-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let (code, _) = login_and_get_code(
        &router2,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid profile personal_id vneid_pid",
        "st-persist",
        "nn-persist",
        &challenge,
        "persist_user_01",
        "PersistPass!1",
    )
    .await;

    let tok_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", &verifier)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let tok_res = router2
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(tok_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let tok_json = read_json(tok_res).await;
    let jwks = read_json(
        router2
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let (_, claims) = decode_and_verify_rs256(tok_json["id_token"].as_str().unwrap(), &jwks);
    assert_eq!(claims["sub"], "persist_user_01");
    assert_eq!(claims["citizen_pid"], "persist_user_01");
    assert_eq!(claims["personal_id"], "persist_user_01");
    assert_eq!(claims["preferred_username"], "persist_user_01");
    assert_eq!(claims["name"], "Cán Bộ Bền Vững");
    assert_eq!(claims["birthdate"], "1992-12-15");
    assert_eq!(claims["email"], "persist01@thanhtra.gov.vn");
    assert_eq!(claims["auth_method"], "internal");
}

#[tokio::test]
async fn mobile_password_grant_admobile_and_registered_user_end_to_end() {
    let (_state, router) = make_app(|_| {});
    let jwks = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;

    // 1. admobile password grant with ttcp-demo-android
    let pw_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "password")
        .append_pair("client_id", "ttcp-demo-android")
        .append_pair("username", "admobile")
        .append_pair("password", "Password@123")
        .append_pair("scope", "openid profile email")
        .finish();
    let tok_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(pw_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::OK);
    let tok_json = read_json(tok_res).await;
    let access_token = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(access_token.split('.').count(), 3);
    assert_eq!(tok_json["token_type"], "Bearer");
    assert!(tok_json["expires_in"].is_u64());
    assert_eq!(tok_json["scope"], "openid profile email");

    let (_, claims) = decode_and_verify_rs256(tok_json["id_token"].as_str().unwrap(), &jwks);
    assert_eq!(claims["aud"], "ttcp-demo-android");
    assert_eq!(claims["sub"], "admobile");
    assert_eq!(claims["preferred_username"], "admobile");
    assert_eq!(claims["name"], "admin mobile");
    assert_eq!(claims["email"], "admobile@thanhtra.gov.vn");
    assert_eq!(claims["auth_method"], "internal");
    assert_eq!(claims["acting_as"], "ca_nhan");

    // 2. Mobile backend calls /userinfo with providerAccessCode=access_token
    let ui = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/userinfo")
                    .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ui["sub"], "admobile");
    assert_eq!(ui["preferred_username"], "admobile");
    assert_eq!(ui["name"], "admin mobile");
    assert_eq!(ui["email"], "admobile@thanhtra.gov.vn");
    assert_eq!(ui["citizen_pid"], "admobile");
    assert_eq!(ui["personal_id"], "admobile");

    // 3. Register new user via API and verify password grant + /userinfo
    let reg_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "mobile_reg_01",
                        "name": "Mobile User",
                        "birthday": "1994-04-12",
                        "email": "mreg01@thanhtra.gov.vn"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_res.status(), StatusCode::CREATED);

    let reg_pw_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "password")
        .append_pair("client_id", "ttcp-demo-android")
        .append_pair("username", "mobile_reg_01")
        .append_pair("password", "Password@123")
        .append_pair("scope", "openid profile email")
        .finish();
    let reg_tok_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(reg_pw_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_tok_res.status(), StatusCode::OK);
    let reg_tok_json = read_json(reg_tok_res).await;
    let reg_access = reg_tok_json["access_token"].as_str().unwrap();

    let reg_ui = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/userinfo")
                    .header(header::AUTHORIZATION, format!("Bearer {reg_access}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(reg_ui["sub"], "mobile_reg_01");
    assert_eq!(reg_ui["preferred_username"], "mobile_reg_01");
    assert_eq!(reg_ui["citizen_pid"], "mobile_reg_01");
    assert_eq!(reg_ui["personal_id"], "mobile_reg_01");
    assert_eq!(reg_ui["name"], "Mobile User");
    assert_eq!(reg_ui["email"], "mreg01@thanhtra.gov.vn");

    // 4. Refresh token and revoke work on mobile tokens
    let ref_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", &refresh_token)
        .append_pair("client_id", "ttcp-demo-android")
        .finish();
    let ref_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(ref_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_res.status(), StatusCode::OK);
    let ref_json = read_json(ref_res).await;
    let new_access = ref_json["access_token"].as_str().unwrap().to_string();

    let rev_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &new_access)
        .append_pair("token_type_hint", "access_token")
        .append_pair("client_id", "ttcp-demo-android")
        .finish();
    let rev_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/revoke")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rev_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_res.status(), StatusCode::OK);

    let after_rev = router
        .oneshot(
            Request::builder()
                .uri("/oauth2/sps/oauth/oauth20/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {new_access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_rev.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_grant_rejected_for_unauthorized_client_bad_credentials_and_bad_scopes() {
    let (_state, router) = make_app(|_| {});

    // 1. Web client is not authorized for grant_type=password
    let web_pw = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "password")
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .append_pair("username", "admobile")
        .append_pair("password", "Password@123")
        .finish();
    let web_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(web_pw))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(web_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(web_res).await["error"], "unauthorized_client");

    // 2. Wrong password -> invalid_grant
    let bad_cred = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "password")
        .append_pair("client_id", "ttcp-demo-android")
        .append_pair("username", "admobile")
        .append_pair("password", "WrongPass!")
        .append_pair("scope", "openid")
        .finish();
    let bad_cred_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(bad_cred))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cred_res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(bad_cred_res).await["error"], "invalid_grant");

    // 3. Disallowed or missing-openid scopes -> invalid_scope
    for bad_scope in ["profile email", "openid bogus_scope"] {
        let bad_sc = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "password")
            .append_pair("client_id", "ttcp-demo-android")
            .append_pair("username", "admobile")
            .append_pair("password", "Password@123")
            .append_pair("scope", bad_scope)
            .finish();
        let bad_sc_res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth2/sps/oauth/oauth20/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(bad_sc))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_sc_res.status(), StatusCode::BAD_REQUEST, "scope={bad_scope}");
        assert_eq!(read_json(bad_sc_res).await["error"], "invalid_scope");
    }

    // 4. Confirm ttcp-web-local tokens still receive strict SubOnly userinfo
    let (v, ch) = pkce_pair("web-subonly-verifier-0123456789abcdefghijklmnopq");
    let (code, _) = login_and_get_code(
        &router,
        "ttcp-web-local",
        "http://localhost:8080/callback",
        "openid profile",
        "st-subonly",
        "nn-subonly",
        &ch,
        "admobile",
        "Password@123",
    )
    .await;
    let tok_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", "http://localhost:8080/callback")
        .append_pair("code_verifier", &v)
        .append_pair("client_id", "ttcp-web-local")
        .append_pair("client_secret", "ttcp-web-local-secret")
        .finish();
    let web_tok = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth2/sps/oauth/oauth20/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(tok_form))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let web_ui = read_json(
        router
            .oneshot(
                Request::builder()
                    .uri("/oauth2/sps/oauth/oauth20/userinfo")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", web_tok["access_token"].as_str().unwrap()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(web_ui, serde_json::json!({ "sub": "admobile" }));
}
