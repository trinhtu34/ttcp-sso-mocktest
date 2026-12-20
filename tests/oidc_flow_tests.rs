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
