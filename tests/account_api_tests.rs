use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tower::ServiceExt;
use ttcp_sso_mock::build_router;
use ttcp_sso_mock::config::AppConfig;
use ttcp_sso_mock::crypto::{random_opaque_token, KeyMaterial};
use ttcp_sso_mock::store::AppState;

const TOKEN: &str = "/oauth2/sps/oauth/oauth20/token";
const CLIENT: &str = "ttcp-admin-provisioner";
const TEST_SECRET: &str = "test-provisioner";
const RESET: &str = "/mga/sps/authsvc/policy/ttcpPwReset";
const CHANGE: &str = "/mga/sps/authsvc/policy/ttcpPwChange";
static KEYS: OnceLock<KeyMaterial> = OnceLock::new();

fn app(extra: &str) -> (Arc<AppState>, Router) {
    let raw =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"))
            .unwrap();
    let raw = format!("{raw}\naccount_api:\n  enabled: true\n  provisioner:\n    client_id: {CLIENT}\n    client_secret: {TEST_SECRET}\n    client_type: confidential\n    allowed_scopes: [admin.provision]\n{extra}\n");
    let mut config: AppConfig = serde_yaml_ng::from_str(&raw).unwrap();
    config.validate().unwrap();
    let keys = KEYS
        .get_or_init(|| KeyMaterial::load_or_generate(None, Some("account-api-test")).unwrap())
        .clone();
    let state = AppState::new(config, keys);
    let router = build_router(Arc::clone(&state));
    (state, router)
}

async fn body(res: axum::response::Response) -> String {
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn json_body(res: axum::response::Response) -> Value {
    serde_json::from_str(&body(res).await).unwrap()
}

async fn service_token(router: &Router) -> String {
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOKEN)
                .header(
                    header::AUTHORIZATION,
                    format!(
                        "Basic {}",
                        STANDARD.encode(format!("{CLIENT}:{TEST_SECRET}"))
                    ),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=client_credentials&scope=admin.provision",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "provisioner client credentials must be supported"
    );
    let doc = json_body(res).await;
    assert_eq!(doc["scope"], "admin.provision");
    assert!((899..=900).contains(&doc["expires_in"].as_u64().unwrap()));
    assert!(doc.get("refresh_token").is_none());
    assert!(doc.get("id_token").is_none());
    let token = doc["access_token"].as_str().unwrap().to_owned();
    assert!(!token.contains('.'), "service access tokens are opaque");
    token
}

async fn create(
    router: &Router,
    token: &str,
    admin: bool,
    payload: Value,
) -> axum::response::Response {
    router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(if admin {
                    "/admin-api/v1/accounts"
                } else {
                    "/admin-api/v1/users"
                })
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn mailbox(router: &Router, token: &str) -> Value {
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin-api/v1/mailbox")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    json_body(res).await
}

fn input(html: &str, name: &str) -> String {
    let start = format!("name=\"{name}\" value=\"");
    html.split_once(&start)
        .unwrap_or_else(|| panic!("missing form input {name}"))
        .1
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

fn captcha(html: &str) -> String {
    let number = |name: &str| -> u32 {
        html.split_once(&format!("data-captcha-{name}=\""))
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    (number("left") + number("right")).to_string()
}

fn cookie(res: &axum::response::Response) -> String {
    res.headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn get_form(router: &Router, path: &str) -> (String, String) {
    let res = router
        .clone()
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["referrer-policy"], "same-origin");
    let cookie = cookie(&res);
    (body(res).await, cookie)
}

async fn submit(
    router: &Router,
    path: &str,
    cookie: &str,
    html: &str,
    fields: &[(&str, &str)],
) -> axum::response::Response {
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    encoded.append_pair("flow_id", &input(html, "flow_id"));
    encoded.append_pair("captcha", &captcha(html));
    for (key, value) in fields {
        encoded.append_pair(key, value);
    }
    router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header(header::ORIGIN, "http://localhost:8090")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .body(Body::from(encoded.finish()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn set_password(router: &Router, token: &str, username: &str, password: &str) {
    let (html, cookies) = get_form(router, RESET).await;
    let res = submit(
        router,
        RESET,
        &cookies,
        &html,
        &[("username", username), ("stage", "request_otp")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let cookies = cookie(&res);
    let html = body(res).await;
    let inbox = mailbox(router, token).await;
    let code = inbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|m| m["username"] == username && m["kind"] == "password_reset")
        .unwrap()["otp"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        html.contains(&format!("data-mock-otp=\"{code}\"")),
        "stage 2 reset page displays the generated mock OTP"
    );
    let res = submit(
        router,
        RESET,
        &cookies,
        &html,
        &[
            ("stage", "set_password"),
            ("otp", &code),
            ("new_password", password),
            ("confirm_password", password),
        ],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK, "password setup succeeds");
    assert!(body(res).await.contains("thành công"));
}

async fn authorize(
    router: &Router,
    config: &AppConfig,
    username: &str,
    password: &str,
) -> axum::response::Response {
    use rsa::sha2::{Digest, Sha256};
    let client = config
        .clients
        .iter()
        .find(|c| !c.redirect_uris.is_empty())
        .unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(
        b"a-valid-verifier-with-at-least-forty-three-characters-123",
    ));
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.client_id)
        .append_pair("redirect_uri", &client.redirect_uris[0])
        .append_pair("scope", "openid")
        .append_pair("state", "account-test-state")
        .append_pair("nonce", "account-test-nonce")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("username", username)
        .append_pair("password", password)
        .finish();
    router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/sps/oauth/oauth20/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(encoded))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn client_credentials_and_account_contract() {
    let (state, router) = app("");
    let token = service_token(&router).await;
    for (admin, sam, expected) in [
        (true, "NguyenVanA", "admin.nguyenvana"),
        (false, "NguyenVanB", "nguyenvanb"),
    ] {
        let res = create(
            &router,
            &token,
            admin,
            json!({"samAccount":sam,"email":"person@example.test","displayName":"Nguyễn Văn A"}),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        let doc = json_body(res).await;
        assert_eq!(doc["username"], expected);
        assert_eq!(
            doc["groups"],
            if admin {
                json!(["ttcp-admins"])
            } else {
                json!([])
            }
        );
        assert_eq!(doc["passwordSetup"], "email_link");
        assert!(doc.get("password").is_none());
        assert_eq!(
            authorize(&router, &state.config, expected, "Password@123")
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let res = create(
        &router,
        &token,
        true,
        json!({"samAccount":"ADMIN.NGUYENVANA","email":"person@example.test"}),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(res).await["error"], "account_exists");
    let inbox = mailbox(&router, &token).await;
    assert_eq!(inbox["messages"].as_array().unwrap().len(), 2);
    assert!(inbox["messages"][0]["setup_url"]
        .as_str()
        .unwrap()
        .contains("ttcpPwReset"));
}

#[tokio::test]
async fn strict_input_validation_and_method_restrictions() {
    let (_, router) = app("");
    let token = service_token(&router).await;
    for payload in [
        json!({}),
        json!({"samAccount":"a","email":"bad"}),
        json!({"samAccount":"a","email":"a@example.test","password":"not-accepted"}),
        json!({"samAccount":"a","email":"a@example.test","groups":[]}),
        json!({"samAccount":".a","email":"a@example.test"}),
        json!({"samAccount":"a.","email":"a@example.test"}),
        json!({"samAccount":"a@b","email":"a@example.test"}),
        json!({"samAccount":"a","email":"a@example.test","displayName":"x".repeat(101)}),
    ] {
        let res = create(&router, &token, false, payload).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(res).await["error"], "invalid_request");
    }
    for (admin, name, status) in [
        (true, "a".repeat(58), StatusCode::CREATED),
        (true, "a".repeat(59), StatusCode::BAD_REQUEST),
        (false, "u".repeat(64), StatusCode::CREATED),
        (false, "u".repeat(65), StatusCode::BAD_REQUEST),
        (false, "admin.forbidden".to_owned(), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            create(
                &router,
                &token,
                admin,
                json!({"samAccount":name,"email":"a@example.test"})
            )
            .await
            .status(),
            status
        );
    }
    let res = router
        .oneshot(
            Request::builder()
                .uri("/admin-api/v1/users")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn account_api_requires_its_own_unexpired_bearer_token() {
    let (_, router) = app("");
    let res = create(
        &router,
        "missing-or-expired",
        false,
        json!({"samAccount":"denied","email":"a@example.test"}),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(res).await["error"], "invalid_token");
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin-api/v1/mailbox")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOKEN)
                .header(
                    header::AUTHORIZATION,
                    format!(
                        "Basic {}",
                        STANDARD.encode(format!("{CLIENT}:{TEST_SECRET}"))
                    ),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=password&username=admin.anyone&password=anything",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(res).await["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn first_password_setup_change_and_admin_password_grant_block() {
    let (state, router) = app("");
    let token = service_token(&router).await;
    assert_eq!(
        create(
            &router,
            &token,
            true,
            json!({"samAccount":"passwordtest","email":"p@example.test"})
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    set_password(&router, &token, "admin.passwordtest", "FirstPassword@123").await;
    assert_eq!(
        authorize(
            &router,
            &state.config,
            "admin.passwordtest",
            "FirstPassword@123"
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    let (html, cookies) = get_form(&router, CHANGE).await;
    let res = submit(
        &router,
        CHANGE,
        &cookies,
        &html,
        &[
            ("username", "admin.passwordtest"),
            ("current_password", "FirstPassword@123"),
            ("new_password", "SecondPassword@456"),
            ("confirm_password", "SecondPassword@456"),
        ],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body(res).await.contains("thành công"));
    assert_eq!(
        authorize(
            &router,
            &state.config,
            "admin.passwordtest",
            "FirstPassword@123"
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        authorize(
            &router,
            &state.config,
            "admin.passwordtest",
            "SecondPassword@456"
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    let mobile = state
        .config
        .clients
        .iter()
        .find(|c| c.allow_password_grant)
        .unwrap();
    let payload = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "password")
        .append_pair("client_id", &mobile.client_id)
        .append_pair("username", "admin.passwordtest")
        .append_pair("password", "SecondPassword@456")
        .append_pair("scope", "openid")
        .finish();
    let res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOKEN)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mail_failure_rolls_back_account_creation() {
    let (_, router) = app("  simulate_mail_failure: true");
    let token = service_token(&router).await;
    for _ in 0..2 {
        let res = create(
            &router,
            &token,
            false,
            json!({"samAccount":"mailfail","email":"m@example.test"}),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(json_body(res).await["error"], "mail_failed");
    }
    assert_eq!(mailbox(&router, &token).await["messages"], json!([]));
}

#[tokio::test]
async fn provisioned_accounts_and_passwords_survive_restart() {
    let path = std::env::temp_dir().join(format!(
        "ttcp-account-test-{}.json",
        random_opaque_token(12)
    ));
    let extra = format!(
        "  data_path: {}",
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let (_, router) = app(&extra);
    let token = service_token(&router).await;
    assert_eq!(
        create(
            &router,
            &token,
            false,
            json!({"samAccount":"persisted","email":"p@example.test"})
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    set_password(&router, &token, "persisted", "PersistedPassword@123").await;
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("PersistedPassword@123"));
    assert!(saved.contains("$argon2"));
    let (state, router) = app(&extra);
    assert_eq!(
        authorize(&router, &state.config, "persisted", "PersistedPassword@123")
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    let token = service_token(&router).await;
    assert_eq!(
        create(
            &router,
            &token,
            false,
            json!({"samAccount":"persisted","email":"p@example.test"})
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn wrong_client_expired_revoked_and_scoped_tokens_are_rejected() {
    use ttcp_sso_mock::accounts::ServiceToken;
    use ttcp_sso_mock::models::{now_epoch_secs, AccessTokenRecord};
    let (state, router) = app("");
    let now = now_epoch_secs();
    state.accounts.service_tokens.insert(
        "expired-service-token".into(),
        ServiceToken {
            expires_at: now.saturating_sub(1),
        },
    );
    let token = "valid-user-token";
    state.store.access_tokens.insert(
        token.into(),
        AccessTokenRecord {
            client_id: state.config.clients[0].client_id.clone(),
            user: state
                .users
                .lookup_user(&state.config.users[0].username)
                .unwrap(),
            scopes: vec!["openid".into()],
            auth_time: now,
            login_at: now,
            issued_at: now,
            expires_at: now + 60,
        },
    );
    assert_eq!(
        create(
            &router,
            "expired-service-token",
            false,
            json!({"samAccount":"denied","email":"d@example.test"})
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        create(
            &router,
            token,
            false,
            json!({"samAccount":"denied","email":"d@example.test"})
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let service = service_token(&router).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT}:{TEST_SECRET}"))
    );
    for path in ["introspect", "revoke"] {
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/oauth2/sps/oauth/oauth20/{path}"))
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("token={service}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        if path == "introspect" {
            assert_eq!(json_body(res).await["active"], true);
        }
    }
    assert_eq!(
        create(
            &router,
            &service,
            false,
            json!({"samAccount":"denied","email":"d@example.test"})
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    for scope in ["openid", "admin.provision%20openid", ""] {
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(TOKEN)
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=client_credentials&scope={scope}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(res).await["error"], "invalid_scope");
    }
}

#[tokio::test]
async fn csrf_captcha_password_confirmation_and_replay_are_enforced() {
    let (_, router) = app("");
    let token = service_token(&router).await;
    assert_eq!(
        create(
            &router,
            &token,
            false,
            json!({"samAccount":"otpcheck","email":"o@example.test"})
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let (html, cookies) = get_form(&router, RESET).await;
    let res = submit(
        &router,
        RESET,
        "wrong=browser",
        &html,
        &[("stage", "request_otp"), ("username", "otpcheck")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("flow_id", &input(&html, "flow_id"))
        .append_pair("captcha", "99999")
        .append_pair("stage", "request_otp")
        .append_pair("username", "otpcheck")
        .finish();
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(RESET)
                .header(header::COOKIE, &cookies)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("CAPTCHA không đúng"));
    assert_eq!(
        mailbox(&router, &token).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (html, cookies) = get_form(&router, RESET).await;
    let res = submit(
        &router,
        RESET,
        &cookies,
        &html,
        &[("stage", "request_otp"), ("username", "otpcheck")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let cookies = cookie(&res);
    let html = body(res).await;
    let inbox = mailbox(&router, &token).await;
    let code = inbox["messages"].as_array().unwrap().last().unwrap()["otp"]
        .as_str()
        .unwrap()
        .to_owned();
    let first = if code.as_bytes()[0] == b'0' { '1' } else { '0' };
    let bad = format!("{first}{}", &code[1..]);
    let res = submit(
        &router,
        RESET,
        &cookies,
        &html,
        &[
            ("stage", "set_password"),
            ("otp", &bad),
            ("new_password", "CorrectPassword@123"),
            ("confirm_password", "CorrectPassword@123"),
        ],
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let cookies = cookie(&res);
    let html = body(res).await;
    let res = submit(
        &router,
        RESET,
        &cookies,
        &html,
        &[
            ("stage", "set_password"),
            ("otp", &code),
            ("new_password", "CorrectPassword@123"),
            ("confirm_password", "DifferentPassword@123"),
        ],
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let cookies = cookie(&res);
    let html = body(res).await;
    let fields = [
        ("stage", "set_password"),
        ("otp", code.as_str()),
        ("new_password", "CorrectPassword@123"),
        ("confirm_password", "CorrectPassword@123"),
    ];
    assert_eq!(
        submit(&router, RESET, &cookies, &html, &fields)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        submit(&router, RESET, &cookies, &html, &fields)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn otp_expiry_cooldown_and_attempt_limit_work() {
    use ttcp_sso_mock::models::now_epoch_secs;
    let (state, router) = app("");
    let token = service_token(&router).await;
    assert_eq!(
        create(
            &router,
            &token,
            false,
            json!({"samAccount":"expiry","email":"e@example.test"})
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let (html, cookies) = get_form(&router, RESET).await;
    let res = submit(
        &router,
        RESET,
        &cookies,
        &html,
        &[("stage", "request_otp"), ("username", "expiry")],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let otp_cookie = cookie(&res);
    let otp_html = body(res).await;
    let inbox = mailbox(&router, &token).await;
    let code = inbox["messages"].as_array().unwrap().last().unwrap()["otp"]
        .as_str()
        .unwrap()
        .to_owned();
    let (html, cookies) = get_form(&router, RESET).await;
    assert_eq!(
        submit(
            &router,
            RESET,
            &cookies,
            &html,
            &[("stage", "request_otp"), ("username", "expiry")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut otp = state.accounts.reset_otps.get(&"expiry".to_owned()).unwrap();
    otp.expires_at = now_epoch_secs().saturating_sub(1);
    state.accounts.reset_otps.insert("expiry".into(), otp);
    let fields = [
        ("stage", "set_password"),
        ("otp", code.as_str()),
        ("new_password", "CorrectPassword@123"),
        ("confirm_password", "CorrectPassword@123"),
    ];
    assert_eq!(
        submit(&router, RESET, &otp_cookie, &otp_html, &fields)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(state
        .accounts
        .reset_otps
        .get(&"expiry".to_owned())
        .is_none());
    state.accounts.otp_cooldown.invalidate(&"expiry".to_owned());
    let (html, cookies) = get_form(&router, RESET).await;
    let res = submit(
        &router,
        RESET,
        &cookies,
        &html,
        &[("stage", "request_otp"), ("username", "expiry")],
    )
    .await;
    let mut cookies = cookie(&res);
    let mut html = body(res).await;
    let mut otp = state.accounts.reset_otps.get(&"expiry".to_owned()).unwrap();
    otp.digest = vec![0; 32];
    state.accounts.reset_otps.insert("expiry".into(), otp);
    for _ in 0..5 {
        let res = submit(
            &router,
            RESET,
            &cookies,
            &html,
            &[
                ("stage", "set_password"),
                ("otp", "123456"),
                ("new_password", "CorrectPassword@123"),
                ("confirm_password", "CorrectPassword@123"),
            ],
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        cookies = cookie(&res);
        html = body(res).await;
    }
    assert!(state
        .accounts
        .reset_otps
        .get(&"expiry".to_owned())
        .is_none());
}

#[tokio::test]
async fn existing_users_can_change_password_without_rewriting_yaml() {
    let (state, router) = app("");
    let old = state.config.users[0].clone();
    let (html, cookies) = get_form(&router, CHANGE).await;
    let res = submit(
        &router,
        CHANGE,
        &cookies,
        &html,
        &[
            ("username", &old.username),
            ("current_password", &old.password),
            ("new_password", "ChangedLegacyPassword@123"),
            ("confirm_password", "ChangedLegacyPassword@123"),
        ],
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        authorize(&router, &state.config, &old.username, &old.password)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        authorize(
            &router,
            &state.config,
            &old.username,
            "ChangedLegacyPassword@123"
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(state.config.users[0].password, old.password);
}

#[tokio::test]
async fn duplicate_creation_is_atomic_and_public_registration_cannot_use_admin_prefix() {
    let (_, router) = app("");
    let token = service_token(&router).await;
    let payload = json!({"samAccount":"parallel","email":"p@example.test"});
    let (first, second) = tokio::join!(
        create(&router, &token, false, payload.clone()),
        create(&router, &token, false, payload)
    );
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [201, 409]);
    assert_eq!(
        mailbox(&router, &token).await["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let res=router.oneshot(Request::builder().method("POST").uri("/api/register").header(header::CONTENT_TYPE,"application/json")
        .body(Body::from(json!({"username":"admin.bypass","name":"Mock User","birthday":"1990-01-01","email":"p@example.test"}).to_string())).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn simulated_upstream_errors_have_request_ids_and_leave_no_accounts() {
    for (status, error) in [(500, "internal_error"), (503, "service_unavailable")] {
        let (state, router) = app(&format!("  simulate_error_status: {status}"));
        let token = service_token(&router).await;
        let res = create(
            &router,
            &token,
            false,
            json!({"samAccount":"serviceerror","email":"e@example.test"}),
        )
        .await;
        assert_eq!(res.status().as_u16(), status);
        let doc = json_body(res).await;
        assert_eq!(doc["error"], error);
        assert!(doc["error_description"]
            .as_str()
            .unwrap()
            .contains("request_id="));
        assert!(state.accounts.snapshot("serviceerror").is_none());
    }
}

#[tokio::test]
async fn malformed_json_and_cross_origin_password_posts_are_rejected_safely() {
    let (_, router) = app("");
    let token = service_token(&router).await;
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin-api/v1/users")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{invalid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(res).await["error"], "invalid_request");
    let (html, cookies) = get_form(&router, RESET).await;
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("flow_id", &input(&html, "flow_id"))
        .append_pair("captcha", &captcha(&html))
        .append_pair("username", "somebody")
        .append_pair("stage", "request_otp")
        .finish();
    for bad_origin in ["https://attacker.invalid", "null"] {
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(RESET)
                    .header(header::ORIGIN, bad_origin)
                    .header(header::COOKIE, &cookies)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(encoded.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    let res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOKEN)
                .header(
                    header::AUTHORIZATION,
                    axum::http::HeaderValue::from_bytes("bááááááá".as_bytes()).unwrap(),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=client_credentials"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn disabling_new_account_api_preserves_legacy_password_grants() {
    let (state, _) = app("");
    let mut config = state.config.clone();
    config.account_api.enabled = false;
    let mut user = config.users[0].clone();
    user.username = "admin.legacy".into();
    user.sub = "admin.legacy".into();
    let password = user.password.clone();
    config.users.push(user);
    let mobile = config
        .clients
        .iter()
        .find(|c| c.allow_password_grant)
        .unwrap()
        .clone();
    let state = AppState::new(config, KEYS.get().unwrap().clone());
    let router = build_router(state);
    let mut payload = url::form_urlencoded::Serializer::new(String::new());
    payload
        .append_pair("grant_type", "password")
        .append_pair("client_id", &mobile.client_id)
        .append_pair("username", "admin.legacy")
        .append_pair("password", &password)
        .append_pair("scope", "openid");
    if let Some(secret) = mobile.client_secret {
        payload.append_pair("client_secret", &secret);
    }
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOKEN)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(payload.finish()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        create(
            &router,
            "anything",
            false,
            json!({"samAccount":"disabled","email":"d@example.test"})
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn admin_password_age_is_per_account_and_new_accounts_have_no_citizen_id() {
    let path =
        std::env::temp_dir().join(format!("ttcp-admin-age-{}.json", random_opaque_token(12)));
    let extra = format!(
        "  data_path: {}",
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let (_, router) = app(&extra);
    let token = service_token(&router).await;
    assert_eq!(
        create(
            &router,
            &token,
            true,
            json!({"samAccount":"expiry","email":"e@example.test"})
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    set_password(&router, &token, "admin.expiry", "ExpiryPassword@123").await;
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let account = &mut saved["accounts"]["admin.expiry"];
    assert_eq!(
        account["password_expires_at"].as_u64().unwrap()
            - account["password_set_at"].as_u64().unwrap(),
        365 * 24 * 60 * 60
    );
    assert_eq!(account["user"]["sub"], "admin.expiry");
    assert!(account["user"]["citizen_pid"].is_null());
    assert!(account["user"]["personal_id"].is_null());
    account["password_expires_at"] =
        json!(ttcp_sso_mock::models::now_epoch_secs().saturating_sub(1));
    std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let (state, router) = app(&extra);
    assert_eq!(
        authorize(&router, &state.config, "admin.expiry", "ExpiryPassword@123")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn failed_persistence_does_not_create_account_or_mail_and_retry_succeeds() {
    let parent =
        std::env::temp_dir().join(format!("ttcp-store-blocker-{}", random_opaque_token(12)));
    std::fs::write(&parent, b"not a directory").unwrap();
    let path = parent.join("accounts.json");
    let extra = format!(
        "  data_path: {}",
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let (state, router) = app(&extra);
    let token = service_token(&router).await;
    let payload = json!({"samAccount":"retryme","email":"r@example.test"});
    let res = create(&router, &token, false, payload.clone()).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error = json_body(res).await;
    assert_eq!(error["error"], "internal_error");
    assert!(error["error_description"]
        .as_str()
        .unwrap()
        .contains("request_id="));
    assert!(state.accounts.snapshot("retryme").is_none());
    assert_eq!(mailbox(&router, &token).await["messages"], json!([]));
    std::fs::remove_file(&parent).unwrap();
    std::fs::create_dir(&parent).unwrap();
    assert_eq!(
        create(&router, &token, false, payload).await.status(),
        StatusCode::CREATED
    );
    std::fs::write(&path, b"invalid account database").unwrap();
    assert!(ttcp_sso_mock::accounts::AccountService::load(&state.config).is_err());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(parent).unwrap();
}
