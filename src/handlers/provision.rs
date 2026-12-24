use axum::{
    extract::{rejection::JsonRejection, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::accounts::{
    hash_password, mail_message, provisioned_user, ManagedAccount, ServiceToken, SERVICE_TOKEN_AGE,
};
use crate::crypto::random_opaque_token;
use crate::models::{attach_no_store_headers, now_epoch_secs, oauth_json_error};
use crate::store::AppState;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAccountRequest {
    sam_account: String,
    email: String,
    display_name: Option<String>,
}

pub fn internal_error(status: StatusCode) -> Response {
    let id = random_opaque_token(12);
    let code = if status == StatusCode::SERVICE_UNAVAILABLE {
        "service_unavailable"
    } else {
        "internal_error"
    };
    oauth_json_error(
        status,
        code,
        format!("Account service unavailable; request_id={id}"),
        None,
    )
}

pub fn service_token(state: &Arc<AppState>, grant: &str, scope: Option<&str>) -> Response {
    if grant != "client_credentials" {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "This client only supports client_credentials",
            None,
        );
    }
    let scopes: Vec<&str> = scope.unwrap_or("").split_whitespace().collect();
    if scopes != ["admin.provision"] {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "The admin.provision scope is required",
            None,
        );
    }
    let token = random_opaque_token(32);
    state.accounts.service_tokens.insert(
        token.clone(),
        ServiceToken {
            expires_at: now_epoch_secs().saturating_add(SERVICE_TOKEN_AGE),
        },
    );
    let mut res = Json(json!({"access_token": token, "scope": "admin.provision", "token_type": "bearer", "expires_in": SERVICE_TOKEN_AGE})).into_response();
    attach_no_store_headers(&mut res);
    res
}

#[allow(clippy::result_large_err)]
pub fn require_provisioner(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if !state.config.account_api.enabled {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, token)| token.trim())
        .filter(|t| !t.is_empty());
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 || token.is_none() {
        return Err(oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "A valid bearer token is required",
            None,
        ));
    }
    let token = token.unwrap_or("");
    if let Some(record) = state.accounts.service_tokens.get(token) {
        if now_epoch_secs() < record.expires_at {
            if let Some(status) = state.config.account_api.simulate_error_status {
                return Err(internal_error(
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                ));
            }
            return Ok(());
        }
        state.accounts.service_tokens.invalidate(token);
    }
    if state.store.get_access_token(token).is_some() {
        return Err(oauth_json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "The token does not belong to ttcp-admin-provisioner",
            None,
        ));
    }
    Err(oauth_json_error(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "Token is missing, invalid, or expired",
        None,
    ))
}

pub async fn create_admin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateAccountRequest>, JsonRejection>,
) -> Response {
    create(state, headers, payload, true).await
}

pub async fn create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateAccountRequest>, JsonRejection>,
) -> Response {
    create(state, headers, payload, false).await
}

async fn create(
    state: Arc<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateAccountRequest>, JsonRejection>,
    admin: bool,
) -> Response {
    if let Err(res) = require_provisioner(&state, &headers) {
        return res;
    }
    let Ok(Json(input)) = payload else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Expected JSON with only samAccount, email, and optional displayName",
            None,
        );
    };
    let username = match normalize_username(&input.sam_account, admin) {
        Ok(name) => name,
        Err(message) => {
            return oauth_json_error(StatusCode::BAD_REQUEST, "invalid_request", message, None)
        }
    };
    if input.email.len() > 254 || input.email.parse::<email_address::EmailAddress>().is_err() {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "email must be a valid address of at most 254 characters",
            None,
        );
    }
    let display = input.display_name.as_deref().unwrap_or("").trim();
    if display.chars().count() > 100 || display.chars().any(char::is_control) {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "displayName must be at most 100 characters without control characters",
            None,
        );
    }
    let display = if display.is_empty() {
        username.clone()
    } else {
        display.to_owned()
    };
    let _lock = state.identity_mutation.lock().await;
    if state.users.username_exists(&username) || state.accounts.snapshot(&username).is_some() {
        return oauth_json_error(
            StatusCode::CONFLICT,
            "account_exists",
            "The account already exists",
            None,
        );
    }
    if state.config.account_api.simulate_mail_failure {
        return oauth_json_error(
            StatusCode::BAD_GATEWAY,
            "mail_failed",
            "Invitation could not be sent; account creation was rolled back",
            None,
        );
    }
    let hash = match hash_password(random_opaque_token(48)).await {
        Ok(hash) => hash,
        Err(_) => return internal_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let mut url = match url::Url::parse(&state.config.server.public_base_url) {
        Ok(url) => url,
        Err(_) => return internal_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    url.set_path("/mga/sps/authsvc/policy/ttcpPwReset");
    url.set_query(None);
    url.query_pairs_mut().append_pair("username", &username);
    let mut mail = mail_message("invitation", &username, &input.email);
    mail.subject = "Mời thiết lập mật khẩu tài khoản SSO TTCP".into();
    mail.body = format!("Tài khoản: {username}\nĐặt mật khẩu: {url}\nThư mời không chứa mật khẩu; mã OTP sẽ được gửi khi yêu cầu đặt mật khẩu.");
    mail.setup_url = Some(url.to_string());
    let user = provisioned_user(username.clone(), input.email.clone(), display);
    let account = ManagedAccount {
        user,
        provisioned: true,
        admin,
        password_hash: hash,
        password_set_at: None,
        password_expires_at: None,
    };
    if state.accounts.create(account, mail).is_err() {
        return internal_error(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut res = (StatusCode::CREATED,Json(json!({"username":username,"email":input.email,"groups":if admin {vec!["ttcp-admins"]} else {vec![]},"passwordSetup":"email_link"}))).into_response();
    attach_no_store_headers(&mut res);
    res
}

fn normalize_username(raw: &str, admin: bool) -> Result<String, &'static str> {
    let normalized = raw.to_ascii_lowercase();
    let base = if admin {
        normalized.strip_prefix("admin.").unwrap_or(&normalized)
    } else {
        &normalized
    };
    if !admin && normalized.starts_with("admin.") {
        return Err("User accounts cannot use the admin. prefix");
    }
    if base.is_empty()
        || base.len() > if admin { 58 } else { 64 }
        || !base.as_bytes()[0].is_ascii_alphanumeric()
        || base.ends_with('.')
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("samAccount must start with an ASCII letter or digit, contain only letters, digits, . _ -, not end with a dot, and meet the length limit");
    }
    Ok(if admin {
        format!("admin.{base}")
    } else {
        normalized
    })
}

pub async fn mailbox(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = require_provisioner(&state, &headers) {
        return res;
    }
    let mut res = Json(json!({"messages":state.accounts.mailbox(),"transport":"mock_outbox"}))
        .into_response();
    attach_no_store_headers(&mut res);
    res
}
