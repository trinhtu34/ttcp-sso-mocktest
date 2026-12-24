use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::config::ClientConfig;
use crate::crypto::{random_opaque_token, verify_pkce_s256};
use crate::handlers::authenticate_client;
use crate::models::{
    attach_no_store_headers, build_id_token_claims, now_epoch_secs, oauth_json_error,
    AccessTokenRecord, RefreshTokenRecord, ResolvedUser,
};
use crate::store::AppState;

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponseBody {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub id_token: String,
    pub refresh_token: String,
    pub scope: String,
}

pub async fn token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let client = match authenticate_client(
        &state.config,
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        true,
    ) {
        Ok(c) => c.clone(),
        Err(resp) => return resp,
    };

    let grant_type = form.grant_type.as_deref().map(str::trim).unwrap_or("");
    if state.config.account_api.enabled && client.client_id == crate::config::PROVISIONER_CLIENT_ID
    {
        return super::provision::service_token(&state, grant_type, form.scope.as_deref());
    }
    match grant_type {
        "authorization_code" => handle_authorization_code(&state, &client.client_id, &form).await,
        "refresh_token" => handle_refresh_token(&state, &client.client_id, &form).await,
        "password" => handle_password_grant(&state, &client, &form).await,
        _ => oauth_json_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            format!("Unsupported grant_type '{grant_type}'"),
            None,
        ),
    }
}

async fn handle_authorization_code(
    state: &Arc<AppState>,
    client_id: &str,
    form: &TokenForm,
) -> Response {
    let code = form.code.as_deref().map(str::trim).unwrap_or("");
    if code.is_empty() {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing authorization code",
            None,
        );
    }

    let Some(record) = state.store.take_auth_code(code) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Authorization code is missing, expired, or already used",
            None,
        );
    };

    if record.client_id != client_id {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Authorization code was not issued to this client_id",
            None,
        );
    }

    let redirect_uri = form.redirect_uri.as_deref().unwrap_or("");
    if redirect_uri != record.redirect_uri {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri does not match original authorization request",
            None,
        );
    }

    let verifier = form.code_verifier.as_deref().map(str::trim).unwrap_or("");
    if !verify_pkce_s256(verifier, &record.code_challenge) {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid PKCE code_verifier",
            None,
        );
    }

    let now = now_epoch_secs();
    issue_tokens_response(
        state,
        client_id,
        record.user,
        record.scopes,
        record.nonce.as_deref(),
        record.auth_time,
        record.auth_time,
        now,
        false,
        false,
    )
    .await
}

async fn handle_password_grant(
    state: &Arc<AppState>,
    client: &ClientConfig,
    form: &TokenForm,
) -> Response {
    if !client.allow_password_grant {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            format!(
                "Client '{}' is not authorized for grant_type=password",
                client.client_id
            ),
            None,
        );
    }

    let username = form.username.as_deref().map(str::trim).unwrap_or("");
    let password = form.password.as_deref().unwrap_or("");
    if username.is_empty() || password.is_empty() {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing username or password",
            None,
        );
    }

    let managed_admin = state
        .accounts
        .snapshot(username)
        .is_some_and(|a| a.provisioned && a.admin);
    if managed_admin
        || (state.config.account_api.enabled && username.to_ascii_lowercase().starts_with("admin."))
    {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Admin accounts require Authorization Code with PKCE",
            None,
        );
    }

    let raw_scope = form
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openid");
    let scopes: Vec<String> = raw_scope.split_whitespace().map(str::to_string).collect();
    if !scopes.iter().any(|s| s == "openid") {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "Scope must include 'openid'",
            None,
        );
    }
    for s in &scopes {
        if !client.allowed_scopes.iter().any(|allowed| allowed == s) {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                format!(
                    "Scope '{s}' is not granted to client '{}'",
                    client.client_id
                ),
                None,
            );
        }
    }

    let Some(user) = state.authenticate_user(username, password).await else {
        state.metrics.logins_failed.fetch_add(1, Ordering::Relaxed);
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid username or password",
            None,
        );
    };
    state
        .metrics
        .logins_succeeded
        .fetch_add(1, Ordering::Relaxed);

    let now = now_epoch_secs();
    issue_tokens_response(
        state,
        &client.client_id,
        user,
        scopes,
        None,
        now,
        now,
        now,
        false,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn issue_tokens_response(
    state: &Arc<AppState>,
    client_id: &str,
    user: ResolvedUser,
    scopes: Vec<String>,
    nonce: Option<&str>,
    auth_time: u64,
    login_at: u64,
    now: u64,
    omit_profile_claims: bool,
    is_refresh: bool,
) -> Response {
    let claims = build_id_token_claims(
        &state.config.server.issuer,
        client_id,
        &user,
        &scopes,
        nonce,
        auth_time,
        now,
        state.config.tokens.id_token_ttl_secs,
        omit_profile_claims,
    );

    let keys = state.keys.clone();
    let id_token = match tokio::task::spawn_blocking(move || keys.sign_rs256_jwt(&claims)).await {
        Ok(Ok(jwt)) => jwt,
        Ok(Err(_)) | Err(_) => {
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to sign ID token",
                None,
            );
        }
    };

    let access_token = random_opaque_token(32);
    let refresh_token = random_opaque_token(32);

    state.store.access_tokens.insert(
        access_token.clone(),
        AccessTokenRecord {
            client_id: client_id.to_string(),
            user: user.clone(),
            scopes: scopes.clone(),
            auth_time,
            login_at,
            issued_at: now,
            expires_at: now.saturating_add(state.config.tokens.access_token_ttl_secs),
        },
    );

    state.store.refresh_tokens.insert(
        refresh_token.clone(),
        RefreshTokenRecord {
            client_id: client_id.to_string(),
            user,
            scopes: scopes.clone(),
            auth_time,
            login_at,
            expires_at: now.saturating_add(state.config.tokens.refresh_token_ttl_secs),
        },
    );

    if is_refresh {
        state
            .metrics
            .tokens_refreshed
            .fetch_add(1, Ordering::Relaxed);
    } else {
        state.metrics.tokens_issued.fetch_add(1, Ordering::Relaxed);
    }

    let mut res = (
        StatusCode::OK,
        Json(TokenResponseBody {
            access_token,
            token_type: "Bearer",
            expires_in: state.config.tokens.access_token_ttl_secs,
            id_token,
            refresh_token,
            scope: scopes.join(" "),
        }),
    )
        .into_response();
    attach_no_store_headers(&mut res);
    res
}

async fn handle_refresh_token(
    state: &Arc<AppState>,
    client_id: &str,
    form: &TokenForm,
) -> Response {
    let rt = form.refresh_token.as_deref().map(str::trim).unwrap_or("");
    if rt.is_empty() {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing refresh_token",
            None,
        );
    }

    let Some(existing) = state.store.get_refresh_token(rt) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Refresh token is invalid, expired, or revoked",
            None,
        );
    };

    if existing.client_id != client_id {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Refresh token does not belong to this client_id",
            None,
        );
    }

    // Rotate refresh token once ownership is confirmed.
    state.store.refresh_tokens.remove(rt);

    let now = now_epoch_secs();
    let omit_profile = if !state.config.tokens.omit_profile_claims_on_refresh {
        false
    } else if state.config.tokens.refresh_profile_window_secs == 0 {
        true
    } else {
        now.saturating_sub(existing.login_at) >= state.config.tokens.refresh_profile_window_secs
    };

    issue_tokens_response(
        state,
        client_id,
        existing.user,
        existing.scopes,
        None,
        existing.auth_time,
        existing.login_at,
        now,
        omit_profile,
        true,
    )
    .await
}
