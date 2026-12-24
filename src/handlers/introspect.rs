use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::handlers::authenticate_client;
use crate::models::attach_no_store_headers;
use crate::store::AppState;

#[derive(Debug, Deserialize)]
pub struct IntrospectForm {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// RFC 7662 token introspection matching TTCP Section 7.1:
/// tokens minted for a different client_id return `{"active": false}`.
pub async fn introspect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<IntrospectForm>,
) -> Response {
    state.metrics.introspections.fetch_add(1, Ordering::Relaxed);

    let client = match authenticate_client(
        &state.config,
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        false,
    ) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let token = form.token.as_deref().map(str::trim).unwrap_or("");
    let body = if token.is_empty() {
        json!({ "active": false })
    } else if let Some(rec) = state.accounts.service_tokens.get(token) {
        if client.client_id == crate::config::PROVISIONER_CLIENT_ID
            && crate::models::now_epoch_secs() < rec.expires_at
        {
            json!({"active":true,"scope":"admin.provision","client_id":client.client_id,"token_type":"Bearer","exp":rec.expires_at,"iat":rec.expires_at.saturating_sub(crate::accounts::SERVICE_TOKEN_AGE)})
        } else {
            json!({"active":false})
        }
    } else if let Some(rec) = state.store.get_access_token(token) {
        if rec.client_id != client.client_id {
            json!({ "active": false })
        } else {
            let username = rec
                .user
                .preferred_username
                .as_deref()
                .unwrap_or(&rec.user.username);
            json!({
                "active": true,
                "scope": rec.scopes.join(" "),
                "client_id": rec.client_id,
                "username": username,
                "sub": rec.user.sub,
                "acting_as": rec.user.acting_as,
                "token_type": "Bearer",
                "exp": rec.expires_at,
                "iat": rec.issued_at,
                "iss": state.config.server.issuer,
            })
        }
    } else if form.token_type_hint.as_deref() == Some("refresh_token") {
        if let Some(rec) = state.store.get_refresh_token(token) {
            if rec.client_id != client.client_id {
                json!({ "active": false })
            } else {
                let username = rec
                    .user
                    .preferred_username
                    .as_deref()
                    .unwrap_or(&rec.user.username);
                json!({
                    "active": true,
                    "scope": rec.scopes.join(" "),
                    "client_id": rec.client_id,
                    "username": username,
                    "sub": rec.user.sub,
                    "token_type": "refresh_token",
                    "exp": rec.expires_at,
                    "iss": state.config.server.issuer,
                })
            }
        } else {
            json!({ "active": false })
        }
    } else {
        json!({ "active": false })
    };

    let mut res = (StatusCode::OK, Json(body)).into_response();
    attach_no_store_headers(&mut res);
    res
}
