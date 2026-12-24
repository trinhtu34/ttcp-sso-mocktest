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
pub struct RevokeForm {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    state.metrics.revocations.fetch_add(1, Ordering::Relaxed);

    let client = match authenticate_client(
        &state.config,
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        true,
    ) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if let Some(tok) = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if client.client_id == crate::config::PROVISIONER_CLIENT_ID {
            state.accounts.service_tokens.invalidate(tok);
        }
        state.store.revoke_for_client(
            tok,
            &client.client_id,
            form.token_type_hint.as_deref().map(str::trim),
        );
    }

    let mut res = (StatusCode::OK, Json(json!({}))).into_response();
    attach_no_store_headers(&mut res);
    res
}
