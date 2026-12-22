use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::models::{attach_no_store_headers, build_userinfo_payload, oauth_json_error};
use crate::store::AppState;

/// GET/POST `/userinfo`:
/// - Requires an opaque `access_token` (rejects `id_token` and invalid tokens with 401).
/// - Intentionally sends NO CORS headers (Doc v1.1 Section 7.2).
pub async fn userinfo(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    state.metrics.userinfo_calls.fetch_add(1, Ordering::Relaxed);

    let Some(token) = extract_bearer_token(&headers) else {
        let mut res = oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Missing or malformed Bearer access_token",
            None,
        );
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        return res;
    };

    let Some(record) = state.store.get_access_token(token) else {
        let mut res = oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Access token is invalid, expired, revoked, or an ID token was presented",
            None,
        );
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        return res;
    };

    let effective_mode = state
        .config
        .find_client(&record.client_id)
        .and_then(|c| c.userinfo_mode)
        .unwrap_or(state.config.tokens.userinfo_mode);
    let payload = build_userinfo_payload(effective_mode, &record.user, &record.scopes);
    let mut res = Json(payload).into_response();
    attach_no_store_headers(&mut res);
    res
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = raw[7..].trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}
