use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::sync::Arc;

use crate::crypto::constant_time_eq;
use crate::models::attach_no_store_headers;
use crate::store::AppState;

const HEADER_IBM_CLIENT_ID: &str = "X-IBM-Client-Id";
const HEADER_IBM_CLIENT_SECRET: &str = "X-IBM-Client-Secret";

/// Emulates IBM API Gateway enforcement on `/ttcp/oauth2/...` backchannel routes.
pub async fn api_gateway_guard(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let gw = &state.config.api_gateway;

    if let Some(status_code) = gw.simulate_error_status {
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
        let mut res = (
            status,
            Json(json!({
                "httpCode": status.as_u16().to_string(),
                "httpMessage": status.canonical_reason().unwrap_or("Gateway Error"),
                "moreInformation": "Simulated API Gateway upstream failure"
            })),
        )
            .into_response();
        attach_no_store_headers(&mut res);
        return res;
    }

    if gw.enabled {
        let req_id = request
            .headers()
            .get(HEADER_IBM_CLIENT_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let req_secret = request
            .headers()
            .get(HEADER_IBM_CLIENT_SECRET)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");

        let id_ok = !req_id.is_empty()
            && constant_time_eq(req_id.as_bytes(), gw.client_id.as_bytes());
        let secret_ok = !req_secret.is_empty()
            && constant_time_eq(req_secret.as_bytes(), gw.client_secret.as_bytes());

        if !id_ok || !secret_ok {
            let mut res = (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "httpCode": "401",
                    "httpMessage": "Unauthorized",
                    "moreInformation": "Invalid client id or secret."
                })),
            )
                .into_response();
            attach_no_store_headers(&mut res);
            return res;
        }
    }

    next.run(request).await
}
