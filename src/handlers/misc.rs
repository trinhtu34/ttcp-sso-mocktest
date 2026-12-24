use axum::extract::State;
use axum::response::{Html, IntoResponse};
use axum::Json;
use serde_json::json;
use std::sync::Arc;

use crate::store::AppState;

pub async fn self_service_pw_change() -> impl IntoResponse {
    Html(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><title>TTCP SSO Mock - Đổi mật khẩu</title></head>\
         <body style='font-family:sans-serif;max-width:520px;margin:4rem auto;padding:2rem;border:1px solid #ddd;border-radius:8px'>\
         <h2>Tự phục vụ đổi mật khẩu SSO TTCP (Mock)</h2>\
         <p>Đây là trang giả lập cho endpoint <code>/mga/sps/authsvc/policy/ttcpPwChange</code>.</p>\
         </body></html>",
    )
}

pub async fn self_service_pw_reset() -> impl IntoResponse {
    Html(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><title>TTCP SSO Mock - Quên mật khẩu</title></head>\
         <body style='font-family:sans-serif;max-width:520px;margin:4rem auto;padding:2rem;border:1px solid #ddd;border-radius:8px'>\
         <h2>Tự phục vụ đặt lại mật khẩu SSO TTCP (Mock)</h2>\
         <p>Đây là trang giả lập cho endpoint <code>/mga/sps/authsvc/policy/ttcpPwReset</code>.</p>\
         </body></html>",
    )
}

pub async fn healthz(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "account_api_enabled": state.config.account_api.enabled,
        "issuer": state.config.server.issuer,
        "kid": state.keys.kid,
    }))
}

pub async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.metrics_snapshot())
}
