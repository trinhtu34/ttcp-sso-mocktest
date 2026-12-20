use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::handlers::html_escape;
use crate::models::attach_no_store_headers;
use crate::store::AppState;

#[derive(Debug, Deserialize)]
pub struct LogoutQuery {
    pub redirect_uri: Option<String>,
}

/// WebSEAL `/pkmslogout`: clears SSO session cookie and validates optional `redirect_uri`.
pub async fn pkmslogout(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<LogoutQuery>,
) -> Response {
    state.metrics.logouts.fetch_add(1, Ordering::Relaxed);

    let cookie_name = &state.config.server.cookie_name;
    if let Some(existing) = jar.get(cookie_name) {
        state.store.sso_sessions.remove(existing.value());
    }

    let removal_cookie = Cookie::build((cookie_name.clone(), ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.config.server.cookie_secure)
        .build();
    let updated_jar = jar.remove(removal_cookie);

    if let Some(target) = query.redirect_uri.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !state.config.is_logout_redirect_allowed(target) {
            let body = format!(
                "<!doctype html><html><body style='font-family:sans-serif;padding:2rem'>\
                 <h2>Lỗi đăng xuất WebSEAL (invalid_redirect_uri)</h2>\
                 <p><code>redirect_uri={}</code> không nằm trong <code>logout_allowed_redirect_uris</code>.</p>\
                 </body></html>",
                html_escape(target)
            );
            let mut res = (StatusCode::BAD_REQUEST, Html(body)).into_response();
            attach_no_store_headers(&mut res);
            return (updated_jar, res).into_response();
        }
        let mut res = Redirect::to(target).into_response();
        attach_no_store_headers(&mut res);
        return (updated_jar, res).into_response();
    }

    let mut res = Html(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><title>TTCP SSO Mock - Đăng xuất</title></head>\
         <body style='font-family:sans-serif;max-width:520px;margin:4rem auto;padding:2rem;border:1px solid #ddd;border-radius:8px'>\
         <h2>Đã đăng xuất khỏi SSO TTCP (Mock)</h2>\
         <p>Phiên làm việc tại trung tâm SSO đã được hủy thành công qua <code>/pkmslogout</code>.</p>\
         </body></html>",
    )
    .into_response();
    attach_no_store_headers(&mut res);
    (updated_jar, res).into_response()
}
