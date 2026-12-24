use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use url::Url;

use crate::config::{AppConfig, ClientConfig, StaticUserConfig};
use crate::crypto::random_opaque_token;
use crate::handlers::html_escape;
use crate::models::{
    attach_no_store_headers, now_epoch_secs, AuthCodeRecord, ResolvedUser, SsoSessionRecord,
};
use crate::store::AppState;

#[derive(Debug, Deserialize, Default)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub response_mode: Option<String>,
    pub prompt: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizePostForm {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub response_mode: Option<String>,
    pub prompt: Option<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub quick_username: String,
}

impl From<&AuthorizePostForm> for AuthorizeQuery {
    fn from(f: &AuthorizePostForm) -> Self {
        Self {
            response_type: f.response_type.clone(),
            client_id: f.client_id.clone(),
            redirect_uri: f.redirect_uri.clone(),
            scope: f.scope.clone(),
            state: f.state.clone(),
            nonce: f.nonce.clone(),
            code_challenge: f.code_challenge.clone(),
            code_challenge_method: f.code_challenge_method.clone(),
            response_mode: f.response_mode.clone(),
            prompt: f.prompt.clone(),
        }
    }
}

pub(crate) struct ValidatedAuthorize<'a> {
    pub(crate) client: &'a ClientConfig,
    pub(crate) redirect_uri: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) raw_scope: String,
    pub(crate) state_param: String,
    pub(crate) nonce: Option<String>,
    pub(crate) code_challenge: String,
    pub(crate) raw_query: AuthorizeQuery,
}

pub(crate) fn serialize_authorize_query(q: &AuthorizeQuery) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, opt) in [
        ("response_type", &q.response_type),
        ("client_id", &q.client_id),
        ("redirect_uri", &q.redirect_uri),
        ("scope", &q.scope),
        ("state", &q.state),
        ("nonce", &q.nonce),
        ("code_challenge", &q.code_challenge),
        ("code_challenge_method", &q.code_challenge_method),
        ("response_mode", &q.response_mode),
        ("prompt", &q.prompt),
    ] {
        if let Some(val) = opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            ser.append_pair(k, val);
        }
    }
    ser.finish()
}

pub async fn get_authorize(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    state
        .metrics
        .authorize_requests
        .fetch_add(1, Ordering::Relaxed);

    let validated = match validate_authorize_request(&state.config, query) {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
    };

    if let Some(session_cookie) = jar.get(&state.config.server.cookie_name) {
        if let Some(session) = state.store.get_sso_session(session_cookie.value()) {
            return issue_code_redirect(&state, &validated, session.user, session.auth_time, None);
        }
    }

    render_login_page(&state, &validated, None, StatusCode::OK)
}

pub async fn post_authorize(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Form(form): Form<AuthorizePostForm>,
) -> Response {
    let query = AuthorizeQuery::from(&form);
    let validated = match validate_authorize_request(&state.config, query) {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
    };

    let quick = form.quick_username.trim();
    let user_opt = if !quick.is_empty() && state.config.server.allow_quick_login {
        state.lookup_quick_user(quick)
    } else {
        state
            .authenticate_user(form.username.trim(), &form.password)
            .await
    };

    let Some(user) = user_opt else {
        state.metrics.logins_failed.fetch_add(1, Ordering::Relaxed);
        return render_login_page(
            &state,
            &validated,
            Some("Sai tên đăng nhập hoặc mật khẩu."),
            StatusCode::UNAUTHORIZED,
        );
    };

    state
        .metrics
        .logins_succeeded
        .fetch_add(1, Ordering::Relaxed);

    login_and_issue_code_redirect(&state, &validated, user, jar)
}

pub(crate) fn login_and_issue_code_redirect(
    state: &Arc<AppState>,
    validated: &ValidatedAuthorize<'_>,
    user: ResolvedUser,
    jar: CookieJar,
) -> Response {
    let now = now_epoch_secs();
    let session_id = random_opaque_token(24);
    state.store.sso_sessions.insert(
        session_id.clone(),
        SsoSessionRecord {
            user: user.clone(),
            auth_time: now,
            expires_at: now.saturating_add(state.config.tokens.sso_session_ttl_secs),
        },
    );

    let cookie = Cookie::build((state.config.server.cookie_name.clone(), session_id))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.config.server.cookie_secure)
        .build();
    let updated_jar = jar.add(cookie);

    issue_code_redirect(state, validated, user, now, Some(updated_jar))
}

fn issue_code_redirect(
    state: &Arc<AppState>,
    validated: &ValidatedAuthorize<'_>,
    user: ResolvedUser,
    auth_time: u64,
    jar: Option<CookieJar>,
) -> Response {
    let now = now_epoch_secs();
    let code = random_opaque_token(24);
    state.store.auth_codes.insert(
        code.clone(),
        AuthCodeRecord {
            client_id: validated.client.client_id.clone(),
            redirect_uri: validated.redirect_uri.clone(),
            scopes: validated.scopes.clone(),
            nonce: validated.nonce.clone(),
            code_challenge: validated.code_challenge.clone(),
            user,
            auth_time,
            expires_at: now.saturating_add(state.config.tokens.auth_code_ttl_secs),
        },
    );

    let Ok(mut target) = Url::parse(&validated.redirect_uri) else {
        return authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            None,
            "Invalid redirect_uri format",
        );
    };
    target
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &validated.state_param);

    let mut redirect_resp = Redirect::to(target.as_str()).into_response();
    attach_no_store_headers(&mut redirect_resp);

    match jar {
        Some(j) => (j, redirect_resp).into_response(),
        None => redirect_resp,
    }
}

#[allow(clippy::result_large_err)]
pub(crate) fn validate_authorize_request<'a>(
    config: &'a AppConfig,
    q: AuthorizeQuery,
) -> Result<ValidatedAuthorize<'a>, Response> {
    let client_id = q.client_id.as_deref().map(str::trim).unwrap_or("");
    if client_id.is_empty() {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            Some("FBTOAU203E"),
            "Missing required parameter [client_id]",
        ));
    }
    let Some(client) = config.find_client(client_id) else {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            Some("FBTOAU203E"),
            "Unknown client_id",
        ));
    };

    let redirect_uri = q.redirect_uri.as_deref().unwrap_or("");
    if redirect_uri.is_empty() || !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            None,
            "redirect_uri does not match any registered URI for this client (exact match required)",
        ));
    }

    if let Some(prompt_raw) = q.prompt.as_deref() {
        if prompt_raw
            .split_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("login"))
        {
            return Err(authorize_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("FBTAUT022E"),
                "prompt=login is not allowed on TTCP SSO (FBTAUT022E)",
            ));
        }
    }

    let state_param = q.state.as_deref().unwrap_or("").trim().to_string();
    if state_param.is_empty() {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("FBTOAU202E"),
            "Missing required parameter [state] (FBTOAU202E)",
        ));
    }

    let response_type = q.response_type.as_deref().map(str::trim).unwrap_or("");
    if response_type != "code" {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            None,
            "Only response_type=code is supported",
        ));
    }

    if let Some(mode) = q
        .response_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if mode != "query" {
            return Err(authorize_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                None,
                "Only response_mode=query is supported (fragment is disabled)",
            ));
        }
    }

    let raw_scope = q.scope.as_deref().unwrap_or("").trim().to_string();
    let scopes: Vec<String> = raw_scope.split_whitespace().map(str::to_string).collect();
    if !scopes.iter().any(|s| s == "openid") {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            None,
            "Scope must include 'openid'",
        ));
    }
    for s in &scopes {
        if !client.allowed_scopes.iter().any(|allowed| allowed == s) {
            return Err(authorize_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                None,
                format!("Scope '{s}' is not granted to client '{client_id}'"),
            ));
        }
    }

    let code_challenge = q.code_challenge.as_deref().map(str::trim).unwrap_or("");
    let method = q
        .code_challenge_method
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    if code_challenge.is_empty() || method != "S256" {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            None,
            "PKCE S256 (code_challenge and code_challenge_method=S256) is required",
        ));
    }

    let nonce = q
        .nonce
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if config.tokens.require_nonce && nonce.is_none() {
        return Err(authorize_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            None,
            "Missing required parameter [nonce]",
        ));
    }

    Ok(ValidatedAuthorize {
        client,
        redirect_uri: redirect_uri.to_string(),
        scopes,
        raw_scope,
        state_param,
        nonce,
        code_challenge: code_challenge.to_string(),
        raw_query: q,
    })
}

pub(crate) fn authorize_error(
    status: StatusCode,
    error: &'static str,
    code: Option<&'static str>,
    description: impl Into<String>,
) -> Response {
    let desc = description.into();
    let code_line = code
        .map(|c| {
            format!(
                "<p><strong>Mã lỗi TTCP:</strong> <code>{}</code></p>",
                html_escape(c)
            )
        })
        .unwrap_or_default();
    let html = format!(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><title>TTCP SSO Mock - Lỗi</title></head>\
         <body style='font-family:sans-serif;max-width:560px;margin:4rem auto;padding:2rem;border:1px solid #e5b4b4;background:#fff8f8;border-radius:8px'>\
         <h2>Yêu cầu đăng nhập không hợp lệ (<code>{}</code>)</h2>\
         {code_line}\
         <p>{}</p>\
         </body></html>",
        html_escape(error),
        html_escape(&desc)
    );
    let mut res = (status, Html(html)).into_response();
    attach_no_store_headers(&mut res);
    if let Some(c) = code {
        if let Ok(val) = HeaderValue::from_str(c) {
            res.headers_mut().insert("X-TTCP-Error-Code", val);
        }
    }
    res
}

fn render_quick_login_button(u: &StaticUserConfig) -> String {
    format!(
        "<button type='submit' name='quick_username' value='{}' formnovalidate \
         style='padding:0.6rem 0.9rem;text-align:left;border:1px solid #cbd5e1;border-radius:6px;background:#f8fafc;cursor:pointer;font-size:0.9rem'>\
         <strong>{}</strong> <span style='color:#64748b'>(acting_as={}, sub={})</span></button>",
        html_escape(&u.username),
        html_escape(&u.display_label),
        html_escape(&u.acting_as),
        html_escape(&u.sub),
    )
}

fn render_login_page(
    state: &AppState,
    validated: &ValidatedAuthorize<'_>,
    error_msg: Option<&str>,
    status: StatusCode,
) -> Response {
    let config = &state.config;
    let err_banner = error_msg
        .map(|m| {
            format!(
                "<div style='padding:0.75rem 1rem;margin-bottom:1rem;border-radius:6px;background:#fee2e2;color:#991b1b;border:1px solid #fecaca'>{}</div>",
                html_escape(m)
            )
        })
        .unwrap_or_default();

    let register_link = if config.server.allow_registration {
        let encoded_query = serialize_authorize_query(&validated.raw_query);
        format!(
            "<div style='margin-top:0.85rem;text-align:center;font-size:0.875rem'>\
             Chưa có tài khoản? <a href='/register?{}' style='color:#b91c1c;font-weight:600;text-decoration:none'>Đăng ký tài khoản mới</a>\
             </div>",
            html_escape(&encoded_query)
        )
    } else {
        String::new()
    };

    let registered = state.users.registered_users_snapshot();
    let quick_buttons = if config.server.allow_quick_login
        && (!registered.is_empty() || !config.users.is_empty())
    {
        let mut btns = String::new();
        if !registered.is_empty() {
            btns.push_str(
                "<div style='margin-top:1.5rem;padding-top:1rem;border-top:1px solid #e5e7eb'>\
                 <p style='margin:0 0 0.75rem;font-size:0.9rem;color:#374151;font-weight:600'>Tài khoản đã đăng ký:</p>\
                 <div style='display:grid;gap:0.5rem'>",
            );
            for u in &registered {
                btns.push_str(&render_quick_login_button(u));
            }
            btns.push_str("</div></div>");
        }
        if !config.users.is_empty() {
            btns.push_str(
                "<div style='margin-top:1.5rem;padding-top:1rem;border-top:1px solid #e5e7eb'>\
                 <p style='margin:0 0 0.75rem;font-size:0.9rem;color:#374151;font-weight:600'>Đăng nhập nhanh tài khoản mẫu:</p>\
                 <div style='display:grid;gap:0.5rem'>",
            );
            for u in &config.users {
                btns.push_str(&render_quick_login_button(u));
            }
            btns.push_str("</div></div>");
        }
        btns
    } else {
        String::new()
    };

    let syn_hint = if config.synthetic_users.enabled {
        format!(
            "<p style='margin-top:1rem;font-size:0.82rem;color:#64748b'>Synthetic k6 user: <code>{}&lt;số&gt;</code> (VD: <code>{}1</code>)</p>",
            html_escape(&config.synthetic_users.prefix),
            html_escape(&config.synthetic_users.prefix)
        )
    } else {
        String::new()
    };

    let q = &validated.raw_query;
    let html = format!(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
         <title>Đăng nhập SSO Thanh tra Chính phủ (Mock)</title></head>\
         <body style='font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;margin:0;padding:2rem 1rem'>\
         <main style='max-width:460px;margin:2rem auto;background:#fff;padding:2rem;border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,0.08)'>\
         <h1 style='font-size:1.25rem;margin:0 0 0.25rem;color:#0f172a'>Cổng xác thực SSO TTCP (Mock)</h1>\
         <p style='margin:0 0 1.25rem;font-size:0.875rem;color:#475569'>Ứng dụng: <code>{}</code> &middot; Scope: <code>{}</code></p>\
         {err_banner}\
         <form method='post' action='/oauth2/sps/oauth/oauth20/authorize'>\
           <input type='hidden' name='response_type' value='{}'>\
           <input type='hidden' name='client_id' value='{}'>\
           <input type='hidden' name='redirect_uri' value='{}'>\
           <input type='hidden' name='scope' value='{}'>\
           <input type='hidden' name='state' value='{}'>\
           <input type='hidden' name='nonce' value='{}'>\
           <input type='hidden' name='code_challenge' value='{}'>\
           <input type='hidden' name='code_challenge_method' value='{}'>\
           <input type='hidden' name='response_mode' value='{}'>\
           <div style='margin-bottom:0.85rem'>\
             <label for='username' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Tên đăng nhập / Số CCCD</label>\
             <input id='username' name='username' type='text' required autocomplete='username' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
           </div>\
           <div style='margin-bottom:1rem'>\
             <label for='password' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Mật khẩu</label>\
             <input id='password' name='password' type='password' required autocomplete='current-password' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
           </div>\
           <button type='submit' style='width:100%;padding:0.65rem;border:none;border-radius:6px;background:#b91c1c;color:#fff;font-weight:600;cursor:pointer'>Đăng nhập</button>\
           {register_link}\
           {quick_buttons}\
         </form>\
         {syn_hint}\
         </main></body></html>",
        html_escape(&validated.client.client_id),
        html_escape(&validated.raw_scope),
        html_escape(q.response_type.as_deref().unwrap_or("")),
        html_escape(&validated.client.client_id),
        html_escape(&validated.redirect_uri),
        html_escape(&validated.raw_scope),
        html_escape(&validated.state_param),
        html_escape(validated.nonce.as_deref().unwrap_or("")),
        html_escape(&validated.code_challenge),
        html_escape(q.code_challenge_method.as_deref().unwrap_or("")),
        html_escape(q.response_mode.as_deref().unwrap_or("")),
    );

    let mut res = (status, Html(html)).into_response();
    attach_no_store_headers(&mut res);
    res
}
