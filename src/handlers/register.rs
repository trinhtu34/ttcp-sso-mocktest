use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::{Form, Json};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::config::AppConfig;
use crate::handlers::authorize::{
    login_and_issue_code_redirect, serialize_authorize_query, validate_authorize_request,
    AuthorizeQuery, ValidatedAuthorize,
};
use crate::handlers::html_escape;
use crate::models::{attach_no_store_headers, oauth_json_error, ResolvedUser};
use crate::store::AppState;
use crate::users::{PublicUserView, RegisterError, RegisterUserInput};

#[derive(Debug, Deserialize)]
pub struct RegisterForm {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, alias = "birthdate")]
    pub birthday: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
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

impl From<&RegisterForm> for AuthorizeQuery {
    fn from(f: &RegisterForm) -> Self {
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

#[derive(Debug, Deserialize)]
pub struct ApiRegisterRequest {
    pub username: String,
    pub name: String,
    #[serde(alias = "birthdate")]
    pub birthday: String,
    pub email: String,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Default)]
struct StickyRegisterValues {
    username: String,
    name: String,
    birthday: String,
    email: String,
}

fn has_oauth_context(q: &AuthorizeQuery) -> bool {
    q.client_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || q.redirect_uri
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
}

pub async fn get_register(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    if !state.config.server.allow_registration {
        return registration_disabled_html();
    }

    let validated = if has_oauth_context(&query) {
        match validate_authorize_request(&state.config, query) {
            Ok(v) => Some(v),
            Err(err_resp) => return err_resp,
        }
    } else {
        None
    };

    render_register_page(
        &state.config,
        validated.as_ref(),
        &StickyRegisterValues::default(),
        None,
        StatusCode::OK,
    )
}

pub async fn post_register(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Form(form): Form<RegisterForm>,
) -> Response {
    if !state.config.server.allow_registration {
        return registration_disabled_html();
    }

    let oauth_query = AuthorizeQuery::from(&form);
    // Validate OAuth2 request parameters before persisting a new user or redirecting.
    let validated = if has_oauth_context(&oauth_query) {
        match validate_authorize_request(&state.config, oauth_query) {
            Ok(v) => Some(v),
            Err(err_resp) => return err_resp,
        }
    } else {
        None
    };

    let sticky = StickyRegisterValues {
        username: form.username.trim().to_string(),
        name: form.name.trim().to_string(),
        birthday: form.birthday.trim().to_string(),
        email: form.email.trim().to_string(),
    };

    let input = RegisterUserInput {
        username: form.username,
        name: form.name,
        birthdate: form.birthday,
        email: form.email,
        password: if form.password.trim().is_empty() {
            None
        } else {
            Some(form.password)
        },
    };

    let outcome = match state.users.register(input) {
        Ok(o) => o,
        Err(RegisterError::Disabled) => return registration_disabled_html(),
        Err(RegisterError::Validation(msg)) => {
            return render_register_page(
                &state.config,
                validated.as_ref(),
                &sticky,
                Some(&msg),
                StatusCode::BAD_REQUEST,
            );
        }
        Err(RegisterError::Conflict(msg)) => {
            return render_register_page(
                &state.config,
                validated.as_ref(),
                &sticky,
                Some(&msg),
                StatusCode::CONFLICT,
            );
        }
        Err(RegisterError::Storage(msg)) => {
            return render_register_page(
                &state.config,
                validated.as_ref(),
                &sticky,
                Some(&msg),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    };

    state
        .metrics
        .registrations_succeeded
        .fetch_add(1, Ordering::Relaxed);

    if let Some(v) = validated.as_ref() {
        state
            .metrics
            .logins_succeeded
            .fetch_add(1, Ordering::Relaxed);
        return login_and_issue_code_redirect(&state, v, ResolvedUser::from(&outcome.user), jar);
    }

    render_register_success_html(&outcome.user, outcome.default_password_used)
}

pub async fn api_register(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApiRegisterRequest>,
) -> Response {
    let input = RegisterUserInput {
        username: req.username,
        name: req.name,
        birthdate: req.birthday,
        email: req.email,
        password: req.password,
    };

    let outcome = match state.users.register(input) {
        Ok(o) => o,
        Err(RegisterError::Disabled) => {
            return oauth_json_error(
                StatusCode::FORBIDDEN,
                "registration_disabled",
                "Account registration is disabled",
                None,
            );
        }
        Err(RegisterError::Validation(msg)) => {
            return oauth_json_error(StatusCode::BAD_REQUEST, "invalid_request", msg, None);
        }
        Err(RegisterError::Conflict(msg)) => {
            return oauth_json_error(
                StatusCode::CONFLICT,
                "username_already_exists",
                msg,
                None,
            );
        }
        Err(RegisterError::Storage(msg)) => {
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                msg,
                None,
            );
        }
    };

    state
        .metrics
        .registrations_succeeded
        .fetch_add(1, Ordering::Relaxed);

    let mut res = (
        StatusCode::CREATED,
        Json(json!({
            "status": "created",
            "default_password_used": outcome.default_password_used,
            "user": PublicUserView::from(&outcome.user),
        })),
    )
        .into_response();
    attach_no_store_headers(&mut res);
    res
}

pub async fn api_list_users(State(state): State<Arc<AppState>>) -> Response {
    let registered = state.users.registered_users_snapshot();
    let views: Vec<PublicUserView> = registered.iter().map(PublicUserView::from).collect();

    let mut res = Json(json!({
        "allow_registration": state.config.server.allow_registration,
        "static_count": state.users.static_count(),
        "registered_count": views.len(),
        "registered_users": views,
    }))
    .into_response();
    attach_no_store_headers(&mut res);
    res
}

fn registration_disabled_html() -> Response {
    let mut res = (
        StatusCode::FORBIDDEN,
        Html(
            "<!doctype html><html lang='vi'><head><meta charset='utf-8'><title>TTCP SSO Mock - Đăng ký bị tắt</title></head>\
             <body style='font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:4rem auto;padding:2rem;border:1px solid #fecaca;background:#fff8f8;border-radius:8px'>\
             <h2>Tính năng đăng ký đã tắt</h2>\
             <p>Máy chủ SSO Mock hiện không cho phép tự đăng ký tài khoản mới.</p>\
             </body></html>",
        ),
    )
        .into_response();
    attach_no_store_headers(&mut res);
    res
}

fn render_register_page(
    config: &AppConfig,
    validated: Option<&ValidatedAuthorize<'_>>,
    sticky: &StickyRegisterValues,
    error_msg: Option<&str>,
    status: StatusCode,
) -> Response {
    let subtitle = match validated {
        Some(v) => format!(
            "<p style='margin:0 0 1.25rem;font-size:0.875rem;color:#475569'>Ứng dụng: <code>{}</code> &middot; Sau khi đăng ký sẽ tự động đăng nhập.</p>",
            html_escape(&v.client.client_id)
        ),
        None => "<p style='margin:0 0 1.25rem;font-size:0.875rem;color:#475569'>Tạo tài khoản mới cho máy chủ giả lập SSO TTCP.</p>".to_string(),
    };

    let err_banner = error_msg
        .map(|m| {
            format!(
                "<div style='padding:0.75rem 1rem;margin-bottom:1rem;border-radius:6px;background:#fee2e2;color:#991b1b;border:1px solid #fecaca'>{}</div>",
                html_escape(m)
            )
        })
        .unwrap_or_default();

    let (hidden_oauth_inputs, back_to_login) = match validated {
        Some(v) => {
            let q = &v.raw_query;
            let hidden = format!(
                "<input type='hidden' name='response_type' value='{}'>\
                 <input type='hidden' name='client_id' value='{}'>\
                 <input type='hidden' name='redirect_uri' value='{}'>\
                 <input type='hidden' name='scope' value='{}'>\
                 <input type='hidden' name='state' value='{}'>\
                 <input type='hidden' name='nonce' value='{}'>\
                 <input type='hidden' name='code_challenge' value='{}'>\
                 <input type='hidden' name='code_challenge_method' value='{}'>\
                 <input type='hidden' name='response_mode' value='{}'>",
                html_escape(q.response_type.as_deref().unwrap_or("")),
                html_escape(&v.client.client_id),
                html_escape(&v.redirect_uri),
                html_escape(&v.raw_scope),
                html_escape(&v.state_param),
                html_escape(v.nonce.as_deref().unwrap_or("")),
                html_escape(&v.code_challenge),
                html_escape(q.code_challenge_method.as_deref().unwrap_or("")),
                html_escape(q.response_mode.as_deref().unwrap_or("")),
            );
            let encoded_q = serialize_authorize_query(q);
            let back = format!(
                "<div style='margin-top:0.85rem;text-align:center;font-size:0.875rem'>\
                 <a href='/oauth2/sps/oauth/oauth20/authorize?{}' style='color:#475569;text-decoration:none'>Quay lại trang đăng nhập</a>\
                 </div>",
                html_escape(&encoded_q)
            );
            (hidden, back)
        }
        None => (String::new(), String::new()),
    };

    let submit_label = if validated.is_some() {
        "Đăng ký &amp; Đăng nhập"
    } else {
        "Đăng ký tài khoản"
    };

    let pw_placeholder = format!(
        "Để trống để dùng mặc định: {}",
        config.server.default_register_password
    );

    let html = format!(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
         <title>Đăng ký tài khoản SSO TTCP (Mock)</title></head>\
         <body style='font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;margin:0;padding:2rem 1rem'>\
         <main style='max-width:480px;margin:2rem auto;background:#fff;padding:2rem;border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,0.08)'>\
         <h1 style='font-size:1.25rem;margin:0 0 0.25rem;color:#0f172a'>Đăng ký tài khoản SSO TTCP (Mock)</h1>\
         {subtitle}\
         {err_banner}\
         <form method='post' action='/register'>\
           {hidden_oauth_inputs}\
           <div style='margin-bottom:0.85rem'>\
             <label for='username' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Username / Số CCCD</label>\
             <input id='username' name='username' type='text' required autocomplete='username' value='{}' placeholder='VD: 001099123456 hoặc canbo02' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
             <div style='font-size:0.78rem;color:#64748b;margin-top:0.25rem'>Dùng chung cho <code>username</code>, <code>sub</code>, <code>citizen_pid</code>, <code>personal_id</code>, <code>preferred_username</code>.</div>\
           </div>\
           <div style='margin-bottom:0.85rem'>\
             <label for='name' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Họ và tên (name)</label>\
             <input id='name' name='name' type='text' required autocomplete='name' value='{}' placeholder='VD: Nguyễn Văn A' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
           </div>\
           <div style='margin-bottom:0.85rem'>\
             <label for='birthday' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Ngày sinh (birthday, YYYY-MM-DD)</label>\
             <input id='birthday' name='birthday' type='date' required autocomplete='bday' value='{}' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
           </div>\
           <div style='margin-bottom:0.85rem'>\
             <label for='email' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Email</label>\
             <input id='email' name='email' type='email' required autocomplete='email' value='{}' placeholder='VD: canbo02@thanhtra.gov.vn' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
           </div>\
           <div style='margin-bottom:1rem'>\
             <label for='password' style='display:block;font-size:0.875rem;font-weight:600;margin-bottom:0.35rem'>Mật khẩu (tùy chọn)</label>\
             <input id='password' name='password' type='password' autocomplete='new-password' placeholder='{}' \
              style='width:100%;box-sizing:border-box;padding:0.55rem 0.7rem;border:1px solid #cbd5e1;border-radius:6px'>\
           </div>\
           <p style='margin:0 0 1rem;font-size:0.8rem;color:#475569'>Mặc định: <code>auth_method = internal</code>, <code>acting_as = ca_nhan</code>.</p>\
           <button type='submit' style='width:100%;padding:0.65rem;border:none;border-radius:6px;background:#b91c1c;color:#fff;font-weight:600;cursor:pointer'>{submit_label}</button>\
           {back_to_login}\
         </form>\
         </main></body></html>",
        html_escape(&sticky.username),
        html_escape(&sticky.name),
        html_escape(&sticky.birthday),
        html_escape(&sticky.email),
        html_escape(&pw_placeholder),
    );

    let mut res = (status, Html(html)).into_response();
    attach_no_store_headers(&mut res);
    res
}

fn render_register_success_html(
    user: &crate::config::StaticUserConfig,
    default_password_used: bool,
) -> Response {
    let pw_note = if default_password_used {
        "Mật khẩu mặc định (<code>default_register_password</code>)"
    } else {
        "Mật khẩu tùy chọn bạn vừa nhập"
    };

    let html = format!(
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
         <title>Đăng ký thành công - TTCP SSO Mock</title></head>\
         <body style='font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;margin:0;padding:2rem 1rem'>\
         <main style='max-width:520px;margin:2rem auto;background:#fff;padding:2rem;border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,0.08)'>\
         <h1 style='font-size:1.25rem;margin:0 0 0.75rem;color:#166534'>Đăng ký tài khoản thành công</h1>\
         <p style='margin:0 0 1rem;font-size:0.9rem;color:#334155'>Tài khoản mới đã sẵn sàng để đăng nhập qua OAuth2 / OIDC:</p>\
         <dl style='display:grid;grid-template-columns:160px 1fr;gap:0.4rem 0.75rem;font-size:0.875rem;margin:0 0 1.25rem'>\
           <dt style='color:#64748b'>username</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>sub</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>citizen_pid</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>personal_id</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>preferred_username</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>name</dt><dd style='margin:0'>{}</dd>\
           <dt style='color:#64748b'>birthdate</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>email</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>auth_method</dt><dd style='margin:0'><code>{}</code></dd>\
           <dt style='color:#64748b'>password</dt><dd style='margin:0'>{pw_note}</dd>\
         </dl>\
         <a href='/register' style='display:inline-block;padding:0.55rem 1rem;border-radius:6px;background:#b91c1c;color:#fff;text-decoration:none;font-size:0.875rem;font-weight:600'>Đăng ký tài khoản khác</a>\
         </main></body></html>",
        html_escape(&user.username),
        html_escape(&user.sub),
        html_escape(user.citizen_pid.as_deref().unwrap_or("")),
        html_escape(user.personal_id.as_deref().unwrap_or("")),
        html_escape(user.preferred_username.as_deref().unwrap_or("")),
        html_escape(user.name.as_deref().unwrap_or("")),
        html_escape(user.birthdate.as_deref().unwrap_or("")),
        html_escape(user.email.as_deref().unwrap_or("")),
        html_escape(&user.auth_method),
    );

    let mut res = (StatusCode::CREATED, Html(html)).into_response();
    attach_no_store_headers(&mut res);
    res
}
