use axum::{
    extract::{rejection::FormRejection, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Form,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use rand::Rng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

use crate::accounts::{
    hash_password, mail_message, PasswordFlow, PasswordPage, ResetOtp, FLOW_AGE, OTP_AGE,
    OTP_ATTEMPTS,
};
use crate::crypto::{constant_time_eq, random_opaque_token};
use crate::handlers::html_escape;
use crate::models::{attach_no_store_headers, now_epoch_secs};
use crate::store::AppState;

const RESET: &str = "/mga/sps/authsvc/policy/ttcpPwReset";
const CHANGE: &str = "/mga/sps/authsvc/policy/ttcpPwChange";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordForm {
    flow_id: String,
    captcha: String,
    stage: String,
    username: String,
    otp: String,
    current_password: String,
    new_password: String,
    confirm_password: String,
}

fn fresh_flow(page: PasswordPage, username: Option<String>) -> PasswordFlow {
    let otp_stage = username.is_some();
    PasswordFlow {
        page,
        username,
        left: rand::thread_rng().gen_range(1..=20),
        right: rand::thread_rng().gen_range(1..=20),
        expires_at: now_epoch_secs().saturating_add(if otp_stage { OTP_AGE } else { FLOW_AGE }),
    }
}

fn cookie_name(state: &AppState) -> String {
    format!("{}_PW", state.config.server.cookie_name)
}

fn render(
    state: &AppState,
    jar: CookieJar,
    flow: PasswordFlow,
    prefill: &str,
    message: &str,
    status: StatusCode,
) -> Response {
    let id = random_opaque_token(24);
    let page = flow.page;
    let title = if page == PasswordPage::Change {
        "Đổi mật khẩu SSO"
    } else if flow.username.is_some() {
        "Đặt mật khẩu SSO"
    } else {
        "Quên mật khẩu / đặt mật khẩu lần đầu"
    };
    let path = if page == PasswordPage::Change {
        CHANGE
    } else {
        RESET
    };
    let mut fields = String::new();
    if let (PasswordPage::Reset, Some(username)) = (page, flow.username.as_deref()) {
        if let Some(otp) = state
            .accounts
            .reset_otps
            .get(&username.to_ascii_lowercase())
            .filter(|otp| now_epoch_secs() < otp.expires_at)
        {
            let escaped_code = html_escape(&otp.code);
            fields.push_str(&format!(
                "<p class=\"otp-hint\" data-mock-otp=\"{escaped_code}\">Mã OTP thử nghiệm (giả lập email): <strong>{escaped_code}</strong></p>"
            ));
        } else {
            fields.push_str("<p class=\"otp-missing\">Môi trường giả lập: Không có mã OTP (tài khoản không tồn tại hoặc chưa có email trong hồ sơ).</p>");
        }
        fields.push_str("<input type=\"hidden\" name=\"stage\" value=\"set_password\"><label>Mã bí mật 6 số<input name=\"otp\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" maxlength=\"6\" autocomplete=\"one-time-code\" required></label>");
    } else {
        fields.push_str(&format!("<label>Tên tài khoản (không phải email)<input name=\"username\" value=\"{}\" maxlength=\"64\" autocomplete=\"username\" required></label>",html_escape(prefill)));
        if page == PasswordPage::Reset {
            fields.push_str("<input type=\"hidden\" name=\"stage\" value=\"request_otp\">");
        }
    }
    if page == PasswordPage::Change {
        fields.push_str("<label>Mật khẩu hiện tại<input type=\"password\" name=\"current_password\" autocomplete=\"current-password\" maxlength=\"128\" required></label>");
    }
    if page == PasswordPage::Change || flow.username.is_some() {
        fields.push_str("<label>Mật khẩu mới (12–128 ký tự)<input type=\"password\" name=\"new_password\" autocomplete=\"new-password\" minlength=\"12\" maxlength=\"128\" required></label><label>Xác nhận mật khẩu mới<input type=\"password\" name=\"confirm_password\" autocomplete=\"new-password\" maxlength=\"128\" required></label>");
    }
    let captcha = format!("<label data-captcha-left=\"{}\" data-captcha-right=\"{}\">CAPTCHA thử nghiệm: {} + {} = ?<input name=\"captcha\" inputmode=\"numeric\" autocomplete=\"off\" required></label>",flow.left,flow.right,flow.left,flow.right);
    let html = format!("<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title} — TTCP Mock</title><style>body{{font-family:system-ui,sans-serif;background:#f3f5f7;color:#18212f;margin:0}}main{{max-width:520px;margin:3rem auto;padding:2rem;background:white;border-radius:12px}}label{{display:block;margin:1rem 0}}input{{display:block;box-sizing:border-box;width:100%;padding:.7rem;margin-top:.4rem;border:1px solid #8793a3;border-radius:5px}}button{{padding:.8rem 1.2rem;background:#086b50;color:white;border:0;border-radius:5px;cursor:pointer}}.message{{white-space:pre-wrap;color:#8e281b}}.otp-hint{{margin:1rem 0;padding:.75rem 1rem;background:#ecfdf5;border:1px solid #10b981;border-radius:6px;color:#065f46}}.otp-hint strong{{font-size:1.15rem;letter-spacing:.12em;user-select:all}}.otp-missing{{margin:1rem 0;padding:.75rem 1rem;background:#fffbeb;border:1px solid #f59e0b;border-radius:6px;color:#92400e}}small{{color:#536273}}a{{color:#075b99}}</style></head><body><main><h1>{title}</h1><p>SSO TTCP — môi trường giả lập</p><p class=\"message\" role=\"status\">{}</p><form method=\"post\" action=\"{path}\"><input type=\"hidden\" name=\"flow_id\" value=\"{id}\">{fields}{captcha}<button type=\"submit\">Tiếp tục</button></form><p><small>Email và mã OTP được chuyển vào hộp thư thử, không gửi tới email thật.</small></p><a href=\"{RESET}\">Yêu cầu mã mới</a></main></body></html>",html_escape(message));
    state.accounts.password_flows.insert(id.clone(), flow);
    let cookie = Cookie::build((cookie_name(state), id))
        .path("/mga/sps/authsvc/policy/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(state.config.server.cookie_secure)
        .build();
    secure_html((status, jar.add(cookie), Html(html)).into_response())
}

fn secure_html(mut res: Response) -> Response {
    attach_no_store_headers(&mut res);
    res.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    res.headers_mut()
        .insert("x-frame-options", HeaderValue::from_static("DENY"));
    res.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("same-origin"));
    res.headers_mut().insert("content-security-policy",HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
    res
}

pub async fn get_reset(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !state.config.account_api.enabled {
        return super::misc::self_service_pw_reset().await.into_response();
    }
    let prefill = query
        .get("username")
        .filter(|s| s.len() <= 64)
        .map(String::as_str)
        .unwrap_or("");
    render(
        &state,
        jar,
        fresh_flow(PasswordPage::Reset, None),
        prefill,
        "",
        StatusCode::OK,
    )
}

pub async fn get_change(State(state): State<Arc<AppState>>, jar: CookieJar) -> Response {
    if !state.config.account_api.enabled {
        return super::misc::self_service_pw_change().await.into_response();
    }
    render(
        &state,
        jar,
        fresh_flow(PasswordPage::Change, None),
        "",
        "",
        StatusCode::OK,
    )
}

#[allow(clippy::result_large_err)]
fn take_flow(
    state: &AppState,
    headers: &HeaderMap,
    jar: &CookieJar,
    form: &PasswordForm,
    page: PasswordPage,
) -> Result<PasswordFlow, Response> {
    let origin_ok = headers
        .get(header::ORIGIN)
        .map(|v| v.to_str().ok())
        .map(|origin| {
            origin
                .and_then(|o| url::Url::parse(o).ok())
                .zip(url::Url::parse(&state.config.server.public_base_url).ok())
                .is_some_and(|(origin, base)| origin.origin() == base.origin())
        })
        .unwrap_or(true);
    let cookie_ok = jar.get(&cookie_name(state)).is_some_and(|c| {
        !form.flow_id.is_empty() && constant_time_eq(c.value().as_bytes(), form.flow_id.as_bytes())
    });
    if !origin_ok || !cookie_ok {
        return Err(render(
            state,
            jar.clone(),
            fresh_flow(page, None),
            "",
            "Phiên biểu mẫu không hợp lệ. Vui lòng thử lại.",
            StatusCode::FORBIDDEN,
        ));
    }
    let Some(flow) = state.accounts.password_flows.remove(&form.flow_id) else {
        return Err(render(
            state,
            jar.clone(),
            fresh_flow(page, None),
            "",
            "Biểu mẫu đã hết hạn hoặc đã được sử dụng.",
            StatusCode::BAD_REQUEST,
        ));
    };
    if flow.page != page || now_epoch_secs() >= flow.expires_at {
        return Err(render(
            state,
            jar.clone(),
            fresh_flow(page, None),
            "",
            "Biểu mẫu đã hết hạn. Vui lòng thử lại.",
            StatusCode::BAD_REQUEST,
        ));
    }
    if form.captcha.trim().parse::<u16>().ok() != Some(u16::from(flow.left) + u16::from(flow.right))
    {
        return Err(render(
            state,
            jar.clone(),
            fresh_flow(page, flow.username),
            &form.username,
            "Mã CAPTCHA không đúng.",
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(flow)
}

fn valid_new_password(form: &PasswordForm) -> Result<(), &'static str> {
    if form.new_password != form.confirm_password {
        return Err("Hai mật khẩu mới không khớp.");
    }
    if !(12..=128).contains(&form.new_password.chars().count())
        || form.new_password.chars().any(char::is_control)
    {
        return Err("Mật khẩu mới phải từ 12 đến 128 ký tự và không chứa ký tự điều khiển.");
    }
    Ok(())
}

pub async fn post_reset(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    parsed: Result<Form<PasswordForm>, FormRejection>,
) -> Response {
    if !state.config.account_api.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(Form(form)) = parsed else {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Reset, None),
            "",
            "Yêu cầu không hợp lệ.",
            StatusCode::BAD_REQUEST,
        );
    };
    let flow = match take_flow(&state, &headers, &jar, &form, PasswordPage::Reset) {
        Ok(flow) => flow,
        Err(res) => return res,
    };
    let _lock = state.identity_mutation.lock().await;
    if form.stage == "request_otp" && flow.username.is_none() {
        let username = form.username.trim();
        if username.is_empty() || username.len() > 64 || username.chars().any(char::is_control) {
            return render(
                &state,
                jar,
                fresh_flow(PasswordPage::Reset, None),
                "",
                "Tên tài khoản không hợp lệ.",
                StatusCode::BAD_REQUEST,
            );
        }
        let key = username.to_ascii_lowercase();
        if state.accounts.otp_cooldown.contains_key(&key) {
            return render(
                &state,
                jar,
                fresh_flow(PasswordPage::Reset, None),
                username,
                "Vui lòng chờ 60 giây trước khi yêu cầu mã mới.",
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        if let Some(user) = state
            .password_user(username)
            .filter(|u| u.email.as_ref().is_some_and(|e| !e.is_empty()))
        {
            if state.config.account_api.simulate_mail_failure {
                return render(
                    &state,
                    jar,
                    fresh_flow(PasswordPage::Reset, None),
                    username,
                    "Không gửi được mã. Vui lòng thử lại sau.",
                    StatusCode::BAD_GATEWAY,
                );
            }
            let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
            let mut mail = mail_message(
                "password_reset",
                &user.username,
                user.email.as_deref().unwrap_or(""),
            );
            mail.subject = "Mã bí mật đặt mật khẩu SSO TTCP".into();
            mail.body =
                format!("Mã bí mật của bạn: {code}. Mã có hiệu lực 10 phút và chỉ dùng một lần.");
            mail.otp = Some(code.clone());
            if state.accounts.send_mail(mail).is_err() {
                return super::provision::internal_error(StatusCode::INTERNAL_SERVER_ERROR);
            }
            let digest = Sha256::digest(code.as_bytes()).to_vec();
            state.accounts.reset_otps.insert(
                key.clone(),
                ResetOtp {
                    code,
                    digest,
                    expires_at: now_epoch_secs().saturating_add(OTP_AGE),
                    attempts: 0,
                },
            );
        }
        state.accounts.otp_cooldown.insert(key, true);
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Reset, Some(username.to_owned())),
            "",
            "Nếu tài khoản và email hợp lệ, mã bí mật đã được gửi tới email trong hồ sơ.",
            StatusCode::OK,
        );
    }
    if form.stage != "set_password" || flow.username.is_none() {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Reset, None),
            "",
            "Yêu cầu không hợp lệ.",
            StatusCode::BAD_REQUEST,
        );
    }
    let username = flow.username.unwrap_or_default();
    if let Err(message) = valid_new_password(&form) {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Reset, Some(username)),
            "",
            message,
            StatusCode::BAD_REQUEST,
        );
    }
    let key = username.to_ascii_lowercase();
    let record = state.accounts.reset_otps.remove(&key);
    let valid = record.as_ref().is_some_and(|otp| {
        now_epoch_secs() < otp.expires_at
            && otp.attempts < OTP_ATTEMPTS
            && form.otp.len() == 6
            && form.otp.bytes().all(|b| b.is_ascii_digit())
            && constant_time_eq(&otp.digest, &Sha256::digest(form.otp.as_bytes()))
    });
    if !valid {
        let mut retry = false;
        if let Some(mut otp) = record {
            otp.attempts = otp.attempts.saturating_add(1);
            if otp.attempts < OTP_ATTEMPTS && now_epoch_secs() < otp.expires_at {
                state.accounts.reset_otps.insert(key, otp);
                retry = true;
            }
        }
        return render(
            &state,
            jar,
            fresh_flow(
                PasswordPage::Reset,
                if retry { Some(username) } else { None },
            ),
            "",
            "Mã bí mật không đúng hoặc đã hết hạn. Bạn có thể yêu cầu mã mới.",
            StatusCode::BAD_REQUEST,
        );
    }
    let Some(user) = state.password_user(&username) else {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Reset, None),
            "",
            "Mã bí mật không hợp lệ.",
            StatusCode::BAD_REQUEST,
        );
    };
    let hash = match hash_password(form.new_password).await {
        Ok(hash) => hash,
        Err(_) => return super::provision::internal_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    if state.accounts.set_password(user.clone(), hash).is_err() {
        return super::provision::internal_error(StatusCode::INTERNAL_SERVER_ERROR);
    }
    state.revoke_user_sessions(&user.username);
    success("Đặt lại mật khẩu thành công. Bạn có thể quay lại ứng dụng để đăng nhập SSO.")
}

pub async fn post_change(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    parsed: Result<Form<PasswordForm>, FormRejection>,
) -> Response {
    if !state.config.account_api.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(Form(form)) = parsed else {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Change, None),
            "",
            "Yêu cầu không hợp lệ.",
            StatusCode::BAD_REQUEST,
        );
    };
    if let Err(res) = take_flow(&state, &headers, &jar, &form, PasswordPage::Change) {
        return res;
    }
    if let Err(message) = valid_new_password(&form) {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Change, None),
            &form.username,
            message,
            StatusCode::BAD_REQUEST,
        );
    }
    let _lock = state.identity_mutation.lock().await;
    let username = form.username.trim();
    let authenticated = if username.len() <= 64 {
        state
            .authenticate_user(username, &form.current_password)
            .await
    } else {
        None
    };
    if authenticated.is_none() {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Change, None),
            username,
            "Thông tin tài khoản hoặc mật khẩu hiện tại không hợp lệ.",
            StatusCode::BAD_REQUEST,
        );
    }
    if form.new_password == form.current_password {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Change, None),
            username,
            "Mật khẩu mới phải khác mật khẩu hiện tại.",
            StatusCode::BAD_REQUEST,
        );
    }
    let Some(user) = state.password_user(username) else {
        return render(
            &state,
            jar,
            fresh_flow(PasswordPage::Change, None),
            "",
            "Thông tin tài khoản hoặc mật khẩu hiện tại không hợp lệ.",
            StatusCode::BAD_REQUEST,
        );
    };
    let hash = match hash_password(form.new_password).await {
        Ok(hash) => hash,
        Err(_) => return super::provision::internal_error(StatusCode::INTERNAL_SERVER_ERROR),
    };
    if state.accounts.set_password(user.clone(), hash).is_err() {
        return super::provision::internal_error(StatusCode::INTERNAL_SERVER_ERROR);
    }
    state
        .accounts
        .reset_otps
        .invalidate(&username.to_ascii_lowercase());
    state.revoke_user_sessions(&user.username);
    success("Đổi mật khẩu thành công. Bạn có thể quay lại ứng dụng để đăng nhập SSO.")
}

fn success(message: &str) -> Response {
    secure_html(Html(format!("<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\"><title>SSO TTCP Mock</title></head><body><main><h1>{}</h1><p>Quay lại ứng dụng và bắt đầu lượt đăng nhập SSO mới.</p></main></body></html>",html_escape(message))).into_response())
}
