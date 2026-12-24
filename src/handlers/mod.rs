pub mod authorize;
pub mod discovery;
pub mod introspect;
pub mod logout;
pub mod misc;
pub mod password;
pub mod provision;
pub mod register;
pub mod revoke;
pub mod token;
pub mod userinfo;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::config::{AppConfig, ClientConfig, ClientType};
use crate::crypto::constant_time_eq;
use crate::models::oauth_json_error;

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// Decodes `application/x-www-form-urlencoded` client credentials inside HTTP Basic Auth (RFC 6749 §2.3.1).
fn decode_form_component(raw: &str) -> String {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, val)| val.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

pub fn parse_basic_auth(headers: &HeaderMap) -> Result<Option<(String, String)>, Response> {
    let Some(header_val) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let Ok(header_str) = header_val.to_str() else {
        return Err(oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Malformed Authorization header",
            Some("FBTOAU203E"),
        ));
    };
    let trimmed = header_str.trim();
    if !trimmed
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic "))
    {
        return Ok(None);
    }
    let encoded = trimmed[6..].trim();
    let decoded_bytes = STANDARD.decode(encoded).map_err(|_| {
        oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Invalid Basic authorization encoding",
            Some("FBTOAU203E"),
        )
    })?;
    let decoded_str = String::from_utf8(decoded_bytes).map_err(|_| {
        oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Basic authorization credentials must be UTF-8",
            Some("FBTOAU203E"),
        )
    })?;
    let Some((raw_id, raw_secret)) = decoded_str.split_once(':') else {
        return Err(oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Basic authorization missing ':' separator",
            Some("FBTOAU203E"),
        ));
    };
    Ok(Some((
        decode_form_component(raw_id),
        decode_form_component(raw_secret),
    )))
}

#[allow(clippy::result_large_err)]
pub fn authenticate_client<'a>(
    config: &'a AppConfig,
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
    allow_public: bool,
) -> Result<&'a ClientConfig, Response> {
    let basic = parse_basic_auth(headers)?;

    let (client_id, provided_secret) = match (basic, form_client_id) {
        (Some((b_id, b_sec)), Some(f_id)) => {
            if b_id != f_id {
                return Err(oauth_json_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "Conflicting client_id in Basic header and form body",
                    Some("FBTOAU203E"),
                ));
            }
            (b_id, Some(b_sec))
        }
        (Some((b_id, b_sec)), None) => (b_id, Some(b_sec)),
        (None, Some(f_id)) => (f_id.to_string(), form_client_secret.map(str::to_string)),
        (None, None) => {
            return Err(oauth_json_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "Missing client credentials",
                Some("FBTOAU203E"),
            ));
        }
    };

    let Some(client) = config.find_client(&client_id) else {
        return Err(oauth_json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Unknown client_id or invalid credentials",
            Some("FBTOAU203E"),
        ));
    };

    match client.client_type {
        ClientType::Confidential => {
            let expected = client.client_secret.as_deref().unwrap_or("");
            let actual = provided_secret.as_deref().unwrap_or("");
            if actual.is_empty() || !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(oauth_json_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "Invalid client_secret",
                    Some("FBTOAU203E"),
                ));
            }
        }
        ClientType::Public => {
            if !allow_public {
                return Err(oauth_json_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "Endpoint requires confidential client credentials",
                    Some("FBTOAU203E"),
                ));
            }
            if let Some(sec) = provided_secret.as_deref() {
                if !sec.is_empty() {
                    return Err(oauth_json_error(
                        StatusCode::UNAUTHORIZED,
                        "invalid_client",
                        "Public client must not supply client_secret",
                        Some("FBTOAU203E"),
                    ));
                }
            }
        }
    }

    Ok(client)
}
