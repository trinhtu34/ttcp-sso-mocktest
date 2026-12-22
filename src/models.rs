use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{StaticUserConfig, UserinfoMode};

#[derive(Debug, Clone)]
pub struct ResolvedUser {
    pub username: String,
    pub display_label: String,
    pub sub: String,
    pub acting_as: String,
    pub auth_method: String,
    pub name: Option<String>,
    pub birthdate: Option<String>,
    pub preferred_username: Option<String>,
    pub email: Option<String>,
    pub citizen_pid: Option<String>,
    pub personal_id: Option<String>,
    pub org_pid: Option<String>,
    pub org_name: Option<String>,
    pub org_tax_code: Option<String>,
    pub org_identifier: Option<String>,
    pub org_represent_pid: Option<String>,
    pub org_represent_name: Option<String>,
    pub permissions: Vec<String>,
    pub account_type: Option<String>,
    pub account_level: Option<String>,
}

impl From<&StaticUserConfig> for ResolvedUser {
    fn from(u: &StaticUserConfig) -> Self {
        Self {
            username: u.username.clone(),
            display_label: u.display_label.clone(),
            sub: u.sub.clone(),
            acting_as: u.acting_as.clone(),
            auth_method: u.auth_method.clone(),
            name: u.name.clone(),
            birthdate: u.birthdate.clone(),
            preferred_username: u.preferred_username.clone(),
            email: u.email.clone(),
            citizen_pid: u.citizen_pid.clone(),
            personal_id: u.personal_id.clone(),
            org_pid: u.org_pid.clone(),
            org_name: u.org_name.clone(),
            org_tax_code: u.org_tax_code.clone(),
            org_identifier: u.org_identifier.clone(),
            org_represent_pid: u.org_represent_pid.clone(),
            org_represent_name: u.org_represent_name.clone(),
            permissions: u.permissions.clone(),
            account_type: u.account_type.clone(),
            account_level: u.account_level.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthCodeRecord {
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub user: ResolvedUser,
    pub auth_time: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct AccessTokenRecord {
    pub client_id: String,
    pub user: ResolvedUser,
    pub scopes: Vec<String>,
    pub auth_time: u64,
    pub login_at: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub client_id: String,
    pub user: ResolvedUser,
    pub scopes: Vec<String>,
    pub auth_time: u64,
    pub login_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct SsoSessionRecord {
    pub user: ResolvedUser,
    pub auth_time: u64,
    pub expires_at: u64,
}

#[derive(Debug, Serialize)]
pub struct OAuthErrorBody<'a> {
    pub error: &'a str,
    pub error_description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'a str>,
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn oauth_json_error(
    status: StatusCode,
    error: &'static str,
    description: impl Into<String>,
    error_code: Option<&'static str>,
) -> Response {
    let mut res = (
        status,
        Json(OAuthErrorBody {
            error,
            error_description: description.into(),
            error_code,
        }),
    )
        .into_response();
    attach_no_store_headers(&mut res);
    res
}

pub fn attach_no_store_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

#[allow(clippy::too_many_arguments)]
pub fn build_id_token_claims(
    issuer: &str,
    client_id: &str,
    user: &ResolvedUser,
    scopes: &[String],
    nonce: Option<&str>,
    auth_time: u64,
    issued_at: u64,
    ttl_secs: u64,
    omit_profile_claims: bool,
) -> Value {
    let mut map = Map::new();
    map.insert("iss".into(), Value::String(issuer.to_string()));
    map.insert("sub".into(), Value::String(user.sub.clone()));
    map.insert("aud".into(), Value::String(client_id.to_string()));
    map.insert("azp".into(), Value::String(client_id.to_string()));
    map.insert("iat".into(), json!(issued_at));
    map.insert("exp".into(), json!(issued_at.saturating_add(ttl_secs)));
    map.insert("auth_time".into(), json!(auth_time));
    map.insert("auth_method".into(), Value::String(user.auth_method.clone()));
    map.insert("acting_as".into(), Value::String(user.acting_as.clone()));
    if let Some(n) = nonce {
        map.insert("nonce".into(), Value::String(n.to_string()));
    }

    // Per TTCP OIDC spec Section 6, refreshed ID tokens omit personal identity claims.
    if omit_profile_claims {
        return Value::Object(map);
    }

    let has_scope = |target: &str| scopes.iter().any(|s| s == target);

    if has_scope("profile") {
        insert_opt(&mut map, "name", &user.name);
        insert_opt(&mut map, "birthdate", &user.birthdate);
        insert_opt(&mut map, "preferred_username", &user.preferred_username);
        insert_opt(&mut map, "email", &user.email);
    }

    if has_scope("email") {
        insert_opt(&mut map, "email", &user.email);
    }

    if has_scope("vneid_pid") {
        insert_opt(&mut map, "citizen_pid", &user.citizen_pid);
    }

    if has_scope("personal_id") || has_scope("vneid_pid") {
        insert_opt(&mut map, "personal_id", &user.personal_id);
    }

    if has_scope("vneid_org") {
        insert_opt(&mut map, "org_pid", &user.org_pid);
        insert_opt(&mut map, "org_name", &user.org_name);
        insert_opt(&mut map, "org_tax_code", &user.org_tax_code);
        insert_opt(&mut map, "org_identifier", &user.org_identifier);
        insert_opt(&mut map, "org_represent_pid", &user.org_represent_pid);
        insert_opt(&mut map, "org_represent_name", &user.org_represent_name);
        if !user.permissions.is_empty() {
            map.insert("permissions".into(), json!(user.permissions));
        }
    }

    if has_scope("vneid_assurance") {
        insert_opt(&mut map, "account_type", &user.account_type);
        insert_opt(&mut map, "account_level", &user.account_level);
    }

    Value::Object(map)
}

pub fn build_userinfo_payload(mode: UserinfoMode, user: &ResolvedUser, scopes: &[String]) -> Value {
    let mut map = Map::new();
    map.insert("sub".into(), Value::String(user.sub.clone()));
    if mode == UserinfoMode::Extended {
        let has_scope = |target: &str| scopes.iter().any(|s| s == target);
        insert_opt(&mut map, "preferred_username", &user.preferred_username);
        insert_opt(&mut map, "name", &user.name);
        if has_scope("email") || has_scope("profile") {
            insert_opt(&mut map, "email", &user.email);
        }
        if has_scope("personal_id") || has_scope("vneid_pid") || has_scope("profile") {
            insert_opt(&mut map, "personal_id", &user.personal_id);
            insert_opt(&mut map, "citizen_pid", &user.citizen_pid);
        }
        map.insert("acting_as".into(), Value::String(user.acting_as.clone()));
    }
    Value::Object(map)
}

fn insert_opt(map: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        if !v.is_empty() {
            map.insert(key.to_string(), Value::String(v.clone()));
        }
    }
}
