use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;
use std::sync::Arc;

use crate::models::attach_no_store_headers;
use crate::store::AppState;

/// Publishes OIDC metadata matching TTCP ISVA behavior:
/// - `scopes_supported` intentionally advertises only `["openid"]` (Doc v1.1 Section 3).
/// - `end_session_endpoint` is intentionally omitted (WebSEAL `/pkmslogout` is used instead).
pub async fn openid_configuration(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let base = &state.config.server.public_base_url;
    let issuer = &state.config.server.issuer;

    let doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{base}/oauth2/sps/oauth/oauth20/authorize"),
        "token_endpoint": format!("{base}/oauth2/sps/oauth/oauth20/token"),
        "introspection_endpoint": format!("{base}/oauth2/sps/oauth/oauth20/introspect"),
        "userinfo_endpoint": format!("{base}/oauth2/sps/oauth/oauth20/userinfo"),
        "revocation_endpoint": format!("{base}/oauth2/sps/oauth/oauth20/revoke"),
        "jwks_uri": format!("{base}/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_post",
            "client_secret_basic",
            "none"
        ],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": [
            "sub", "iss", "aud", "azp", "iat", "exp", "nonce",
            "auth_time", "auth_method", "acting_as",
            "name", "birthdate", "preferred_username", "email",
            "citizen_pid", "personal_id",
            "org_pid", "org_name", "org_tax_code", "org_identifier",
            "org_represent_pid", "org_represent_name", "permissions",
            "account_type", "account_level"
        ]
    });

    Json(doc)
}

pub async fn jwks(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut res = Json(state.keys.jwks_value().clone()).into_response();
    attach_no_store_headers(&mut res);
    res
}
