pub mod accounts;
pub mod config;
pub mod crypto;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod store;
pub mod users;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;
use std::sync::Arc;
use tower_http::trace::TraceLayer;

use crate::store::AppState;

pub fn build_router(state: Arc<AppState>) -> Router {
    let apigw_routes = Router::new()
        .route("/token", post(handlers::token::token))
        .route("/introspect", post(handlers::introspect::introspect))
        .route(
            "/userinfo",
            get(handlers::userinfo::userinfo).post(handlers::userinfo::userinfo),
        )
        .route("/revoke", post(handlers::revoke::revoke))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            middleware::api_gateway_guard,
        ));

    Router::new()
        // Discovery & JWKS (support both TTCP OIDC v1.1 path and current ttcp-hp3 path)
        .route(
            "/oauth2/sps/oauth/oauth20/metadata/ttcp-oidc-provider",
            get(handlers::discovery::openid_configuration),
        )
        .route(
            "/oauth2/.well-known/openid-configuration",
            get(handlers::discovery::openid_configuration),
        )
        .route(
            "/.well-known/openid-configuration",
            get(handlers::discovery::openid_configuration),
        )
        .route(
            "/oauth2/sps/oauth/oauth20/jwks/ttcp-oidc-provider",
            get(handlers::discovery::jwks),
        )
        .route(
            "/oauth2/sps/oauth/oauth20/jwks/sso-gov",
            get(handlers::discovery::jwks),
        )
        // Authorization & direct OAuth2/OIDC endpoints
        .route(
            "/oauth2/sps/oauth/oauth20/authorize",
            get(handlers::authorize::get_authorize).post(handlers::authorize::post_authorize),
        )
        .route(
            "/register",
            get(handlers::register::get_register).post(handlers::register::post_register),
        )
        .route("/api/register", post(handlers::register::api_register))
        .route("/api/users", get(handlers::register::api_list_users))
        .route(
            "/admin-api/v1/accounts",
            post(handlers::provision::create_admin).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/admin-api/v1/users",
            post(handlers::provision::create_user).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/admin-api/v1/mailbox", get(handlers::provision::mailbox))
        .route(
            "/oauth2/sps/oauth/oauth20/token",
            post(handlers::token::token),
        )
        .route(
            "/oauth2/sps/oauth/oauth20/introspect",
            post(handlers::introspect::introspect),
        )
        .route(
            "/oauth2/sps/oauth/oauth20/userinfo",
            get(handlers::userinfo::userinfo).post(handlers::userinfo::userinfo),
        )
        .route(
            "/oauth2/sps/oauth/oauth20/revoke",
            post(handlers::revoke::revoke),
        )
        // IBM API Gateway emulated backchannel (/ttcp/oauth2/...)
        .nest("/ttcp/oauth2/sps/oauth/oauth20", apigw_routes)
        // WebSEAL central logout & self-service password endpoints
        .route("/pkmslogout", get(handlers::logout::pkmslogout))
        .route(
            "/mga/sps/authsvc/policy/ttcpPwChange",
            get(handlers::password::get_change)
                .post(handlers::password::post_change)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/mga/sps/authsvc/policy/ttcpPwReset",
            get(handlers::password::get_reset)
                .post(handlers::password::post_reset)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        // Operational endpoints
        .route("/healthz", get(handlers::misc::healthz))
        .route("/metrics", get(handlers::misc::metrics))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
