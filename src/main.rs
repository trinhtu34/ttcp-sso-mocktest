use std::process::ExitCode;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use ttcp_sso_mock::build_router;
use ttcp_sso_mock::config::AppConfig;
use ttcp_sso_mock::crypto::KeyMaterial;
use ttcp_sso_mock::store::AppState;

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,ttcp_sso_mock=info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let (config, config_path) = match AppConfig::load() {
        Ok(loaded) => loaded,
        Err(err) => {
            error!("configuration load failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let keys = match KeyMaterial::load_or_generate(
        config.server.signing_key_pem_path.as_deref(),
        config.server.kid.as_deref(),
    ) {
        Ok(k) => k,
        Err(err) => {
            error!("key initialization failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let bind_addr = config.server.bind_addr.clone();
    let issuer = config.server.issuer.clone();
    let public_base_url = config.server.public_base_url.clone();
    let clients_count = config.clients.len();
    let users_count = config.users.len();
    let synthetic_enabled = config.synthetic_users.enabled;
    let allow_registration = config.server.allow_registration;
    let apigw_enabled = config.api_gateway.enabled;
    let kid = keys.kid.clone();

    let state = match AppState::try_new(config, keys) {
        Ok(s) => s,
        Err(err) => {
            error!("user store initialization failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let registered_users_count = state.users.registered_count();
    let app = build_router(state);

    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            error!("failed to bind {bind_addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    info!(
        config = %config_path.display(),
        bind_addr = %bind_addr,
        public_base_url = %public_base_url,
        issuer = %issuer,
        kid = %kid,
        clients = clients_count,
        static_users = users_count,
        registered_users = registered_users_count,
        allow_registration = allow_registration,
        synthetic_users = synthetic_enabled,
        api_gateway = apigw_enabled,
        "ttcp-sso-mock started"
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        error!("server stopped with error: {err}");
        return ExitCode::FAILURE;
    }

    info!("ttcp-sso-mock shut down gracefully");
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
