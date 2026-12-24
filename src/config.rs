use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration file not found; tried: {0}")]
    NotFound(String),
    #[error("failed to read config file {path}: {source}")]
    ReadFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid YAML config: {0}")]
    ParseFailed(#[from] serde_yaml_ng::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    #[serde(default)]
    pub tokens: TokenConfig,
    #[serde(default)]
    pub api_gateway: ApiGatewayConfig,
    #[serde(default)]
    pub account_api: AccountApiConfig,
    #[serde(default)]
    pub logout_allowed_redirect_uris: Vec<String>,
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
    #[serde(default)]
    pub users: Vec<StaticUserConfig>,
    #[serde(default)]
    pub synthetic_users: SyntheticUsersConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_public_base_url")]
    pub public_base_url: String,
    #[serde(default = "default_issuer")]
    pub issuer: String,
    #[serde(default)]
    pub cookie_secure: bool,
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default = "default_true")]
    pub allow_quick_login: bool,
    #[serde(default = "default_true")]
    pub allow_registration: bool,
    #[serde(default)]
    pub registered_users_path: Option<String>,
    #[serde(default = "default_register_password")]
    pub default_register_password: String,
    #[serde(default)]
    pub signing_key_pem_path: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenConfig {
    #[serde(default = "default_300")]
    pub auth_code_ttl_secs: u64,
    #[serde(default = "default_3600")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_3600")]
    pub id_token_ttl_secs: u64,
    #[serde(default = "default_604800")]
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_28800")]
    pub sso_session_ttl_secs: u64,
    #[serde(default = "default_200000")]
    pub max_cache_entries: u64,
    #[serde(default = "default_true")]
    pub omit_profile_claims_on_refresh: bool,
    #[serde(default)]
    pub refresh_profile_window_secs: u64,
    #[serde(default)]
    pub userinfo_mode: UserinfoMode,
    #[serde(default = "default_true")]
    pub require_nonce: bool,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self {
            auth_code_ttl_secs: default_300(),
            access_token_ttl_secs: default_3600(),
            id_token_ttl_secs: default_3600(),
            refresh_token_ttl_secs: default_604800(),
            sso_session_ttl_secs: default_28800(),
            max_cache_entries: default_200000(),
            omit_profile_claims_on_refresh: true,
            refresh_profile_window_secs: 0,
            userinfo_mode: UserinfoMode::SubOnly,
            require_nonce: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UserinfoMode {
    #[default]
    SubOnly,
    Extended,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiGatewayConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_apigw_id")]
    pub client_id: String,
    #[serde(default = "default_apigw_secret")]
    pub client_secret: String,
    #[serde(default)]
    pub simulate_error_status: Option<u16>,
}

impl Default for ApiGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            client_id: default_apigw_id(),
            client_secret: default_apigw_secret(),
            simulate_error_status: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_type: ClientType,
    #[serde(default)]
    pub allow_password_grant: bool,
    #[serde(default)]
    pub userinfo_mode: Option<UserinfoMode>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
}

pub const PROVISIONER_CLIENT_ID: &str = "ttcp-admin-provisioner";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AccountApiConfig {
    pub enabled: bool,
    pub provisioner: ClientConfig,
    pub data_path: Option<String>,
    pub simulate_mail_failure: bool,
    pub simulate_error_status: Option<u16>,
}

impl Default for AccountApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provisioner: ClientConfig {
                client_id: PROVISIONER_CLIENT_ID.into(),
                client_secret: None,
                client_type: ClientType::Confidential,
                allow_password_grant: false,
                userinfo_mode: None,
                redirect_uris: Vec::new(),
                allowed_scopes: vec!["admin.provision".into()],
            },
            data_path: None,
            simulate_mail_failure: false,
            simulate_error_status: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    Confidential,
    Public,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StaticUserConfig {
    pub username: String,
    pub password: String,
    pub display_label: String,
    pub sub: String,
    #[serde(default = "default_ca_nhan")]
    pub acting_as: String,
    #[serde(default = "default_internal")]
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
    #[serde(default)]
    pub permissions: Vec<String>,
    pub account_type: Option<String>,
    pub account_level: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SyntheticUsersConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_perf_prefix")]
    pub prefix: String,
    #[serde(default = "default_perf_password")]
    pub password: String,
    #[serde(default = "default_cccd_base")]
    pub cccd_base: u64,
}

impl Default for SyntheticUsersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            prefix: default_perf_prefix(),
            password: default_perf_password(),
            cccd_base: default_cccd_base(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Result<(Self, PathBuf), ConfigError> {
        let path = resolve_config_path()?;
        Self::from_path(&path).map(|cfg| (cfg, path))
    }

    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::ReadFailed {
            path: path.display().to_string(),
            source,
        })?;
        let mut cfg: AppConfig = serde_yaml_ng::from_str(&raw)?;
        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        if let Ok(secret) = std::env::var("SSO_MOCK_PROVISIONER_CLIENT_SECRET") {
            if !secret.trim().is_empty() {
                self.account_api.provisioner.client_secret = Some(secret);
                self.account_api.enabled = true;
            }
        }
        if let Ok(path) = std::env::var("SSO_MOCK_ACCOUNT_DATA_PATH") {
            if !path.trim().is_empty() {
                self.account_api.data_path = Some(path);
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_BIND") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.server.bind_addr = trimmed.to_string();
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_PUBLIC_BASE_URL") {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                self.server.public_base_url = trimmed.to_string();
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_ISSUER") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.server.issuer = trimmed.to_string();
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_SIGNING_KEY_PATH") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.server.signing_key_pem_path = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_COOKIE_SECURE") {
            let normalized = val.trim().to_ascii_lowercase();
            match normalized.as_str() {
                "true" | "1" | "yes" => self.server.cookie_secure = true,
                "false" | "0" | "no" => self.server.cookie_secure = false,
                "" => {}
                other => {
                    return Err(ConfigError::Validation(format!(
                        "invalid SSO_MOCK_COOKIE_SECURE value '{other}'"
                    )));
                }
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_ALLOW_REGISTRATION") {
            let normalized = val.trim().to_ascii_lowercase();
            match normalized.as_str() {
                "true" | "1" | "yes" => self.server.allow_registration = true,
                "false" | "0" | "no" => self.server.allow_registration = false,
                "" => {}
                other => {
                    return Err(ConfigError::Validation(format!(
                        "invalid SSO_MOCK_ALLOW_REGISTRATION value '{other}'"
                    )));
                }
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_REGISTERED_USERS_PATH") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.server.registered_users_path = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("SSO_MOCK_DEFAULT_REGISTER_PASSWORD") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.server.default_register_password = trimmed.to_string();
            }
        }
        Ok(())
    }

    pub fn validate(&mut self) -> Result<(), ConfigError> {
        if self.account_api.enabled {
            let client = &self.account_api.provisioner;
            if client.client_id != PROVISIONER_CLIENT_ID
                || client.client_type != ClientType::Confidential
                || client
                    .client_secret
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                || client.allow_password_grant
                || !client.redirect_uris.is_empty()
                || client.allowed_scopes != ["admin.provision"]
                || self
                    .clients
                    .iter()
                    .any(|c| c.client_id == PROVISIONER_CLIENT_ID)
            {
                return Err(ConfigError::Validation(
                    "account_api requires the separate confidential ttcp-admin-provisioner client, a secret, only admin.provision scope, and no login grants or redirect URIs".into(),
                ));
            }
            if self
                .account_api
                .simulate_error_status
                .is_some_and(|s| s != 500 && s != 503)
            {
                return Err(ConfigError::Validation(
                    "account_api.simulate_error_status must be 500, 503, or null".into(),
                ));
            }
        }
        self.server.public_base_url = self
            .server
            .public_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
        let issuer = self.server.issuer.trim().to_string();
        if issuer.is_empty() || issuer.ends_with('/') {
            return Err(ConfigError::Validation(
                "server.issuer must be non-empty and MUST NOT end with a trailing '/'".into(),
            ));
        }
        if !(issuer.starts_with("http://") || issuer.starts_with("https://")) {
            return Err(ConfigError::Validation(
                "server.issuer must start with http:// or https://".into(),
            ));
        }
        self.server.issuer = issuer;

        if self.server.cookie_name.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.cookie_name must not be empty".into(),
            ));
        }

        if self.server.allow_registration && self.server.default_register_password.trim().is_empty()
        {
            return Err(ConfigError::Validation(
                "server.default_register_password must not be empty when allow_registration is enabled".into(),
            ));
        }

        if self.tokens.max_cache_entries == 0 {
            return Err(ConfigError::Validation(
                "tokens.max_cache_entries must be > 0".into(),
            ));
        }

        if let Some(code) = self.api_gateway.simulate_error_status {
            if !(400..=599).contains(&code) {
                return Err(ConfigError::Validation(format!(
                    "api_gateway.simulate_error_status must be 400..=599, got {code}"
                )));
            }
        }

        if self.clients.is_empty() {
            return Err(ConfigError::Validation(
                "at least one OAuth2 client must be configured".into(),
            ));
        }

        let mut seen_clients = HashSet::new();
        for client in &self.clients {
            if client.client_id.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "client_id must not be empty".into(),
                ));
            }
            if !seen_clients.insert(client.client_id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate client_id '{}'",
                    client.client_id
                )));
            }
            if client.redirect_uris.is_empty() && !client.allow_password_grant {
                return Err(ConfigError::Validation(format!(
                    "client '{}' must have at least one redirect_uri",
                    client.client_id
                )));
            }
            match client.client_type {
                ClientType::Confidential => {
                    if client
                        .client_secret
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        return Err(ConfigError::Validation(format!(
                            "confidential client '{}' must have a non-empty client_secret",
                            client.client_id
                        )));
                    }
                }
                ClientType::Public => {
                    if client.client_secret.is_some() {
                        return Err(ConfigError::Validation(format!(
                            "public client '{}' must have client_secret: null",
                            client.client_id
                        )));
                    }
                }
            }
            if !client.allowed_scopes.iter().any(|s| s == "openid") {
                return Err(ConfigError::Validation(format!(
                    "client '{}' must allow the 'openid' scope",
                    client.client_id
                )));
            }
        }

        let mut seen_users = HashSet::new();
        for user in &self.users {
            if !seen_users.insert(user.username.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate static username '{}'",
                    user.username
                )));
            }
            if user.sub.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "user '{}' must have a non-empty sub",
                    user.username
                )));
            }
        }

        Ok(())
    }

    pub fn find_client(&self, client_id: &str) -> Option<&ClientConfig> {
        if self.account_api.enabled && client_id == PROVISIONER_CLIENT_ID {
            return Some(&self.account_api.provisioner);
        }
        self.clients.iter().find(|c| c.client_id == client_id)
    }

    pub fn is_logout_redirect_allowed(&self, uri: &str) -> bool {
        self.logout_allowed_redirect_uris.iter().any(|u| u == uri)
    }
}

fn resolve_config_path() -> Result<PathBuf, ConfigError> {
    if let Ok(explicit) = std::env::var("SSO_MOCK_CONFIG") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Ok(p);
            }
            return Err(ConfigError::NotFound(p.display().to_string()));
        }
    }

    let candidates = [
        "/etc/ttcp-sso-mock/config.yaml",
        "./config.yaml",
        "./config.example.yaml",
        "/etc/ttcp-sso-mock/config.example.yaml",
    ];
    for candidate in candidates {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(ConfigError::NotFound(candidates.join(", ")))
}

fn default_bind_addr() -> String {
    "0.0.0.0:8090".to_string()
}
fn default_public_base_url() -> String {
    "http://localhost:8090".to_string()
}
fn default_issuer() -> String {
    "http://localhost:8090/oauth2".to_string()
}
fn default_cookie_name() -> String {
    "TTCP_SSO_SESSION".to_string()
}
fn default_register_password() -> String {
    "Password@123".to_string()
}
fn default_apigw_id() -> String {
    "mock-apigw-client-id".to_string()
}
fn default_apigw_secret() -> String {
    "mock-apigw-client-secret".to_string()
}
fn default_ca_nhan() -> String {
    "ca_nhan".to_string()
}
fn default_internal() -> String {
    "internal".to_string()
}
fn default_perf_prefix() -> String {
    "perf_".to_string()
}
fn default_perf_password() -> String {
    "PerfTest@123".to_string()
}
fn default_cccd_base() -> u64 {
    1_090_000_000
}
fn default_true() -> bool {
    true
}
fn default_300() -> u64 {
    300
}
fn default_3600() -> u64 {
    3600
}
fn default_28800() -> u64 {
    28800
}
fn default_604800() -> u64 {
    604800
}
fn default_200000() -> u64 {
    200_000
}
