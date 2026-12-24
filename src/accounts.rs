//! Account API data is kept separately from the existing YAML/registered users.
//! Passwords set through self-service use the established Argon2 password API.
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use moka::sync::Cache;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use crate::config::{AppConfig, StaticUserConfig};
use crate::crypto::{constant_time_eq, random_opaque_token};
use crate::models::{now_epoch_secs, ResolvedUser};
use crate::users::{persist_json_atomic, UserStoreError};

pub const ADMIN_PASSWORD_AGE: u64 = 365 * 24 * 60 * 60;
pub const SERVICE_TOKEN_AGE: u64 = 900;
pub const FLOW_AGE: u64 = 300;
pub const OTP_AGE: u64 = 600;
pub const OTP_ATTEMPTS: u8 = 5;

#[derive(Clone, Deserialize, Serialize)]
pub struct ManagedAccount {
    pub user: StaticUserConfig,
    pub provisioned: bool,
    pub admin: bool,
    pub password_hash: String,
    pub password_set_at: Option<u64>,
    pub password_expires_at: Option<u64>,
}

impl ManagedAccount {
    pub fn authenticate(&self, password: &str) -> Option<ResolvedUser> {
        if self.password_set_at.is_none()
            || self
                .password_expires_at
                .is_some_and(|t| now_epoch_secs() >= t)
        {
            return None;
        }
        let parsed = PasswordHash::new(&self.password_hash).ok()?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .ok()?;
        Some(ResolvedUser::from(&self.user))
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct MailMessage {
    pub id: String,
    pub kind: String,
    pub username: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct AccountData {
    version: u8,
    accounts: BTreeMap<String, ManagedAccount>,
    messages: Vec<MailMessage>,
}

impl Default for AccountData {
    fn default() -> Self {
        Self {
            version: 1,
            accounts: BTreeMap::new(),
            messages: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct ServiceToken {
    pub expires_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PasswordPage {
    Reset,
    Change,
}

#[derive(Clone)]
pub struct PasswordFlow {
    pub page: PasswordPage,
    pub username: Option<String>,
    pub left: u8,
    pub right: u8,
    pub expires_at: u64,
}

#[derive(Clone)]
pub struct ResetOtp {
    pub code: String,
    pub digest: Vec<u8>,
    pub expires_at: u64,
    pub attempts: u8,
}

pub struct AccountService {
    data: RwLock<AccountData>,
    path: Option<PathBuf>,
    pub service_tokens: Cache<String, ServiceToken>,
    pub password_flows: Cache<String, PasswordFlow>,
    pub reset_otps: Cache<String, ResetOtp>,
    pub otp_cooldown: Cache<String, bool>,
}

impl AccountService {
    pub fn load(config: &AppConfig) -> Result<Self, UserStoreError> {
        let path = config
            .account_api
            .data_path
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| {
                config
                    .server
                    .registered_users_path
                    .as_ref()
                    .map(|p| PathBuf::from(p).with_extension("accounts.json"))
            });
        let data = match path.as_ref().filter(|p| p.exists()) {
            Some(path) => {
                let bytes =
                    std::fs::read(path).map_err(|e| UserStoreError::AccountApi(e.to_string()))?;
                let data: AccountData = serde_json::from_slice(&bytes)
                    .map_err(|e| UserStoreError::AccountApi(e.to_string()))?;
                if data.version != 1
                    || data.accounts.iter().any(|(key, a)| {
                        key != &a.user.username.to_ascii_lowercase()
                            || !a.user.password.is_empty()
                            || PasswordHash::new(&a.password_hash).is_err()
                    })
                {
                    return Err(UserStoreError::AccountApi(
                        "unsupported or invalid account store".into(),
                    ));
                }
                data
            }
            None => AccountData::default(),
        };
        let cap = config.tokens.max_cache_entries;
        Ok(Self {
            data: RwLock::new(data),
            path,
            service_tokens: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(SERVICE_TOKEN_AGE))
                .build(),
            password_flows: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(OTP_AGE))
                .build(),
            reset_otps: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(OTP_AGE))
                .build(),
            otp_cooldown: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(60))
                .build(),
        })
    }

    pub fn snapshot(&self, username: &str) -> Option<ManagedAccount> {
        self.data
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .accounts
            .get(&username.to_ascii_lowercase())
            .cloned()
    }

    pub fn is_current(&self, username: &str, hash: &str) -> bool {
        self.snapshot(username)
            .is_some_and(|a| constant_time_eq(a.password_hash.as_bytes(), hash.as_bytes()))
    }

    fn update(&self, change: impl FnOnce(&mut AccountData)) -> Result<(), String> {
        let mut guard = self.data.write().unwrap_or_else(|p| p.into_inner());
        let mut next = guard.clone();
        change(&mut next);
        if let Some(path) = &self.path {
            persist_json_atomic(path, &next).map_err(|e| e.to_string())?;
        }
        *guard = next;
        Ok(())
    }

    pub fn create(&self, account: ManagedAccount, invitation: MailMessage) -> Result<(), String> {
        self.update(|data| {
            data.accounts
                .insert(account.user.username.to_ascii_lowercase(), account);
            push_mail(data, invitation);
        })
    }

    pub fn send_mail(&self, mail: MailMessage) -> Result<(), String> {
        self.update(|data| push_mail(data, mail))
    }

    pub fn mailbox(&self) -> Vec<MailMessage> {
        self.data
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .messages
            .clone()
    }

    pub fn set_password(&self, user: StaticUserConfig, hash: String) -> Result<(), String> {
        self.update(|data| {
            let key = user.username.to_ascii_lowercase();
            let existing = data.accounts.get(&key);
            let admin = existing
                .map(|a| a.admin)
                .unwrap_or_else(|| key.starts_with("admin."));
            let provisioned = existing.is_some_and(|a| a.provisioned);
            let now = now_epoch_secs();
            let mut user = user;
            user.password.clear();
            data.accounts.insert(
                key,
                ManagedAccount {
                    user,
                    provisioned,
                    admin,
                    password_hash: hash,
                    password_set_at: Some(now),
                    password_expires_at: admin.then_some(now.saturating_add(ADMIN_PASSWORD_AGE)),
                },
            );
        })
    }
}

fn push_mail(data: &mut AccountData, mail: MailMessage) {
    // A bounded, provisioner-authenticated mock mailbox, never an Internet SMTP relay.
    if data.messages.len() >= 1000 {
        data.messages.remove(0);
    }
    data.messages.push(mail);
}

pub fn provisioned_user(username: String, email: String, display_name: String) -> StaticUserConfig {
    StaticUserConfig {
        sub: username.clone(),
        preferred_username: Some(username.clone()),
        display_label: format!("{display_name} ({username})"),
        username,
        password: String::new(),
        acting_as: "ca_nhan".into(),
        auth_method: "internal".into(),
        name: Some(display_name),
        email: Some(email),
        birthdate: None,
        citizen_pid: None,
        personal_id: None,
        org_pid: None,
        org_name: None,
        org_tax_code: None,
        org_identifier: None,
        org_represent_pid: None,
        org_represent_name: None,
        permissions: Vec::new(),
        account_type: Some("internal".into()),
        account_level: None,
    }
}

pub async fn hash_password(password: String) -> Result<String, String> {
    let permit = password_permit().await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(crate) async fn password_permit() -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    static WORKERS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    WORKERS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())
}

pub fn mail_message(kind: &str, username: &str, email: &str) -> MailMessage {
    MailMessage {
        id: random_opaque_token(12),
        kind: kind.into(),
        username: username.into(),
        to: email.into(),
        subject: String::new(),
        body: String::new(),
        created_at: now_epoch_secs(),
        setup_url: None,
        otp: None,
    }
}
