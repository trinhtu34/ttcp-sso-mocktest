use moka::sync::Cache;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{AppConfig, TokenConfig};
use crate::crypto::KeyMaterial;
use crate::models::{
    now_epoch_secs, AccessTokenRecord, AuthCodeRecord, RefreshTokenRecord, SsoSessionRecord,
};
use crate::users::{UserRegistry, UserStoreError};

#[derive(Default)]
pub struct Metrics {
    pub authorize_requests: AtomicU64,
    pub logins_succeeded: AtomicU64,
    pub logins_failed: AtomicU64,
    pub registrations_succeeded: AtomicU64,
    pub tokens_issued: AtomicU64,
    pub tokens_refreshed: AtomicU64,
    pub introspections: AtomicU64,
    pub userinfo_calls: AtomicU64,
    pub revocations: AtomicU64,
    pub logouts: AtomicU64,
}

#[derive(Serialize)]
pub struct MetricsSnapshot {
    pub authorize_requests: u64,
    pub logins_succeeded: u64,
    pub logins_failed: u64,
    pub registrations_succeeded: u64,
    pub registered_users: usize,
    pub tokens_issued: u64,
    pub tokens_refreshed: u64,
    pub introspections: u64,
    pub userinfo_calls: u64,
    pub revocations: u64,
    pub logouts: u64,
    pub cached_auth_codes: u64,
    pub cached_access_tokens: u64,
    pub cached_refresh_tokens: u64,
    pub cached_sso_sessions: u64,
}

pub struct Store {
    pub auth_codes: Cache<String, AuthCodeRecord>,
    pub access_tokens: Cache<String, AccessTokenRecord>,
    pub refresh_tokens: Cache<String, RefreshTokenRecord>,
    pub sso_sessions: Cache<String, SsoSessionRecord>,
}

impl Store {
    pub fn new(tokens: &TokenConfig) -> Self {
        let cap = tokens.max_cache_entries;
        Self {
            auth_codes: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(tokens.auth_code_ttl_secs.max(1)))
                .build(),
            access_tokens: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(tokens.access_token_ttl_secs.max(1)))
                .build(),
            refresh_tokens: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(tokens.refresh_token_ttl_secs.max(1)))
                .build(),
            sso_sessions: Cache::builder()
                .max_capacity(cap)
                .time_to_live(Duration::from_secs(tokens.sso_session_ttl_secs.max(1)))
                .build(),
        }
    }

    pub fn take_auth_code(&self, code: &str) -> Option<AuthCodeRecord> {
        let record = self.auth_codes.remove(code)?;
        if now_epoch_secs() >= record.expires_at {
            return None;
        }
        Some(record)
    }

    pub fn get_access_token(&self, token: &str) -> Option<AccessTokenRecord> {
        let record = self.access_tokens.get(token)?;
        if now_epoch_secs() >= record.expires_at {
            self.access_tokens.remove(token);
            return None;
        }
        Some(record)
    }

    pub fn get_refresh_token(&self, token: &str) -> Option<RefreshTokenRecord> {
        let record = self.refresh_tokens.get(token)?;
        if now_epoch_secs() >= record.expires_at {
            self.refresh_tokens.remove(token);
            return None;
        }
        Some(record)
    }

    pub fn get_sso_session(&self, session_id: &str) -> Option<SsoSessionRecord> {
        let record = self.sso_sessions.get(session_id)?;
        if now_epoch_secs() >= record.expires_at {
            self.sso_sessions.remove(session_id);
            return None;
        }
        Some(record)
    }

    /// Revokes access or refresh token if owned by the requesting client_id.
    pub fn revoke_for_client(&self, token: &str, client_id: &str, hint: Option<&str>) {
        let check_access = hint.map(|h| h == "access_token").unwrap_or(true);
        let check_refresh = hint.map(|h| h == "refresh_token").unwrap_or(true);

        if check_access {
            if let Some(rec) = self.access_tokens.get(token) {
                if rec.client_id == client_id {
                    self.access_tokens.remove(token);
                }
            }
        }
        if check_refresh {
            if let Some(rec) = self.refresh_tokens.get(token) {
                if rec.client_id == client_id {
                    self.refresh_tokens.remove(token);
                }
            }
        }
        // RFC 7009 §2.1: if hint does not match token type, also try the other type.
        if hint.is_some() {
            if let Some(rec) = self.access_tokens.get(token) {
                if rec.client_id == client_id {
                    self.access_tokens.remove(token);
                }
            }
            if let Some(rec) = self.refresh_tokens.get(token) {
                if rec.client_id == client_id {
                    self.refresh_tokens.remove(token);
                }
            }
        }
    }
}

pub struct AppState {
    pub config: AppConfig,
    pub keys: KeyMaterial,
    pub users: UserRegistry,
    pub store: Store,
    pub metrics: Metrics,
}

impl AppState {
    pub fn new(config: AppConfig, keys: KeyMaterial) -> Arc<Self> {
        Self::try_new(config, keys).expect("failed to initialize AppState")
    }

    pub fn try_new(config: AppConfig, keys: KeyMaterial) -> Result<Arc<Self>, UserStoreError> {
        let users = UserRegistry::load(&config)?;
        let store = Store::new(&config.tokens);
        Ok(Arc::new(Self {
            config,
            keys,
            users,
            store,
            metrics: Metrics::default(),
        }))
    }

    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.store.auth_codes.run_pending_tasks();
        self.store.access_tokens.run_pending_tasks();
        self.store.refresh_tokens.run_pending_tasks();
        self.store.sso_sessions.run_pending_tasks();
        MetricsSnapshot {
            authorize_requests: self.metrics.authorize_requests.load(Ordering::Relaxed),
            logins_succeeded: self.metrics.logins_succeeded.load(Ordering::Relaxed),
            logins_failed: self.metrics.logins_failed.load(Ordering::Relaxed),
            registrations_succeeded: self.metrics.registrations_succeeded.load(Ordering::Relaxed),
            registered_users: self.users.registered_count(),
            tokens_issued: self.metrics.tokens_issued.load(Ordering::Relaxed),
            tokens_refreshed: self.metrics.tokens_refreshed.load(Ordering::Relaxed),
            introspections: self.metrics.introspections.load(Ordering::Relaxed),
            userinfo_calls: self.metrics.userinfo_calls.load(Ordering::Relaxed),
            revocations: self.metrics.revocations.load(Ordering::Relaxed),
            logouts: self.metrics.logouts.load(Ordering::Relaxed),
            cached_auth_codes: self.store.auth_codes.entry_count(),
            cached_access_tokens: self.store.access_tokens.entry_count(),
            cached_refresh_tokens: self.store.refresh_tokens.entry_count(),
            cached_sso_sessions: self.store.sso_sessions.entry_count(),
        }
    }
}
