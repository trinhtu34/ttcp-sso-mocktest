use serde::Serialize;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use thiserror::Error;
use tracing::warn;

use crate::config::{AppConfig, StaticUserConfig, SyntheticUsersConfig};
use crate::crypto::{constant_time_eq, random_opaque_token};
use crate::models::ResolvedUser;

#[derive(Debug, Clone)]
pub struct RegisterUserInput {
    pub username: String,
    pub name: String,
    pub birthdate: String,
    pub email: String,
    pub password: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegisterOutcome {
    pub user: StaticUserConfig,
    pub default_password_used: bool,
}

/// Public projection of a user record; never serializes `password`.
#[derive(Debug, Clone, Serialize)]
pub struct PublicUserView {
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
    pub account_type: Option<String>,
    pub account_level: Option<String>,
}

impl From<&StaticUserConfig> for PublicUserView {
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
            account_type: u.account_type.clone(),
            account_level: u.account_level.clone(),
        }
    }
}

#[derive(Debug, Error)]
pub enum RegisterError {
    #[error("account registration is disabled")]
    Disabled,
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Conflict(String),
    #[error("failed to persist registered users: {0}")]
    Storage(String),
}

#[derive(Debug, Error)]
pub enum UserStoreError {
    #[error("failed to initialize account API storage: {0}")]
    AccountApi(String),
    #[error("failed to read registered users file {path}: {source}")]
    ReadFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid registered users JSON in {path}: {source}")]
    ParseFailed {
        path: String,
        #[source]
        source: serde_json::Error,
    },
}

pub struct UserRegistry {
    static_users: Vec<StaticUserConfig>,
    synthetic_users: SyntheticUsersConfig,
    allow_registration: bool,
    default_register_password: String,
    storage_path: Option<PathBuf>,
    registered_users: RwLock<Vec<StaticUserConfig>>,
}

impl UserRegistry {
    pub fn load(config: &AppConfig) -> Result<Self, UserStoreError> {
        let storage_path = config
            .server
            .registered_users_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let mut seen: HashSet<String> = config
            .users
            .iter()
            .map(|u| u.username.to_ascii_lowercase())
            .collect();

        let mut registered = Vec::new();
        if let Some(path) = storage_path.as_ref().filter(|p| p.exists()) {
            let raw =
                std::fs::read_to_string(path).map_err(|source| UserStoreError::ReadFailed {
                    path: path.display().to_string(),
                    source,
                })?;
            let loaded: Vec<StaticUserConfig> =
                serde_json::from_str(&raw).map_err(|source| UserStoreError::ParseFailed {
                    path: path.display().to_string(),
                    source,
                })?;

            for user in loaded {
                if user.username.trim().is_empty() || user.sub.trim().is_empty() {
                    warn!(
                        path = %path.display(),
                        username = %user.username,
                        "skipping invalid persisted user entry with empty username or sub"
                    );
                    continue;
                }
                let key = user.username.to_ascii_lowercase();
                if !seen.insert(key) {
                    warn!(
                        path = %path.display(),
                        username = %user.username,
                        "skipping persisted user colliding with static or earlier registered user"
                    );
                    continue;
                }
                registered.push(user);
            }
        }

        Ok(Self {
            static_users: config.users.clone(),
            synthetic_users: config.synthetic_users.clone(),
            allow_registration: config.server.allow_registration,
            default_register_password: config.server.default_register_password.clone(),
            storage_path,
            registered_users: RwLock::new(registered),
        })
    }

    pub fn register(&self, input: RegisterUserInput) -> Result<RegisterOutcome, RegisterError> {
        if !self.allow_registration {
            return Err(RegisterError::Disabled);
        }

        let username = validate_username(&input.username)?;
        let name = validate_name(&input.name)?;
        let birthdate = validate_birthdate(&input.birthdate)?;
        let email = validate_email(&input.email)?;
        let (password, default_password_used) =
            validate_password(input.password.as_deref(), &self.default_register_password)?;

        if self.is_synthetic_username(&username) {
            return Err(RegisterError::Conflict(format!(
                "Username '{username}' trùng mẫu synthetic user '{}<số>' đang được bật.",
                self.synthetic_users.prefix
            )));
        }

        let mut guard = self
            .registered_users
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if self
            .static_users
            .iter()
            .any(|u| u.username.eq_ignore_ascii_case(&username))
            || guard
                .iter()
                .any(|u| u.username.eq_ignore_ascii_case(&username))
        {
            return Err(RegisterError::Conflict(format!(
                "Tài khoản '{username}' đã tồn tại."
            )));
        }

        let user = StaticUserConfig {
            username: username.clone(),
            password,
            display_label: format!("{name} ({username})"),
            sub: username.clone(),
            acting_as: "ca_nhan".to_string(),
            auth_method: "internal".to_string(),
            name: Some(name),
            birthdate: Some(birthdate),
            preferred_username: Some(username.clone()),
            email: Some(email),
            citizen_pid: Some(username.clone()),
            personal_id: Some(username),
            org_pid: None,
            org_name: None,
            org_tax_code: None,
            org_identifier: None,
            org_represent_pid: None,
            org_represent_name: None,
            permissions: Vec::new(),
            account_type: Some("internal".to_string()),
            account_level: Some("2".to_string()),
        };

        if let Some(path) = &self.storage_path {
            let mut next = guard.clone();
            next.push(user.clone());
            persist_users_atomic(path, &next)?;
        }

        guard.push(user.clone());

        Ok(RegisterOutcome {
            user,
            default_password_used,
        })
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Option<ResolvedUser> {
        if username.is_empty() || password.is_empty() {
            return None;
        }

        if let Some(static_user) = self.static_users.iter().find(|u| u.username == username) {
            if constant_time_eq(password.as_bytes(), static_user.password.as_bytes()) {
                return Some(ResolvedUser::from(static_user));
            }
            return None;
        }

        {
            let guard = self
                .registered_users
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(reg_user) = guard.iter().find(|u| u.username == username) {
                if constant_time_eq(password.as_bytes(), reg_user.password.as_bytes()) {
                    return Some(ResolvedUser::from(reg_user));
                }
                return None;
            }
        }

        authenticate_synthetic(&self.synthetic_users, username, password)
    }

    pub fn lookup_user(&self, username: &str) -> Option<ResolvedUser> {
        if let Some(static_user) = self.static_users.iter().find(|u| u.username == username) {
            return Some(ResolvedUser::from(static_user));
        }

        let guard = self
            .registered_users
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .iter()
            .find(|u| u.username == username)
            .map(ResolvedUser::from)
    }

    pub fn lookup_config(&self, username: &str) -> Option<StaticUserConfig> {
        self.static_users
            .iter()
            .find(|u| u.username == username)
            .cloned()
            .or_else(|| {
                self.registered_users
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .find(|u| u.username == username)
                    .cloned()
            })
    }

    pub fn registered_users_snapshot(&self) -> Vec<StaticUserConfig> {
        self.registered_users
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn registered_count(&self) -> usize {
        self.registered_users
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn username_exists(&self, username: &str) -> bool {
        self.static_users
            .iter()
            .any(|u| u.username.eq_ignore_ascii_case(username))
            || self
                .registered_users
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|u| u.username.eq_ignore_ascii_case(username))
            || self.is_synthetic_username(username)
    }

    pub fn static_count(&self) -> usize {
        self.static_users.len()
    }

    fn is_synthetic_username(&self, username: &str) -> bool {
        if !self.synthetic_users.enabled {
            return false;
        }
        let Some(suffix) = username.strip_prefix(&self.synthetic_users.prefix) else {
            return false;
        };
        !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
    }
}

fn authenticate_synthetic(
    syn: &SyntheticUsersConfig,
    username: &str,
    password: &str,
) -> Option<ResolvedUser> {
    if !syn.enabled {
        return None;
    }
    let suffix = username.strip_prefix(&syn.prefix)?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let password_ok = if syn.password == "*" {
        true
    } else {
        constant_time_eq(password.as_bytes(), syn.password.as_bytes())
    };
    if !password_ok {
        return None;
    }
    let idx: u64 = suffix.parse().ok()?;
    let cccd = format!("{:012}", syn.cccd_base.saturating_add(idx));
    Some(ResolvedUser {
        username: username.to_string(),
        display_label: format!("Synthetic Perf User #{idx}"),
        sub: cccd.clone(),
        acting_as: "ca_nhan".to_string(),
        auth_method: "internal".to_string(),
        name: Some(format!("Người dùng hiệu năng #{idx}")),
        birthdate: Some("1990-01-01".to_string()),
        preferred_username: Some(username.to_string()),
        email: Some(format!("{username}@perf.thanhtra.gov.vn")),
        citizen_pid: Some(cccd.clone()),
        personal_id: Some(cccd),
        org_pid: None,
        org_name: None,
        org_tax_code: None,
        org_identifier: None,
        org_represent_pid: None,
        org_represent_name: None,
        permissions: Vec::new(),
        account_type: Some("internal".to_string()),
        account_level: Some("2".to_string()),
    })
}

fn validate_username(raw: &str) -> Result<String, RegisterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(RegisterError::Validation(
            "username phải từ 1 đến 64 ký tự.".to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
    {
        return Err(RegisterError::Validation(
            "username chỉ được chứa ký tự ASCII [A-Za-z0-9._@-].".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_name(raw: &str) -> Result<String, RegisterError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > 128 {
        return Err(RegisterError::Validation(
            "name phải từ 1 đến 128 ký tự.".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(RegisterError::Validation(
            "name không được chứa ký tự điều khiển.".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_birthdate(raw: &str) -> Result<String, RegisterError> {
    let trimmed = raw.trim();
    if !is_valid_iso_date(trimmed) {
        return Err(RegisterError::Validation(
            "birthday phải đúng định dạng ngày hợp lệ YYYY-MM-DD (năm 1900..=2100).".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b[0..4].iter().all(|c| c.is_ascii_digit())
        || !b[5..7].iter().all(|c| c.is_ascii_digit())
        || !b[8..10].iter().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };

    if !(1900..=2100).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        2 if is_leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (1..=max_day).contains(&day)
}

fn validate_email(raw: &str) -> Result<String, RegisterError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !(3..=128).contains(&count) {
        return Err(RegisterError::Validation(
            "email phải từ 3 đến 128 ký tự.".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RegisterError::Validation(
            "email không được chứa khoảng trắng hoặc ký tự điều khiển.".to_string(),
        ));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(RegisterError::Validation(
            "email phải đúng định dạng hợp lệ (thiếu '@').".to_string(),
        ));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(RegisterError::Validation(
            "email không hợp lệ (kiểm tra phần tên và tên miền).".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_password(
    raw: Option<&str>,
    default_password: &str,
) -> Result<(String, bool), RegisterError> {
    let trimmed = raw.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Ok((default_password.to_string(), true));
    }
    let count = trimmed.chars().count();
    if count > 128 || trimmed.chars().any(|c| c.is_control()) {
        return Err(RegisterError::Validation(
            "password phải từ 1 đến 128 ký tự và không chứa ký tự điều khiển.".to_string(),
        ));
    }
    Ok((trimmed.to_string(), false))
}

fn persist_users_atomic(path: &Path, users: &[StaticUserConfig]) -> Result<(), RegisterError> {
    persist_json_atomic(path, users)
}

pub(crate) fn persist_json_atomic<T: Serialize + ?Sized>(
    path: &Path,
    value: &T,
) -> Result<(), RegisterError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| RegisterError::Storage(format!("serialize JSON: {e}")))?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(|e| {
        RegisterError::Storage(format!("create directory {}: {e}", parent.display()))
    })?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("registered-users.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", random_opaque_token(8)));

    let write_res = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(RegisterError::Storage(format!(
            "write temp file {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(RegisterError::Storage(format!(
            "rename {} -> {}: {err}",
            tmp_path.display(),
            path.display()
        )));
    }

    Ok(())
}
