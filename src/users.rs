use crate::config::AppConfig;
use crate::crypto::constant_time_eq;
use crate::models::ResolvedUser;

pub fn authenticate_user(config: &AppConfig, username: &str, password: &str) -> Option<ResolvedUser> {
    if username.is_empty() || password.is_empty() {
        return None;
    }

    if let Some(static_user) = config.users.iter().find(|u| u.username == username) {
        if constant_time_eq(password.as_bytes(), static_user.password.as_bytes()) {
            return Some(ResolvedUser::from(static_user));
        }
        return None;
    }

    if config.synthetic_users.enabled {
        let syn = &config.synthetic_users;
        if let Some(suffix) = username.strip_prefix(&syn.prefix) {
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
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
                return Some(ResolvedUser {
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
                });
            }
        }
    }

    None
}

pub fn lookup_static_user(config: &AppConfig, username: &str) -> Option<ResolvedUser> {
    config
        .users
        .iter()
        .find(|u| u.username == username)
        .map(ResolvedUser::from)
}
