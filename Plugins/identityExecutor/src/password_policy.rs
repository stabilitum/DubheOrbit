use serde::{Deserialize, Serialize};

/// 登录锁定、改密校验和密码到期提醒的共同协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordPolicy {
    pub lock_count: u32,
    pub lock_minutes: u32,
    pub expiry_days: u32,
    pub warning_days: u32,
    pub history_count: u32,
    pub min_length: u32,
    pub allow_username: bool,
    pub require_symbols: bool,
}

impl PasswordPolicy {
    pub fn accepts_password(self, username: &str, password: &str) -> bool {
        password.chars().count() >= self.min_length as usize
            && (self.allow_username || !password.to_lowercase().contains(&username.to_lowercase()))
            && (!self.require_symbols || password.chars().any(|c| c.is_ascii_punctuation()))
    }

    pub fn valid(self) -> bool {
        self.lock_count <= 100
            && (1..=1440).contains(&self.lock_minutes)
            && self.expiry_days <= 999
            && self.warning_days <= 998
            && (self.expiry_days == 0 || self.warning_days < self.expiry_days)
            && (3..=32).contains(&self.history_count)
            && (8..=32).contains(&self.min_length)
    }
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            lock_count: 5,
            lock_minutes: 5,
            expiry_days: 0,
            warning_days: 0,
            history_count: 3,
            min_length: 8,
            allow_username: true,
            require_symbols: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_boundaries_and_expiry_warning_order() {
        let baseline = PasswordPolicy::default();
        assert!(baseline.valid());
        let strict = PasswordPolicy {
            allow_username: false,
            require_symbols: true,
            ..baseline
        };
        assert!(!strict.accepts_password("alice", "ALICE123!"));
        assert!(!strict.accepts_password("alice", "Example987"));
        assert!(strict.accepts_password("alice", "Example987!"));
        assert!(
            PasswordPolicy {
                lock_count: 0,
                ..baseline
            }
            .valid()
        );
        assert!(
            !PasswordPolicy {
                expiry_days: 3,
                warning_days: 3,
                ..baseline
            }
            .valid()
        );
        assert!(
            !PasswordPolicy {
                lock_minutes: 0,
                ..baseline
            }
            .valid()
        );
        assert!(
            !PasswordPolicy {
                history_count: 33,
                ..baseline
            }
            .valid()
        );
        assert!(
            !PasswordPolicy {
                min_length: 7,
                ..baseline
            }
            .valid()
        );
    }
}
