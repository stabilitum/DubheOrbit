use std::collections::HashSet;

use crate::error::AppError;

const HTML_MARKUP_CHARACTERS: [char; 2] = ['<', '>'];

/// Minimum accepted password length (UTF-8 bytes) for self-registration.
pub const MIN_PASSWORD_BYTES: usize = 8;
/// 密码哈希由 IdentityExecutor 执行；此上限约束 HTTP 和 IPC 请求体大小。
pub const MAX_PASSWORD_BYTES: usize = 256;

/// Validates a plaintext password against the registration policy.
///
/// Contract:
/// - Enforces length within `[MIN_PASSWORD_BYTES, MAX_PASSWORD_BYTES]`.
/// - Requires at least one letter and one digit to reject trivially weak inputs.
/// - Rejects control characters (including newlines) to avoid malformed credential material.
/// - Never logs the password; returns a generic `BadRequest` on failure.
/// - Complexity: O(n) time, O(1) space.
pub fn validate_password_strength(password: &str) -> Result<(), AppError> {
    let length = password.len();
    if !(MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&length) {
        return Err(AppError::BadRequest(
            "password length is out of range".to_string(),
        ));
    }
    if password.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "password contains invalid characters".to_string(),
        ));
    }
    let has_letter = password.chars().any(|character| character.is_alphabetic());
    let has_digit = password.chars().any(|character| character.is_ascii_digit());
    if !has_letter || !has_digit {
        return Err(AppError::BadRequest(
            "password must contain letters and digits".to_string(),
        ));
    }
    Ok(())
}

/// Normalizes a required single-line user-provided text field.
///
/// Contract:
/// - Trims surrounding whitespace and rejects empty values.
/// - Rejects control characters and HTML markup delimiters.
/// - Enforces a UTF-8 byte limit before data reaches persistence or logs.
/// - Complexity: O(n) time and O(n) output space.
pub fn normalize_required_single_line(
    value: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let normalized = value.trim();
    if normalized.is_empty()
        || normalized.len() > max_bytes
        || normalized.chars().any(is_unsafe_single_line_character)
    {
        return Err(invalid_field(field));
    }
    Ok(normalized.to_string())
}

/// Normalizes an optional multi-line user-provided text field.
///
/// Contract:
/// - Trims surrounding whitespace and allows tab/newline separators.
/// - Rejects other control characters and HTML markup delimiters.
/// - Enforces a UTF-8 byte limit.
/// - Complexity: O(n) time and O(n) output space.
pub fn normalize_optional_multiline(
    value: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let normalized = value.trim();
    if normalized.len() > max_bytes
        || normalized.chars().any(|character| {
            (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
                || HTML_MARKUP_CHARACTERS.contains(&character)
        })
    {
        return Err(invalid_field(field));
    }
    Ok(normalized.to_string())
}

/// Normalizes an ASCII identifier used by IAM records and route parameters.
///
/// Contract:
/// - Allows ASCII letters, digits, `-`, `_`, `:`, and `.` only.
/// - Rejects empty, overlong, or whitespace-padded input.
/// - Complexity: O(n) time and O(n) output space.
pub fn normalize_identifier(
    value: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let normalized = value.trim();
    if normalized.is_empty()
        || normalized.len() > max_bytes
        || normalized != value
        || !normalized.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | ':' | '.')
        })
    {
        return Err(invalid_field(field));
    }
    Ok(normalized.to_string())
}

/// Normalizes and de-duplicates catalog codes while preserving request order.
///
/// Contract:
/// - Rejects empty, padded, control-character, markup, and overlong codes.
/// - Rejects request lists larger than `max_items` before database access.
/// - Duplicate codes are collapsed to a single value.
/// - Complexity: O(n) expected time and O(n) space.
pub fn normalize_catalog_codes(
    values: &[String],
    field: &'static str,
    max_items: usize,
    max_code_bytes: usize,
) -> Result<Vec<String>, AppError> {
    if values.len() > max_items {
        return Err(invalid_field(field));
    }

    let mut seen = HashSet::with_capacity(values.len());
    let mut normalized_values = Vec::with_capacity(values.len());
    for value in values {
        let normalized = value.trim();
        if normalized.is_empty()
            || normalized.len() > max_code_bytes
            || normalized != value
            || normalized.chars().any(is_unsafe_single_line_character)
        {
            return Err(invalid_field(field));
        }
        if seen.insert(normalized.to_string()) {
            normalized_values.push(normalized.to_string());
        }
    }
    Ok(normalized_values)
}

/// Maximum accepted SSH host-key fingerprint length after normalization (base64 SHA-256 is 43-44
/// characters; the bound leaves margin without allowing arbitrary blobs).
pub const MAX_SSH_FINGERPRINT_BYTES: usize = 64;

/// Normalizes and validates an administrator-supplied SSH host-key fingerprint for strict pinning.
///
/// Contract:
/// - Trims surrounding whitespace; an empty result yields `Ok(None)` (the pin is cleared).
/// - Strips a case-insensitive `SHA256:` prefix so both `ssh-keygen -lf` forms are accepted; the
///   stored value is the bare base64 SHA-256 digest for optional display metadata.
/// - Accepts only base64 characters (`A-Za-z0-9+/`) plus `=` padding, bounded by
///   [`MAX_SSH_FINGERPRINT_BYTES`]. Rejects MD5 colon-hex fingerprints and any other shape so a
///   malformed pin can never silently disable host-key verification.
/// - Never logs the value (it is not secret, but echoing user input into logs is avoided by policy).
/// - Complexity: O(n) time and O(n) output space.
pub fn normalize_ssh_host_key_fingerprint(value: &str) -> Result<Option<String>, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let digest = trimmed
        .strip_prefix("SHA256:")
        .or_else(|| trimmed.strip_prefix("sha256:"))
        .unwrap_or(trimmed);
    let valid = !digest.is_empty()
        && digest.len() <= MAX_SSH_FINGERPRINT_BYTES
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    if !valid {
        return Err(AppError::BadRequest(
            "invalid ssh host key fingerprint".to_string(),
        ));
    }
    Ok(Some(digest.to_string()))
}

/// Maximum accepted normalized `<algo> <base64>` host-key line. RSA-4096 keys are ~720 base64
/// characters; the bound leaves margin without allowing arbitrary blobs.
pub const MAX_SSH_HOST_KEY_LINE_BYTES: usize = 1024;

/// SSH host-key algorithms accepted in a pinned known_hosts line. Restricted to the algorithms
/// OpenSSH still offers for host keys — DSA and the deprecated `ssh-rsa-sha1` variants are absent so
/// a weak key cannot be pinned.
const SSH_HOST_KEY_ALGORITHMS: [&str; 6] = [
    "ssh-ed25519",
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
];

/// Normalizes and validates an administrator-supplied SSH host key in OpenSSH `known_hosts` form.
///
/// This is the connection pin consumed by the Base-Connection Gateway. It feeds guacd's
/// `host-key` parameter to `libssh2_knownhost_readline`, which requires a full public-key line.
///
/// Contract:
/// - Trims and collapses whitespace; an empty result yields `Ok(None)` (no key registered).
/// - Accepts `<algo> <base64>` with an optional leading host field (as copied from a `known_hosts`
///   file); the host field is dropped because the connection target decides the host.
/// - Rejects unknown algorithms, non-base64 key material, embedded newlines (a multi-line value
///   could smuggle extra known_hosts entries), and anything over
///   [`MAX_SSH_HOST_KEY_LINE_BYTES`] — a malformed pin must fail at registration, not surface later
///   as an unexplained connection failure.
/// - Complexity: O(n) time and O(n) output space.
pub fn normalize_ssh_host_key_line(value: &str) -> Result<Option<String>, AppError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    // A newline would let one field carry several known_hosts entries; reject rather than split.
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(AppError::BadRequest(
            "invalid ssh host key line".to_string(),
        ));
    }

    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    // Accept `<algo> <key>` and the full `<host> <algo> <key>` form; the trailing comment that
    // `known_hosts` allows is dropped along with anything else beyond the key.
    let (algorithm, key) = match fields.as_slice() {
        [algorithm, key, ..] if SSH_HOST_KEY_ALGORITHMS.contains(algorithm) => (*algorithm, *key),
        [_host, algorithm, key, ..] if SSH_HOST_KEY_ALGORITHMS.contains(algorithm) => {
            (*algorithm, *key)
        }
        _ => {
            return Err(AppError::BadRequest(
                "invalid ssh host key line".to_string(),
            ));
        }
    };

    let key_is_base64 = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    if !key_is_base64 {
        return Err(AppError::BadRequest(
            "invalid ssh host key line".to_string(),
        ));
    }

    let normalized = format!("{algorithm} {key}");
    if normalized.len() > MAX_SSH_HOST_KEY_LINE_BYTES {
        return Err(AppError::BadRequest(
            "invalid ssh host key line".to_string(),
        ));
    }
    Ok(Some(normalized))
}

fn is_unsafe_single_line_character(character: char) -> bool {
    character.is_control() || HTML_MARKUP_CHARACTERS.contains(&character)
}

fn invalid_field(field: &'static str) -> AppError {
    AppError::BadRequest(format!("invalid {field}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_safe_text_and_rejects_markup() {
        assert_eq!(
            normalize_required_single_line("  运维角色  ", "role name", 128).unwrap(),
            "运维角色"
        );
        assert!(normalize_required_single_line("<admin>", "role name", 128).is_err());
    }

    #[test]
    fn password_strength_accepts_letter_digit_mix() {
        assert!(validate_password_strength("Passw0rd").is_ok());
    }

    #[test]
    fn password_strength_rejects_weak_or_malformed() {
        assert!(validate_password_strength("short1").is_err()); // too short
        assert!(validate_password_strength("allletters").is_err()); // no digit
        assert!(validate_password_strength("12345678").is_err()); // no letter
        assert!(validate_password_strength("Passw0rd\n").is_err()); // control char
    }

    #[test]
    fn accepts_safe_multiline_description() {
        assert_eq!(
            normalize_optional_multiline(" line one\nline two ", "description", 1000).unwrap(),
            "line one\nline two"
        );
    }

    #[test]
    fn normalizes_ssh_host_key_line_forms() {
        // guacd 的 host-key 参数走 libssh2_knownhost_readline，要的是 OpenSSH known_hosts 行
        // （`<algo> <base64>`，可含可选的 host 前缀）。SHA-256 摘要无法反推公钥，故必须单独存一份。
        assert_eq!(
            normalize_ssh_host_key_line("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc+/=").unwrap(),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc+/=".to_string())
        );
        // 带 host 前缀的完整 known_hosts 行：只保留算法与密钥，host 由连接时的目标决定。
        assert_eq!(
            normalize_ssh_host_key_line("10.0.0.1 ssh-rsa AAAAB3NzaC1yc2EAAAA").unwrap(),
            Some("ssh-rsa AAAAB3NzaC1yc2EAAAA".to_string())
        );
        // 多余空白折叠、首尾裁剪
        assert_eq!(
            normalize_ssh_host_key_line("  ssh-rsa   AAAAB3NzaC1yc2EAAAA  ").unwrap(),
            Some("ssh-rsa AAAAB3NzaC1yc2EAAAA".to_string())
        );
        // 空值表示未登记
        assert_eq!(normalize_ssh_host_key_line("   ").unwrap(), None);
    }

    #[test]
    fn rejects_malformed_ssh_host_key_lines() {
        // 形态不对就必须报错，绝不能存进去让 guacd 在握手时才解析失败——
        // 那时的表现是「连接失败」，运维无法得知是登记内容有问题。
        for bad in [
            "AAAAB3NzaC1yc2EAAAA",            // 缺算法
            "ssh-rsa",                        // 缺密钥
            "bogus-algo AAAAB3NzaC1yc2EAAAA", // 未知算法
            "ssh-rsa not_base64!!",           // 密钥非 base64
            "ssh-rsa AAAA\nssh-rsa BBBB",     // 多行（注入风险）
        ] {
            assert!(
                normalize_ssh_host_key_line(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn normalizes_ssh_fingerprint_forms() {
        // both ssh-keygen forms normalize to the bare base64 digest
        assert_eq!(
            normalize_ssh_host_key_fingerprint("SHA256:abcDEF012+/xyz").unwrap(),
            Some("abcDEF012+/xyz".to_string())
        );
        assert_eq!(
            normalize_ssh_host_key_fingerprint("  abcDEF012+/xyz  ").unwrap(),
            Some("abcDEF012+/xyz".to_string())
        );
        // blank clears the pin
        assert_eq!(normalize_ssh_host_key_fingerprint("   ").unwrap(), None);
        // MD5 colon-hex and other shapes are rejected, never silently accepted
        assert!(normalize_ssh_host_key_fingerprint("aa:bb:cc:dd").is_err());
        assert!(
            normalize_ssh_host_key_fingerprint(&"a".repeat(MAX_SSH_FINGERPRINT_BYTES + 1)).is_err()
        );
    }

    #[test]
    fn validates_identifiers_and_catalog_codes() {
        assert_eq!(
            normalize_identifier("role-operator_1", "role code", 128).unwrap(),
            "role-operator_1"
        );
        assert!(normalize_identifier("../role", "role code", 128).is_err());

        let codes = normalize_catalog_codes(
            &[
                "GET:/api/v1/usage/roles".to_string(),
                "GET:/api/v1/usage/roles".to_string(),
            ],
            "API codes",
            8,
            128,
        )
        .unwrap();
        assert_eq!(codes, vec!["GET:/api/v1/usage/roles"]);
    }
}
