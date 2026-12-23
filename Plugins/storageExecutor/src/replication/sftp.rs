//! 使用受管 OpenSSH 客户端的 SFTP Adapter。
//!
//! 该 Adapter 只接受密钥认证和预录入 known_hosts 行；不执行 shell、不会采纳首次连接的
//! host key，也不会把明文写入临时目录。临时文件仅是已验证的密文块，结束后立即删除。

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::process::Command;
use url::Url;
use uuid::Uuid;

use super::super::{create_dir_all_private, write_private_file};
use super::{
    App, ClaimedJob, JobError, load_verified_ciphertext_chunks, normalize_target_base_path,
};

const SFTP_BINARY: &str = "/usr/bin/sftp";
const SFTP_TIMEOUT_SECONDS: u64 = 60;
const MAX_KNOWN_HOSTS_BYTES: usize = 8192;

struct SftpCredentials {
    username: String,
    private_key_file: PathBuf,
    known_hosts_line: String,
}

pub(super) async fn execute(app: &App, job: &ClaimedJob) -> Result<(), JobError> {
    let endpoint = job
        .target_endpoint
        .as_deref()
        .ok_or(JobError::InvalidTarget)?;
    let credential_ref = job
        .credential_ref
        .as_deref()
        .ok_or(JobError::CredentialUnavailable)?;
    let target = parse_target(endpoint, &job.target_base_path)?;
    let credentials = load_credentials(credential_ref)?;
    validate_known_hosts_target(&credentials.known_hosts_line, &target)?;
    match job.action.as_str() {
        "REPLICATE" | "REPAIR" => upload_chunks(app, job, &target, &credentials).await,
        "DELETE" => delete_chunks(app, job, &target, &credentials).await,
        _ => Err(JobError::InvalidTarget),
    }
}

struct SftpTarget {
    host: String,
    port: u16,
    base_path: String,
}

async fn upload_chunks(
    app: &App,
    job: &ClaimedJob,
    target: &SftpTarget,
    credentials: &SftpCredentials,
) -> Result<(), JobError> {
    let chunks = load_verified_ciphertext_chunks(app, job).await?;
    let scratch = app
        .config
        .storage
        .local_root
        .join(".sftp")
        .join(format!("{}-{}", job.job_id, job.attempts));
    create_dir_all_private(&scratch)
        .await
        .map_err(|_| JobError::StorageUnavailable)?;
    let result = async {
        let mut commands = mkdir_commands(target, job.operation_id)?;
        let mut verifications = Vec::new();
        for chunk in chunks {
            let local_path = scratch.join(format!("{:020}.chunk", chunk.sequence));
            let verify_path = scratch.join(format!("{:020}.verify", chunk.sequence));
            let remote_path = remote_chunk_path(target, job.operation_id, chunk.sequence)?;
            write_private_file(&local_path, &chunk.bytes)
                .await
                .map_err(|_| JobError::StorageUnavailable)?;
            commands.push(format!(
                "put {} {}",
                quote_path(&local_path)?,
                quote_text(&remote_path)?
            ));
            commands.push(format!(
                "get {} {}",
                quote_text(&remote_path)?,
                quote_path(&verify_path)?
            ));
            verifications.push((verify_path, chunk.ciphertext_sha256));
        }
        run_batch(&scratch, target, credentials, &commands).await?;
        for (verify_path, expected_digest) in verifications {
            let remote_bytes = tokio::fs::read(verify_path)
                .await
                .map_err(|_| JobError::StorageUnavailable)?;
            if super::sha256_hex(&remote_bytes) != expected_digest {
                return Err(JobError::IntegrityMismatch);
            }
        }
        Ok(())
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&scratch).await;
    result
}

async fn delete_chunks(
    app: &App,
    job: &ClaimedJob,
    target: &SftpTarget,
    credentials: &SftpCredentials,
) -> Result<(), JobError> {
    let sequences = sqlx::query_scalar::<_, i64>(
        "SELECT sequence FROM storage_chunks WHERE operation_id = $1 ORDER BY sequence",
    )
    .bind(job.operation_id)
    .fetch_all(&app.pool)
    .await
    .map_err(|_| JobError::StorageUnavailable)?;
    let scratch = app
        .config
        .storage
        .local_root
        .join(".sftp")
        .join(format!("{}-{}", job.job_id, job.attempts));
    create_dir_all_private(&scratch)
        .await
        .map_err(|_| JobError::StorageUnavailable)?;
    let result = async {
        // 已删除的块允许跳过；最后一次严格 rmdir 证明目录已空，权限错误不能伪装为成功。
        let mut commands = mkdir_commands(target, job.operation_id)?;
        for sequence in sequences {
            commands.push(format!(
                "-rm {}",
                quote_text(&remote_chunk_path(target, job.operation_id, sequence)?)?
            ));
        }
        commands.push(format!(
            "rmdir {}",
            quote_text(&remote_object_path(target, job.operation_id))?
        ));
        run_batch(&scratch, target, credentials, &commands).await
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&scratch).await;
    result
}

async fn run_batch(
    scratch: &Path,
    target: &SftpTarget,
    credentials: &SftpCredentials,
    commands: &[String],
) -> Result<(), JobError> {
    let known_hosts = scratch.join("known_hosts");
    let batch = scratch.join("batch");
    write_private_file(&known_hosts, credentials.known_hosts_line.as_bytes())
        .await
        .map_err(|_| JobError::StorageUnavailable)?;
    write_private_file(&batch, format!("{}\n", commands.join("\n")).as_bytes())
        .await
        .map_err(|_| JobError::StorageUnavailable)?;
    let host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let destination = format!("{}@{host}", credentials.username);
    let mut command = Command::new(SFTP_BINARY);
    command
        .kill_on_drop(true)
        .arg("-b")
        .arg(&batch)
        .arg("-P")
        .arg(target.port.to_string())
        .arg("-i")
        .arg(&credentials.private_key_file)
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("IdentityAgent=none")
        .arg("-o")
        .arg("PasswordAuthentication=no")
        .arg("-o")
        .arg("KbdInteractiveAuthentication=no")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("LogLevel=ERROR")
        .arg(destination)
        .env_clear();
    let output = tokio::time::timeout(Duration::from_secs(SFTP_TIMEOUT_SECONDS), command.output())
        .await
        .map_err(|_| JobError::AdapterUnavailable)?
        .map_err(|_| JobError::AdapterUnavailable)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(JobError::RemoteRejected)
    }
}

fn parse_target(endpoint: &str, base_path: &str) -> Result<SftpTarget, JobError> {
    let url = Url::parse(endpoint).map_err(|_| JobError::InvalidTarget)?;
    if url.scheme() != "sftp"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(JobError::InvalidTarget);
    }
    let host = match url.host().ok_or(JobError::InvalidTarget)? {
        url::Host::Ipv6(address) => address.to_string(),
        other => other.to_string(),
    };
    Ok(SftpTarget {
        host,
        port: url.port().unwrap_or(22),
        base_path: normalize_target_base_path(base_path)?,
    })
}

fn load_credentials(credential_ref: &str) -> Result<SftpCredentials, JobError> {
    if credential_ref.is_empty()
        || credential_ref.len() > 64
        || !credential_ref
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(JobError::CredentialUnavailable);
    }
    let required = |suffix: &str| {
        std::env::var(format!("{credential_ref}_{suffix}"))
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or(JobError::CredentialUnavailable)
    };
    let username = required("USERNAME")?;
    if username.len() > 64
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(JobError::CredentialUnavailable);
    }
    let private_key_file = PathBuf::from(required("PRIVATE_KEY_FILE")?);
    validate_private_key_file(&private_key_file)?;
    let known_hosts_line = required("KNOWN_HOSTS")?;
    if known_hosts_line.len() > MAX_KNOWN_HOSTS_BYTES
        || known_hosts_line.contains('\r')
        || known_hosts_line.contains('\n')
    {
        return Err(JobError::CredentialUnavailable);
    }
    Ok(SftpCredentials {
        username,
        private_key_file,
        known_hosts_line,
    })
}

fn validate_private_key_file(path: &Path) -> Result<(), JobError> {
    if !path.is_absolute() {
        return Err(JobError::CredentialUnavailable);
    }
    let allowed_root = Path::new("/etc/adms/storage-executor/keys");
    let canonical_root =
        std::fs::canonicalize(allowed_root).map_err(|_| JobError::CredentialUnavailable)?;
    let canonical_path =
        std::fs::canonicalize(path).map_err(|_| JobError::CredentialUnavailable)?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(JobError::CredentialUnavailable);
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| JobError::CredentialUnavailable)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(JobError::CredentialUnavailable);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(JobError::CredentialUnavailable);
        }
    }
    Ok(())
}

fn mkdir_commands(target: &SftpTarget, operation_id: Uuid) -> Result<Vec<String>, JobError> {
    let mut prefix = String::new();
    let mut commands = Vec::new();
    for segment in target.base_path.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        commands.push(format!("-mkdir {}", quote_text(&prefix)?));
    }
    commands.push(format!(
        "-mkdir {}",
        quote_text(&remote_object_path(target, operation_id))?
    ));
    Ok(commands)
}

fn remote_object_path(target: &SftpTarget, operation_id: Uuid) -> String {
    format!("{}/{operation_id}", target.base_path)
}

fn remote_chunk_path(
    target: &SftpTarget,
    operation_id: Uuid,
    sequence: i64,
) -> Result<String, JobError> {
    if sequence < 0 {
        return Err(JobError::InvalidTarget);
    }
    Ok(format!(
        "{}/{sequence:020}.chunk",
        remote_object_path(target, operation_id)
    ))
}

fn quote_path(value: &Path) -> Result<String, JobError> {
    quote_text(value.as_os_str().to_str().ok_or(JobError::InvalidTarget)?)
}

fn quote_text(value: &str) -> Result<String, JobError> {
    if value.is_empty() || value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(JobError::InvalidTarget);
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('\"', "\\\"")
    ))
}

fn validate_known_hosts_target(value: &str, target: &SftpTarget) -> Result<(), JobError> {
    let expected = if target.port == 22 {
        target.host.clone()
    } else {
        format!("[{}]:{}", target.host, target.port)
    };
    let hosts = value
        .split_ascii_whitespace()
        .next()
        .ok_or(JobError::CredentialUnavailable)?;
    if hosts.split(',').any(|host| host == expected.as_str()) {
        Ok(())
    } else {
        Err(JobError::CredentialUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_requires_sftp_root_endpoint_and_restricted_path() {
        assert!(parse_target("https://sftp.example", "recordings").is_err());
        assert!(parse_target("sftp://sftp.example/unsafe", "recordings").is_err());
        let target = parse_target("sftp://sftp.example:2222", "recordings/archive")
            .expect("受限 SFTP 目标应合法");
        assert_eq!(target.port, 2222);
        assert_eq!(
            remote_chunk_path(&target, Uuid::nil(), 7).expect("序号应合法"),
            "recordings/archive/00000000-0000-0000-0000-000000000000/00000000000000000007.chunk"
        );
    }

    #[test]
    fn batch_argument_quotes_control_characters_and_shell_metacharacters_safely() {
        assert!(quote_text("x\nrm").is_err());
        assert_eq!(
            quote_text("/var/lib/adms/$safe file").expect("普通路径应合法"),
            "\"/var/lib/adms/$safe file\""
        );
    }

    #[test]
    fn known_hosts_entry_must_bind_the_exact_host_and_port() {
        let ipv6 = parse_target("sftp://[::1]:2222", "objects").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert!(validate_known_hosts_target("[::1]:2222 ssh-ed25519 test", &ipv6).is_ok());
        let target =
            parse_target("sftp://sftp.example:2222", "recordings").expect("受限 SFTP 目标应合法");
        assert!(
            validate_known_hosts_target(
                "[sftp.example]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest",
                &target
            )
            .is_ok()
        );
        assert!(
            validate_known_hosts_target(
                "other.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest",
                &target
            )
            .is_err()
        );
    }
}
