use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

use super::{Request, Response};

/// 每条意图的文件只保存摘要、阶段和有限的响应字段。文件锁跨越外发和结果落盘。
pub(super) struct Receipt(File);

pub(super) enum Claim {
    Acquired(Receipt),
    Reply(Response),
}

const HEADER: usize = 33;

pub(super) fn identity(caller: &str, key: &str, request: &Request) -> Result<(String, [u8; 32])> {
    let identity = Sha256::digest(serde_json::to_vec(&(caller, key))?);
    let intent = serde_json::to_vec(&(
        &request.channel,
        &request.profile,
        &request.target,
        &request.subject,
        &request.body,
    ))?;
    Ok((format!("{identity:x}"), Sha256::digest(intent).into()))
}

impl Receipt {
    pub(super) fn claim(root: &Path, key: &str, fingerprint: [u8; 32]) -> Result<Claim> {
        let bucket = root.join(&key[..2]);
        std::fs::create_dir_all(&bucket)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(bucket.join(key))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Ok(Claim::Reply(Response::error("duplicate_in_flight", true)));
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        let size = file.metadata()?.len();
        if size != 0 {
            let mut header = [0; HEADER];
            file.read_exact(&mut header)?;
            if header[..32] != fingerprint {
                return Ok(Claim::Reply(Response::error("idempotency_conflict", false)));
            }
            match header[32] {
                b'D' => {
                    ensure!(size <= 4096, "通知回执长度非法");
                    return Ok(Claim::Reply(serde_json::from_reader(file)?));
                }
                b'P' => return Ok(Claim::Reply(Response::error("delivery_unknown", false))),
                b'R' => {}
                _ => anyhow::bail!("通知回执阶段非法"),
            }
        }
        file.rewind()?;
        file.write_all(&fingerprint)?;
        file.write_all(b"P")?;
        file.set_len(HEADER as u64)?;
        file.sync_all()?;
        File::open(&bucket)?.sync_all()?;
        File::open(root)?.sync_all()?;
        Ok(Claim::Acquired(Self(file)))
    }

    pub(super) fn finish(mut self, response: &Response) -> Result<()> {
        let retry = response.retryable == Some(true);
        if !retry {
            self.0.seek(SeekFrom::Start(HEADER as u64))?;
            serde_json::to_writer(&mut self.0, response)?;
            self.0.sync_all()?;
        }
        self.0.seek(SeekFrom::Start(32))?;
        self.0.write_all(if retry { b"R" } else { b"D" })?;
        self.0.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_and_concurrent_replay_never_repeat_an_uncertain_send() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let key = "a".repeat(64);
        let claim = || Receipt::claim(&dir, &key, [1; 32]).unwrap();
        let Claim::Acquired(first) = claim() else {
            panic!()
        };
        assert!(matches!(claim(), Claim::Reply(r) if r.retryable == Some(true)));
        first
            .finish(&Response::error("credential_unavailable", true))
            .unwrap();
        let Claim::Acquired(second) = claim() else {
            panic!()
        };
        drop(second);
        assert!(
            matches!(claim(), Claim::Reply(r) if r.error.as_deref() == Some("delivery_unknown"))
        );
        let other = "b".repeat(64);
        let Claim::Acquired(done) = Receipt::claim(&dir, &other, [2; 32]).unwrap() else {
            panic!()
        };
        done.finish(&Response::ok("stable".into())).unwrap();
        assert!(matches!(Receipt::claim(&dir, &other, [2; 32]).unwrap(), Claim::Reply(r) if r.ok));
        assert!(matches!(Receipt::claim(&dir, &other, [1; 32]).unwrap(), Claim::Reply(r) if !r.ok));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
