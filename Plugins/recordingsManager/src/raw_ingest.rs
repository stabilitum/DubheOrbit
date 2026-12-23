//! 权威 raw 写入端；持久连接只传二进制分块，能力不进入日志或任务数据库。

use adms_rdaemon::recording_transport as wire;
use anyhow::{Context, ensure};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

pub struct RawIngest {
    stream: UnixStream,
    pub next_chunk: u64,
    pub next_frame: u64,
}

impl RawIngest {
    pub async fn connect(
        path: &std::path::Path,
        secret: &str,
        capability: &str,
    ) -> anyhow::Result<Self> {
        ensure!((32..=4096).contains(&capability.len()), "raw 能力长度无效");
        let mut stream = UnixStream::connect(path).await?;
        adms_rdaemon::gateway_tap::verify_peer(&stream, "adms-storage")?;
        let request = serde_json::json!({"action":"open_raw_stream", "capability":capability});
        stream
            .write_all(&adms_rdaemon::ipc_signing::sign_envelope(secret, &request)?)
            .await?;
        ensure!(
            wire::read_ack(&mut stream).await? == (0, 0),
            "raw 初始水位无效"
        );
        Ok(Self {
            stream,
            next_chunk: 0,
            next_frame: 0,
        })
    }

    pub async fn send(&mut self, kind: u8, bytes: &[u8], next_frame: u64) -> anyhow::Result<()> {
        let next_chunk = if kind == wire::APPEND {
            self.next_chunk.checked_add(1).context("raw 块序号耗尽")?
        } else {
            self.next_chunk
        };
        self.stream
            .write_all(&wire::header(kind, self.next_chunk, bytes.len())?)
            .await?;
        self.stream.write_all(bytes).await?;
        ensure!(
            wire::read_ack(&mut self.stream).await? == (next_chunk, next_frame),
            "raw 持久水位不一致"
        );
        self.next_chunk = next_chunk;
        self.next_frame = next_frame;
        Ok(())
    }
}
