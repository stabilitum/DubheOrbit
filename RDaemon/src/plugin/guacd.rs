//! guacd Unix-domain-socket client and Guacamole handshake.
//!
//! The daemon connects to the Base-Connection plugin's guacd over an `AF_UNIX` stream socket and
//! performs the Guacamole handshake as the "client":
//!
//! ```text
//! -> select <protocol>
//! <- args <arg-name>...
//! -> size <w> <h> <dpi>
//! -> audio / video (empty), image (PNG/JPEG/WebP)
//! -> connect <value-in-args-order>...
//! <- ready <connection-id>
//! ```
//!
//! After `ready`, the caller pumps raw Guacamole instructions between the browser WebSocket and
//! this socket. The handshake and connection-parameter assembly live here; the codec is in
//! [`super::guac_protocol`]. This is Unix-only; on other hosts every entry point returns
//! [`AppError::NotImplemented`] so Windows `cargo check` still passes.
//!
//! The connection assembly is only reached from the Unix WebSocket tunnel, so on non-Unix hosts
//! these items are unused (the real binary is Linux).
#![cfg_attr(not(unix), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// Used by the non-Unix stub impls below; the Unix impl re-imports it inside its module. Gate the
// import so a Unix build (where only the inner module uses it) does not warn about an unused import.
#[cfg(not(unix))]
use crate::error::AppError;

/// Connection parameters assembled from the device + decrypted credential, keyed by Guacamole
/// parameter name (e.g. `hostname`, `port`, `username`, `password`, `private-key`). Only the names
/// guacd advertises in its `args` reply are sent, in that order.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuacdConnectionParams {
    pub protocol: String,
    pub values: HashMap<String, String>,
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
}

impl GuacdConnectionParams {
    /// Builds the ordered `connect` argument values matching guacd's advertised `args` names.
    /// Unknown parameter names resolve to an empty string (guacd treats absent params as default).
    pub fn connect_values(&self, arg_names: &[String]) -> Vec<String> {
        arg_names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                // 服务端把协议版本放在首项，它不是连接配置键，必须回送客户端支持的版本。
                if index == 0 && name.starts_with("VERSION_") {
                    "VERSION_1_5_0".to_string()
                } else {
                    self.values.get(name).cloned().unwrap_or_default()
                }
            })
            .collect()
    }
}

#[cfg(unix)]
pub use unix_impl::GuacdConnection;

#[cfg(unix)]
mod unix_impl {
    use super::GuacdConnectionParams;
    use crate::error::AppError;
    use crate::plugin::guac_protocol::{Decoder, Instruction, encode_instruction};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    /// A live guacd connection after a completed handshake.
    pub struct GuacdConnection {
        stream: UnixStream,
        pending: std::collections::VecDeque<u8>,
        context: crate::recording_contract::RecordingContext,
    }

    impl GuacdConnection {
        /// Connects to guacd, performs the full handshake for `params`, and returns the live
        /// connection once guacd replies `ready`.
        pub async fn connect(
            socket_path: &str,
            params: &GuacdConnectionParams,
            timeout: Duration,
        ) -> Result<Self, AppError> {
            let connect = async {
                let mut stream = UnixStream::connect(socket_path)
                    .await
                    .map_err(|error| AppError::Config(format!("guacd connect failed: {error}")))?;
                let mut decoder = Decoder::new();

                // 1. select <protocol>
                write_instruction(&mut stream, "select", &[params.protocol.as_str()]).await?;

                // 2. <- args <names...>
                let args = read_instruction(&mut stream, &mut decoder, "args").await?;

                // 3. size / audio / video / image
                let size = (
                    params.width.to_string(),
                    params.height.to_string(),
                    params.dpi.to_string(),
                );
                write_instruction(&mut stream, "size", &[&size.0, &size.1, &size.2]).await?;
                write_instruction(&mut stream, "audio", &[]).await?;
                write_instruction(&mut stream, "video", &[]).await?;
                write_instruction(
                    &mut stream,
                    "image",
                    &["image/png", "image/jpeg", "image/webp"],
                )
                .await?;

                // 4. connect <values in args order>
                let values = params.connect_values(&args.args);
                let value_refs: Vec<&str> = values.iter().map(String::as_str).collect();
                write_instruction(&mut stream, "connect", &value_refs).await?;

                // 5. <- ready <connection-id>
                let ready = read_instruction(&mut stream, &mut decoder, "ready").await?;
                // The guacd connection id is only useful for diagnostics; log it and drop it rather
                // than holding an otherwise-unread field on the live connection.
                let connection_id = ready.args.first().cloned().unwrap_or_default();
                tracing::debug!(connection_id = %connection_id, "guacd tunnel ready");

                Ok::<_, AppError>(GuacdConnection {
                    stream,
                    pending: decoder.into_remaining_bytes().into(),
                    context: crate::recording_contract::RecordingContext {
                        version: 2,
                        epoch: uuid::Uuid::new_v4(),
                        protocol: params.protocol.clone(),
                        width: params.width,
                        height: params.height,
                        dpi: params.dpi,
                        argument_names: args.args,
                        ready_id: connection_id,
                    },
                })
            };
            tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| AppError::Config("guacd handshake timed out".to_string()))?
        }

        /// 返回白名单上下文，调用方只能将其送入加密 raw 或受限 Tap。
        pub fn recording_context(&self) -> &crate::recording_contract::RecordingContext {
            &self.context
        }

        /// Writes raw Guacamole instruction text (already framed) to guacd.
        pub async fn write_raw(&mut self, data: &[u8]) -> Result<(), AppError> {
            self.stream
                .write_all(data)
                .await
                .map_err(|error| AppError::Config(format!("guacd write failed: {error}")))?;
            self.stream
                .flush()
                .await
                .map_err(|error| AppError::Config(format!("guacd flush failed: {error}")))
        }

        /// Reads the next chunk of raw bytes from guacd into `buf`, returning the byte count (0 on
        /// clean EOF).
        pub async fn read_raw(&mut self, buf: &mut [u8]) -> Result<usize, AppError> {
            if !self.pending.is_empty() {
                let size = buf.len().min(self.pending.len());
                for byte in &mut buf[..size] {
                    *byte = self.pending.pop_front().expect("pending byte");
                }
                return Ok(size);
            }
            self.stream
                .read(buf)
                .await
                .map_err(|error| AppError::Config(format!("guacd read failed: {error}")))
        }
    }

    async fn write_instruction(
        stream: &mut UnixStream,
        opcode: &str,
        args: &[&str],
    ) -> Result<(), AppError> {
        let framed = encode_instruction(opcode, args);
        stream
            .write_all(framed.as_bytes())
            .await
            .map_err(|error| AppError::Config(format!("guacd write failed: {error}")))?;
        stream
            .flush()
            .await
            .map_err(|error| AppError::Config(format!("guacd flush failed: {error}")))
    }

    /// Reads instructions until one with the expected opcode arrives, tolerating interleaved
    /// diagnostic instructions. Errors on EOF or a guacd `error` instruction.
    async fn read_instruction(
        stream: &mut UnixStream,
        decoder: &mut Decoder,
        expected: &str,
    ) -> Result<Instruction, AppError> {
        let mut chunk = [0_u8; 4096];
        loop {
            while let Some(instruction) = decoder
                .next()
                .map_err(|_| AppError::Config("guacd sent a malformed instruction".to_string()))?
            {
                if instruction.opcode == expected {
                    return Ok(instruction);
                }
                if instruction.opcode == "error" {
                    return Err(AppError::Config(format!(
                        "guacd returned error during handshake: {:?}",
                        instruction.args
                    )));
                }
                // Ignore other handshake-phase instructions.
            }
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|error| AppError::Config(format!("guacd read failed: {error}")))?;
            if read == 0 {
                return Err(AppError::Config(
                    "guacd closed the connection during handshake".to_string(),
                ));
            }
            // Byte-level push: a read boundary can fall inside a multi-byte character (e.g. a
            // Chinese hostname in a guacd `error` reply). Decoding each chunk with from_utf8_lossy
            // would replace the split halves with U+FFFD, changing the code-point count that
            // Guacamole length-prefixes by and desyncing the handshake.
            decoder.push_bytes(&chunk[..read]);
        }
    }
}

/// Lightweight liveness probe for the guacd control socket: returns true when a connection is
/// accepted within `timeout`. guacd exposes no health endpoint, so socket acceptance is the health
/// signal used by the plugin supervisor. Never performs the handshake, so it is side-effect free
/// beyond the immediately-closed probe connection.
#[cfg(unix)]
pub async fn probe_socket(socket_path: &str, timeout: std::time::Duration) -> bool {
    use tokio::net::UnixStream;

    matches!(
        tokio::time::timeout(timeout, UnixStream::connect(socket_path)).await,
        Ok(Ok(_))
    )
}

/// Non-Unix stub: the guacd socket is Linux-only, so a probe is always negative.
#[cfg(not(unix))]
pub async fn probe_socket(_socket_path: &str, _timeout: std::time::Duration) -> bool {
    false
}

#[cfg(not(unix))]
pub struct GuacdConnection;

#[cfg(not(unix))]
impl GuacdConnection {
    pub async fn connect(
        _socket_path: &str,
        _params: &GuacdConnectionParams,
        _timeout: std::time::Duration,
    ) -> Result<Self, AppError> {
        Err(AppError::NotImplemented(
            "guacd tunnel requires a unix host",
        ))
    }

    pub async fn write_raw(&mut self, _data: &[u8]) -> Result<(), AppError> {
        Err(AppError::NotImplemented(
            "guacd tunnel requires a unix host",
        ))
    }

    pub async fn read_raw(&mut self, _buf: &mut [u8]) -> Result<usize, AppError> {
        Err(AppError::NotImplemented(
            "guacd tunnel requires a unix host",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn rdp_handshake_handles_full_plugin_args_and_negotiates_version() {
        use crate::plugin::guac_protocol::{Decoder, encode_instruction};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let path = std::env::temp_dir().join(format!("adms-guacd-{}.sock", uuid::Uuid::new_v4()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0_u8; 16384];
            let mut decoder = Decoder::new();
            loop {
                let size = stream.read(&mut buffer).await.unwrap();
                assert!(size > 0);
                decoder.push_bytes(&buffer[..size]);
                if let Some(instruction) = decoder.next().unwrap() {
                    assert_eq!(instruction.args, ["rdp"]);
                    break;
                }
            }
            // 使用仓库真实 RDP 参数列表，覆盖协议扩展后的参数数量，而非简化 SSH 列表。
            let source =
                include_str!("../../../Plugins/baseConnection/src/protocols/rdp/settings.c");
            let block = source
                .split("GUAC_RDP_CLIENT_ARGS[] = {")
                .nth(1)
                .unwrap()
                .split("};")
                .next()
                .unwrap();
            let mut names = vec!["VERSION_1_5_0"];
            names.extend(block.lines().filter_map(|line| {
                line.trim()
                    .strip_prefix('"')
                    .and_then(|line| line.split('"').next())
            }));
            assert!(names.len() > 64);
            stream
                .write_all(encode_instruction("args", &names).as_bytes())
                .await
                .unwrap();
            loop {
                while let Some(instruction) = decoder.next().unwrap() {
                    if instruction.opcode == "image" {
                        assert!(instruction.args.iter().any(|value| value == "image/png"));
                    }
                    if instruction.opcode == "connect" {
                        assert_eq!(instruction.args.len(), names.len());
                        assert_eq!(instruction.args[0], "VERSION_1_5_0");
                        let host_index = names.iter().position(|name| *name == "hostname").unwrap();
                        assert_eq!(instruction.args[host_index], "192.0.2.62");
                        let mut initial =
                            b"5.ready,4.$rdp;4.size,1.0,4.1280,3.720;4.sync,1.1;4.name,1.".to_vec();
                        initial.extend_from_slice("测".as_bytes());
                        initial.push(b';');
                        // ready 与首帧合并写入，再拆分为很小的 read 验证剩余字节不丢失。
                        stream.write_all(&initial).await.unwrap();
                        return;
                    }
                }
                let size = stream.read(&mut buffer).await.unwrap();
                assert!(size > 0);
                decoder.push_bytes(&buffer[..size]);
            }
        });
        let mut params = GuacdConnectionParams {
            protocol: "rdp".to_string(),
            width: 1280,
            height: 720,
            dpi: 96,
            ..Default::default()
        };
        params
            .values
            .insert("hostname".to_string(), "192.0.2.62".to_string());
        let mut connection = GuacdConnection::connect(
            path.to_str().unwrap(),
            &params,
            std::time::Duration::from_secs(2),
        )
        .await
        .unwrap();
        let mut received = Vec::new();
        let mut buffer = [0_u8; 7];
        loop {
            let size = connection.read_raw(&mut buffer).await.unwrap();
            if size == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..size]);
        }
        assert_eq!(
            String::from_utf8(received).unwrap(),
            "4.size,1.0,4.1280,3.720;4.sync,1.1;4.name,1.测;"
        );
        server.await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn connect_values_follow_args_order_and_fill_missing() {
        let mut params = GuacdConnectionParams {
            protocol: "ssh".to_string(),
            ..Default::default()
        };
        params
            .values
            .insert("hostname".to_string(), "10.0.0.1".to_string());
        params
            .values
            .insert("username".to_string(), "root".to_string());
        // guacd advertises hostname, port, username — port is absent so it resolves to "".
        let names = vec![
            "hostname".to_string(),
            "port".to_string(),
            "username".to_string(),
        ];
        assert_eq!(params.connect_values(&names), vec!["10.0.0.1", "", "root"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handshake_fails_on_eof_and_times_out_without_args() {
        use tokio::net::UnixListener;

        for close_early in [true, false] {
            let path =
                std::env::temp_dir().join(format!("adms-guacd-{}.sock", uuid::Uuid::new_v4()));
            let listener = UnixListener::bind(&path).unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                if !close_early {
                    std::future::pending::<()>().await;
                }
                drop(stream);
            });
            let result = GuacdConnection::connect(
                path.to_str().unwrap(),
                &GuacdConnectionParams::default(),
                std::time::Duration::from_millis(100),
            )
            .await;
            assert!(result.is_err());
            server.abort();
            let _ = server.await;
            std::fs::remove_file(path).unwrap();
        }
    }
}
