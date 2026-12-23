//! Gateway 与录像插件共享的来源合同；存储分块序号不参与来源帧编号。
//!
//! raw V2 显式保存来源帧序号，不接受旧封装或推断编号。
//! 所有解码缓冲均有界；损坏输入会永久拒绝，调用方必须标记缺口并从权威 raw 恢复。

use std::collections::VecDeque;

use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const RAW_HEADER_BYTES: usize = 25;
const RAW_MAGIC: &[u8; 4] = b"ARV2";
pub const MAX_RAW_PAYLOAD_BYTES: usize = 1024 * 1024 - 32;
pub const MAX_TAP_FRAME_BYTES: usize = 256 * 1024;
const TAP_HEADER_BYTES: usize = 50;
const TAP_MAGIC: &[u8; 4] = b"ART3";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToServer,
    ServerToClient,
    Context,
}

impl Direction {
    pub fn from_byte(value: u8) -> anyhow::Result<Self> {
        match value {
            0 => Ok(Self::ClientToServer),
            1 => Ok(Self::ServerToClient),
            2 => Ok(Self::Context),
            _ => bail!("录像方向无效"),
        }
    }

    pub fn as_byte(self) -> u8 {
        match self {
            Self::ClientToServer => 0,
            Self::ServerToClient => 1,
            Self::Context => 2,
        }
    }
}

/// 只保存解释录像所需的握手白名单；不接受任意连接参数或凭据值。
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordingContext {
    pub version: u16,
    pub epoch: Uuid,
    pub protocol: String,
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
    pub argument_names: Vec<String>,
    pub ready_id: String,
}

impl RecordingContext {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.version == 2 && !self.epoch.is_nil(),
            "录像上下文版本无效"
        );
        ensure!(
            matches!(self.protocol.as_str(), "ssh" | "telnet" | "rdp" | "vnc"),
            "录像协议无效"
        );
        ensure!(
            (1..=16384).contains(&self.width)
                && (1..=16384).contains(&self.height)
                && (36..=600).contains(&self.dpi),
            "录像画布无效"
        );
        ensure!(
            self.argument_names.len() <= 256
                && self.argument_names.iter().all(|name| !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))),
            "握手参数名无效"
        );
        ensure!(
            !self.ready_id.is_empty()
                && self.ready_id.len() <= 128
                && self
                    .ready_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric()
                        || matches!(byte, b'$' | b'-' | b'_' | b'@')),
            "握手标识无效"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TapStart {
    pub context: RecordingContext,
    pub next_chunk: u64,
    pub next_frame: u64,
    /// 仅在经过 SO_PEERCRED 校验的本机入口传递；禁止日志、落盘或返回浏览器。
    pub raw_capability: String,
}

/// payload 可能含口令或剪贴板，故刻意不实现 Debug 和 Serialize。
pub struct SourceFrame {
    pub sequence: u64,
    pub direction: Direction,
    pub timestamp_ms: u64,
    pub payload: Vec<u8>,
}

/// 追加 V2 raw 帧；输入非法时保持目标缓冲不变。
pub fn append_raw(
    target: &mut Vec<u8>,
    sequence: u64,
    direction: Direction,
    timestamp_ms: u64,
    payload: &[u8],
) -> anyhow::Result<()> {
    ensure!(
        !payload.is_empty() && payload.len() <= MAX_RAW_PAYLOAD_BYTES,
        "录像帧超限"
    );
    target.extend_from_slice(RAW_MAGIC);
    target.extend_from_slice(&sequence.to_be_bytes());
    target.push(direction.as_byte());
    target.extend_from_slice(&timestamp_ms.to_be_bytes());
    target.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    target.extend_from_slice(payload);
    Ok(())
}

#[derive(Default)]
pub struct RawDecoder {
    pending: Vec<u8>,
    next_sequence: u64,
    rejected: bool,
}

impl RawDecoder {
    pub fn at_sequence(next_sequence: u64) -> Self {
        Self {
            next_sequence,
            ..Self::default()
        }
    }

    /// 输入不超过一个存储块，输出按调用顺序编号；跨块帧保留至下次调用。
    pub fn push(&mut self, bytes: &[u8]) -> anyhow::Result<Vec<SourceFrame>> {
        ensure!(!self.rejected, "录像解码器已拒绝输入");
        let result = self.decode(bytes);
        if result.is_err() {
            self.rejected = true;
            self.pending.clear();
        }
        result
    }

    fn decode(&mut self, bytes: &[u8]) -> anyhow::Result<Vec<SourceFrame>> {
        ensure!(bytes.len() <= 1024 * 1024, "录像分块超限");
        self.pending.extend_from_slice(bytes);
        let mut offset = 0;
        let mut frames = Vec::new();
        while self.pending.len() - offset >= RAW_HEADER_BYTES {
            let header = &self.pending[offset..offset + RAW_HEADER_BYTES];
            ensure!(&header[..4] == RAW_MAGIC, "录像版本无效");
            let sequence = u64::from_be_bytes(header[4..12].try_into()?);
            ensure!(sequence == self.next_sequence, "录像来源帧不连续");
            let direction = Direction::from_byte(header[12])?;
            let timestamp_ms = u64::from_be_bytes(header[13..21].try_into()?);
            let length = u32::from_be_bytes(header[21..25].try_into()?) as usize;
            ensure!(
                length > 0 && length <= MAX_RAW_PAYLOAD_BYTES,
                "录像长度无效"
            );
            if self.pending.len() - offset < RAW_HEADER_BYTES + length {
                break;
            }
            self.next_sequence = sequence
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("帧序号耗尽"))?;
            let start = offset + RAW_HEADER_BYTES;
            frames.push(SourceFrame {
                sequence,
                direction,
                timestamp_ms,
                payload: self.pending[start..start + length].to_vec(),
            });
            offset = start + length;
        }
        self.pending.drain(..offset);
        ensure!(
            self.pending.len() <= RAW_HEADER_BYTES + MAX_RAW_PAYLOAD_BYTES,
            "录像尾部超限"
        );
        Ok(frames)
    }

    pub fn finish(&self) -> anyhow::Result<()> {
        ensure!(!self.rejected && self.pending.is_empty(), "录像尾部截断");
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TapKind {
    SessionStart = 1,
    FrameBatch = 2,
    DurableWatermark = 3,
    RawChunkSealed = 4,
    SessionEnd = 5,
}

/// 固定头：magic/version/kind/session UUID/source epoch UUID/sequence/length。
/// payload 原样传输，不使用 Base64。控制端必须另行验证 SO_PEERCRED 和管理授权。
pub struct TapEvent {
    pub kind: TapKind,
    pub session: Uuid,
    pub epoch: Uuid,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl TapEvent {
    pub fn encode_header(&self) -> anyhow::Result<Vec<u8>> {
        ensure!(
            self.payload.len() <= MAX_TAP_FRAME_BYTES - TAP_HEADER_BYTES,
            "Tap 帧超限"
        );
        let mut output = Vec::with_capacity(TAP_HEADER_BYTES);
        output.extend_from_slice(TAP_MAGIC);
        output.extend_from_slice(&[3, self.kind as u8]);
        output.extend_from_slice(self.session.as_bytes());
        output.extend_from_slice(self.epoch.as_bytes());
        output.extend_from_slice(&self.sequence.to_be_bytes());
        output.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        Ok(output)
    }

    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        let mut output = self.encode_header()?;
        output.extend_from_slice(&self.payload);
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            (TAP_HEADER_BYTES..=MAX_TAP_FRAME_BYTES).contains(&bytes.len()),
            "Tap 长度无效"
        );
        ensure!(&bytes[..4] == TAP_MAGIC && bytes[4] == 3, "Tap 版本无效");
        let kind = match bytes[5] {
            1 => TapKind::SessionStart,
            2 => TapKind::FrameBatch,
            3 => TapKind::DurableWatermark,
            4 => TapKind::RawChunkSealed,
            5 => TapKind::SessionEnd,
            _ => bail!("Tap 事件无效"),
        };
        let length = u32::from_be_bytes(bytes[46..50].try_into()?) as usize;
        ensure!(bytes.len() == TAP_HEADER_BYTES + length, "Tap 边界无效");
        Ok(Self {
            kind,
            session: Uuid::from_slice(&bytes[6..22])?,
            epoch: Uuid::from_slice(&bytes[22..38])?,
            sequence: u64::from_be_bytes(bytes[38..46].try_into()?),
            payload: bytes[TAP_HEADER_BYTES..].to_vec(),
        })
    }
}

/// 只跟踪连续处理位置；不能把越过缺口的 Tap 帧计入完整性。
#[derive(Default)]
pub struct SourceCursor {
    pub next_frame: u64,
    pub durable_next_frame: u64,
    chunks: VecDeque<(u64, u64)>,
}

impl SourceCursor {
    pub fn accept(&mut self, sequence: u64) -> anyhow::Result<bool> {
        if sequence < self.next_frame {
            return Ok(false);
        }
        ensure!(sequence == self.next_frame, "来源缺口，需要 raw 补读");
        self.next_frame = sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("帧序号耗尽"))?;
        Ok(true)
    }

    /// 只接受严格连续的块映射；调用方在成功写盘并提交存储事务后调用。
    pub fn seal(&mut self, chunk: u64, end_frame_exclusive: u64) -> anyhow::Result<()> {
        let expected = self
            .chunks
            .back()
            .map_or(Some(0), |(chunk, _)| chunk.checked_add(1));
        ensure!(
            Some(chunk) == expected && end_frame_exclusive > self.durable_next_frame,
            "持久水位无效"
        );
        self.durable_next_frame = end_frame_exclusive;
        self.chunks.push_back((chunk, end_frame_exclusive));
        if self.chunks.len() > 64 {
            self.chunks.pop_front();
        }
        Ok(())
    }

    pub fn can_publish(&self, end_frame_exclusive: u64) -> bool {
        end_frame_exclusive > 0
            && end_frame_exclusive <= self.next_frame.min(self.durable_next_frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_is_whitelisted_and_round_trips_in_encrypted_raw_source() {
        let mut context = RecordingContext {
            version: 2,
            epoch: Uuid::new_v4(),
            protocol: "ssh".into(),
            width: 1024,
            height: 768,
            dpi: 96,
            argument_names: vec!["VERSION_1_5_0".into(), "password".into()],
            ready_id: format!("${}", Uuid::new_v4()),
        };
        context.validate().unwrap();
        let payload = serde_json::to_vec(&context).unwrap();
        let mut raw = Vec::new();
        append_raw(&mut raw, 0, Direction::Context, 1, &payload).unwrap();
        let frame = RawDecoder::default().push(&raw).unwrap().remove(0);
        assert_eq!(frame.direction, Direction::Context);
        serde_json::from_slice::<RecordingContext>(&frame.payload)
            .unwrap()
            .validate()
            .unwrap();
        let mut unexpected = serde_json::to_value(&context).unwrap();
        unexpected["password"] = serde_json::json!("forbidden");
        assert!(serde_json::from_value::<RecordingContext>(unexpected).is_err());
        context.argument_names.push("invalid\nname".into());
        assert!(context.validate().is_err());
        context.argument_names.clear();
        context.width = 0;
        assert!(context.validate().is_err());
    }

    #[test]
    fn raw_split_at_every_byte_preserves_unicode_and_sequence() {
        let mut bytes = Vec::new();
        append_raw(
            &mut bytes,
            0,
            Direction::ServerToClient,
            42,
            "文字".as_bytes(),
        )
        .unwrap();
        for split in 0..=bytes.len() {
            let mut decoder = RawDecoder::default();
            let mut frames = decoder.push(&bytes[..split]).unwrap();
            frames.extend(decoder.push(&bytes[split..]).unwrap());
            decoder.finish().unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].sequence, 0);
            assert_eq!(frames[0].payload, "文字".as_bytes());
        }
    }

    #[test]
    fn malformed_raw_is_sticky_and_truncation_is_not_complete() {
        let mut decoder = RawDecoder::default();
        assert!(decoder.push(&[3; RAW_HEADER_BYTES]).is_err());
        assert!(decoder.push(&[]).is_err());
        let mut decoder = RawDecoder::default();
        decoder.push(&[0]).unwrap();
        assert!(decoder.finish().is_err());
    }

    #[test]
    fn tap_rejects_wrong_version_length_and_size() {
        let event = TapEvent {
            kind: TapKind::FrameBatch,
            session: Uuid::new_v4(),
            epoch: Uuid::new_v4(),
            sequence: 12,
            payload: vec![0, 1, 2],
        };
        let bytes = event.encode().unwrap();
        assert_eq!(TapEvent::decode(&bytes).unwrap().sequence, 12);
        assert!(TapEvent::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut invalid = bytes.clone();
        invalid[4] = 1;
        assert!(TapEvent::decode(&invalid).is_err());
        assert!(TapEvent::decode(&vec![0; MAX_TAP_FRAME_BYTES + 1]).is_err());
    }

    #[test]
    fn gaps_and_uncommitted_output_cannot_publish() {
        let mut cursor = SourceCursor::default();
        assert!(cursor.accept(0).unwrap());
        assert!(!cursor.accept(0).unwrap());
        assert!(cursor.accept(2).is_err());
        assert!(!cursor.can_publish(1));
        cursor.seal(0, 1).unwrap();
        assert!(cursor.can_publish(1));
        assert!(!cursor.can_publish(2));
        assert!(cursor.seal(2, 3).is_err());
    }
}
