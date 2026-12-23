//! 旁路内容提取。事件只描述已观察输入，不把按键、Enter 或回显等同命令执行。
//! 正文只交给加密存储消费者；事件刻意不实现 Debug，禁止进入普通日志。

use std::collections::HashMap;

use anyhow::{bail, ensure};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::gateway_protocol::{Decoder, Instruction};
use crate::recording_contract::{Direction, SourceFrame};

/// 文件分块与事件索引共用保留策略，但占用互斥的对象序号区间。
pub const FILE_PART_BASE: u64 = 1 << 62;
pub const FILE_LIMIT: usize = 500 * 1024 * 1024;
const PART_TARGET: usize = 512 * 1024;
const FILE_BUFFER: usize = 2 * 1024 * 1024;
const MAX_STREAMS: usize = 64;
const MAX_LINE_CHARS: usize = 4096;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventKind {
    Input,
    Paste,
    CommandCandidate,
    Clipboard,
    File,
    SourceGap,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
    Unsupported,
    Oversized,
    Invalid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub kind: EventKind,
    pub direction: Direction,
    pub first_frame: u64,
    pub end_frame_exclusive: u64,
    pub timestamp_ms: u64,
    pub completeness: Completeness,
    pub confidence: &'static str,
    pub reason: Option<&'static str>,
    /// 只允许写入加密对象，数据库不能直接持久化该字段。
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub file_parts: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// 主库索引只保存定位和完整性，正文仅存在于对应加密批次对象中。
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditIndexEntry {
    pub ordinal: u32,
    pub kind: EventKind,
    pub direction: Direction,
    pub first_frame: u64,
    pub end_frame_exclusive: u64,
    pub timestamp_ms: u64,
    pub completeness: Completeness,
    pub reason: Option<String>,
    pub body_available: bool,
}

impl AuditIndexEntry {
    pub fn from_event(ordinal: u32, event: &AuditEvent) -> Self {
        Self {
            ordinal,
            kind: event.kind,
            direction: event.direction,
            first_frame: event.first_frame,
            end_frame_exclusive: event.end_frame_exclusive,
            timestamp_ms: event.timestamp_ms,
            completeness: event.completeness,
            reason: event.reason.map(str::to_string),
            body_available: event.body.is_some() || !event.file_parts.is_empty(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClipboardStream {
    first_frame: u64,
    data: Vec<u8>,
    #[serde(default)]
    file_parts: Vec<u64>,
    #[serde(default)]
    spilled: usize,
    status: Completeness,
    file_name: Option<String>,
    mime_type: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectionParser {
    decoder: Decoder,
    streams: HashMap<u32, ClipboardStream>,
}

/// 每个 source epoch 实例化一次；重启只能恢复加密封存的完整状态或从 raw 重放。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditParser {
    #[serde(default)]
    exchanger: Option<u32>,
    #[serde(default)]
    next_part: u64,
    #[serde(skip)]
    pending_parts: Vec<(u64, Vec<u8>)>,
    inbound: DirectionParser,
    outbound: DirectionParser,
    clipboard_limit: usize,
    terminal: bool,
    line: Vec<char>,
    cursor: usize,
    line_first: Option<u64>,
    uncertain: bool,
    next_frame: u64,
    rejected: bool,
}

fn spill(
    stream: &mut ClipboardStream,
    counter: &mut u64,
    pending: &mut Vec<(u64, Vec<u8>)>,
) -> anyhow::Result<()> {
    ensure!(*counter < FILE_PART_BASE, "文件分块序号超限");
    let sequence = FILE_PART_BASE + *counter;
    *counter += 1;
    stream.spilled += stream.data.len();
    stream.file_parts.push(sequence);
    pending.push((sequence, std::mem::take(&mut stream.data)));
    Ok(())
}

impl AuditParser {
    /// 只允许恢复已加密封存的完整解析状态，禁止把屏幕截图当作解释器状态。
    pub fn validate_state(
        &self,
        protocol: &str,
        limit: usize,
        next_frame: u64,
    ) -> anyhow::Result<()> {
        ensure!(
            !self.rejected
                && self.terminal == matches!(protocol, "ssh" | "telnet")
                && matches!(protocol, "ssh" | "telnet" | "rdp" | "vnc")
                && self.clipboard_limit == limit
                && self.next_frame == next_frame
                && self.cursor <= self.line.len()
                && self.line.len() <= MAX_LINE_CHARS
                && self.inbound.decoder.validate_state()
                && self.outbound.decoder.validate_state()
                && self.inbound.streams.len() <= MAX_STREAMS
                && self.outbound.streams.len() <= MAX_STREAMS
                && self
                    .inbound
                    .streams
                    .values()
                    .chain(self.outbound.streams.values())
                    .map(|stream| stream.data.len())
                    .sum::<usize>()
                    <= FILE_BUFFER + 1024 * 1024
                && self
                    .inbound
                    .streams
                    .values()
                    .chain(self.outbound.streams.values())
                    .all(|stream| stream.data.len()
                        <= if stream.file_name.is_some() {
                            1024 * 1024
                        } else {
                            limit
                        }
                        && stream.spilled <= FILE_LIMIT.saturating_sub(stream.data.len())
                        && stream
                            .file_parts
                            .iter()
                            .all(|n| *n >= FILE_PART_BASE && *n - FILE_PART_BASE < self.next_part)
                        && stream.first_frame < next_frame)
                && self.line_first.is_none_or(|first| first < next_frame),
            "审计解析状态无效"
        );
        Ok(())
    }

    pub fn new(protocol: &str, clipboard_limit: usize) -> anyhow::Result<Self> {
        ensure!(
            (1..=256 * 1024).contains(&clipboard_limit),
            "剪贴板预算无效"
        );
        ensure!(
            matches!(protocol, "ssh" | "telnet" | "rdp" | "vnc"),
            "录像协议不支持"
        );
        Ok(Self {
            exchanger: None,
            next_part: 0,
            pending_parts: Vec::new(),
            inbound: DirectionParser::default(),
            outbound: DirectionParser::default(),
            clipboard_limit,
            terminal: matches!(protocol, "ssh" | "telnet"),
            line: Vec::new(),
            cursor: 0,
            line_first: None,
            uncertain: false,
            next_frame: 0,
            rejected: false,
        })
    }

    /// 重复帧幂等忽略，缺口和损坏立即拒绝；返回的正文不得写到日志。
    pub fn consume(&mut self, frame: &SourceFrame) -> anyhow::Result<Vec<AuditEvent>> {
        ensure!(!self.rejected, "审计解析已停止");
        if frame.sequence < self.next_frame {
            return Ok(Vec::new());
        }
        if frame.sequence != self.next_frame || frame.sequence == u64::MAX {
            self.rejected = true;
            bail!("审计来源缺口");
        }
        self.next_frame += 1;
        if frame.direction == Direction::Context {
            ensure!(frame.sequence == 0, "录像上下文位置无效");
            serde_json::from_slice::<crate::recording_contract::RecordingContext>(&frame.payload)?
                .validate()?;
            return Ok(Vec::new());
        }
        let parser = if frame.direction == Direction::ClientToServer {
            &mut self.inbound
        } else {
            &mut self.outbound
        };
        parser.decoder.push_bytes(&frame.payload);
        let mut instructions = Vec::new();
        loop {
            match parser.decoder.next_instruction() {
                Ok(Some(instruction)) => instructions.push(instruction),
                Ok(None) => break,
                Err(_) => {
                    self.rejected = true;
                    bail!("审计协议损坏");
                }
            }
        }
        let mut output = Vec::new();
        for instruction in instructions {
            if let Err(error) = self.clipboard(frame, &instruction, &mut output) {
                self.rejected = true;
                return Err(error);
            }
            if self.terminal && frame.direction == Direction::ClientToServer {
                self.terminal_input(frame, &instruction, &mut output);
            }
        }
        Ok(output)
    }

    /// 消费方在发布事件或快照前，必须先加密提交这些分块。
    pub fn take_file_parts(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut self.pending_parts)
    }

    fn trim_file_buffers(&mut self) -> anyhow::Result<()> {
        let mut total = 0;
        let mut largest = (0, false, 0);
        for (outbound, streams) in [
            (false, &self.inbound.streams),
            (true, &self.outbound.streams),
        ] {
            for (&id, stream) in streams.iter().filter(|(_, s)| s.file_name.is_some()) {
                total += stream.data.len();
                // 固定并列顺序，保证从同一快照重放得到同一分块清单。
                largest = largest.max((stream.data.len(), outbound, id));
            }
        }
        if total > FILE_BUFFER {
            let streams = if largest.1 {
                &mut self.outbound.streams
            } else {
                &mut self.inbound.streams
            };
            let stream = streams
                .get_mut(&largest.2)
                .ok_or_else(|| anyhow::anyhow!("文件流不存在"))?;
            spill(stream, &mut self.next_part, &mut self.pending_parts)?;
        }
        Ok(())
    }

    fn event(
        frame: &SourceFrame,
        kind: EventKind,
        first_frame: u64,
        completeness: Completeness,
        body: Option<String>,
        reason: Option<&'static str>,
    ) -> AuditEvent {
        AuditEvent {
            kind,
            direction: frame.direction,
            first_frame,
            end_frame_exclusive: frame.sequence + 1,
            timestamp_ms: frame.timestamp_ms,
            completeness,
            confidence: "observed_input",
            reason,
            body,
            file_name: None,
            file_parts: Vec::new(),
            file_bytes: None,
            mime_type: None,
        }
    }

    fn clipboard(
        &mut self,
        frame: &SourceFrame,
        instruction: &Instruction,
        output: &mut Vec<AuditEvent>,
    ) -> anyhow::Result<()> {
        let opcode = instruction.opcode.as_str();
        let mut args = instruction.args.as_slice();
        let from_server = frame.direction == Direction::ServerToClient;
        match opcode {
            "filesystem" | "undefine" if from_server => {
                if let Some(id) = args.first().and_then(|value| value.parse::<u32>().ok()) {
                    if opcode == "filesystem"
                        && args.get(1).is_some_and(|name| name == "FileExchanger")
                    {
                        self.exchanger = Some(id);
                    } else if self.exchanger == Some(id) {
                        self.exchanger = None;
                    }
                }
                return Ok(());
            }
            "put" | "body" => {
                // 对象编号和流编号是两个独立空间；目录索引也是 body，但不是文件。
                if (opcode == "body") != from_server || self.exchanger.is_none() {
                    return Ok(());
                }
                let [object, _, mime, _] = args else {
                    bail!("文件对象流参数无效");
                };
                if object.parse::<u32>().ok() != self.exchanger
                    || mime == "application/vnd.glyptodon.guacamole.stream-index+json"
                {
                    return Ok(());
                }
                args = &args[1..];
            }
            "ack" => {
                // 失败响应属于反方向的流；发送方随后仍可能正常发出 end。
                if let [id, _, code] = args
                    && code.parse::<u32>().is_ok_and(|code| code >= 0x100)
                    && let Ok(id) = id.parse::<u32>()
                {
                    let peer = if from_server {
                        &mut self.inbound
                    } else {
                        &mut self.outbound
                    };
                    if let Some(stream) = peer.streams.get_mut(&id)
                        && stream.file_name.is_some()
                    {
                        stream.status = Completeness::Partial;
                        stream.data.clear();
                    }
                }
                return Ok(());
            }
            "clipboard" | "file" | "blob" | "end" => {}
            _ => return Ok(()),
        }
        let Some(index) = args.first().and_then(|value| value.parse::<u32>().ok()) else {
            bail!("内容流编号无效");
        };
        let buffered = self
            .inbound
            .streams
            .values()
            .chain(self.outbound.streams.values())
            .filter(|stream| stream.file_name.is_none())
            .map(|stream| stream.data.len())
            .sum::<usize>();
        let parser = if frame.direction == Direction::ClientToServer {
            &mut self.inbound
        } else {
            &mut self.outbound
        };
        match opcode {
            "clipboard" | "file" | "put" | "body" => {
                let is_file = opcode != "clipboard";
                ensure!(args.len() == if is_file { 3 } else { 2 }, "内容流参数无效");
                if let Some(previous) = parser.streams.remove(&index) {
                    let mut event = Self::event(
                        frame,
                        if previous.file_name.is_some() {
                            EventKind::File
                        } else {
                            EventKind::Clipboard
                        },
                        previous.first_frame,
                        Completeness::Partial,
                        None,
                        Some("stream_replaced"),
                    );
                    event.file_name = previous.file_name;
                    event.mime_type = previous.mime_type;
                    output.push(event);
                }
                ensure!(parser.streams.len() < MAX_STREAMS, "剪贴板流数量超限");
                parser.streams.insert(
                    index,
                    ClipboardStream {
                        first_frame: frame.sequence,
                        data: Vec::new(),
                        file_parts: Vec::new(),
                        spilled: 0,
                        status: if is_file || args[1].eq_ignore_ascii_case("text/plain") {
                            Completeness::Complete
                        } else {
                            Completeness::Unsupported
                        },
                        file_name: if is_file {
                            Some(
                                args[2]
                                    .chars()
                                    .filter(|c| !c.is_control())
                                    .take(255)
                                    .collect(),
                            )
                        } else {
                            None
                        },
                        mime_type: if is_file {
                            Some(args[1].chars().take(128).collect())
                        } else {
                            None
                        },
                    },
                );
            }
            "blob" => {
                let Some(stream) = parser.streams.get_mut(&index) else {
                    return Ok(());
                };
                ensure!(args.len() == 2, "剪贴板分块参数无效");
                if stream.status != Completeness::Complete {
                    return Ok(());
                }
                match base64::engine::general_purpose::STANDARD.decode(&args[1]) {
                    Ok(bytes) if stream.file_name.is_some() => {
                        if bytes.len()
                            > FILE_LIMIT.saturating_sub(stream.spilled + stream.data.len())
                        {
                            stream.status = Completeness::Oversized;
                            stream.data.clear();
                        } else {
                            stream.data.extend_from_slice(&bytes);
                            if stream.data.len() >= PART_TARGET {
                                spill(stream, &mut self.next_part, &mut self.pending_parts)?;
                            }
                            self.trim_file_buffers()?;
                        }
                    }
                    Ok(bytes)
                        if bytes.len()
                            <= self.clipboard_limit.saturating_sub(stream.data.len())
                            && bytes.len() <= (1024_usize * 1024).saturating_sub(buffered) =>
                    {
                        stream.data.extend_from_slice(&bytes);
                    }
                    Ok(_) => {
                        stream.status = Completeness::Oversized;
                        stream.data.clear();
                    }
                    Err(_) => {
                        stream.status = Completeness::Invalid;
                        stream.data.clear();
                    }
                }
            }
            "end" => {
                ensure!(args.len() == 1, "剪贴板结束参数无效");
                if let Some(mut stream) = parser.streams.remove(&index) {
                    if stream.file_name.is_some() {
                        let complete = stream.status == Completeness::Complete;
                        let size = stream.spilled + stream.data.len();
                        if complete && !stream.file_parts.is_empty() && !stream.data.is_empty() {
                            spill(&mut stream, &mut self.next_part, &mut self.pending_parts)?;
                        }
                        let mut event = Self::event(
                            frame,
                            EventKind::File,
                            stream.first_frame,
                            stream.status,
                            if complete && stream.file_parts.is_empty() {
                                Some(base64::engine::general_purpose::STANDARD.encode(stream.data))
                            } else {
                                None
                            },
                            Some("transfer_observed"),
                        );
                        if complete {
                            event.file_parts = stream.file_parts;
                            event.file_bytes = Some(size);
                        }
                        event.file_name = stream.file_name;
                        event.mime_type = stream.mime_type;
                        output.push(event);
                        return Ok(());
                    }
                    let mut status = stream.status;
                    let body = if status == Completeness::Complete {
                        match String::from_utf8(stream.data) {
                            Ok(text) => Some(text),
                            Err(_) => {
                                status = Completeness::Invalid;
                                None
                            }
                        }
                    } else {
                        None
                    };
                    if self.terminal
                        && frame.direction == Direction::ClientToServer
                        && body.is_some()
                    {
                        output.push(Self::event(
                            frame,
                            EventKind::Paste,
                            stream.first_frame,
                            status,
                            body.clone(),
                            Some("execution_unconfirmed"),
                        ));
                        self.uncertain = true;
                    }
                    output.push(Self::event(
                        frame,
                        EventKind::Clipboard,
                        stream.first_frame,
                        status,
                        body,
                        None,
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 会话结束的未封闭流保留不完整元数据，不能把缺少 end 的正文发布为完整。
    pub fn finish(&mut self, sequence: u64, timestamp_ms: u64) -> Vec<AuditEvent> {
        let mut output = Vec::new();
        for (direction, parser) in [
            (Direction::ClientToServer, &mut self.inbound),
            (Direction::ServerToClient, &mut self.outbound),
        ] {
            if !parser.decoder.is_complete() && sequence > 0 {
                output.push(AuditEvent {
                    kind: EventKind::SourceGap,
                    direction,
                    first_frame: sequence - 1,
                    end_frame_exclusive: sequence,
                    timestamp_ms,
                    completeness: Completeness::Partial,
                    confidence: "observed_stream",
                    reason: Some("instruction_truncated"),
                    body: None,
                    file_parts: Vec::new(),
                    file_bytes: None,
                    file_name: None,
                    mime_type: None,
                });
            }
            for (_, stream) in parser.streams.drain() {
                output.push(AuditEvent {
                    kind: if stream.file_name.is_some() {
                        EventKind::File
                    } else {
                        EventKind::Clipboard
                    },
                    direction,
                    first_frame: stream.first_frame,
                    end_frame_exclusive: sequence,
                    timestamp_ms,
                    completeness: Completeness::Partial,
                    confidence: "observed_input",
                    reason: Some("source_ended"),
                    body: None,
                    file_parts: Vec::new(),
                    file_bytes: None,
                    file_name: stream.file_name,
                    mime_type: stream.mime_type,
                });
            }
        }
        output
    }

    fn terminal_input(
        &mut self,
        frame: &SourceFrame,
        instruction: &Instruction,
        output: &mut Vec<AuditEvent>,
    ) {
        if instruction.opcode == "key" && instruction.args.len() == 2 && instruction.args[1] == "1"
        {
            let Some(key) = instruction.args[0].parse::<u32>().ok() else {
                self.uncertain = true;
                return;
            };
            let first = *self.line_first.get_or_insert(frame.sequence);
            match key {
                0xff0d => {
                    if self.line.iter().any(|ch| !ch.is_whitespace()) {
                        output.push(Self::event(
                            frame,
                            EventKind::CommandCandidate,
                            first,
                            if self.uncertain {
                                Completeness::Partial
                            } else {
                                Completeness::Complete
                            },
                            Some(self.line.iter().collect()),
                            Some("execution_unconfirmed"),
                        ));
                    }
                    self.line.clear();
                    self.cursor = 0;
                    self.line_first = None;
                    self.uncertain = false;
                }
                0xff08 if self.cursor > 0 => {
                    self.cursor -= 1;
                    self.line.remove(self.cursor);
                }
                0xffff if self.cursor < self.line.len() => {
                    self.line.remove(self.cursor);
                }
                0xff51 => {
                    self.cursor = self.cursor.saturating_sub(1);
                }
                0xff53 => {
                    self.cursor = (self.cursor + 1).min(self.line.len());
                }
                0xff50 => self.cursor = 0,
                0xff57 => self.cursor = self.line.len(),
                // 修饰键、历史、Tab 补全、全屏程序行为无法从客户端输入确证。
                value => {
                    let scalar = if value >= 0x01000000 {
                        value - 0x01000000
                    } else {
                        value
                    };
                    if let Some(character) = char::from_u32(scalar).filter(|ch| {
                        !ch.is_control() && value < 0xff00
                            || value >= 0x01000000 && !ch.is_control()
                    }) {
                        if self.line.len() < MAX_LINE_CHARS {
                            self.line.insert(self.cursor, character);
                            self.cursor += 1;
                        } else {
                            self.uncertain = true;
                        }
                    } else {
                        self.uncertain = true;
                    }
                }
            }
        } else if instruction.opcode == "blob" || instruction.opcode == "pipe" {
            // 未识别输入流语义时不把后续 Enter 的候选声称为完整。
            self.uncertain = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_protocol::encode_instruction;

    #[test]
    fn file_stream_is_exact_binary_and_truncated_files_are_not_downloadable() {
        let mut parser = AuditParser::new("rdp", 256).unwrap();
        let bytes = [0_u8, 255, 128, 10];
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload = [
            encode_instruction("file", &["1", "application/octet-stream", "sample.bin"]),
            encode_instruction("blob", &["1", &encoded]),
            encode_instruction("end", &["1"]),
        ]
        .concat();
        let events = parser
            .consume(&frame(0, Direction::ServerToClient, payload))
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::File);
        assert_eq!(events[0].body.as_deref(), Some(encoded.as_str()));
        assert_eq!(events[0].file_name.as_deref(), Some("sample.bin"));
        parser
            .consume(&frame(
                1,
                Direction::ServerToClient,
                encode_instruction("file", &["2", "application/octet-stream", "partial.bin"]),
            ))
            .unwrap();
        let events = parser.finish(2, 10);
        assert_eq!(events[0].kind, EventKind::File);
        assert_eq!(events[0].completeness, Completeness::Partial);
        assert!(events[0].body.is_none());
    }

    #[test]
    fn large_exchanger_file_survives_checkpoint_and_downloads_byte_for_byte() {
        let mut parser = AuditParser::new("rdp", 256).unwrap();
        let mut parts = HashMap::new();
        let client = Direction::ClientToServer;
        parser
            .consume(&frame(
                0,
                Direction::ServerToClient,
                encode_instruction("filesystem", &["0", "FileExchanger"]),
            ))
            .unwrap();
        parser
            .consume(&frame(
                1,
                client,
                encode_instruction("put", &["0", "3", "application/octet-stream", "/工具.exe"]),
            ))
            .unwrap();
        let expected: Vec<u8> = (0..2 * 1024 * 1024 + 57)
            .map(|i| ((i * 7 + i / 257) % 251) as u8)
            .collect();
        let mut next = 2;
        for chunk in expected.chunks(8192) {
            let blob = base64::engine::general_purpose::STANDARD.encode(chunk);
            assert!(
                parser
                    .consume(&frame(
                        next,
                        client,
                        encode_instruction("blob", &["3", &blob])
                    ))
                    .unwrap()
                    .is_empty()
            );
            next += 1;
            for (id, bytes) in parser.take_file_parts() {
                assert!(parts.insert(id, bytes).is_none());
            }
            if next == 103 {
                parser = serde_json::from_slice(&serde_json::to_vec(&parser).unwrap()).unwrap();
                parser.validate_state("rdp", 256, next).unwrap();
            }
        }
        let mut rejected: AuditParser =
            serde_json::from_slice(&serde_json::to_vec(&parser).unwrap()).unwrap();
        rejected
            .consume(&frame(
                next,
                Direction::ServerToClient,
                encode_instruction("ack", &["3", "FAIL", "771"]),
            ))
            .unwrap();
        let failed = rejected
            .consume(&frame(next + 1, client, encode_instruction("end", &["3"])))
            .unwrap();
        assert!(!AuditIndexEntry::from_event(0, &failed[0]).body_available);
        let events = parser
            .consume(&frame(next, client, encode_instruction("end", &["3"])))
            .unwrap();
        for (id, bytes) in parser.take_file_parts() {
            assert!(parts.insert(id, bytes).is_none());
        }
        let event = &events[0];
        assert!(AuditIndexEntry::from_event(0, event).body_available);
        assert_eq!(event.file_name.as_deref(), Some("/工具.exe"));
        assert_eq!(event.file_bytes, Some(expected.len()));
        assert_eq!(
            (event.first_frame, event.end_frame_exclusive),
            (1, next + 1)
        );
        let actual: Vec<u8> = event
            .file_parts
            .iter()
            .flat_map(|id| parts[id].iter().copied())
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn exchanger_object_streams_use_the_stream_id_and_exclude_directory_indexes() {
        let mut parser = AuditParser::new("rdp", 256).unwrap();
        let mut sequence = 0;
        let mut send = |direction, opcode, args: &[&str]| {
            let source = frame(sequence, direction, encode_instruction(opcode, args));
            sequence += 1;
            parser.consume(&source).unwrap()
        };
        let client = Direction::ClientToServer;
        let server = Direction::ServerToClient;
        send(server, "filesystem", &["0", "FileExchanger"]);
        send(
            client,
            "put",
            &["0", "3", "application/octet-stream", "/a.bin"],
        );
        send(
            server,
            "body",
            &["0", "3", "application/octet-stream", "/b.bin"],
        );
        send(client, "blob", &["3", "AAE="]);
        send(server, "blob", &["3", "AgM="]);
        let upload = send(client, "end", &["3"]);
        assert_eq!(upload[0].file_name.as_deref(), Some("/a.bin"));
        assert_eq!(upload[0].body.as_deref(), Some("AAE="));
        let download = send(server, "end", &["3"]);
        assert_eq!(download[0].body.as_deref(), Some("AgM="));
        let directory = "application/vnd.glyptodon.guacamole.stream-index+json";
        send(server, "body", &["0", "4", directory, "/"]);
        assert!(send(server, "end", &["4"]).is_empty());
        send(
            client,
            "put",
            &["0", "3", "application/octet-stream", "/c.bin"],
        );
        send(server, "ack", &["3", "FAIL", "771"]);
        let rejected = send(client, "end", &["3"]);
        assert_eq!(rejected[0].completeness, Completeness::Partial);
        assert!(rejected[0].body.is_none());
        send(server, "undefine", &["0"]);
        send(
            client,
            "put",
            &["0", "3", "application/octet-stream", "/d.bin"],
        );
        assert!(send(client, "end", &["3"]).is_empty());
    }

    fn frame(sequence: u64, direction: Direction, payload: String) -> SourceFrame {
        SourceFrame {
            sequence,
            direction,
            timestamp_ms: 1,
            payload: payload.into_bytes(),
        }
    }

    #[test]
    fn checkpoint_restores_partial_instruction_unicode_and_both_directions() {
        let mut parser = AuditParser::new("ssh", 256).unwrap();
        parser
            .consume(&frame(
                0,
                Direction::ClientToServer,
                encode_instruction("key", &["16797229", "1"]),
            ))
            .unwrap();
        for (sequence, direction) in [
            (1, Direction::ClientToServer),
            (2, Direction::ServerToClient),
        ] {
            parser
                .consume(&frame(
                    sequence,
                    direction,
                    encode_instruction("clipboard", &["1", "text/plain"]),
                ))
                .unwrap();
        }
        let payload = encode_instruction("blob", &["1", "5Lit"]);
        parser
            .consume(&frame(
                3,
                Direction::ClientToServer,
                payload[..8].to_string(),
            ))
            .unwrap();
        let state = serde_json::to_vec(&parser).unwrap();
        let mut recovered: AuditParser = serde_json::from_slice(&state).unwrap();
        recovered.validate_state("ssh", 256, 4).unwrap();
        recovered
            .consume(&frame(
                4,
                Direction::ClientToServer,
                payload[8..].to_string(),
            ))
            .unwrap();
        recovered
            .consume(&frame(
                5,
                Direction::ServerToClient,
                encode_instruction("blob", &["1", "eHl6"]),
            ))
            .unwrap();
        let inbound = recovered
            .consume(&frame(
                6,
                Direction::ClientToServer,
                encode_instruction("end", &["1"]),
            ))
            .unwrap();
        let outbound = recovered
            .consume(&frame(
                7,
                Direction::ServerToClient,
                encode_instruction("end", &["1"]),
            ))
            .unwrap();
        assert_eq!(inbound.last().unwrap().body.as_deref(), Some("中"));
        assert_eq!(outbound.last().unwrap().body.as_deref(), Some("xyz"));
        let events = recovered
            .consume(&frame(
                8,
                Direction::ClientToServer,
                encode_instruction("key", &["65293", "1"]),
            ))
            .unwrap();
        assert_eq!(events[0].body.as_deref(), Some("中"));
    }

    #[test]
    fn checkpoint_rejects_invalid_cursor_budget_and_source() {
        let parser = AuditParser::new("rdp", 256).unwrap();
        let original = serde_json::to_value(&parser).unwrap();
        for (key, value) in [
            ("cursor", serde_json::json!(1)),
            ("clipboard_limit", serde_json::json!(1024)),
            ("next_frame", serde_json::json!(1)),
            ("rejected", serde_json::json!(true)),
        ] {
            let mut state = original.clone();
            state[key] = value;
            let restored: AuditParser = serde_json::from_value(state).unwrap();
            assert!(restored.validate_state("rdp", 256, 0).is_err());
        }
        assert!(parser.validate_state("ssh", 256, 0).is_err());
    }

    #[test]
    fn unfinished_instruction_is_reported_as_partial_source() {
        let mut parser = AuditParser::new("rdp", 256).unwrap();
        parser
            .consume(&frame(
                0,
                Direction::ServerToClient,
                "9.clipboard,1.0,".into(),
            ))
            .unwrap();
        let events = parser.finish(1, 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::SourceGap);
        assert_eq!(events[0].completeness, Completeness::Partial);
        assert!(events[0].body.is_none());
    }

    #[test]
    fn same_clipboard_stream_id_is_isolated_by_direction_and_bounded() {
        let mut parser = AuditParser::new("rdp", 3).unwrap();
        for (seq, direction) in [
            (0, Direction::ClientToServer),
            (1, Direction::ServerToClient),
        ] {
            parser
                .consume(&frame(
                    seq,
                    direction,
                    encode_instruction("clipboard", &["1", "text/plain"]),
                ))
                .unwrap();
        }
        parser
            .consume(&frame(
                2,
                Direction::ClientToServer,
                encode_instruction("blob", &["1", "YWJjZA=="]),
            ))
            .unwrap();
        parser
            .consume(&frame(
                3,
                Direction::ServerToClient,
                encode_instruction("blob", &["1", "eHl6"]),
            ))
            .unwrap();
        let inbound = parser
            .consume(&frame(
                4,
                Direction::ClientToServer,
                encode_instruction("end", &["1"]),
            ))
            .unwrap();
        let outbound = parser
            .consume(&frame(
                5,
                Direction::ServerToClient,
                encode_instruction("end", &["1"]),
            ))
            .unwrap();
        assert_eq!(inbound[0].completeness, Completeness::Oversized);
        assert!(inbound[0].body.is_none());
        assert_eq!(outbound[0].body.as_deref(), Some("xyz"));
    }

    #[test]
    fn editing_yields_candidate_and_duplicates_do_not_repeat_events() {
        let mut parser = AuditParser::new("ssh", 256).unwrap();
        let payload = [
            (97, "1"),
            (98, "1"),
            (0xff08, "1"),
            (0x01004e2d, "1"),
            (0xff0d, "1"),
        ]
        .iter()
        .map(|(key, pressed)| encode_instruction("key", &[&key.to_string(), pressed]))
        .collect::<String>();
        let source = frame(0, Direction::ClientToServer, payload);
        let events = parser.consume(&source).unwrap();
        let candidate = events
            .iter()
            .find(|event| event.kind == EventKind::CommandCandidate)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(candidate.body.as_deref(), Some("a中"));
        assert_eq!(candidate.reason, Some("execution_unconfirmed"));
        assert!(parser.consume(&source).unwrap().is_empty());
        assert!(
            parser
                .consume(&frame(2, Direction::ClientToServer, String::new()))
                .is_err()
        );
    }
}
