//! Guacamole wire-protocol codec.
//!
//! The Guacamole protocol frames each instruction as a comma-separated list of length-prefixed
//! elements terminated by a semicolon: `LEN.VALUE,LEN.VALUE,…;` where `LEN` is the element's
//! length in Unicode code points. This module encodes/decodes instructions independently of any
//! transport, so it is fully unit-testable without a guacd socket.
//!
//! The codec's only non-test consumer is the Unix-only guacd tunnel, so on non-Unix build hosts
//! (developer Windows machines) these items are unused; they are exercised by tests on all hosts
//! and compiled into the real Linux binary.
#![cfg_attr(not(unix), allow(dead_code))]

/// Encodes one Guacamole instruction from its opcode and arguments.
///
/// The opcode is the first element; arguments follow. Element length is measured in Unicode
/// scalar values (`chars().count()`), matching the Guacamole spec's UTF-16-agnostic code-point
/// counting for the ASCII/BMP payloads used here.
pub fn encode_instruction(opcode: &str, args: &[&str]) -> String {
    let mut out = String::new();
    encode_element(&mut out, opcode);
    for arg in args {
        out.push(',');
        encode_element(&mut out, arg);
    }
    out.push(';');
    out
}

fn encode_element(out: &mut String, value: &str) {
    let len = value.chars().count();
    out.push_str(&len.to_string());
    out.push('.');
    out.push_str(value);
}

/// A decoded Guacamole instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub opcode: String,
    pub args: Vec<String>,
}

/// Incremental decoder for a Guacamole instruction stream. Feed bytes via [`Decoder::push_bytes`]
/// and pull complete instructions via [`Decoder::next`]. Partial trailing data — including an
/// incomplete UTF-8 sequence — is retained until completed.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decoder {
    buffer: String,
    /// Bytes of an incomplete UTF-8 sequence left over from the previous [`push_bytes`] call.
    ///
    /// A socket read can end mid-character. Decoding each chunk on its own would replace the split
    /// halves with U+FFFD, which both corrupts the value and changes its code-point count — and
    /// since Guacamole length-prefixes by code points, the stream then desyncs. Holding the tail
    /// here until its remaining bytes arrive keeps the framing intact.
    partial: Vec<u8>,
    rejected: bool,
}

const MAX_BUFFER_BYTES: usize = 1024 * 1024;
const MAX_ELEMENT_CHARS: usize = 64 * 1024;
// RDP 开启 SFTP 等扩展时，握手参数会超过 64 项；仍限制总字节、元素长度和数量。
const MAX_ELEMENTS: usize = 256;

impl Decoder {
    pub fn is_complete(&self) -> bool {
        !self.rejected && self.buffer.is_empty() && self.partial.is_empty()
    }
    pub fn validate_state(&self) -> bool {
        !self.rejected
            && self.buffer.len().saturating_add(self.partial.len()) <= MAX_BUFFER_BYTES
            && self.partial.len() <= 4
    }

    /// 握手切换为透明转发时取回未消费字节，包含尚未补全的 UTF-8 尾部。
    pub fn into_remaining_bytes(self) -> Vec<u8> {
        let mut bytes = self.buffer.into_bytes();
        bytes.extend(self.partial);
        bytes
    }

    pub fn new() -> Self {
        Self {
            buffer: String::new(),
            partial: Vec::new(),
            rejected: false,
        }
    }

    /// Appends received bytes, decoding as much valid UTF-8 as possible and carrying any trailing
    /// incomplete character over to the next call.
    ///
    /// Genuinely invalid bytes (not merely incomplete) are replaced rather than propagated as an
    /// error: guacd is a trusted local peer, so a decode failure means a bug or a truncated stream,
    /// and the framing parser in [`next`] is the layer that fails closed on corruption.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        if self.rejected {
            return;
        }
        let mut bytes = std::mem::take(&mut self.partial);
        bytes.extend_from_slice(chunk);

        match std::str::from_utf8(&bytes) {
            Ok(text) => self.buffer.push_str(text),
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                // SAFETY-equivalent: from_utf8 already validated this prefix.
                self.buffer
                    .push_str(std::str::from_utf8(&bytes[..valid_up_to]).unwrap_or_default());
                match error.error_len() {
                    // Incomplete trailing character: keep it for the next chunk.
                    None => self.partial.extend_from_slice(&bytes[valid_up_to..]),
                    // Actually invalid: consume the offending bytes as U+FFFD and continue so one
                    // bad byte cannot wedge the stream forever.
                    Some(invalid_len) => {
                        self.buffer.push(char::REPLACEMENT_CHARACTER);
                        self.partial
                            .extend_from_slice(&bytes[valid_up_to + invalid_len..]);
                    }
                }
            }
        }
        if self.buffer.len().saturating_add(self.partial.len()) > MAX_BUFFER_BYTES {
            self.rejected = true;
            self.buffer.clear();
            self.partial.clear();
        }
    }

    /// Pops the next complete instruction, or None when the buffer holds only a partial one.
    ///
    /// Returns an error if the framing is malformed (bad length prefix or separators), so a
    /// corrupt stream fails closed rather than silently desyncing.
    pub fn next(&mut self) -> Result<Option<Instruction>, GuacProtocolError> {
        if self.rejected {
            return Err(GuacProtocolError::LimitExceeded);
        }
        let Some((instruction, consumed)) = parse_instruction(&self.buffer)? else {
            return Ok(None);
        };
        self.buffer.drain(..consumed);
        Ok(Some(instruction))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuacProtocolError {
    /// A length prefix was not a valid non-negative integer, or a separator was missing.
    Malformed,
    /// The peer exceeded the decoder's bounded frame or element budget.
    LimitExceeded,
}

impl std::fmt::Display for GuacProtocolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid or oversized guacamole instruction")
    }
}

impl std::error::Error for GuacProtocolError {}

/// Parses one instruction from the front of `text`, returning the instruction and the number of
/// **bytes** consumed (including the trailing `;`). Returns Ok(None) when `text` holds only a
/// partial instruction.
///
/// Element *lengths* are code-point counts (that is Guacamole's framing), but the returned offset is
/// in bytes so the caller can slice a `String` with it. Conflating the two silently desyncs the
/// stream on any multi-byte content — and panics when the byte index lands mid-character.
fn parse_instruction(text: &str) -> Result<Option<(Instruction, usize)>, GuacProtocolError> {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0;
    let mut elements: Vec<String> = Vec::new();

    loop {
        // Parse LENGTH.
        let mut len_digits = String::new();
        while pos < chars.len() && chars[pos].is_ascii_digit() {
            len_digits.push(chars[pos]);
            pos += 1;
        }
        if pos >= chars.len() {
            return Ok(None); // incomplete length or missing dot
        }
        if len_digits.is_empty() || chars[pos] != '.' {
            return Err(GuacProtocolError::Malformed);
        }
        pos += 1; // consume '.'
        let element_len: usize = len_digits
            .parse()
            .map_err(|_| GuacProtocolError::Malformed)?;
        if element_len > MAX_ELEMENT_CHARS || elements.len() >= MAX_ELEMENTS {
            return Err(GuacProtocolError::LimitExceeded);
        }

        // Need the full element body plus one trailing separator (',' or ';') to have arrived.
        if pos + element_len > chars.len() {
            return Ok(None);
        }
        let element: String = chars[pos..pos + element_len].iter().collect();
        pos += element_len;

        if pos >= chars.len() {
            return Ok(None); // separator not arrived yet
        }
        let separator = chars[pos];
        pos += 1;
        elements.push(element);

        match separator {
            ',' => continue,
            ';' => {
                let opcode = elements.remove(0);
                // `pos` counts code points (Guacamole's framing unit); the caller slices a String,
                // which is byte-indexed. Convert here so the two never diverge.
                let consumed_bytes = chars[..pos].iter().map(|ch| ch.len_utf8()).sum();
                return Ok(Some((
                    Instruction {
                        opcode,
                        args: elements,
                    },
                    consumed_bytes,
                )));
            }
            _ => return Err(GuacProtocolError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_handoff_preserves_incomplete_utf8_and_instruction_tail() {
        let mut decoder = super::Decoder::new();
        let bytes = "5.ready,2.$x;4.name,1.测;".as_bytes();
        decoder.push_bytes(&bytes[..bytes.len() - 2]);
        assert_eq!(decoder.next().unwrap().unwrap().opcode, "ready");
        assert_eq!(decoder.into_remaining_bytes(), bytes[13..bytes.len() - 2]);
    }

    #[test]
    fn encodes_instruction_with_code_point_lengths() {
        assert_eq!(encode_instruction("select", &["ssh"]), "6.select,3.ssh;");
        assert_eq!(
            encode_instruction("size", &["1024", "768", "96"]),
            "4.size,4.1024,3.768,2.96;"
        );
        // Opcode-only instruction.
        assert_eq!(encode_instruction("nop", &[]), "3.nop;");
    }

    #[test]
    fn encodes_empty_opcode_uuid_frame() {
        // The tunnel UUID frame is an empty opcode plus the uuid arg.
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let frame = encode_instruction("", &[uuid]);
        assert_eq!(frame, format!("0.,36.{uuid};"));
    }

    #[test]
    fn decodes_bytes_split_mid_utf8_character() {
        // guacd's stream is bytes, and a read boundary can land inside a multi-byte character.
        // Decoding each chunk independently with from_utf8_lossy replaces the split halves with
        // U+FFFD, which both corrupts the value and shifts the code-point length prefix — the
        // decoder then desyncs on a perfectly valid stream. The decoder must buffer the partial
        // sequence until its remaining bytes arrive.
        let frame = encode_instruction("args", &["主机名"]);
        let bytes = frame.as_bytes();
        // Split inside the first Chinese character: "5.args,3." is 9 ASCII bytes, so byte 10 is
        // mid-character (each of 主/机/名 is 3 bytes in UTF-8).
        let split = 10;
        assert!(
            std::str::from_utf8(&bytes[..split]).is_err(),
            "split point must fall inside a multi-byte character for this test to be meaningful"
        );

        let mut decoder = Decoder::new();
        decoder.push_bytes(&bytes[..split]);
        assert!(
            decoder.next().unwrap().is_none(),
            "a partial instruction must not decode yet"
        );
        decoder.push_bytes(&bytes[split..]);

        let instruction = decoder.next().unwrap().expect("instruction");
        assert_eq!(instruction.opcode, "args");
        assert_eq!(instruction.args, vec!["主机名"]);
    }

    #[test]
    fn decodes_single_instruction() {
        let mut decoder = Decoder::new();
        decoder.push_bytes(b"6.select,3.ssh;");
        let instruction = decoder.next().unwrap().unwrap();
        assert_eq!(instruction.opcode, "select");
        assert_eq!(instruction.args, vec!["ssh"]);
        assert!(decoder.next().unwrap().is_none());
    }

    #[test]
    fn decodes_multiple_and_partial() {
        let mut decoder = Decoder::new();
        decoder.push_bytes(b"4.args,8.hostname,4.port;5.ready,4.$abc");
        let first = decoder.next().unwrap().unwrap();
        assert_eq!(first.opcode, "args");
        assert_eq!(first.args, vec!["hostname", "port"]);
        // Second instruction is incomplete (no terminating ';').
        assert!(decoder.next().unwrap().is_none());
        // Completing it yields the instruction.
        decoder.push_bytes(b";");
        let second = decoder.next().unwrap().unwrap();
        assert_eq!(second.opcode, "ready");
        assert_eq!(second.args, vec!["$abc"]);
    }

    #[test]
    fn decodes_empty_argument() {
        let mut decoder = Decoder::new();
        decoder.push_bytes(b"4.args,0.,4.port;");
        let instruction = decoder.next().unwrap().unwrap();
        assert_eq!(instruction.opcode, "args");
        assert_eq!(instruction.args, vec!["", "port"]);
    }

    #[test]
    fn rejects_malformed_length_prefix() {
        let mut decoder = Decoder::new();
        decoder.push_bytes(b"x.select;");
        assert!(decoder.next().is_err());
    }

    #[test]
    fn round_trips_unicode_by_code_points() {
        // "主机" is 2 code points; encoder must prefix 2, decoder must recover it.
        let encoded = encode_instruction("name", &["主机"]);
        assert_eq!(encoded, "4.name,2.主机;");
        let mut decoder = Decoder::new();
        decoder.push_bytes(encoded.as_bytes());
        let instruction = decoder.next().unwrap().unwrap();
        assert_eq!(instruction.args, vec!["主机"]);
    }

    #[test]
    fn keeps_framing_after_an_instruction_containing_multibyte_text() {
        // Guacamole length-prefixes by code point, but a String is indexed by byte. Consuming a
        // decoded instruction by its code-point count leaves the buffer mid-stream whenever the
        // instruction held multi-byte text: the next decode then reads garbage (or panics on a
        // non-char-boundary). Decoding two instructions back to back is what exposes it — one
        // instruction alone always looks fine.
        let mut decoder = Decoder::new();
        decoder.push_bytes(encode_instruction("name", &["主机"]).as_bytes());
        decoder.push_bytes(encode_instruction("ready", &["$abc"]).as_bytes());

        let first = decoder.next().unwrap().expect("first instruction");
        assert_eq!(first.opcode, "name");
        assert_eq!(first.args, vec!["主机"]);

        let second = decoder.next().unwrap().expect("second instruction");
        assert_eq!(second.opcode, "ready");
        assert_eq!(second.args, vec!["$abc"]);
        assert!(decoder.next().unwrap().is_none());
    }

    #[test]
    fn accepts_rdp_argument_lists_and_rejects_excessive_elements() {
        let names: Vec<String> = (0..120).map(|index| format!("arg-{index}")).collect();
        let args: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut decoder = Decoder::new();
        decoder.push_bytes(encode_instruction("args", &args).as_bytes());
        assert_eq!(decoder.next().unwrap().unwrap().args.len(), 120);
        let excessive = vec!["x"; MAX_ELEMENTS];
        decoder.push_bytes(encode_instruction("args", &excessive).as_bytes());
        assert_eq!(decoder.next(), Err(GuacProtocolError::LimitExceeded));
    }

    #[test]
    fn rejects_oversized_input_and_does_not_retain_it() {
        let mut decoder = Decoder::new();
        decoder.push_bytes(&vec![b'9'; MAX_BUFFER_BYTES + 1]);
        assert_eq!(decoder.next(), Err(GuacProtocolError::LimitExceeded));
    }
}
