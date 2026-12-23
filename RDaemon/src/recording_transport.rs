//! 录像入口及存储流共用的有界二进制合同；ACK 只在接收方完成对应操作后发送。

use anyhow::ensure;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_CHUNK_BYTES: usize = 128 * 1024;
pub const APPEND: u8 = 1;
pub const HEARTBEAT: u8 = 2;
pub const COMPLETE: u8 = 3;
pub const FAIL: u8 = 4;

pub fn header(kind: u8, sequence: u64, length: usize) -> anyhow::Result<[u8; 20]> {
    ensure!(
        matches!(kind, APPEND | HEARTBEAT | COMPLETE | FAIL)
            && length <= MAX_CHUNK_BYTES
            && ((kind == APPEND && length > 0) || (kind != APPEND && length == 0)),
        "录像流帧边界无效"
    );
    let mut bytes = [0; 20];
    bytes[..4].copy_from_slice(b"RSA3");
    bytes[4] = kind;
    bytes[8..16].copy_from_slice(&sequence.to_be_bytes());
    bytes[16..].copy_from_slice(&(length as u32).to_be_bytes());
    Ok(bytes)
}

pub async fn read_header<R: AsyncRead + Unpin>(reader: &mut R) -> anyhow::Result<(u8, u64, usize)> {
    let mut bytes = [0; 20];
    reader.read_exact(&mut bytes).await?;
    ensure!(
        &bytes[..4] == b"RSA3" && bytes[5..8] == [0; 3],
        "录像流版本无效"
    );
    let kind = bytes[4];
    let sequence = u64::from_be_bytes(bytes[8..16].try_into()?);
    let length = u32::from_be_bytes(bytes[16..].try_into()?) as usize;
    header(kind, sequence, length)?;
    Ok((kind, sequence, length))
}

pub async fn write_ack<W: AsyncWrite + Unpin>(
    writer: &mut W,
    next_chunk: u64,
    next_frame: u64,
) -> anyhow::Result<()> {
    let mut bytes = [0; 20];
    bytes[..4].copy_from_slice(b"RAK3");
    bytes[4..12].copy_from_slice(&next_chunk.to_be_bytes());
    bytes[12..].copy_from_slice(&next_frame.to_be_bytes());
    writer.write_all(&bytes).await?;
    Ok(())
}

pub async fn read_ack<R: AsyncRead + Unpin>(reader: &mut R) -> anyhow::Result<(u64, u64)> {
    let mut bytes = [0; 20];
    reader.read_exact(&mut bytes).await?;
    ensure!(&bytes[..4] == b"RAK3", "录像持久回执无效");
    Ok((
        u64::from_be_bytes(bytes[4..12].try_into()?),
        u64::from_be_bytes(bytes[12..].try_into()?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stream_boundaries_and_zero_watermark_are_explicit() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        writer
            .write_all(&header(APPEND, 0, 42).unwrap())
            .await
            .unwrap();
        assert_eq!(read_header(&mut reader).await.unwrap(), (APPEND, 0, 42));
        write_ack(&mut writer, 0, 0).await.unwrap();
        assert_eq!(read_ack(&mut reader).await.unwrap(), (0, 0));
        assert!(header(APPEND, 0, 0).is_err());
        assert!(header(APPEND, 0, MAX_CHUNK_BYTES + 1).is_err());
        assert!(header(COMPLETE, 0, 1).is_err());
        writer.write_all(b"RAK3").await.unwrap();
        drop(writer);
        assert!(read_ack(&mut reader).await.is_err());
    }
}
