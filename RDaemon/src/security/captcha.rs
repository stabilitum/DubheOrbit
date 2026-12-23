use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand_core::{OsRng, RngCore};

use crate::security::{
    CAPTCHA_ID_BYTES, CAPTCHA_MAX_LENGTH, CAPTCHA_MIN_LENGTH, SecurityError,
    crypto::generate_url_token,
};

const CAPTCHA_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Clone)]
pub struct CaptchaChallenge {
    pub id: String,
    pub code: String,
    pub image_data_url: String,
    pub expires_at: i64,
}

/// 生成带随机字距、偏移和干扰点的位图挑战。
///
/// Contract:
/// - Time complexity: O(length).
/// - Space complexity: O(length + bitmap output).
/// - Output code uses an unambiguous uppercase alphabet and must be stored only as
///   a server-side hash.
pub fn create_captcha(
    length: usize,
    ttl_seconds: u64,
    now_millis: i64,
) -> Result<CaptchaChallenge, SecurityError> {
    validate_length(length)?;
    // 数据库要求标识首位为字母或数字，Base64URL 随机串首位也可能是 '-' 或 '_'。
    let id = format!("cap_{}", generate_url_token(CAPTCHA_ID_BYTES)?);
    let code = random_code(length);
    let image_data_url = render_bitmap_data_url(&code);
    let ttl = i64::try_from(ttl_seconds)
        .map_err(|_| SecurityError::Config("captcha ttl is too large"))?;
    let ttl = ttl
        .checked_mul(1_000)
        .ok_or(SecurityError::Config("captcha ttl is too large"))?;

    Ok(CaptchaChallenge {
        id,
        code,
        image_data_url,
        expires_at: now_millis.saturating_add(ttl),
    })
}

/// Normalizes user supplied captcha text to the server-side comparison alphabet.
///
/// Contract:
/// - Time complexity: O(input length).
/// - Space complexity: O(input length).
pub fn normalize_code(input: &str, max_length: usize) -> String {
    input
        .to_uppercase()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(max_length)
        .collect()
}

fn validate_length(length: usize) -> Result<(), SecurityError> {
    if !(CAPTCHA_MIN_LENGTH..=CAPTCHA_MAX_LENGTH).contains(&length) {
        return Err(SecurityError::Config(
            "captcha length is outside supported range",
        ));
    }
    Ok(())
}

fn random_code(length: usize) -> String {
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        let idx = unbiased_index(CAPTCHA_ALPHABET.len());
        out.push(char::from(CAPTCHA_ALPHABET[idx]));
    }
    out
}

fn unbiased_index(len: usize) -> usize {
    let len_u32 = u32::try_from(len).expect("captcha alphabet length fits u32");
    let zone = u32::MAX - (u32::MAX % len_u32);
    loop {
        let value = OsRng.next_u32();
        if value < zone {
            return usize::try_from(value % len_u32).expect("captcha index fits usize");
        }
    }
}

fn render_bitmap_data_url(code: &str) -> String {
    // 每个字符由五列七行的点阵绘制，响应不携带字体文本或答案元数据。
    const GLYPHS: [[u8; 7]; 32] = [
        [14, 17, 17, 31, 17, 17, 17],
        [30, 17, 17, 30, 17, 17, 30],
        [14, 17, 16, 16, 16, 17, 14],
        [30, 17, 17, 17, 17, 17, 30],
        [31, 16, 16, 30, 16, 16, 31],
        [31, 16, 16, 30, 16, 16, 16],
        [14, 17, 16, 23, 17, 17, 15],
        [17, 17, 17, 31, 17, 17, 17],
        [7, 2, 2, 2, 2, 18, 12],
        [17, 18, 20, 24, 20, 18, 17],
        [16, 16, 16, 16, 16, 16, 31],
        [17, 27, 21, 21, 17, 17, 17],
        [17, 25, 21, 19, 17, 17, 17],
        [30, 17, 17, 30, 16, 16, 16],
        [14, 17, 17, 17, 21, 18, 13],
        [30, 17, 17, 30, 20, 18, 17],
        [15, 16, 16, 14, 1, 1, 30],
        [31, 4, 4, 4, 4, 4, 4],
        [17, 17, 17, 17, 17, 17, 14],
        [17, 17, 17, 17, 17, 10, 4],
        [17, 17, 17, 21, 21, 27, 17],
        [17, 17, 10, 4, 10, 17, 17],
        [17, 17, 10, 4, 4, 4, 4],
        [31, 1, 2, 4, 8, 16, 31],
        [14, 17, 1, 2, 4, 8, 31],
        [30, 1, 1, 14, 1, 1, 30],
        [2, 6, 10, 18, 31, 2, 2],
        [31, 16, 16, 30, 1, 1, 30],
        [14, 16, 16, 30, 17, 17, 14],
        [31, 1, 2, 4, 8, 8, 8],
        [14, 17, 17, 14, 17, 17, 14],
        [14, 17, 17, 15, 1, 1, 14],
    ];
    let width = code.len() * 24 + 8;
    let height: usize = 36;
    let stride = (width * 3).next_multiple_of(4);
    let mut bmp = vec![244u8; 54 + stride * height];
    let size = bmp.len() as u32;
    bmp[..54].fill(0);
    bmp[..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&size.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&(width as u32).to_le_bytes());
    bmp[22..26].copy_from_slice(&(height as u32).to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    let mut pixel = |x: usize, y: usize, color: [u8; 3]| {
        let offset = 54 + (height - 1 - y) * stride + x * 3;
        bmp[offset..offset + 3].copy_from_slice(&color);
    };
    for _ in 0..width * 2 {
        pixel(
            unbiased_index(width),
            unbiased_index(height),
            [164, 171, 183],
        );
    }
    for (index, symbol) in code.bytes().enumerate() {
        let glyph = CAPTCHA_ALPHABET
            .iter()
            .position(|ch| *ch == symbol)
            .expect("验证码字符集");
        let left = 3 + index * 24 + unbiased_index(4);
        let top = 3 + unbiased_index(5);
        let color = [
            64 + unbiased_index(50) as u8,
            40 + unbiased_index(45) as u8,
            35,
        ];
        for (row, bits) in GLYPHS[glyph].iter().enumerate() {
            for column in 0..5 {
                if bits & (16 >> column) != 0 {
                    for dy in 0..4 {
                        for dx in 0..4 {
                            pixel(left + column * 4 + dx, top + row * 4 + dy, color);
                        }
                    }
                }
            }
        }
    }
    format!("data:image/bmp;base64,{}", STANDARD.encode(bmp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captcha_code_has_expected_length() {
        let challenge = create_captcha(5, 120, 1_700_000_000_000).expect("captcha");
        let random_id = challenge.id.strip_prefix("cap_").expect("验证码标识前缀");
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(random_id)
                .expect("验证码标识编码")
                .len(),
            CAPTCHA_ID_BYTES
        );
        assert_eq!(challenge.code.len(), 5);
        assert!(
            challenge
                .image_data_url
                .starts_with("data:image/bmp;base64,")
        );
        assert_eq!(challenge.expires_at, 1_700_000_120_000);
    }

    #[test]
    fn normalize_code_enforces_uppercase_alnum() {
        assert_eq!(normalize_code("a b-c_1!", 5), "ABC1");
    }
}
