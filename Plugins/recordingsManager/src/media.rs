//! 编码参数及 fMP4 流边界。命令只接收管道，不允许任务注入路径或任意 FFmpeg 参数。

use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};

use super::policy::{EncoderPolicy, Policy};

/// 校验显式硬件能力；不接受目录、通配符或动态设备路径，部署层另核对字符设备和组。
pub fn validate_devices(device: Option<&str>, allowlist: &[String]) -> anyhow::Result<()> {
    fn numbered(path: &str, prefix: &str, min: usize, max: usize) -> bool {
        path.strip_prefix(prefix).is_some_and(|suffix| {
            (min..=max).contains(&suffix.len()) && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
    }
    ensure!(allowlist.len() <= 16, "硬件设备白名单超限");
    let mut seen = std::collections::HashSet::new();
    for path in allowlist {
        ensure!(seen.insert(path), "硬件设备白名单重复");
        ensure!(
            matches!(path.as_str(), "/dev/nvidiactl" | "/dev/nvidia-uvm")
                || numbered(path, "/dev/nvidia", 1, 2)
                || numbered(path, "/dev/dri/renderD", 3, 4),
            "硬件设备白名单路径无效"
        );
    }
    if let Some(device) = device {
        ensure!(
            numbered(device, "/dev/dri/renderD", 3, 4)
                && allowlist.iter().any(|path| path == device),
            "硬件设备没有显式授权"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Encoder {
    Nvenc,
    Qsv,
    Vaapi,
    Openh264,
}

impl Encoder {
    pub fn name(self) -> &'static str {
        match self {
            Self::Nvenc => "h264_nvenc",
            Self::Qsv => "h264_qsv",
            Self::Vaapi => "h264_vaapi",
            Self::Openh264 => "libopenh264",
        }
    }

    /// 此列表只定义候选优先级；必须逐个通过短样本实编码后才允许准入。
    pub fn candidates(policy: EncoderPolicy) -> Vec<Self> {
        match policy {
            EncoderPolicy::Auto => vec![Self::Nvenc, Self::Qsv, Self::Vaapi, Self::Openh264],
            EncoderPolicy::Nvenc => vec![Self::Nvenc],
            EncoderPolicy::Qsv => vec![Self::Qsv],
            EncoderPolicy::Vaapi => vec![Self::Vaapi],
            EncoderPolicy::Openh264 => vec![Self::Openh264],
        }
    }

    /// Linux 容量采样中 renderer 与 FFmpeg 调度/过滤/编码线程合计峰值为 7，准入前完整预留。
    pub fn thread_cost(self) -> usize {
        7
    }

    pub fn arguments(self, policy: &Policy, device: Option<&str>) -> anyhow::Result<Vec<String>> {
        policy.validate()?;
        let mut args = [
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-threads",
            "1",
            "-filter_threads",
            "1",
            "-filter_complex_threads",
            "1",
        ]
        .iter()
        .map(|arg| (*arg).to_string())
        .collect::<Vec<_>>();
        if matches!(self, Self::Vaapi | Self::Qsv) {
            let device = device.ok_or_else(|| anyhow::anyhow!("VAAPI 缺少受管设备"))?;
            let suffix = device.strip_prefix("/dev/dri/renderD").unwrap_or_default();
            ensure!(
                !suffix.is_empty()
                    && suffix.bytes().all(|byte| byte.is_ascii_digit())
                    && suffix.len() <= 4,
                "VAAPI 设备路径无效"
            );
            if self == Self::Vaapi {
                args.extend(["-vaapi_device".into(), device.into()]);
            } else {
                args.extend(["-qsv_device".into(), device.into()]);
            }
        }
        let output_format = match self {
            Self::Vaapi => "format=nv12,hwupload",
            Self::Qsv => "format=nv12",
            _ => "format=yuv420p",
        };
        args.extend([
            "-f".into(),
            "rawvideo".into(),
            "-pixel_format".into(),
            "bgra".into(),
            "-video_size".into(),
            format!("{}x{}", policy.preview_width, policy.preview_height),
            "-framerate".into(),
            policy.preview_fps.to_string(),
            "-i".into(),
            "pipe:0".into(),
            "-an".into(),
            "-vf".into(),
            format!("scale=in_range=full:out_range=limited:out_color_matrix=bt709,{output_format}"),
            "-color_range".into(),
            "tv".into(),
            "-colorspace".into(),
            "bt709".into(),
            "-color_primaries".into(),
            "bt709".into(),
            "-color_trc".into(),
            "iec61966-2-1".into(),
            "-c:v".into(),
            self.name().into(),
            "-threads:v".into(),
            "1".into(),
            "-profile:v".into(),
            match self {
                Self::Openh264 => "constrained_baseline",
                _ => "baseline",
            }
            .into(),
            "-level:v".into(),
            if self == Self::Nvenc { "3.1" } else { "31" }.into(),
            "-g".into(),
            (policy.preview_fps * policy.segment_seconds).to_string(),
            "-bf".into(),
            "0".into(),
            "-b:v".into(),
            "1500k".into(),
            "-force_key_frames".into(),
            format!("expr:gte(t,n_forced*{})", policy.segment_seconds),
            // 将范围与色彩描述同时写入 H.264 SPS 和 MP4，硬解播放器可优先读取 SPS。
            "-bsf:v".into(),
            "h264_metadata=video_full_range_flag=0:colour_primaries=1:transfer_characteristics=13:matrix_coefficients=1".into(),
            "-video_track_timescale".into(),
            "15000".into(),
            "-movflags".into(),
            "+empty_moov+default_base_moof+frag_keyframe".into(),
            "-f".into(),
            "mp4".into(),
            "pipe:1".into(),
        ]);
        Ok(args)
    }
}

/// 检查启动合成灰阶条的单帧 I420 解码结果；只接受策略内尺寸，禁止携带用户录像调用。
pub fn validate_probe_frame(frame: &[u8], width: usize, height: usize) -> anyhow::Result<()> {
    ensure!(
        (2..=1280).contains(&width)
            && (2..=720).contains(&height)
            && width.is_multiple_of(2)
            && height.is_multiple_of(2),
        "编码颜色探针尺寸无效"
    );
    let luma_length = width * height;
    ensure!(frame.len() == luma_length * 3 / 2, "编码颜色探针帧截断");
    for row in 0..height {
        if (1..4).any(|band| row.abs_diff(height * band / 4) < 4) {
            continue;
        }
        let expected = [43_u8, 98, 153, 208][(row * 4 / height).min(3)];
        ensure!(
            frame[row * width + width / 2].abs_diff(expected) <= 12,
            "编码颜色探针亮度异常"
        );
    }
    ensure!(
        frame[luma_length..]
            .iter()
            .all(|value| value.abs_diff(128) <= 8),
        "编码颜色探针色度异常"
    );
    Ok(())
}

/// 独立续转编码从零计时，此函数只平移媒体时间和片段序号，不改写 sample 数据或偏移。
pub fn offset_fragment(bytes: &mut [u8], start_ms: u64, sequence: u64) -> anyhow::Result<()> {
    fn visit(
        bytes: &mut [u8],
        offset_ticks: u64,
        sequence: u32,
        found: &mut usize,
    ) -> anyhow::Result<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            ensure!(bytes.len() - offset >= 8, "媒体时间重定位截断");
            let size = u32::from_be_bytes(bytes[offset..offset + 4].try_into()?) as usize;
            ensure!(
                size >= 8 && size <= bytes.len() - offset,
                "媒体时间重定位越界"
            );
            let kind: [u8; 4] = bytes[offset + 4..offset + 8].try_into()?;
            let body = &mut bytes[offset + 8..offset + size];
            match &kind {
                b"moof" | b"traf" => visit(body, offset_ticks, sequence, found)?,
                b"mfhd" => {
                    ensure!(body.len() == 8, "媒体序号头无效");
                    body[4..8].copy_from_slice(&sequence.to_be_bytes());
                }
                b"tfdt" => {
                    ensure!(body.len() >= 8, "媒体时间头截断");
                    match body[0] {
                        0 => {
                            ensure!(body.len() == 8, "媒体时间头无效");
                            let prior = u32::from_be_bytes(body[4..8].try_into()?);
                            let shifted = u32::try_from(
                                u64::from(prior)
                                    .checked_add(offset_ticks)
                                    .ok_or_else(|| anyhow::anyhow!("媒体时间溢出"))?,
                            )?;
                            body[4..8].copy_from_slice(&shifted.to_be_bytes());
                        }
                        1 => {
                            ensure!(body.len() == 12, "媒体时间头无效");
                            let prior = u64::from_be_bytes(body[4..12].try_into()?);
                            let shifted = prior
                                .checked_add(offset_ticks)
                                .ok_or_else(|| anyhow::anyhow!("媒体时间溢出"))?;
                            body[4..12].copy_from_slice(&shifted.to_be_bytes());
                        }
                        _ => bail!("媒体时钟版本无效"),
                    }
                    *found += 1;
                }
                _ => {}
            }
            offset += size;
        }
        Ok(())
    }
    ensure!(start_ms <= 86400000, "媒体时间超限");
    let mut found = 0;
    visit(
        bytes,
        start_ms
            .checked_mul(15)
            .ok_or_else(|| anyhow::anyhow!("媒体时间溢出"))?,
        u32::try_from(
            sequence
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("媒体序号溢出"))?,
        )?,
        &mut found,
    )?;
    ensure!(found == 1, "媒体时间轨数量无效");
    Ok(())
}

/// 只接受本插件生成的单视频轨 fMP4。时长来自 sample 表，禁止用目标分段时长伪造尾段。
pub fn fragment_timing(bytes: &[u8]) -> anyhow::Result<(u64, u64)> {
    fn boxes(bytes: &[u8]) -> anyhow::Result<Vec<(&[u8], &[u8])>> {
        let mut output = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            ensure!(bytes.len() - offset >= 8, "MP4 子块截断");
            let size = u32::from_be_bytes(bytes[offset..offset + 4].try_into()?) as usize;
            ensure!(size >= 8 && size <= bytes.len() - offset, "MP4 子块越界");
            output.push((
                &bytes[offset + 4..offset + 8],
                &bytes[offset + 8..offset + size],
            ));
            offset += size;
        }
        Ok(output)
    }
    fn word(bytes: &[u8], offset: usize) -> anyhow::Result<u32> {
        Ok(u32::from_be_bytes(
            bytes
                .get(offset..offset + 4)
                .ok_or_else(|| anyhow::anyhow!("MP4 sample 表截断"))?
                .try_into()?,
        ))
    }
    let mut decode_time = None;
    let mut duration = 0_u64;
    let mut samples = 0_u64;
    for (kind, moof) in boxes(bytes)? {
        if kind != b"moof" {
            continue;
        }
        for (kind, traf) in boxes(moof)? {
            if kind != b"traf" {
                continue;
            }
            let children = boxes(traf)?;
            let mut default_duration = 0;
            let mut default_flags = None;
            for (kind, body) in &children {
                if *kind == b"tfhd" {
                    let flags = word(body, 0)? & 0x00ffffff;
                    ensure!(flags & 1 == 0, "不接受绝对媒体偏移");
                    let mut offset = 8 + if flags & 2 != 0 { 4 } else { 0 };
                    if flags & 8 != 0 {
                        default_duration = word(body, offset)?;
                        offset += 4;
                    }
                    if flags & 16 != 0 {
                        offset += 4;
                    }
                    if flags & 32 != 0 {
                        default_flags = Some(word(body, offset)?);
                    }
                } else if *kind == b"tfdt" {
                    let version = word(body, 0)? >> 24;
                    decode_time = Some(match version {
                        0 => u64::from(word(body, 4)?),
                        1 => u64::from(word(body, 4)?) << 32 | u64::from(word(body, 8)?),
                        _ => bail!("媒体时钟版本不支持"),
                    });
                }
            }
            for (kind, body) in children {
                if kind != b"trun" {
                    continue;
                }
                let flags = word(body, 0)? & 0x00ffffff;
                let count = word(body, 4)?;
                ensure!(count > 0 && count <= 1500, "媒体样本数量无效");
                let mut offset = 8 + if flags & 1 != 0 { 4 } else { 0 };
                let first_flags = if flags & 4 != 0 {
                    let value = word(body, offset)?;
                    offset += 4;
                    Some(value)
                } else {
                    default_flags
                };
                for index in 0..count {
                    let sample_duration = if flags & 256 != 0 {
                        let value = word(body, offset)?;
                        offset += 4;
                        value
                    } else {
                        default_duration
                    };
                    ensure!(sample_duration > 0, "媒体样本缺少时长");
                    if flags & 512 != 0 {
                        word(body, offset)?;
                        offset += 4;
                    }
                    let sample_flags = if flags & 1024 != 0 {
                        let value = word(body, offset)?;
                        offset += 4;
                        Some(value)
                    } else if index == 0 {
                        first_flags
                    } else {
                        default_flags
                    };
                    if samples == 0 {
                        let sample_flags =
                            sample_flags.ok_or_else(|| anyhow::anyhow!("分段缺少关键帧证明"))?;
                        ensure!(
                            sample_flags & 0x10000 == 0 && (sample_flags >> 24) & 3 == 2,
                            "分段未从独立关键帧开始"
                        );
                    }
                    if flags & 2048 != 0 {
                        word(body, offset)?;
                        offset += 4;
                    }
                    duration = duration
                        .checked_add(u64::from(sample_duration))
                        .ok_or_else(|| anyhow::anyhow!("媒体时长溢出"))?;
                    samples += 1;
                }
                ensure!(offset == body.len(), "媒体 sample 表含未知数据");
            }
        }
    }
    let start = decode_time.ok_or_else(|| anyhow::anyhow!("媒体时钟缺失"))?;
    ensure!(samples > 0, "媒体片段为空");
    Ok((start / 15, duration.div_ceil(15)))
}

/// 从单视频轨 avcC 获取浏览器 codec 标识，不从配置猜测 SPS profile/level。
pub fn initialization_codec(bytes: &[u8]) -> anyhow::Result<String> {
    fn children(bytes: &[u8], found: &mut Option<[u8; 3]>, depth: usize) -> anyhow::Result<()> {
        ensure!(depth <= 8, "MP4 初始化段嵌套超限");
        let mut offset = 0;
        while offset < bytes.len() {
            let header = bytes
                .get(offset..offset + 8)
                .ok_or_else(|| anyhow::anyhow!("MP4 初始化段截断"))?;
            let length = u32::from_be_bytes(header[..4].try_into()?) as usize;
            ensure!(
                length >= 8 && length <= bytes.len() - offset,
                "MP4 初始化段越界"
            );
            let body = &bytes[offset + 8..offset + length];
            match &header[4..8] {
                b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" => {
                    children(body, found, depth + 1)?
                }
                b"stsd" => {
                    ensure!(
                        body.len() >= 8
                            && body[..4] == [0; 4]
                            && u32::from_be_bytes(body[4..8].try_into()?) == 1,
                        "只接受单轨视频样本描述"
                    );
                    children(&body[8..], found, depth + 1)?;
                }
                b"avc1" => {
                    ensure!(body.len() >= 78, "AVC 视频样本描述截断");
                    children(&body[78..], found, depth + 1)?;
                }
                b"avcC" => {
                    ensure!(
                        body.len() >= 7 && body[0] == 1 && found.is_none(),
                        "AVC 配置缺失或重复"
                    );
                    ensure!(body[4] & 3 == 3 && body[5] & 31 > 0, "AVC NAL/SPS 配置无效");
                    *found = Some(body[1..4].try_into()?);
                }
                _ => {}
            }
            offset += length;
        }
        Ok(())
    }
    ensure!(bytes.len() <= MAX_MEDIA_BYTES, "初始化段超限");
    let mut found = None;
    children(bytes, &mut found, 0)?;
    let [profile, compatibility, level] =
        found.ok_or_else(|| anyhow::anyhow!("初始化段缺少 AVC 配置"))?;
    Ok(format!("avc1.{profile:02X}{compatibility:02X}{level:02X}"))
}

/// 每块最多 16 MiB，不接受 size=0（无限至 EOF）及越界长度。
/// init 与 moof/mdat 分开返回，调用方必须先封存对象再推进清单。
#[derive(Default)]
pub struct Mp4Framer {
    pending: Vec<u8>,
    group: Vec<u8>,
    initialized: bool,
    fragment_started: bool,
    rejected: bool,
}

pub enum MediaUnit {
    Initialization(Vec<u8>),
    Fragment(Vec<u8>),
}

const MAX_MEDIA_BYTES: usize = 16 * 1024 * 1024;

impl Mp4Framer {
    pub fn push(&mut self, bytes: &[u8]) -> anyhow::Result<Vec<MediaUnit>> {
        ensure!(!self.rejected, "媒体流已拒绝");
        let result = self.parse(bytes);
        if result.is_err() {
            self.rejected = true;
            self.pending.clear();
            self.group.clear();
        }
        result
    }

    fn parse(&mut self, bytes: &[u8]) -> anyhow::Result<Vec<MediaUnit>> {
        ensure!(
            bytes.len() <= 1024 * 1024
                && self.pending.len() + bytes.len() <= MAX_MEDIA_BYTES + 1024 * 1024,
            "媒体缓冲超限"
        );
        self.pending.extend_from_slice(bytes);
        let mut result = Vec::new();
        let mut offset = 0;
        while self.pending.len() - offset >= 8 {
            let header = &self.pending[offset..];
            let short = u32::from_be_bytes(header[..4].try_into()?);
            let length = if short == 1 {
                if header.len() < 16 {
                    break;
                }
                usize::try_from(u64::from_be_bytes(header[8..16].try_into()?))?
            } else {
                short as usize
            };
            ensure!(
                length >= if short == 1 { 16 } else { 8 } && length <= MAX_MEDIA_BYTES,
                "MP4 box 长度无效"
            );
            if header.len() < length {
                break;
            }
            let kind = &header[4..8];
            ensure!(self.group.len() + length <= MAX_MEDIA_BYTES, "媒体片段超限");
            match kind {
                b"ftyp" if !self.initialized && self.group.is_empty() => {}
                b"moov" if !self.initialized && !self.group.is_empty() => {}
                b"moof" if self.initialized && !self.fragment_started => {
                    self.fragment_started = true
                }
                b"mdat" if self.initialized && self.fragment_started => {}
                b"mfra" if self.initialized && !self.fragment_started => {
                    offset += length;
                    continue;
                }
                _ => bail!("MP4 box 顺序或类型不支持"),
            }
            self.group.extend_from_slice(&header[..length]);
            if kind == b"moov" {
                self.initialized = true;
                result.push(MediaUnit::Initialization(std::mem::take(&mut self.group)));
            } else if kind == b"mdat" {
                self.fragment_started = false;
                result.push(MediaUnit::Fragment(std::mem::take(&mut self.group)));
            }
            offset += length;
        }
        self.pending.drain(..offset);
        Ok(result)
    }

    pub fn finish(&self) -> anyhow::Result<()> {
        ensure!(
            !self.rejected && self.initialized && self.pending.is_empty() && self.group.is_empty(),
            "媒体流截断或缺少初始化段"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_probe_rejects_purple_stripes_and_truncation() {
        let (width, height) = (64, 64);
        let mut frame: Vec<u8> = [43, 98, 153, 208]
            .into_iter()
            .flat_map(|value| vec![value; width * height / 4])
            .collect();
        frame.resize(width * height * 3 / 2, 128);
        assert!(validate_probe_frame(&frame, width, height).is_ok());
        assert!(validate_probe_frame(&frame[..frame.len() - 1], width, height).is_err());
        frame[width * height + 128] = 255;
        assert!(validate_probe_frame(&frame, width, height).is_err());
        assert!(validate_probe_frame(&[], usize::MAX, height).is_err());
    }

    #[test]
    fn hardware_devices_require_exact_explicit_allowlist() {
        assert!(validate_devices(None, &[]).is_ok());
        assert!(
            validate_devices(Some("/dev/dri/renderD128"), &["/dev/dri/renderD128".into()]).is_ok()
        );
        for path in [
            "/dev",
            "/dev/dri/*",
            "/dev/nvidia0/../ctl",
            "/dev/dri/renderD128\nDeviceAllow=/dev rw",
        ] {
            assert!(validate_devices(None, &[path.into()]).is_err());
        }
        assert!(validate_devices(Some("/dev/dri/renderD128"), &[]).is_err());
        assert!(validate_devices(None, &["/dev/nvidia0".into(), "/dev/nvidia0".into()]).is_err());
    }

    fn atom(kind: &[u8; 4]) -> Vec<u8> {
        [8_u32.to_be_bytes().as_slice(), kind.as_slice()].concat()
    }

    fn block(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        [
            ((body.len() + 8) as u32).to_be_bytes().as_slice(),
            kind.as_slice(),
            body,
        ]
        .concat()
    }

    #[test]
    #[ignore = "仅在 Linux 插件 CI 使用已构建的内置编码器执行"]
    fn real_encoder_fragments_resume_and_decode_on_one_timeline() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let tools = std::env::var("RECORDINGS_TOOLS").unwrap();
        let policy = Policy {
            preview_width: 64,
            preview_height: 64,
            ..Policy::default()
        };
        let mut child = Command::new(format!("{tools}/ffmpeg"))
            .args(Encoder::Openh264.arguments(&policy, None).unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let written = child
            .stdin
            .take()
            .unwrap()
            .write_all(&vec![0; 64 * 64 * 4 * 31]);
        let output = child.wait_with_output().unwrap();
        assert!(
            written.is_ok() && output.status.success(),
            "编码失败：{written:?}，{}",
            String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)])
        );
        let mut framer = Mp4Framer::default();
        let units = framer.push(&output.stdout).unwrap();
        framer.finish().unwrap();
        let mut init = Vec::new();
        let mut first = Vec::new();
        for unit in units {
            match unit {
                MediaUnit::Initialization(bytes) => init = bytes,
                MediaUnit::Fragment(bytes) if first.is_empty() => first = bytes,
                _ => {}
            }
        }
        assert!(!initialization_codec(&init).unwrap().is_empty());
        assert_eq!(fragment_timing(&first).unwrap(), (0, 2000));
        let mut resumed = first.clone();
        offset_fragment(&mut resumed, 2000, 1).unwrap();
        assert_eq!(fragment_timing(&resumed).unwrap(), (2000, 2000));
        let mut probe = Command::new(format!("{tools}/ffprobe"))
            .args([
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_frames",
                "-show_streams",
                "-show_entries",
                "frame=best_effort_timestamp_time:stream=color_range,color_space",
                "-of",
                "json",
                "pipe:0",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        probe
            .stdin
            .take()
            .unwrap()
            .write_all(&[init, first, resumed].concat())
            .unwrap();
        let output = probe.wait_with_output().unwrap();
        assert!(output.status.success());
        let decoded: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(decoded["streams"][0]["color_space"], "bt709");
        assert_eq!(decoded["streams"][0]["color_range"], "tv");
        let frames = decoded["frames"].as_array().unwrap();
        assert_eq!(frames.len(), 60);
        let last = frames.last().unwrap()["best_effort_timestamp_time"]
            .as_str()
            .unwrap()
            .parse::<f64>()
            .unwrap();
        assert!((last - 3.933333).abs() < 0.001);
    }

    #[test]
    fn continuation_offsets_both_clock_versions_without_changing_media() {
        for version in [0_u8, 1] {
            let clock = if version == 0 {
                [vec![0, 0, 0, 0], 15000_u32.to_be_bytes().to_vec()].concat()
            } else {
                [vec![1, 0, 0, 0], 15000_u64.to_be_bytes().to_vec()].concat()
            };
            let mut bytes = [
                block(
                    b"moof",
                    &[
                        block(b"mfhd", &[0, 0, 0, 0, 0, 0, 0, 1]),
                        block(b"traf", &block(b"tfdt", &clock)),
                    ]
                    .concat(),
                ),
                block(b"mdat", &[1, 2, 3, 4]),
            ]
            .concat();
            let original_length = bytes.len();
            offset_fragment(&mut bytes, 6000, 3).unwrap();
            assert_eq!(bytes.len(), original_length);
            assert_eq!(&bytes[bytes.len() - 4..], &[1, 2, 3, 4]);
            assert_eq!(&bytes[20..24], &4_u32.to_be_bytes());
            let expected = if version == 0 {
                105000_u32.to_be_bytes().to_vec()
            } else {
                105000_u64.to_be_bytes().to_vec()
            };
            assert_eq!(&bytes[44..44 + expected.len()], expected.as_slice());
            assert!(offset_fragment(&mut bytes[..original_length - 1], 0, 0).is_err());
        }
        let mut missing = atom(b"moof");
        assert!(offset_fragment(&mut missing, 0, 0).is_err());
        let mut overflow = block(
            b"moof",
            &block(
                b"traf",
                &block(
                    b"tfdt",
                    &[vec![1, 0, 0, 0], u64::MAX.to_be_bytes().to_vec()].concat(),
                ),
            ),
        );
        assert!(offset_fragment(&mut overflow, 1, 0).is_err());
        assert!(offset_fragment(&mut overflow, 0, u64::MAX).is_err());
    }

    #[test]
    fn codec_comes_from_avc_configuration_and_rejects_truncation() {
        let avcc = block(b"avcC", &[1, 66, 192, 31, 255, 225, 0]);
        let sample = block(b"avc1", &[vec![0; 78], avcc].concat());
        let description = block(b"stsd", &[vec![0, 0, 0, 0, 0, 0, 0, 1], sample].concat());
        let bytes = block(
            b"moov",
            &block(
                b"trak",
                &block(b"mdia", &block(b"minf", &block(b"stbl", &description))),
            ),
        );
        assert_eq!(initialization_codec(&bytes).unwrap(), "avc1.42C01F");
        assert!(initialization_codec(&bytes[..bytes.len() - 1]).is_err());
        assert!(initialization_codec(&atom(b"moov")).is_err());
    }

    #[test]
    fn fragments_require_explicit_independent_first_sample() {
        fn fragment(sample_flags: Option<u32>) -> Vec<u8> {
            let mut tfhd = vec![
                0,
                0,
                0,
                if sample_flags.is_some() { 40 } else { 8 },
                0,
                0,
                0,
                1,
            ];
            tfhd.extend_from_slice(&1000_u32.to_be_bytes());
            if let Some(flags) = sample_flags {
                tfhd.extend_from_slice(&flags.to_be_bytes());
            }
            block(
                b"moof",
                &block(
                    b"traf",
                    &[
                        block(b"tfhd", &tfhd),
                        block(b"tfdt", &[0; 8]),
                        block(b"trun", &[0, 0, 0, 0, 0, 0, 0, 30]),
                    ]
                    .concat(),
                ),
            )
        }
        assert_eq!(
            fragment_timing(&fragment(Some(0x02000000))).unwrap(),
            (0, 2000)
        );
        assert!(fragment_timing(&fragment(None)).is_err());
        assert!(fragment_timing(&fragment(Some(0x01010000))).is_err());
        assert!(fragment_timing(&fragment(Some(0))).is_err());
    }

    #[test]
    fn mp4_stream_split_at_any_byte_has_no_partial_publication() {
        let bytes = [atom(b"ftyp"), atom(b"moov"), atom(b"moof"), atom(b"mdat")].concat();
        for split in 0..bytes.len() {
            let mut parser = Mp4Framer::default();
            let mut output = parser.push(&bytes[..split]).unwrap();
            output.extend(parser.push(&bytes[split..]).unwrap());
            assert_eq!(output.len(), 2);
            assert!(matches!(&output[0], MediaUnit::Initialization(_)));
            assert!(matches!(&output[1], MediaUnit::Fragment(_)));
            parser.finish().unwrap();
        }
    }

    #[test]
    fn invalid_box_and_truncated_fragment_are_rejected() {
        let mut parser = Mp4Framer::default();
        assert!(parser.push(&atom(b"mdat")).is_err());
        assert!(parser.push(&[]).is_err());
        let mut parser = Mp4Framer::default();
        parser
            .push(&[atom(b"ftyp"), atom(b"moov"), atom(b"moof")].concat())
            .unwrap();
        assert!(parser.finish().is_err());
    }

    #[test]
    fn codecs_only_accept_bounded_pipe_configuration() {
        let policy = Policy::default();
        let args = Encoder::Openh264.arguments(&policy, None).unwrap();
        assert!(args.iter().any(|arg| arg == "libopenh264"));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["-profile:v", "constrained_baseline"])
        );
        assert!(args.windows(2).any(|pair| pair == ["-level:v", "31"]));
        assert!(!args.iter().any(|arg| arg.contains("libx264")));
        assert_eq!(args.last().map(String::as_str), Some("pipe:1"));
        assert!(
            Encoder::Vaapi
                .arguments(&policy, Some("/dev/dri/../../sda"))
                .is_err()
        );
    }
}
