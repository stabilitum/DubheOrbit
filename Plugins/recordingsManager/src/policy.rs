//! 录像资源与生命周期合同；数值在任务准入前校验，不能由任务自行扩大预算。

use anyhow::ensure;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub ingest_session_bytes: usize,
    pub ingest_global_bytes: usize,
    pub ingest_queue_packets: usize,
    pub ingest_backpressure_ms: u64,
    pub tap_session_bytes: usize,
    pub tap_global_bytes: usize,
    pub segment_seconds: u32,
    pub warmup_seconds: u32,
    pub low_water_seconds: u32,
    pub high_water_seconds: u32,
    pub preview_width: u32,
    pub preview_height: u32,
    pub preview_fps: u32,
    pub clipboard_max_bytes: usize,
    pub raw_days: u32,
    pub context_days: u32,
    pub checkpoint_days: u32,
    pub preview_days: u32,
    pub audit_body_days: u32,
    pub audit_metadata_days: u32,
    pub clipboard_metadata_days: u32,
    pub export_hours: u32,
    pub playback_grant_seconds: u32,
    pub encoder_policy: EncoderPolicy,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EncoderPolicy {
    #[default]
    Auto,
    Nvenc,
    Qsv,
    Vaapi,
    Openh264,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            ingest_session_bytes: 5 * 1024 * 1024,
            ingest_global_bytes: 64 * 1024 * 1024,
            ingest_queue_packets: 1024,
            ingest_backpressure_ms: 5000,
            tap_session_bytes: 256 * 1024,
            tap_global_bytes: 64 * 1024 * 1024,
            segment_seconds: 2,
            warmup_seconds: 6,
            low_water_seconds: 10,
            high_water_seconds: 30,
            preview_width: 1280,
            preview_height: 720,
            preview_fps: 15,
            clipboard_max_bytes: 256 * 1024,
            raw_days: 7,
            context_days: 7,
            checkpoint_days: 7,
            preview_days: 30,
            audit_body_days: 7,
            audit_metadata_days: 90,
            clipboard_metadata_days: 365,
            export_hours: 24,
            playback_grant_seconds: 7200,
            encoder_policy: EncoderPolicy::Auto,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (2 * 1024 * 1024..=5 * 1024 * 1024).contains(&self.ingest_session_bytes)
                && (self.ingest_session_bytes..=64 * 1024 * 1024)
                    .contains(&self.ingest_global_bytes)
                && (64..=1024).contains(&self.ingest_queue_packets)
                && (100..=5000).contains(&self.ingest_backpressure_ms),
            "权威录像入口预算无效"
        );
        ensure!(
            (4096..=256 * 1024).contains(&self.tap_session_bytes),
            "会话 Tap 预算无效"
        );
        ensure!(
            (self.tap_session_bytes..=64 * 1024 * 1024).contains(&self.tap_global_bytes),
            "全局 Tap 预算无效"
        );
        ensure!((1..=10).contains(&self.segment_seconds), "分段时长无效");
        ensure!(
            self.warmup_seconds >= self.segment_seconds && self.warmup_seconds <= 30,
            "预热时长无效"
        );
        ensure!(
            self.low_water_seconds >= self.segment_seconds
                && self.low_water_seconds < self.high_water_seconds
                && self.high_water_seconds <= 120,
            "播放水位无效"
        );
        ensure!(
            (2..=1280).contains(&self.preview_width)
                && self.preview_width.is_multiple_of(2)
                && (2..=720).contains(&self.preview_height)
                && self.preview_height.is_multiple_of(2)
                && (1..=15).contains(&self.preview_fps),
            "预览规格无效"
        );
        ensure!(
            (1..=256 * 1024).contains(&self.clipboard_max_bytes),
            "剪贴板预算无效"
        );
        for days in [
            self.raw_days,
            self.context_days,
            self.checkpoint_days,
            self.preview_days,
            self.audit_body_days,
            self.audit_metadata_days,
            self.clipboard_metadata_days,
        ] {
            ensure!((1..=3650).contains(&days), "保留天数无效");
        }
        ensure!(
            self.context_days == self.raw_days && self.checkpoint_days <= self.raw_days,
            "同对象上下文必须与 raw 同期，checkpoint 不得晚于 raw 到期"
        );
        ensure!((1..=168).contains(&self.export_hours), "导出期限无效");
        ensure!(
            (60..=86400).contains(&self.playback_grant_seconds),
            "播放授权上限无效"
        );
        Ok(())
    }

    /// 由原始事件时间计算，播放和重试不传入当前时间，因而不能隐式续期。
    pub fn expiry_ms(anchor_ms: i64, duration_seconds: u64) -> anyhow::Result<i64> {
        ensure!(anchor_ms >= 0, "保留期起点无效");
        let duration = i64::try_from(duration_seconds)?
            .checked_mul(1000)
            .ok_or_else(|| anyhow::anyhow!("保留期溢出"))?;
        anchor_ms
            .checked_add(duration)
            .ok_or_else(|| anyhow::anyhow!("到期时间溢出"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_disabled_and_layered() {
        let policy = Policy::default();
        policy.validate().unwrap();
        assert!(!policy.enabled);
        assert_eq!(policy.preview_days, 30);
        assert_eq!(policy.audit_metadata_days, 90);
        assert_eq!(policy.clipboard_metadata_days, 365);
        assert_eq!(policy.ingest_session_bytes, 5 * 1024 * 1024);
        assert_eq!(policy.ingest_queue_packets, 1024);
        assert_eq!(policy.tap_session_bytes, 256 * 1024);
    }

    #[test]
    fn invalid_ingest_limits_are_rejected_independently_of_cache() {
        let policy = Policy::default();
        for invalid in [
            Policy {
                ingest_session_bytes: 256 * 1024,
                ..policy.clone()
            },
            Policy {
                ingest_session_bytes: 5 * 1024 * 1024 + 1,
                ..policy.clone()
            },
            Policy {
                ingest_global_bytes: 4 * 1024 * 1024,
                ..policy.clone()
            },
            Policy {
                ingest_queue_packets: 0,
                ..policy.clone()
            },
            Policy {
                ingest_backpressure_ms: 5001,
                ..policy
            },
        ] {
            assert!(invalid.validate().is_err());
        }
    }

    #[test]
    fn invalid_watermarks_and_checkpoint_are_rejected() {
        let mut policy = Policy {
            low_water_seconds: 30,
            ..Policy::default()
        };
        assert!(policy.validate().is_err());
        policy.low_water_seconds = 10;
        policy.checkpoint_days = 8;
        assert!(policy.validate().is_err());
        assert!(Policy::expiry_ms(i64::MAX, 1).is_err());
    }
}
