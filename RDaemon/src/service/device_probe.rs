//! 有界设备探测调度；控制面授权固定目标，Gateway 执行网络 I/O。
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::device_probe::{ProbeConfig, ProbePolicy, ProbeRequest, ProbeResult};
use crate::error::AppError;
use crate::repository::assets::{AssetsRepository, ProbeTarget};
use crate::repository::system::SystemRepository;
use crate::state::AppState;
use crate::time::now_epoch_millis;

pub const POLICY_KEY: &str = "device.probe_policy";

pub async fn load_policy(state: &AppState) -> Result<ProbePolicy, AppError> {
    let repository = SystemRepository::new(state.data_access.database().clone());
    let settings = repository.load_settings(&[POLICY_KEY]).await?;
    match settings.get(POLICY_KEY) {
        Some(record) => {
            serde_json::from_str(&record.setting_value).map_err(AppError::internal_from)
        }
        None => Ok(ProbePolicy::default()),
    }
}

/// 固定每轮 64 条、4 并发、每设备最长 12 秒；进程重启后从最旧观测继续。
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cursor = None;
        loop {
            interval.tick().await;
            if let Err(error) = tick(&state, &mut cursor).await {
                tracing::warn!(
                    error_kind = "device_probe_scheduler",
                    "设备探测调度失败：{error}"
                );
            }
        }
    });
}

async fn tick(state: &AppState, cursor: &mut Option<uuid::Uuid>) -> Result<(), AppError> {
    let repository = AssetsRepository::new(state.data_access.database().clone());
    let target_policy = crate::service::system::SystemService::new(state.clone())
        .get_connection_target_policy()
        .await?
        .policy;
    let mut tasks = tokio::task::JoinSet::new();
    for (tenant, id) in repository.probe_targets(cursor).await? {
        while tasks.len() >= 4 {
            let _ = tasks.join_next().await;
        }
        let state = state.clone();
        let repository = repository.clone();
        let target_policy = target_policy.clone();
        tasks.spawn(async move {
            let device = match repository.current_probe_target(tenant, &id).await {
                Ok(Some(device)) => device,
                Ok(None) => return,
                Err(error) => {
                    tracing::warn!(%error, "设备探测配置读取失败");
                    return;
                }
            };
            let observed_at = now_epoch_millis();
            let outcome = tokio::time::timeout(
                Duration::from_secs(12),
                observe(&state, &device, &target_policy),
            )
            .await;
            let (result, source) = match outcome {
                Ok(Ok(result)) => result,
                _ => (ProbeResult::new("unknown", "probe_unavailable"), "none"),
            };
            match repository
                .publish_probe(&device, observed_at, &result, source)
                .await
            {
                Ok(Some(event)) => state.publish_idcl_event(crate::domain::idcl::IdclEvent::new(
                    device.tenant_id,
                    event,
                    serde_json::json!({ "status": result.status }),
                )),
                Ok(None) => (),
                Err(error) => tracing::warn!(%error, "设备探测结果保存失败"),
            }
        });
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn observe(
    state: &AppState,
    device: &ProbeTarget,
    target_policy: &crate::security::connection_target::ConnectionTargetPolicy,
) -> Result<(ProbeResult, &'static str), AppError> {
    let config: ProbeConfig =
        serde_json::from_str(&device.probe_config).map_err(AppError::internal_from)?;
    let config = config.restricted(&load_policy(state).await?);
    let mut snmp_failure = None;
    if state.config.plugins.snmp_watcher.enabled {
        let client = crate::plugin::snmp_executor::SnmpExecutorClient::new(
            state
                .config
                .plugins
                .snmp_watcher
                .api
                .executor_socket_path
                .clone(),
        );
        if let Ok(Ok(Some((status, checked_at, interval)))) = tokio::time::timeout(
            Duration::from_secs(1),
            client.owned_observation(device.tenant_id, &device.id),
        )
        .await
        {
            let result = snmp_observation(&status, checked_at, interval, now_epoch_millis());
            if result.status == "online" || result.status == "warning" {
                return Ok((result, "snmp"));
            }
            snmp_failure = Some(result);
        }
    }
    if !config.tcp && !config.http && !config.arp && !config.udp && !config.syn {
        return Ok(match snmp_failure {
            Some(result) => (result, "snmp"),
            None => (ProbeResult::new("unknown", "no_enabled_probe"), "none"),
        });
    }
    let host = device.host.as_str();
    // 一次解析后固定 IP，目标策略在 DNS 之后执行，阻止重绑定与元数据地址访问。
    let ip: IpAddr = if let Ok(ip) = host.parse() {
        ip
    } else {
        let addresses =
            tokio::time::timeout(Duration::from_secs(1), tokio::net::lookup_host((host, 0)))
                .await
                .map_err(AppError::internal_from)?
                .map_err(AppError::internal_from)?;
        addresses
            .map(|address| address.ip())
            .find(|ip| target_policy.allows(*ip))
            .ok_or(AppError::Internal)?
    };
    if !target_policy.allows(ip) {
        return Ok((ProbeResult::new("unknown", "target_denied"), "none"));
    }
    let mut last = (ProbeResult::new("unknown", "no_enabled_probe"), "none");
    for (enabled, port, http, source) in [
        (
            config.tcp,
            device.ssh_port.unwrap_or(match device.protocol.as_deref() {
                Some("rdp") => 3389,
                Some("vnc") => 5900,
                Some("telnet") => 23,
                _ => 22,
            }),
            false,
            "tcp",
        ),
        (config.http, i32::from(config.http_port), true, "http"),
    ] {
        if !enabled {
            continue;
        }
        let port = u16::try_from(port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or(AppError::Internal)?;
        let current_policy = load_policy(state).await?;
        let current_targets = crate::service::system::SystemService::new(state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        if !(if http {
            current_policy.http
        } else {
            current_policy.tcp
        }) || !current_targets.allows(ip)
        {
            return Ok((ProbeResult::new("unknown", "policy_disabled"), "none"));
        }
        let result = request_gateway(&ProbeRequest {
            target: SocketAddr::new(ip, port),
            http,
            https: config.https,
        })
        .await?;
        if result.status == "online" {
            // 备选端口在线而 SNMP 失败，不能掩盖监控异常。
            return Ok((
                if snmp_failure.is_some() {
                    ProbeResult::new("warning", "snmp_failed_fallback_ready")
                } else {
                    result
                },
                source,
            ));
        }
        if last.0.status != "warning" {
            last = (result, source);
        }
    }
    for (enabled, protocol, port) in [
        (config.arp, "arp", config.udp_port),
        (config.udp, "udp", config.udp_port),
        (
            config.syn,
            "syn",
            u16::try_from(device.ssh_port.unwrap_or(match device.protocol.as_deref() {
                Some("rdp") => 3389,
                Some("vnc") => 5900,
                Some("telnet") => 23,
                _ => 22,
            }))
            .map_err(AppError::internal_from)?,
        ),
    ] {
        let policy = load_policy(state).await?;
        let allowed = match protocol {
            "arp" => policy.arp,
            "udp" => policy.udp,
            _ => policy.syn,
        };
        if !enabled || !allowed {
            continue;
        }
        let targets = crate::service::system::SystemService::new(state.clone())
            .get_connection_target_policy()
            .await?
            .policy;
        if !targets.allows(ip) || !ip.is_ipv4() {
            last = (
                ProbeResult::new("unknown", "raw_probe_target_unsupported"),
                "none",
            );
            continue;
        }
        let result = exchange_probe("/run/devicemanage/device-probe/control.sock", serde_json::json!({
            "requestId": uuid::Uuid::new_v4().to_string(), "protocol": protocol, "target": ip.to_string(), "port": port
        })).await?;
        if result.status == "online" {
            return Ok((
                if snmp_failure.is_some() {
                    ProbeResult::new("warning", "snmp_failed_fallback_ready")
                } else {
                    result
                },
                protocol,
            ));
        }
        if last.0.status != "warning" {
            last = (result, protocol);
        }
    }
    Ok(last)
}

fn snmp_observation(status: &str, checked_at: Option<i64>, interval: i32, now: i64) -> ProbeResult {
    if checked_at.is_none_or(|at| now.saturating_sub(at) > i64::from(interval.max(60)) * 3000) {
        return ProbeResult::new("unknown", "snmp_stale");
    }
    match status {
        "ok" => ProbeResult::new("online", "snmp_responded"),
        "degraded" | "warning" => ProbeResult::new("warning", "snmp_degraded"),
        "error" | "failed" | "timeout" => ProbeResult::new("offline", "snmp_failed"),
        _ => ProbeResult::new("unknown", "snmp_unknown"),
    }
}

#[cfg(unix)]
async fn request_gateway(request: &ProbeRequest) -> Result<ProbeResult, AppError> {
    exchange_probe(
        "/run/devicemanage/gateway-test/test-control.sock",
        serde_json::json!({"requestId": uuid::Uuid::new_v4().to_string(), "probe": request}),
    )
    .await
}

#[cfg(unix)]
async fn exchange_probe(path: &str, payload: serde_json::Value) -> Result<ProbeResult, AppError> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    tokio::time::timeout(Duration::from_secs(3), async {
        let stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(AppError::internal_from)?;
        let (reader, mut writer) = stream.into_split();
        let request_id = payload["requestId"]
            .as_str()
            .ok_or(AppError::Internal)?
            .to_string();
        let mut payload = serde_json::to_vec(&payload).map_err(AppError::internal_from)?;
        payload.push(b'\n');
        writer
            .write_all(&payload)
            .await
            .map_err(AppError::internal_from)?;
        let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(reader, 4097));
        let mut response = Vec::new();
        reader
            .read_until(b'\n', &mut response)
            .await
            .map_err(AppError::internal_from)?;
        if response.len() > 4096 || response.last() != Some(&b'\n') {
            return Err(AppError::Internal);
        }
        #[derive(serde::Deserialize)]
        struct Response {
            ok: bool,
            #[serde(rename = "requestId")]
            request_id: Option<String>,
            probe: Option<ProbeResult>,
        }
        let response: Response =
            serde_json::from_slice(&response).map_err(AppError::internal_from)?;
        if !response.ok
            || (path.contains("device-probe")
                && response.request_id.as_deref() != Some(request_id.as_str()))
        {
            return Err(AppError::Internal);
        }
        let result = response.probe.ok_or(AppError::Internal)?;
        if !["online", "offline", "warning", "unknown"].contains(&result.status.as_str())
            || result.reason.len() > 64
        {
            return Err(AppError::Internal);
        }
        Ok(result)
    })
    .await
    .map_err(AppError::internal_from)?
}

#[cfg(not(unix))]
async fn request_gateway(_request: &ProbeRequest) -> Result<ProbeResult, AppError> {
    Err(AppError::Internal)
}

#[cfg(not(unix))]
async fn exchange_probe(_path: &str, _payload: serde_json::Value) -> Result<ProbeResult, AppError> {
    Err(AppError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_results_do_not_invent_offline_for_missing_or_stale_observations() {
        for (status, checked, now, expected) in [
            ("ok", Some(1_000), 2_000, "online"),
            ("error", Some(1_000), 2_000, "offline"),
            ("degraded", Some(1_000), 2_000, "warning"),
            ("unknown", Some(1_000), 2_000, "unknown"),
            ("error", None, 2_000, "unknown"),
            ("ok", Some(1_000), 200_000, "unknown"),
        ] {
            assert_eq!(snmp_observation(status, checked, 60, now).status, expected);
        }
    }
}
