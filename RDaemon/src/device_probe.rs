//! 设备备选探测合同；普通网络 I/O 由 Gateway 执行，原始探测由独立受限执行面执行。
use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// 管理员协议总开关；设备配置与执行阶段均取交集。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbePolicy {
    pub tcp: bool,
    pub http: bool,
    #[serde(default)]
    pub arp: bool,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub syn: bool,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            tcp: true,
            http: true,
            arp: true,
            udp: true,
            syn: true,
        }
    }
}

/// 每个设备只允许固定连接、HTTP 和 UDP 端口；不接受任意 URL、路径、请求头或请求正文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeConfig {
    pub tcp: bool,
    pub http: bool,
    pub http_port: u16,
    pub https: bool,
    #[serde(default)]
    pub arp: bool,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub syn: bool,
    #[serde(default = "default_udp_port")]
    pub udp_port: u16,
}

fn default_udp_port() -> u16 {
    33434
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            tcp: true,
            http: false,
            http_port: 80,
            https: false,
            arp: false,
            udp: false,
            syn: false,
            udp_port: default_udp_port(),
        }
    }
}

impl ProbeConfig {
    pub fn restricted(&self, policy: &ProbePolicy) -> Self {
        Self {
            tcp: self.tcp && policy.tcp,
            http: self.http && policy.http,
            arp: self.arp && policy.arp,
            udp: self.udp && policy.udp,
            syn: self.syn && policy.syn,
            ..self.clone()
        }
    }

    pub fn valid(&self) -> bool {
        self.http_port != 0 && self.udp_port != 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeRequest {
    pub target: SocketAddr,
    pub http: bool,
    pub https: bool,
}

/// Gateway 固定危险地址防线；具体允许网段仍由控制面在发送前校验。
pub fn target_is_safe(ip: std::net::IpAddr) -> bool {
    crate::security::connection_target::ConnectionTargetPolicy {
        allow_cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        deny_cidrs: vec![],
    }
    .allows(ip)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeResult {
    pub status: String,
    pub reason: String,
}

impl ProbeResult {
    pub fn new(status: &str, reason: &str) -> Self {
        Self {
            status: status.into(),
            reason: reason.into(),
        }
    }
}

/// 已固定 IP 的受管探测，整体最多两秒。不跟随重定向，不读取正文，不使用环境代理。
/// TCP 拒绝说明主机有响应，显示告警；超时只能表明当前探测端口不可达。
pub async fn execute(request: &ProbeRequest) -> ProbeResult {
    match tokio::time::timeout(Duration::from_secs(2), execute_inner(request)).await {
        Ok(result) => result,
        Err(_) => ProbeResult::new("offline", "probe_timeout"),
    }
}

async fn execute_inner(request: &ProbeRequest) -> ProbeResult {
    if !request.http {
        return match tokio::net::TcpStream::connect(request.target).await {
            Ok(_) => ProbeResult::new("online", "tcp_connected"),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                ProbeResult::new("warning", "tcp_refused")
            }
            Err(_) => ProbeResult::new("offline", "tcp_unreachable"),
        };
    }
    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
    {
        Ok(client) => client,
        Err(_) => return ProbeResult::new("unknown", "probe_unavailable"),
    };
    let scheme = if request.https { "https" } else { "http" };
    match client
        .head(format!("{scheme}://{}/", request.target))
        .send()
        .await
    {
        Ok(response) if response.status().is_server_error() => {
            ProbeResult::new("warning", "http_server_error")
        }
        Ok(_) => ProbeResult::new("online", "http_responded"),
        Err(error) if error.is_timeout() => ProbeResult::new("offline", "probe_timeout"),
        Err(_) => ProbeResult::new("unknown", "http_transport_error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn administrator_denial_overrides_device_choice() {
        let config = ProbeConfig {
            http: true,
            arp: true,
            udp: true,
            syn: true,
            ..Default::default()
        };
        let restricted = config.restricted(&ProbePolicy {
            tcp: false,
            http: false,
            arp: false,
            udp: false,
            syn: false,
        });
        assert!(
            !restricted.tcp
                && !restricted.http
                && !restricted.arp
                && !restricted.udp
                && !restricted.syn
        );
        assert!(
            !ProbeConfig {
                udp_port: 0,
                ..config.clone()
            }
            .valid()
        );
        assert!(
            !ProbeConfig {
                http_port: 0,
                ..config
            }
            .valid()
        );
        assert!(
            serde_json::from_str::<ProbeConfig>(
                r#"{"tcp":true,"http":false,"httpPort":80,"https":false,"url":"x"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn gateway_rejects_metadata_loopback_and_unspecified_targets() {
        let unit =
            include_str!("../../.gitlab/systemd/adms-base-connection-gateway.service.template");
        assert!(unit.contains("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"));
        assert!(unit.lines().any(|line| line == "CapabilityBoundingSet="));
        for address in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "0.0.0.0",
            "::ffff:127.0.0.1",
        ] {
            assert!(!target_is_safe(address.parse().unwrap()));
        }
        assert!(target_is_safe("192.168.40.64".parse().unwrap()));
    }

    #[tokio::test]
    async fn tcp_connect_and_refusal_have_distinct_states() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = ProbeRequest {
            target: listener.local_addr().unwrap(),
            http: false,
            https: false,
        };
        assert_eq!(execute(&request).await.status, "online");
        drop(listener);
        assert_eq!(execute(&request).await.status, "warning");
    }

    #[tokio::test]
    async fn http_does_not_follow_redirects_or_require_authentication() {
        for (response, expected) in [
            ("302 Found\r\nLocation: http://127.0.0.1:1/", "online"),
            ("401 Unauthorized", "online"),
            ("503 Service Unavailable", "warning"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let request = ProbeRequest {
                target: listener.local_addr().unwrap(),
                http: true,
                https: false,
            };
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 1024];
                let count = stream.read(&mut buffer).await.unwrap();
                assert!(buffer[..count].starts_with(b"HEAD / HTTP/1.1"));
                stream
                    .write_all(
                        format!("HTTP/1.1 {response}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
            });
            assert_eq!(execute(&request).await.status, expected);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn stalled_http_is_bounded() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = ProbeRequest {
            target: listener.local_addr().unwrap(),
            http: true,
            https: false,
        };
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = execute(&request).await;
        assert_eq!(result.status, "offline");
        server.abort();
    }
}
