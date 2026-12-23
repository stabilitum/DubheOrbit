use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::AppError;

const MAX_CIDRS: usize = 128;

/// 测试连接目标策略；拒绝优先，允许列表只开放指定私网，不覆盖固定危险地址。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionTargetPolicy {
    pub allow_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
}

#[derive(Clone, Copy)]
pub(crate) struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub(crate) fn parse(value: &str) -> Result<Self, AppError> {
        let invalid = || AppError::BadRequest("invalid connection target CIDR".to_string());
        if value.len() > 49 {
            return Err(invalid());
        }
        let (network, prefix) = value.trim().split_once('/').ok_or_else(invalid)?;
        let network = network.parse::<IpAddr>().map_err(|_| invalid())?;
        let prefix = prefix.parse::<u8>().map_err(|_| invalid())?;
        let network = match network {
            IpAddr::V4(ip) if prefix <= 32 => {
                let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
                IpAddr::V4((u32::from(ip) & mask).into())
            }
            IpAddr::V6(ip) if prefix <= 128 && ip.to_ipv4_mapped().is_none() => {
                let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(ip) & mask).into())
            }
            _ => return Err(invalid()),
        };
        Ok(Self { network, prefix })
    }

    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(u32::from(32 - self.prefix))
                    .unwrap_or(0);
                u32::from(ip) & mask == u32::from(network)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(u32::from(128 - self.prefix))
                    .unwrap_or(0);
                u128::from(ip) & mask == u128::from(network)
            }
            _ => false,
        }
    }

    fn private_only(self) -> bool {
        match self.network {
            IpAddr::V4(ip) => {
                (ip.octets()[0] == 10 && self.prefix >= 8)
                    || (ip.octets()[0..2] == [192, 168] && self.prefix >= 16)
                    || (ip.octets()[0] == 172
                        && (16..=31).contains(&ip.octets()[1])
                        && self.prefix >= 12)
            }
            IpAddr::V6(ip) => ip.is_unique_local() && self.prefix >= 7,
        }
    }
}

impl ConnectionTargetPolicy {
    /// 校验并规范化 CIDR，去重保序；允许列表限于私网，拒绝列表可覆盖任意网段。
    /// 空列表不会回退默认值；非法输入返回通用 400，不回显用户内容。
    pub fn validated(&self) -> Result<Self, AppError> {
        fn normalize(values: &[String], allow: bool) -> Result<Vec<String>, AppError> {
            if values.len() > MAX_CIDRS {
                return Err(AppError::BadRequest(
                    "too many connection target CIDRs".to_string(),
                ));
            }
            let mut result = Vec::new();
            for value in values {
                let cidr = Cidr::parse(value)?;
                if allow && !cidr.private_only() {
                    return Err(AppError::BadRequest(
                        "allow CIDR must be a private subnet".to_string(),
                    ));
                }
                let canonical = format!("{}/{}", cidr.network, cidr.prefix);
                if !result.contains(&canonical) {
                    result.push(canonical);
                }
            }
            Ok(result)
        }
        Ok(Self {
            allow_cidrs: normalize(&self.allow_cidrs, true)?,
            deny_cidrs: normalize(&self.deny_cidrs, false)?,
        })
    }

    /// 校验解析后的单个 IP；调用方必须固定该地址，不能让执行引擎再次解析 DNS。
    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(value) => value.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        if self.deny_cidrs.iter().any(|value| {
            Cidr::parse(value)
                .map(|cidr| cidr.contains(ip))
                .unwrap_or(true)
        }) {
            return false;
        }
        let private = match ip {
            IpAddr::V4(value) => {
                let [a, b, c, d] = value.octets();
                if a == 0
                    || value.is_loopback()
                    || value.is_link_local()
                    || a >= 224
                    || (a == 100 && (64..=127).contains(&b))
                    || (a == 198 && (b == 18 || b == 19))
                    || (a == 192 && b == 0 && c == 0)
                    || [a, b, c, d] == [168, 63, 129, 16]
                {
                    return false;
                }
                value.is_private()
            }
            IpAddr::V6(value) => {
                // 只接受全球单播与 ULA；阻止 NAT64、6to4、Teredo 等嵌入 IPv4 的绕过方式。
                let segments = value.segments();
                if !value.is_unique_local()
                    && (segments[0] & 0xe000 != 0x2000
                        || segments[0] == 0x2002
                        || (segments[0] == 0x2001 && segments[1] == 0))
                {
                    return false;
                }
                if value
                    == "fd00:ec2::254"
                        .parse::<std::net::Ipv6Addr>()
                        .expect("固定地址")
                {
                    return false;
                }
                value.is_unique_local()
            }
        };
        !private
            || self
                .allow_cidrs
                .iter()
                .any(|value| Cidr::parse(value).is_ok_and(|cidr| cidr.contains(ip)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_private_subnets_and_deny_precedence() {
        let policy = ConnectionTargetPolicy {
            allow_cidrs: vec!["192.168.40.7/24".into(), "fc00::/7".into()],
            deny_cidrs: vec!["192.168.40.63/32".into()],
        }
        .validated()
        .unwrap();
        assert_eq!(policy.allow_cidrs[0], "192.168.40.0/24");
        for ip in [
            "192.168.40.62",
            "::ffff:192.168.40.62",
            "fd00::1",
            "8.8.8.8",
        ] {
            assert!(policy.allows(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "192.168.40.63",
            "::ffff:192.168.40.63",
            "192.168.41.1",
            "10.0.0.1",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001::1",
            "::ffff:127.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!policy.allows(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn rejects_invalid_broad_or_excessive_allow_rules() {
        for cidr in [
            "",
            "10.0.0.0/0",
            "0.0.0.0/0",
            "::/0",
            "192.168.0.0/15",
            "10.0.0.0/33",
            "fc00::/129",
            "::ffff:10.0.0.1/128",
            "example.com/24",
        ] {
            assert!(
                ConnectionTargetPolicy {
                    allow_cidrs: vec![cidr.into()],
                    deny_cidrs: vec![]
                }
                .validated()
                .is_err(),
                "{cidr}"
            );
        }
        assert!(
            ConnectionTargetPolicy {
                allow_cidrs: vec!["10.0.0.0/8".into(); MAX_CIDRS + 1],
                deny_cidrs: vec![]
            }
            .validated()
            .is_err()
        );
        assert!(!ConnectionTargetPolicy::default().allows("192.168.40.62".parse().unwrap()));
    }
}
