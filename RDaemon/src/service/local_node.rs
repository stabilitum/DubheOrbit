//! 本机节点仅读取内核计数器。无法取得样本时向界面返回未知，不使用登记时的零值。
use crate::domain::assets::NodeView;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

fn cpu_ticks(stat: &str) -> Option<(u64, u64)> {
    let mut fields = stat.lines().next()?.split_ascii_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let ticks = fields
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    Some((
        ticks.iter().sum(),
        ticks.get(3)? + ticks.get(4).unwrap_or(&0),
    ))
}

fn memory_usage(info: &str) -> Option<i32> {
    let kib = |key: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_ascii_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    };
    let total = kib("MemTotal:")?;
    Some((100 * total.checked_sub(kib("MemAvailable:")?)? / total.max(1)) as i32)
}

fn address(routes: &str) -> Option<String> {
    let gateway = routes.lines().skip(1).find_map(|line| {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.get(1)? != &"00000000" {
            return None;
        }
        u32::from_str_radix(fields.get(2)?, 16)
            .ok()
            .map(|n| Ipv4Addr::from(n.to_le_bytes()))
    })?;
    // UDP connect 只查询内核路由，不向网关发送数据或建立节点握手。
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((gateway, 9)).ok()?;
    Some(socket.local_addr().ok()?.ip().to_string())
}

pub(super) async fn observe(node: &mut NodeView) {
    if node.id != "node-local" {
        return;
    }
    node.last_heartbeat = "--".into();
    node.status = "online".into();
    let (stat, info, uptime, route) = tokio::join!(
        tokio::fs::read_to_string("/proc/stat"),
        tokio::fs::read_to_string("/proc/meminfo"),
        tokio::fs::read_to_string("/proc/uptime"),
        tokio::fs::read_to_string("/proc/net/route")
    );
    node.mem_usage = info.ok().as_deref().and_then(memory_usage).unwrap_or(-1);
    node.uptime = uptime
        .ok()
        .and_then(|s| s.split('.').next()?.parse().ok())
        .unwrap_or(-1);
    node.host = route
        .ok()
        .as_deref()
        .and_then(address)
        .unwrap_or_else(|| "--".into());
    let start = stat.ok().as_deref().and_then(cpu_ticks);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let end = tokio::fs::read_to_string("/proc/stat")
        .await
        .ok()
        .as_deref()
        .and_then(cpu_ticks);
    node.cpu_usage = start
        .zip(end)
        .and_then(|((a, idle_a), (b, idle_b))| {
            let total = b.checked_sub(a)?;
            let idle = idle_b.checked_sub(idle_a)?;
            (100 * total.checked_sub(idle)?)
                .checked_div(total)
                .map(|value| value as i32)
        })
        .unwrap_or(-1);
}
