//! recordingsManager 独立插件入口；媒体明文仅经过受限内存与匿名管道。

use anyhow::{Context, bail};

#[cfg(unix)]
mod raw_ingest;
mod recordings_manager;
#[cfg(unix)]
mod tap;
#[cfg(unix)]
mod worker;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.as_slice() != ["--check"] && arguments.as_slice() != ["--serve"] {
        bail!("支持 --check 或 --serve");
    }
    let path = std::env::var("RECORDINGS_MANAGER_CONFIG")
        .unwrap_or_else(|_| "./Plugins/recordingsManager/config/framework.json".to_string());
    let config: recordings_manager::Config = serde_json::from_slice(
        &tokio::fs::read(path)
            .await
            .context("读取录像框架配置失败")?,
    )
    .context("录像框架配置无效")?;
    config.check_dependencies()?;
    if arguments.as_slice() == ["--serve"] {
        if !config.policy.enabled {
            tokio::signal::ctrl_c().await?;
            return Ok(());
        }
        #[cfg(unix)]
        {
            let cache = adms_rdaemon::recordings_engine::resources::CommittedTapCache::new(
                config.policy.tap_global_bytes,
                config.policy.tap_session_bytes,
            )?;
            let worker = std::sync::Arc::new(worker::Worker::new(
                std::sync::Arc::new(config),
                std::sync::Arc::clone(&cache),
            )?);
            tokio::select! {
                result = std::sync::Arc::clone(&worker).run() => return result,
                result = tap::serve(cache, worker) => return result,
            }
        }
        #[cfg(not(unix))]
        bail!("录像服务仅支持受管 Linux 环境");
    }
    let manager = recordings_manager::RecordingsManager::new(config)?;
    if !manager.health().await {
        bail!("recordingsManager 工作池依赖探针失败");
    }
    println!("{}", serde_json::to_string(&manager.status())?);
    Ok(())
}
