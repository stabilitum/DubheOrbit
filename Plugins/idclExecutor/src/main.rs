//! IDCL-Executor 独立执行面入口。

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    adms_rdaemon::idcl_executor_runtime::run().await
}
