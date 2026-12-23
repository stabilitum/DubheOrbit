use tokio::runtime::{Builder, Runtime};

use crate::config::RuntimeSection;

pub fn build_runtime(config: &RuntimeSection) -> anyhow::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all();
    builder.thread_name("ADMS_RDaemon-worker");

    if config.worker_threads > 0 {
        builder.worker_threads(usize::from(config.worker_threads));
    }

    builder.max_blocking_threads(usize::from(config.max_blocking_threads.max(1)));

    Ok(builder.build()?)
}
