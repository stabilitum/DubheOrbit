//! 录像插件纯合同及有界处理组件，不包含 RDaemon 授权或 StorageExecutor 密钥管理。

#[path = "audit.rs"]
pub mod audit;
#[path = "control.rs"]
pub mod control;
#[path = "media.rs"]
pub mod media;
#[path = "policy.rs"]
pub mod policy;
#[path = "resources.rs"]
pub mod resources;
#[path = "scheduler.rs"]
pub mod scheduler;
