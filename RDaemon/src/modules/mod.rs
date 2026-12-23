pub mod alerts;
pub mod assets;
pub mod audit;
pub mod auth;
mod cross_transfers;
pub mod dashboard;
pub mod iam;
pub mod idcl;
pub mod personal_apps;
pub mod platforms;
mod recording_range;
pub mod remote;
pub mod security;
mod session_supervision;
pub mod snmp;
pub mod snmp_action;
pub mod snmp_trigger;
pub mod storage;
pub mod system;
pub mod tenant_directory;
pub mod tenant_notices;
pub mod user_center;
pub mod users;

pub(crate) mod remote_files;

#[cfg(unix)]
pub(crate) mod database_workspace;
