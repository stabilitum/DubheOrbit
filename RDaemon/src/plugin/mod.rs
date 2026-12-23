//! Plugin hosting abstraction.
//!
//! ADMS hosts built-in plugins (SNMP-Watcher, Base-Connection) as separate processes reached over
//! a local Unix domain socket. The daemon exposes no extra network port per plugin; each plugin's
//! own application protocol rides its socket. This module holds the shared socket transport and
//! the per-plugin clients built on top of it, so adding a plugin reuses the same transport rather
//! than opening a new port.

pub mod gateway_control;
pub mod guac_protocol;
pub mod guacd;
pub mod host;
pub mod idcl_executor;
pub mod identity_executor;
pub mod notification_executor;
pub mod snmp_executor;
pub mod snmp_worker;
pub mod socket;
