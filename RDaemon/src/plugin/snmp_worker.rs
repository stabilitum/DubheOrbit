//! SNMP-Watcher worker control client.
//!
//! Wraps the [`socket`](super::socket) Unix transport with the worker's specific control endpoints:
//! `GET /health`, `GET /status`, `GET /samples/since`, `POST /reload`. The
//! worker returns JSON bodies; callers parse what they need. Every method is a single short-lived
//! socket exchange (the worker replies with `Connection: close`).

use std::time::Duration;

use crate::error::AppError;
use crate::plugin::socket::{self, PluginResponse};

/// Default per-call timeout for worker control exchanges. The worker answers control requests from
/// its select loop within one tick, so a few seconds is generous while still failing fast when the
/// worker is down.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct SnmpWorkerClient {
    socket_path: String,
    timeout: Duration,
}

impl SnmpWorkerClient {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Liveness probe. Returns true only on a 2xx `GET /health`; any transport error or non-2xx
    /// status is treated as "not healthy" rather than propagated, so callers can render a status.
    pub async fn health(&self) -> bool {
        matches!(self.get("/health").await, Ok(response) if (200..300).contains(&response.status))
    }

    /// Returns the raw `GET /status` JSON body, or an error when the worker is unreachable.
    pub async fn status(&self) -> Result<String, AppError> {
        self.get("/status").await?.ok_body()
    }

    /// Returns the raw `GET /samples/since?cursor=C&limit=N` body: a cursor envelope
    /// (`{"samples":[…],"nextCursor":N,"hasMore":bool}`) carrying only samples past `cursor`.
    ///
    /// An older worker without this route answers 404, which surfaces as an error rather than
    /// silently ingesting nothing.
    pub async fn samples_since(&self, cursor: u64, limit: u32) -> Result<String, AppError> {
        self.get(&format!("/samples/since?cursor={cursor}&limit={limit}"))
            .await?
            .ok_body()
    }

    /// Triggers a configuration reload (`POST /reload`).
    pub async fn reload(&self) -> Result<String, AppError> {
        self.post("/reload").await?.ok_body()
    }

    async fn get(&self, path: &str) -> Result<PluginResponse, AppError> {
        socket::request(&self.socket_path, "GET", path, self.timeout).await
    }

    async fn post(&self, path: &str) -> Result<PluginResponse, AppError> {
        socket::request(&self.socket_path, "POST", path, self.timeout).await
    }
}
