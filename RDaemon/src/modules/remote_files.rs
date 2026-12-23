use crate::error::AppError;
use crate::response::ApiResponse;
use crate::service::remote::RemoteService;
use crate::state::AppState;
use axum::Json;
use axum::extract::{Multipart, Path, State};
use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    action: String,
    path: String,
    size: u64,
    #[serde(rename = "transferId")]
    transfer_id: Option<uuid::Uuid>,
}
const MAX_FILE: u64 = 500 * 1024 * 1024;
pub const BODY_LIMIT: usize = MAX_FILE as usize + 64 * 1024;

#[cfg(any(unix, test))]
mod progress {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::AppError;
    use uuid::Uuid;

    type Key = (String, Uuid);
    #[derive(Clone, Default)]
    pub(crate) struct Registry(Arc<Mutex<HashMap<Key, Arc<AtomicU64>>>>);

    impl Registry {
        pub(super) fn begin(&self, session: &str, id: Uuid) -> Result<Upload, AppError> {
            let key = (session.to_owned(), id);
            let mut map = self.0.lock().map_err(AppError::internal_from)?;
            if map.contains_key(&key) {
                return Err(AppError::Conflict("传输标识已在使用".into()));
            }
            if map.len() >= 1024 {
                return Err(AppError::TooManyRequests(5));
            }
            let bytes = Arc::new(AtomicU64::new(0));
            map.insert(key.clone(), bytes.clone());
            Ok(Upload {
                registry: self.clone(),
                key,
                bytes,
            })
        }

        pub(super) fn read(&self, session: &str, id: Uuid) -> Result<Option<u64>, AppError> {
            let map = self.0.lock().map_err(AppError::internal_from)?;
            Ok(map
                .get(&(session.to_owned(), id))
                .map(|n| n.load(Ordering::Relaxed)))
        }
    }

    pub(super) struct Upload {
        registry: Registry,
        key: Key,
        bytes: Arc<AtomicU64>,
    }

    impl Upload {
        pub(super) fn forwarded(&self, bytes: u64) {
            self.bytes.store(bytes, Ordering::Relaxed);
        }
    }

    impl Drop for Upload {
        fn drop(&mut self) {
            if let Ok(mut map) = self.registry.0.lock() {
                map.remove(&self.key);
            }
        }
    }
}

#[cfg(unix)]
pub(crate) use progress::Registry;

fn invalid() -> AppError {
    AppError::BadRequest("文件操作或文件大小无效".into())
}

pub async fn handle(
    State(state): State<AppState>,
    Path(session): Path<String>,
    headers: HeaderMap,
    form: Multipart,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    #[cfg(unix)]
    {
        use tokio::time::{Duration, sleep};
        let uploads = state.file_uploads.clone();
        let service = RemoteService::new(state);
        let transfer = exchange(&service, &uploads, &session, &headers, form);
        tokio::pin!(transfer);
        let period = Duration::from_secs(5);
        loop {
            tokio::select! {
                biased;
                _ = sleep(period) => { service.active_file_session(&headers, &session).await?; }
                result = &mut transfer => return result,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (state, session, headers, form);
        Err(AppError::NotImplemented("文件浏览需要 Unix socket"))
    }
}

#[cfg(unix)]
async fn exchange(
    service: &RemoteService,
    uploads: &Registry,
    session: &str,
    headers: &HeaderMap,
    mut form: Multipart,
) -> Result<Json<ApiResponse<Value>>, AppError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut field = form
        .next_field()
        .await
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    if field.name() != Some("operation") {
        return Err(invalid());
    };
    let mut buf = Vec::new();
    while let Some(b) = field.chunk().await.map_err(|_| invalid())? {
        if buf.len() + b.len() > 8192 {
            return Err(invalid());
        };
        buf.extend_from_slice(&b)
    }
    drop(field);
    let op: Operation = serde_json::from_slice(&buf).map_err(|_| invalid())?;
    if op.action == "progress" {
        let id = op.transfer_id.ok_or_else(invalid)?;
        if op.size != 0
            || op.path != "."
            || form.next_field().await.map_err(|_| invalid())?.is_some()
        {
            return Err(invalid());
        }
        service.active_file_session(headers, session).await?;
        let forwarded = uploads.read(session, id)?;
        let data = serde_json::json!({"ok": true, "forwarded": forwarded});
        return Ok(Json(ApiResponse::ok(data)));
    }
    if (op.transfer_id.is_some() && op.action != "upload")
        || !matches!(op.action.as_str(), "list" | "mkdir" | "upload")
        || op.size > MAX_FILE
        || (op.action != "upload" && op.size != 0)
        || op.path.is_empty()
        || op.path.len() > 4096
    {
        return Err(invalid());
    }
    let mut plan = service.ftp_plan(headers, session).await?;
    plan["Action"] = op.action.as_str().into();
    plan["Path"] = op.path.as_str().into();
    plan["Size"] = op.size.into();
    let upload = op
        .transfer_id
        .map(|id| uploads.begin(session, id))
        .transpose()?;
    let down = |_| AppError::ServiceUnavailable;
    let mut ipc = tokio::net::UnixStream::connect("/run/devicemanage/extra-connection.sock")
        .await
        .map_err(down)?;
    let encoded = serde_json::to_vec(&plan).map_err(AppError::internal_from)?;
    ipc.write_u32(encoded.len() as u32).await.map_err(down)?;
    ipc.write_all(&encoded).await.map_err(down)?;
    drop(encoded);
    drop(plan);
    if op.action == "upload" {
        let mut file = form
            .next_field()
            .await
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        if file.name() != Some("file") {
            return Err(invalid());
        };
        let mut n = 0u64;
        while let Some(chunk) = file.chunk().await.map_err(|_| invalid())? {
            n += chunk.len() as u64;
            if n > op.size {
                return Err(invalid());
            };
            ipc.write_all(&chunk).await.map_err(down)?;
            if let Some(upload) = &upload {
                upload.forwarded(n);
            }
        }
        if n != op.size {
            return Err(invalid());
        };
        drop(file);
    }
    if form.next_field().await.map_err(|_| invalid())?.is_some() {
        return Err(invalid());
    };
    if op.action == "upload" {
        service.active_file_session(headers, session).await?;
        ipc.write_u8(0xa5).await.map_err(down)?;
    }
    ipc.shutdown().await.map_err(down)?;
    let mut response = Vec::new();
    let max = 8 << 20;
    ipc.take(max + 1)
        .read_to_end(&mut response)
        .await
        .map_err(down)?;
    if response.len() as u64 > max {
        return Err(AppError::ServiceUnavailable);
    };
    service.active_file_session(headers, session).await?;
    let data: Value =
        serde_json::from_slice(&response).map_err(|_| AppError::ServiceUnavailable)?;
    confirm_operation(&op, &data)?;
    tracing::info!(event="remote.file",session_id=%session,action=%op.action,bytes=op.size,"FTP 操作完成");
    Ok(Json(ApiResponse::ok(data)))
}

#[cfg(any(unix, test))]
fn confirm_operation(op: &Operation, data: &Value) -> Result<(), AppError> {
    if data["ok"] != true {
        return Err(AppError::BadRequest(
            "FTP 操作失败，请检查目录权限和设备凭据".into(),
        ));
    }
    let confirmed = match op.action.as_str() {
        "upload" => data["size"].as_u64() == Some(op.size),
        "list" => data["entries"].is_array(),
        "mkdir" => true,
        _ => false,
    };
    if !confirmed {
        return Err(AppError::ServiceUnavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn progress_is_scoped_to_the_live_transfer_and_its_session() {
        let registry = progress::Registry::default();
        let id = uuid::Uuid::new_v4();
        let a = registry.begin("first", id).unwrap();
        a.forwarded(192);
        assert_eq!(registry.read("first", id).unwrap(), Some(192));
        assert_eq!(registry.read("second", id).unwrap(), None);
        assert!(registry.begin("first", id).is_err());
        let _b = registry.begin("second", id).unwrap();
        drop(a);
        assert_eq!(registry.read("first", id).unwrap(), None);
        assert_eq!(registry.read("second", id).unwrap(), Some(0));
    }

    #[test]
    fn empty_results_require_explicit_confirmation() {
        let mut op = Operation {
            action: "upload".into(),
            path: "file".into(),
            size: 0,
            transfer_id: None,
        };
        assert!(confirm_operation(&op, &json!({"ok": true})).is_err());
        assert!(confirm_operation(&op, &json!({"ok": true, "size": 1})).is_err());
        assert!(confirm_operation(&op, &json!({"ok": true, "size": 0})).is_ok());
        op.action = "list".into();
        assert!(confirm_operation(&op, &json!({"ok": true, "entries": null})).is_err());
        assert!(confirm_operation(&op, &json!({"ok": true, "entries": []})).is_ok());
        assert!(confirm_operation(&op, &json!({"ok": false, "entries": []})).is_err());
    }
}
