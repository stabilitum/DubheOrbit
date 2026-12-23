//! 只在回源期间保留同键请求，结束或任务取消时立即删除，不形成第二份常驻缓存。
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

type Payload = Option<Arc<[u8]>>;

#[derive(Default)]
pub(crate) struct DirectoryFlights(Mutex<HashMap<String, watch::Sender<Payload>>>);

pub(crate) struct Leader<'a> {
    flights: &'a DirectoryFlights,
    key: String,
}

impl DirectoryFlights {
    pub(crate) fn enter(&self, key: &str) -> Result<Leader<'_>, watch::Receiver<Payload>> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = map.get(key) {
            return Err(sender.subscribe());
        }
        map.insert(key.to_owned(), watch::channel(None).0);
        Ok(Leader {
            flights: self,
            key: key.to_owned(),
        })
    }
}

impl Leader<'_> {
    pub(crate) fn publish<T: serde::Serialize>(&self, value: &T) {
        let sender = self
            .flights
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.key)
            .cloned();
        if let Some(sender) = sender
            && sender.receiver_count() != 0
            && let Ok(bytes) = serde_json::to_vec(value)
            && bytes.len() <= 1024 * 1024
        {
            let _ = sender.send(Some(Arc::from(bytes)));
        }
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        self.flights
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shares_only_inflight_results_and_wakes_after_cancellation() {
        let flights = DirectoryFlights::default();
        let first = flights.enter("tenant.user.v1").ok().unwrap();
        let mut waiting = flights.enter("tenant.user.v1").err().unwrap();
        assert!(flights.enter("tenant.user.v2").is_ok());
        first.publish(&42);
        drop(first);
        waiting.changed().await.unwrap();
        assert_eq!(waiting.borrow().as_deref(), Some(&b"42"[..]));
        let second = flights.enter("tenant.user.v1").ok().unwrap();
        let mut cancelled = flights.enter("tenant.user.v1").err().unwrap();
        drop(second);
        assert!(cancelled.changed().await.is_err());
        assert!(flights.enter("tenant.user.v1").is_ok());
    }
}
