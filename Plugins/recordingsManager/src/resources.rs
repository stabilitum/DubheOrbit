//! 非阻塞 Tap 缓冲与计算准入。预算令牌由 RAII 释放，不随失败路径泄漏。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::ensure;
use uuid::Uuid;

/// Tap 缓存不提供持久 ACK；调用方必须用存储侧分块摘要核验后才能使用。
pub struct CommittedTapCache {
    global: Arc<Budget>,
    session_limit: usize,
    sessions: Mutex<HashMap<Uuid, CachedSession>>,
}

struct CachedSession {
    epoch: Uuid,
    next_chunk: u64,
    used: usize,
    pending: Vec<u8>,
    _reservation: Reservation,
    chunks: VecDeque<CachedChunk>,
    touched: Instant,
}

struct CachedChunk {
    sequence: u64,
    bytes: Vec<u8>,
}

impl CommittedTapCache {
    pub fn new(global_limit: usize, session_limit: usize) -> anyhow::Result<Arc<Self>> {
        ensure!(
            session_limit > 0 && session_limit <= global_limit,
            "Tap 缓存预算无效"
        );
        Ok(Arc::new(Self {
            global: Budget::new(global_limit)?,
            session_limit,
            sessions: Mutex::new(HashMap::new()),
        }))
    }

    pub fn start(&self, session: Uuid, epoch: Uuid, next_chunk: u64) -> anyhow::Result<()> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("Tap 缓存锁失效"))?;
        sessions.retain(|_, entry| entry.touched.elapsed() < Duration::from_secs(60));
        ensure!(
            sessions.contains_key(&session) || sessions.len() < 128,
            "Tap 会话缓存已满"
        );
        sessions.remove(&session);
        let reservation = self
            .global
            .reserve(self.session_limit)
            .ok_or_else(|| anyhow::anyhow!("Tap 全局缓存超限"))?;
        sessions.insert(
            session,
            CachedSession {
                epoch,
                next_chunk,
                used: 0,
                pending: Vec::new(),
                _reservation: reservation,
                chunks: VecDeque::new(),
                touched: Instant::now(),
            },
        );
        Ok(())
    }

    pub fn append(&self, session: Uuid, epoch: Uuid, bytes: &[u8]) -> anyhow::Result<()> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("Tap 缓存锁失效"))?;
        let entry = sessions
            .get_mut(&session)
            .ok_or_else(|| anyhow::anyhow!("Tap 缓存未握手"))?;
        ensure!(entry.epoch == epoch && !bytes.is_empty(), "Tap 来源无效");
        // 先淘汰已封存缓存；当前未封存块本身超限则断开，由 raw 补读。
        while bytes.len() > self.session_limit.saturating_sub(entry.used) {
            let Some(chunk) = entry.chunks.pop_front() else {
                anyhow::bail!("Tap 会话缓存超限");
            };
            entry.used -= chunk.bytes.len();
        }
        entry.pending.extend_from_slice(bytes);
        entry.used += bytes.len();
        entry.touched = Instant::now();
        Ok(())
    }

    pub fn seal(&self, session: Uuid, epoch: Uuid, next_chunk: u64) -> anyhow::Result<()> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("Tap 缓存锁失效"))?;
        let entry = sessions
            .get_mut(&session)
            .ok_or_else(|| anyhow::anyhow!("Tap 缓存未握手"))?;
        ensure!(
            entry.epoch == epoch
                && Some(next_chunk) == entry.next_chunk.checked_add(1)
                && !entry.pending.is_empty(),
            "Tap 块映射不连续"
        );
        if entry.chunks.len() == 64
            && let Some(chunk) = entry.chunks.pop_front()
        {
            entry.used -= chunk.bytes.len();
        }
        entry.chunks.push_back(CachedChunk {
            sequence: entry.next_chunk,
            bytes: std::mem::take(&mut entry.pending),
        });
        entry.next_chunk = next_chunk;
        entry.touched = Instant::now();
        Ok(())
    }

    pub fn get(&self, session: Uuid, sequence: u64) -> Option<Vec<u8>> {
        let sessions = self.sessions.lock().ok()?;
        let entry = sessions.get(&session)?;
        if entry.touched.elapsed() >= Duration::from_secs(60) {
            return None;
        }
        entry
            .chunks
            .iter()
            .find(|chunk| chunk.sequence == sequence)
            .map(|chunk| chunk.bytes.clone())
    }

    pub fn discard(&self, session: Uuid) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(&session);
        }
    }
}

pub struct Budget {
    limit: usize,
    used: AtomicUsize,
    released: tokio::sync::Notify,
}

impl Budget {
    pub fn new(limit: usize) -> anyhow::Result<Arc<Self>> {
        ensure!(limit > 0, "资源预算不能为空");
        Ok(Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
            released: tokio::sync::Notify::new(),
        }))
    }

    /// 原子检查并保留全部成本，失败不占用资源；禁止先启动子进程后补计线程。
    pub fn reserve(self: &Arc<Self>, amount: usize) -> Option<Reservation> {
        if amount == 0 || amount > self.limit {
            return None;
        }
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let next = used
                .checked_add(amount)
                .filter(|next| *next <= self.limit)?;
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        Some(Reservation {
            budget: Arc::clone(self),
            amount,
        })
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// 注册后再检查预算，避免释放发生在检查与等待之间丢失唤醒。
    pub fn released(&self) -> tokio::sync::futures::Notified<'_> {
        self.released.notified()
    }
}

pub struct Reservation {
    budget: Arc<Budget>,
    amount: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.amount, Ordering::AcqRel);
        self.budget.released.notify_waiters();
    }
}

/// 每会话一个队列，所有队列共用 global；try_push 只做内存操作，不等待消费者或 socket。
pub struct TapQueue {
    global: Arc<Budget>,
    session_limit: usize,
    used: usize,
    frames: VecDeque<(Vec<u8>, Reservation)>,
    disconnected: bool,
}

impl TapQueue {
    pub fn new(global: Arc<Budget>, session_limit: usize) -> anyhow::Result<Self> {
        ensure!(
            session_limit > 0 && session_limit <= global.limit,
            "Tap 会话预算无效"
        );
        Ok(Self {
            global,
            session_limit,
            used: 0,
            frames: VecDeque::new(),
            disconnected: false,
        })
    }

    pub fn try_push(&mut self, bytes: Vec<u8>) -> bool {
        if self.disconnected
            || bytes.is_empty()
            || bytes.len() > self.session_limit.saturating_sub(self.used)
        {
            self.disconnect();
            return false;
        }
        let Some(reservation) = self.global.reserve(bytes.len()) else {
            self.disconnect();
            return false;
        };
        self.used += bytes.len();
        self.frames.push_back((bytes, reservation));
        true
    }

    pub fn pop(&mut self) -> Option<Vec<u8>> {
        let (bytes, _reservation) = self.frames.pop_front()?;
        self.used -= bytes.len();
        Some(bytes)
    }

    fn disconnect(&mut self) {
        self.disconnected = true;
        self.frames.clear();
        self.used = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_cache_only_exposes_sealed_chunks_and_requires_contiguous_barriers() {
        let cache = CommittedTapCache::new(8, 4).unwrap();
        let session = Uuid::new_v4();
        let epoch = Uuid::new_v4();
        cache.start(session, epoch, 1).unwrap();
        cache.append(session, epoch, b"ab").unwrap();
        assert!(cache.get(session, 1).is_none());
        assert!(cache.seal(session, epoch, 3).is_err());
        cache.seal(session, epoch, 2).unwrap();
        assert_eq!(cache.get(session, 1).unwrap(), b"ab");
        assert!(cache.append(session, Uuid::new_v4(), b"c").is_err());
        cache.append(session, epoch, b"cde").unwrap();
        assert!(cache.get(session, 1).is_none());
        cache.seal(session, epoch, 3).unwrap();
        assert_eq!(cache.get(session, 2).unwrap(), b"cde");
        cache.discard(session);
        assert_eq!(cache.global.used(), 0);
    }

    #[test]
    fn tap_cache_reserves_global_budget_before_accepting_a_session() {
        let cache = CommittedTapCache::new(4, 4).unwrap();
        let first = Uuid::new_v4();
        cache.start(first, Uuid::new_v4(), 1).unwrap();
        assert!(cache.start(Uuid::new_v4(), Uuid::new_v4(), 1).is_err());
        assert!(cache.append(first, Uuid::nil(), &[0; 5]).is_err());
        cache.discard(first);
        assert!(cache.start(Uuid::new_v4(), Uuid::new_v4(), 8).is_ok());
    }

    #[test]
    fn global_limit_is_atomic_and_failed_tap_releases_memory() {
        let budget = Budget::new(16).unwrap();
        let mut first = TapQueue::new(Arc::clone(&budget), 12).unwrap();
        let mut second = TapQueue::new(Arc::clone(&budget), 12).unwrap();
        assert!(first.try_push(vec![0; 12]));
        assert!(!second.try_push(vec![0; 8]));
        assert_eq!(budget.used(), 12);
        assert_eq!(first.pop().unwrap().len(), 12);
        assert_eq!(budget.used(), 0);
        assert!(!second.try_push(vec![0; 1]));
        assert!(first.try_push(vec![0; 12]));
        assert!(!first.try_push(vec![0; 1]));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn concurrent_cost_never_exceeds_total_and_drop_releases() {
        let budget = Budget::new(8).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let budget = Arc::clone(&budget);
                scope.spawn(move || {
                    for _ in 0..100 {
                        if let Some(_permit) = budget.reserve(3) {
                            assert!(budget.used() <= 8);
                        }
                    }
                });
            }
        });
        assert_eq!(budget.used(), 0);
        assert!(budget.reserve(9).is_none());
    }
}
