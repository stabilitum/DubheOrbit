//! 租户公平的有界任务索引。持久数据库是权威；本队列只保存描述符，不保存媒体或密钥。

use std::collections::{HashMap, VecDeque};

use anyhow::ensure;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Hash, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskKey {
    pub source: Uuid,
    pub generation: Uuid,
    pub profile_version: u32,
    pub kind: TaskKind,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Parse,
    Warmup,
    Playback,
    Export,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Watching,
    Warmup,
    Background,
}

pub struct Descriptor {
    pub key: TaskKey,
    pub tenant: Uuid,
    pub priority: Priority,
    pub enqueued_at_ms: u64,
    pub target_ms: u64,
}

pub struct Scheduler {
    limit: usize,
    aging_ms: u64,
    tasks: HashMap<TaskKey, Descriptor>,
    tenants: VecDeque<Uuid>,
}

impl Scheduler {
    pub fn new(limit: usize, aging_ms: u64) -> anyhow::Result<Self> {
        ensure!((1..=1024).contains(&limit) && aging_ms > 0, "调度预算无效");
        Ok(Self {
            limit,
            aging_ms,
            tasks: HashMap::new(),
            tenants: VecDeque::new(),
        })
    }

    /// 相同 generation/profile/kind 合并目标与优先级，不按观看者创建编码任务。
    pub fn submit(&mut self, descriptor: Descriptor) -> anyhow::Result<bool> {
        ensure!(descriptor.key.profile_version > 0, "视频规格版本无效");
        if let Some(existing) = self.tasks.get_mut(&descriptor.key) {
            ensure!(existing.tenant == descriptor.tenant, "任务租户不一致");
            existing.priority = existing.priority.min(descriptor.priority);
            existing.target_ms = existing.target_ms.max(descriptor.target_ms);
            return Ok(false);
        }
        ensure!(self.tasks.len() < self.limit, "任务队列已满");
        if !self.tenants.contains(&descriptor.tenant) {
            self.tenants.push_back(descriptor.tenant);
        }
        self.tasks.insert(descriptor.key.clone(), descriptor);
        Ok(true)
    }

    /// 租户轮转后在租户内部按优先级及 aging 选取，避免单一租户占满计算预算。
    pub fn next(&mut self, now_ms: u64) -> Option<Descriptor> {
        let tenant = self.tenants.pop_front()?;
        let key = self
            .tasks
            .values()
            .filter(|task| task.tenant == tenant)
            .min_by_key(|task| {
                let aged = now_ms.saturating_sub(task.enqueued_at_ms) >= self.aging_ms;
                (
                    if aged {
                        Priority::Watching
                    } else {
                        task.priority
                    },
                    task.enqueued_at_ms,
                )
            })?
            .key
            .clone();
        let result = self.tasks.remove(&key);
        if self.tasks.values().any(|task| task.tenant == tenant) {
            self.tenants.push_back(tenant);
        }
        result
    }

    pub fn cancel_source(&mut self, source: Uuid) {
        self.tasks.retain(|key, _| key.source != source);
        self.tenants
            .retain(|tenant| self.tasks.values().any(|task| task.tenant == *tenant));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(tenant: Uuid, source: Uuid, generation: Uuid) -> Descriptor {
        Descriptor {
            key: TaskKey {
                source,
                generation,
                profile_version: 1,
                kind: TaskKind::Warmup,
            },
            tenant,
            priority: Priority::Background,
            enqueued_at_ms: 0,
            target_ms: 6000,
        }
    }

    #[test]
    fn viewers_promote_one_task_and_tenants_rotate() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let source = Uuid::new_v4();
        let generation = Uuid::new_v4();
        let mut queue = Scheduler::new(3, 60_000).unwrap();
        assert!(queue.submit(descriptor(first, source, generation)).unwrap());
        let mut promoted = descriptor(first, source, generation);
        promoted.priority = Priority::Watching;
        promoted.target_ms = 30_000;
        assert!(!queue.submit(promoted).unwrap());
        queue
            .submit(descriptor(first, Uuid::new_v4(), generation))
            .unwrap();
        queue
            .submit(descriptor(second, Uuid::new_v4(), generation))
            .unwrap();
        assert_eq!(queue.next(1).unwrap().target_ms, 30_000);
        assert_eq!(queue.next(1).unwrap().tenant, second);
        assert_eq!(queue.next(1).unwrap().tenant, first);
        assert!(queue.next(1).is_none());
    }

    #[test]
    fn queue_limits_and_deletion_are_explicit() {
        let mut queue = Scheduler::new(1, 1).unwrap();
        let tenant = Uuid::new_v4();
        let source = Uuid::new_v4();
        queue
            .submit(descriptor(tenant, source, Uuid::new_v4()))
            .unwrap();
        assert!(
            queue
                .submit(descriptor(tenant, Uuid::new_v4(), Uuid::new_v4()))
                .is_err()
        );
        queue.cancel_source(source);
        assert!(queue.next(1).is_none());
    }
}
