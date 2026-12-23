//! 事件 playbook：只把按白名单重建的 play 交给真实 Ansible；控制端不持有目标机凭据。
use super::*;
use std::os::unix::fs::DirBuilderExt;
use std::process::Stdio;

pub(super) fn selected(source: &str) -> bool {
    source.lines().next().map(str::trim) == Some("# adms:ansible")
}

fn invalid() -> AppError {
    AppError::BadRequest("Ansible 事件脚本只支持 localhost、关闭 facts、静态 debug/fail 消息与 event.字段 is defined 断言或条件，最多 64 个任务".into())
}

fn literal(value: &JsonValue) -> Result<&str, AppError> {
    value
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 512
                && !s.contains(['{', '}'])
                && !s.chars().any(char::is_control)
        })
        .ok_or_else(invalid)
}

fn predicate(value: &JsonValue, event: &JsonValue) -> Result<bool, AppError> {
    let key = value
        .as_str()
        .and_then(|s| s.strip_prefix("event."))
        .and_then(|s| s.strip_suffix(" is defined"))
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 80
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .ok_or_else(invalid)?;
    Ok(event.get(key).is_some())
}

pub(super) fn prepare(
    source: &str,
    event: &JsonValue,
) -> Result<(JsonValue, Vec<String>), AppError> {
    // 事件剧本不使用锚点；在 YAML 展开别名前限制输入大小和展开成本。
    if source.len() > MAX_SOURCE_BYTES || source.contains(['&', '*']) {
        return Err(invalid());
    }
    let plays: Vec<JsonValue> = serde_yaml::from_str(source).map_err(|_| invalid())?;
    let [play] = plays.as_slice() else {
        return Err(invalid());
    };
    let obj = play.as_object().ok_or_else(invalid)?;
    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "name" | "hosts" | "gather_facts" | "tasks" | "connection"
        )
    }) || play["hosts"] != "localhost"
        || play["gather_facts"] != false
        || obj.get("connection").is_some_and(|v| v != "local")
    {
        return Err(invalid());
    }
    let tasks = play["tasks"]
        .as_array()
        .filter(|t| !t.is_empty() && t.len() <= 64)
        .ok_or_else(invalid)?;
    let mut safe = Vec::new();
    let mut logs = Vec::new();
    for item in tasks {
        let mut members = item.as_object().cloned().ok_or_else(invalid)?;
        members.remove("name");
        let active = members
            .remove("when")
            .map(|v| predicate(&v, event))
            .transpose()?
            .unwrap_or(true);
        if members.len() != 1 {
            return Err(invalid());
        }
        let (module, args) = members.into_iter().next().ok_or_else(invalid)?;
        let args = args
            .as_object()
            .filter(|m| m.len() == 1)
            .ok_or_else(invalid)?;
        let task = match module.strip_prefix("ansible.builtin.").unwrap_or(&module) {
            op @ ("debug" | "fail") => {
                let msg = literal(args.get("msg").ok_or_else(invalid)?)?;
                if active && op == "debug" {
                    logs.push(msg.to_owned());
                }
                json!({format!("ansible.builtin.{op}"):{"msg":msg}})
            }
            "assert" => {
                let expr = args.get("that").ok_or_else(invalid)?;
                let values = if let Some(values) = expr.as_array() {
                    values.as_slice()
                } else {
                    std::slice::from_ref(expr)
                };
                if values.is_empty() || values.len() > 32 {
                    return Err(invalid());
                }
                let flags = values
                    .iter()
                    .map(|v| predicate(v, event).map(|b| if b { "1 == 1" } else { "1 == 0" }))
                    .collect::<Result<Vec<_>, _>>()?;
                json!({"ansible.builtin.assert":{"that":flags}})
            }
            _ => return Err(invalid()),
        };
        if active {
            safe.push(task);
        }
    }
    Ok((
        json!([{"hosts":"localhost","gather_facts":false,"tasks":safe}]),
        logs,
    ))
}

struct Workspace(std::path::PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct ProcessGroup(i32);
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if self.0 > 0 {
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }
}

pub(super) async fn run(
    source: &str,
    event: &JsonValue,
    seconds: i32,
    memory: i32,
) -> TestScriptResult {
    let mut result = TestScriptResult::default();
    let attempt = async {
        static SLOT: Semaphore = Semaphore::const_new(1);
        let _permit = SLOT.try_acquire().map_err(|_| "Ansible 执行器繁忙")?;
        let (play, logs) = prepare(source, event).map_err(|_| "Ansible 剧本不符合事件脚本规范")?;
        if memory < 192 {
            return Err("Ansible 运行内存至少需要 192 MiB");
        }
        let runner = std::fs::canonicalize("Plugins/AnsibleRunner/run.py")
            .map_err(|_| "Ansible 运行时未部署")?;
        let dir = std::env::temp_dir().join(format!("adms-play-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| "无法初始化运行目录")?;
        let work = Workspace(dir);
        let mut cmd = tokio::process::Command::new("/usr/bin/python3");
        cmd.args(["-ISB"])
            .arg(runner)
            .arg(memory.to_string())
            .current_dir(&work.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        cmd.process_group(0);
        let mut child = cmd.spawn().map_err(|_| "无法启动 Ansible")?;
        let mut group = ProcessGroup(child.id().ok_or("无法启动 Ansible")? as i32);
        let mut input = child.stdin.take().ok_or("Ansible 输入不可用")?;
        let wait = async {
            input.write_all(play.to_string().as_bytes()).await?;
            drop(input);
            child.wait().await
        };
        let status = tokio::time::timeout(Duration::from_secs(seconds as u64), wait)
            .await
            .map_err(|_| "Ansible 运行超时")?
            .map_err(|_| "Ansible 进程失败")?;
        group.0 = 0;
        if !status.success() {
            return Err("Ansible 执行失败，请检查断言、失败任务和内存上限");
        }
        result.instructions_used = play[0]["tasks"].as_array().map_or(0, Vec::len) as u64;
        result.logs = logs;
        Ok(())
    }
    .await;
    result.ok = attempt.is_ok();
    result.error = attempt.err().map(str::to_owned);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rebuilds_only_allowed_actions_and_conditions() {
        let head = "# adms:ansible\n- hosts: localhost\n  gather_facts: false\n  tasks:\n";
        for task in [
            "    - shell: id",
            "    - debug: {msg: '{{ unknown }}'}",
            "    - debug: {msg: test}\n      delegate_to: elsewhere",
        ] {
            assert!(prepare(&format!("{head}{task}"), &JsonValue::Null).is_err());
        }
        let source = format!("{head}    - debug: {{msg: ok}}\n      when: event.alert is defined");
        assert!(prepare(&source, &JsonValue::Null).unwrap().1.is_empty());
        assert_eq!(
            prepare(&source, &json!({"alert":"value"})).unwrap().1,
            ["ok"]
        );
    }
}
