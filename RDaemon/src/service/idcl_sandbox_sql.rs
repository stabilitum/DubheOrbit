//! IDCL 沙箱 SQL 净化（纯函数，可离线穷尽单测）。这是 db.* 能力的安全核心：脚本提交的 SQL
//! 在真正执行前必须通过本模块的白名单校验，任何越界一律拒绝（deny-by-default，对齐 OWASP 注入防护）。
//!
//! 防护链：
//! 1. `{MY_TABLE}` 占位符 → owner 预建的固定共享表，RLS 按当前脚本命名空间隔离。
//! 2. 单语句：拒绝内部分号（多语句注入），仅容忍末尾一个分号。
//! 3. 首关键字白名单：仅 SELECT / INSERT / UPDATE / DELETE。
//! 4. 危险词/元字符黑名单：DDL、权限、跨 schema、注释、pg_ 目录等。
//!
//! 复杂度 O(n)（n 为 SQL 长度）。返回净化后的可执行 SQL 或中文拒绝原因。

/// 净化并校验一段脚本 SQL。成功返回只引用固定共享沙箱表的单条 DML。
pub fn sanitize(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("SQL 不能为空".to_string());
    }
    if trimmed.len() > MAX_SQL_BYTES {
        return Err(format!("SQL 超过长度上限 {MAX_SQL_BYTES} 字节"));
    }

    if !trimmed.contains(MY_TABLE_PLACEHOLDER) {
        return Err("SQL 必须通过 {MY_TABLE} 引用当前脚本沙箱".to_string());
    }
    reject_metacharacters(trimmed)?;
    reject_multi_statement(trimmed)?;
    reject_blacklisted_tokens(trimmed)?;
    check_leading_keyword(trimmed)?;

    let replaced = trimmed.replace(MY_TABLE_PLACEHOLDER, SHARED_SANDBOX_TABLE);

    // 去掉末尾分号，交由执行层单语句执行。
    let normalized = replaced.trim_end_matches(';').trim_end().to_string();
    Ok(normalized)
}

/// SQL 长度上限，防止超大语句拖垮解析/执行。
const MAX_SQL_BYTES: usize = 4000;

/// 脚本引用自己沙箱表的唯一占位符。集中为常量（单一事实源）。
pub const MY_TABLE_PLACEHOLDER: &str = "{MY_TABLE}";

/// 唯一可由脚本 SQL 访问的物理关系。该标识只由执行面注入，不接受外部输入。
pub const SHARED_SANDBOX_TABLE: &str = "data.idcl_script_kv";

/// 拒绝注释与危险元字符：`--` / `/*` `*/` 行内块注释可藏匿注入；反斜杠、美元引用（$$）会绕过转义。
fn reject_metacharacters(sql: &str) -> Result<(), String> {
    const FORBIDDEN: &[&str] = &["--", "/*", "*/", "$$", "\\"];
    for token in FORBIDDEN {
        if sql.contains(token) {
            return Err(format!("SQL 含被禁止的元字符/注释 '{token}'"));
        }
    }
    // 仅剔除完整的合法占位符后检查花括号；残留花括号说明存在未知或畸形占位符。
    let without_my_table = sql.replace(MY_TABLE_PLACEHOLDER, "");
    if without_my_table.contains('{') || without_my_table.contains('}') {
        return Err("SQL 含未知占位符（仅支持 {MY_TABLE}）".to_string());
    }
    Ok(())
}

/// 拒绝多语句：字符串字面量外出现的分号一律视为语句分隔符（末尾单个分号允许，已在末尾裁剪前判定）。
/// 逐字符扫描，跳过单引号字符串内的分号。
fn reject_multi_statement(sql: &str) -> Result<(), String> {
    let bytes = sql.as_bytes();
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            if c == b'\'' {
                // 连续两个单引号是转义的字面量单引号，跳过两个。
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_string = false;
            }
        } else if c == b'\'' {
            in_string = true;
        } else if c == b';' {
            // 允许仅末尾（含尾随空白）的单个分号；其余位置的分号即多语句。
            let rest = sql[i + 1..].trim();
            if !rest.is_empty() {
                return Err("SQL 只允许单条语句（检测到额外分号）".to_string());
            }
        }
        i += 1;
    }
    if in_string {
        return Err("SQL 含未闭合的字符串字面量".to_string());
    }
    Ok(())
}

/// 危险关键字/跨 schema 黑名单。大小写不敏感，按单词边界匹配，避免误伤列名（如 `created_at`）。
fn reject_blacklisted_tokens(sql: &str) -> Result<(), String> {
    const BLACKLIST: &[&str] = &[
        "drop",
        "create",
        "alter",
        "truncate",
        "grant",
        "revoke",
        "comment",
        "copy",
        "vacuum",
        "analyze",
        "reindex",
        "cluster",
        "attach",
        "detach",
        "call",
        "do",
        "prepare",
        "execute",
        "listen",
        "notify",
        "lock",
        "information_schema",
        "pg_catalog",
        "pg_sleep",
        "pg_read_file",
        "current_setting",
        "set_config",
        "lo_import",
        "lo_export",
        "dblink",
        "public",
        "scripts_in",
        "api",
        "data",
        "audit",
        "idcl_script_kv",
        "idcl_scripts",
        "idcl_event_bindings",
        "idcl_audit_log",
        "idcl_run_stats",
        "idcl_notification_outbox",
    ];
    let lower = sql.to_ascii_lowercase();
    for word in tokenize_words(&lower) {
        if BLACKLIST.contains(&word.as_str()) || word.starts_with("pg_") {
            return Err(format!("SQL 含被禁止的关键字/标识 '{word}'"));
        }
    }
    Ok(())
}

/// 首关键字白名单：仅四种 DML。其余（含 WITH CTE 等）Phase A 一律拒绝，保持攻击面最小。
fn check_leading_keyword(sql: &str) -> Result<(), String> {
    let lower = sql.trim_start().to_ascii_lowercase();
    const ALLOWED: &[&str] = &["select", "insert", "update", "delete"];
    let first = lower.split_whitespace().next().unwrap_or("");
    if ALLOWED.contains(&first) {
        Ok(())
    } else {
        Err(format!(
            "SQL 语句类型 '{first}' 不被允许（仅 SELECT/INSERT/UPDATE/DELETE）"
        ))
    }
}

/// 按非标识符字符切词（字母/数字/下划线为词内字符），用于黑名单按词匹配。
fn tokenize_words(sql: &str) -> Vec<String> {
    sql.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_dml_and_substitutes_placeholder() {
        let out = sanitize("SELECT k, v FROM {MY_TABLE} WHERE k = 'x'").unwrap();
        assert!(out.contains(SHARED_SANDBOX_TABLE));
        assert!(!out.contains("{MY_TABLE}"));
        sanitize("INSERT INTO {MY_TABLE} (k, v, updated_at) VALUES ('a', 'b', 1)").unwrap();
        sanitize("UPDATE {MY_TABLE} SET v = 'z' WHERE k = 'a'").unwrap();
        sanitize("DELETE FROM {MY_TABLE} WHERE k = 'a'").unwrap();
    }

    #[test]
    fn strips_trailing_semicolon_but_rejects_inner() {
        assert!(sanitize("SELECT 1 FROM {MY_TABLE};").is_ok());
        assert!(sanitize("SELECT 1 FROM {MY_TABLE}; DROP TABLE idcl_scripts").is_err());
    }

    #[test]
    fn rejects_ddl_and_privilege_statements() {
        assert!(sanitize("DROP TABLE {MY_TABLE}").is_err());
        assert!(sanitize("CREATE TABLE evil (x int)").is_err());
        assert!(sanitize("ALTER TABLE {MY_TABLE} ADD COLUMN x int").is_err());
        assert!(sanitize("TRUNCATE {MY_TABLE}").is_err());
        assert!(sanitize("GRANT ALL ON {MY_TABLE} TO evil").is_err());
    }

    #[test]
    fn rejects_cross_schema_and_catalog_access() {
        assert!(sanitize("SELECT * FROM public.idcl_scripts").is_err());
        assert!(sanitize("SELECT * FROM scripts_in.other_table").is_err());
        assert!(sanitize("SELECT * FROM information_schema.tables").is_err());
        assert!(sanitize("SELECT pg_sleep(10) FROM {MY_TABLE}").is_err());
        assert!(sanitize("SELECT * FROM {MY_TABLE}, pg_roles").is_err());
        assert!(sanitize("SELECT * FROM data.idcl_script_kv").is_err());
    }

    #[test]
    fn rejects_comments_and_metacharacters() {
        assert!(sanitize("SELECT 1 FROM {MY_TABLE} -- comment").is_err());
        assert!(sanitize("SELECT 1 /* block */ FROM {MY_TABLE}").is_err());
        assert!(sanitize("SELECT $$x$$ FROM {MY_TABLE}").is_err());
    }

    #[test]
    fn rejects_unknown_placeholder() {
        assert!(sanitize("SELECT 1 FROM {OTHER_TABLE}").is_err());
        assert!(sanitize("SELECT 1 FROM {MY_TABLE} WHERE k = '{OTHER_TABLE}'").is_err());
    }

    #[test]
    fn rejects_set_search_path_tampering() {
        assert!(sanitize("SET search_path = public").is_err());
        assert!(sanitize("RESET search_path").is_err());
    }

    #[test]
    fn allows_semicolon_inside_string_literal() {
        // 字符串内的分号不应被误判为多语句。
        assert!(sanitize("INSERT INTO {MY_TABLE} (k, v) VALUES ('a', 'x;y')").is_ok());
    }

    #[test]
    fn rejects_empty_and_oversized() {
        assert!(sanitize("   ").is_err());
        let huge = format!("SELECT '{}' FROM {{MY_TABLE}}", "a".repeat(5000));
        assert!(sanitize(&huge).is_err());
    }
}
