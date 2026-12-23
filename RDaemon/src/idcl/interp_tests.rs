// 解释器单元测试。textually included into interpreter.rs（#[cfg(test)]）。

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    use super::*;
    use crate::idcl::capability::CapabilitySet;
    use crate::idcl::compile;

    /// 记录副作用调用的 mock 宿主，供离线断言。
    #[derive(Default)]
    struct MockHost {
        logs: Vec<(String, String)>,
        notifies: Vec<(String, String, String)>,
        executes: Vec<String>,
        queries: Vec<String>,
    }

    impl SideEffectHost for MockHost {
        fn log(&mut self, level: &str, message: &str) {
            self.logs.push((level.to_string(), message.to_string()));
        }
        fn notify(&mut self, kind: &str, target: &str, detail: &str) -> IdclResult<()> {
            self.notifies
                .push((kind.to_string(), target.to_string(), detail.to_string()));
            Ok(())
        }
        fn db_execute(&mut self, sql: &str) -> IdclResult<i64> {
            self.executes.push(sql.to_string());
            Ok(1)
        }
        fn db_query(&mut self, sql: &str) -> IdclResult<Vec<Value>> {
            self.queries.push(sql.to_string());
            Ok(vec![])
        }
    }

    /// 编译并触发单个事件处理器，返回 mock 宿主以便断言副作用。
    fn run(src: &str, handler: &str, caps: &[&str], arg: Value) -> (MockHost, IdclResult<()>) {
        let program = compile(src).expect("脚本应编译通过");
        let cap_strings: Vec<String> = caps.iter().map(|c| c.to_string()).collect();
        let caps = CapabilitySet::from_strings(&cap_strings);
        let mut host = MockHost::default();
        let result = {
            let mut interp =
                Interpreter::new(&program, Budget::new(100_000), caps, &mut host).unwrap();
            interp.run_event(handler, arg)
        };
        (host, result)
    }

    #[test]
    fn evaluates_arithmetic_and_logs() {
        let src = r#"
            event void e(Record r) {
                int x = 2 + 3 * 4;
                log.info("result=" + x);
            }
        "#;
        let (host, res) = run(src, "e", &["log.info"], Value::Null);
        res.expect("执行成功");
        assert_eq!(host.logs, vec![("info".to_string(), "result=14".to_string())]);
    }

    #[test]
    fn denies_ungranted_capability() {
        let src = r#"event void e(Record r) { log.info("hi"); }"#;
        let (_host, res) = run(src, "e", &[], Value::Null);
        let err = res.unwrap_err();
        assert_eq!(err.kind, crate::idcl::error::IdclErrorKind::PermissionDenied);
    }

    #[test]
    fn higher_order_filter_map_reduce() {
        let src = r#"
            event void e(Record r) {
                List nums = [1, 2, 3, 4, 5];
                List evens = nums.filter((n) -> { return n % 2 == 0; });
                int sum = evens.reduce(0, (acc, n) -> { return acc + n; });
                log.info("sum=" + sum);
            }
        "#;
        let (host, res) = run(src, "e", &["log.info"], Value::Null);
        res.expect("执行成功");
        assert_eq!(host.logs[0].1, "sum=6");
    }

    #[test]
    fn budget_stops_infinite_loop() {
        let src = r#"
            event void e(Record r) {
                int i = 0;
                while (i >= 0) { i = i + 1; }
            }
        "#;
        let (_host, res) = run(src, "e", &[], Value::Null);
        let err = res.unwrap_err();
        assert_eq!(err.kind, crate::idcl::error::IdclErrorKind::ResourceExceeded);
    }

    #[test]
    fn cancellation_stops_before_running_handler() {
        let program = compile(r#"event void e(Record r) { log.info("should-not-run"); }"#)
            .expect("脚本应编译通过");
        let cancellation = Arc::new(AtomicBool::new(true));
        let mut host = MockHost::default();
        let caps = CapabilitySet::from_strings(&["log.info".to_string()]);
        let mut interpreter = Interpreter::new(
            &program,
            Budget::with_cancellation(100_000, Arc::clone(&cancellation)),
            caps,
            &mut host,
        )
        .expect("解释器应初始化");

        let error = interpreter.run_event("e", Value::Null).unwrap_err();
        drop(interpreter);

        assert!(cancellation.load(Ordering::Relaxed));
        assert_eq!(
            error.kind,
            crate::idcl::error::IdclErrorKind::ResourceExceeded
        );
        assert!(host.logs.is_empty());
    }

    #[test]
    fn try_catch_recovers_from_runtime_error() {
        let src = r#"
            event void e(Record r) {
                try {
                    int x = 1 / 0;
                } catch (err) {
                    log.info("caught");
                }
            }
        "#;
        let (host, res) = run(src, "e", &["log.info"], Value::Null);
        res.expect("执行成功");
        assert_eq!(host.logs[0].1, "caught");
    }

    #[test]
    fn event_arg_record_field_access() {
        let src = r#"
            event void onAlert(Record alert) {
                if (alert.severity == "critical") {
                    notify.email("ops@example.com", alert.message);
                }
            }
        "#;
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("severity".to_string(), Value::Str("critical".to_string()));
        fields.insert("message".to_string(), Value::Str("CPU 过载".to_string()));
        let (host, res) = run(src, "onAlert", &["notify.email"], Value::Map(fields));
        res.expect("执行成功");
        assert_eq!(host.notifies.len(), 1);
        assert_eq!(host.notifies[0].1, "ops@example.com");
        assert_eq!(host.notifies[0].2, "CPU 过载");
    }
}
