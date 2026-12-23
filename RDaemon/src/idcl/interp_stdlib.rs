// 标准库分发。textually included into interpreter.rs。
//
// 纯逻辑模块（string/math/regex/json/list）无需能力；受管副作用模块（log/notify/db）在此
// 强制能力检查（deny-by-default），未授权即 PermissionDenied。db 模块的 SQL 由 host 做沙箱化
// （固定共享表、RLS、{MY_TABLE} 替换、DDL 拦截），解释器只负责能力闸门与参数校验。

use crate::idcl::capability::Capability;

impl Interpreter<'_> {
    /// 模块函数分发：`module.name(args)`。
    fn call_stdlib(&mut self, module: &str, name: &str, args: Vec<Value>) -> IdclResult<Value> {
        match module {
            "log" => self.stdlib_log(name, args),
            "string" => stdlib_string(name, args),
            "math" => stdlib_math(name, args),
            "regex" => stdlib_regex(name, args),
            "json" => stdlib_json(name, args),
            "list" => stdlib_list(name, args),
            "notify" => self.stdlib_notify(name, args),
            "db" => self.stdlib_db(name, args),
            other => Err(IdclError::runtime(format!(
                "未知模块 '{other}'（Phase A 未装配）"
            ))),
        }
    }

    fn stdlib_log(&mut self, name: &str, args: Vec<Value>) -> IdclResult<Value> {
        self.caps.require(Capability::LogInfo)?;
        let level = match name {
            "info" | "warn" | "error" | "debug" => name,
            other => {
                return Err(IdclError::runtime(format!("log.{other} 不存在")));
            }
        };
        let msg = join_display(&args, " ");
        self.host.log(level, &msg);
        Ok(Value::Null)
    }

    fn stdlib_notify(&mut self, name: &str, args: Vec<Value>) -> IdclResult<Value> {
        let cap = match name {
            "email" => Capability::NotifyEmail,
            "webhook" => Capability::NotifyWebhook,
            "sms" => Capability::NotifySms,
            other => {
                return Err(IdclError::runtime(format!("notify.{other} 不存在")));
            }
        };
        self.caps.require(cap)?;
        let target = arg_str(&args, 0, "notify 目标")?;
        let detail = arg_str(&args, 1, "notify 内容")?;
        self.host.notify(name, &target, &detail)?;
        Ok(Value::Null)
    }

    fn stdlib_db(&mut self, name: &str, args: Vec<Value>) -> IdclResult<Value> {
        match name {
            "query" => {
                self.caps.require(Capability::DbRead)?;
                let sql = arg_str(&args, 0, "db.query SQL")?;
                let rows = self.host.db_query(&sql)?;
                Ok(Value::List(rows))
            }
            "execute" => {
                self.caps.require(Capability::DbWrite)?;
                let sql = arg_str(&args, 0, "db.execute SQL")?;
                let affected = self.host.db_execute(&sql)?;
                Ok(Value::Int(affected))
            }
            other => Err(IdclError::runtime(format!("db.{other} 不存在"))),
        }
    }

    /// 方法调用分发：`receiver.method(args)`。按 receiver 运行时类型选择方法集。
    fn eval_method_call(
        &mut self,
        receiver: &Expr,
        method: &str,
        args: &[Expr],
    ) -> IdclResult<Value> {
        let recv = self.eval_expr(receiver)?;
        let argv = self.eval_args(args)?;
        self.dispatch_method(recv, method, argv)
    }

    /// 按 receiver 运行时类型分发方法调用（args 已求值）。也供 `var.method()` 从 Call 路径复用。
    fn dispatch_method(&mut self, recv: Value, method: &str, argv: Vec<Value>) -> IdclResult<Value> {
        match &recv {
            Value::List(items) => self.list_method(items.clone(), method, argv),
            Value::Str(s) => string_method(s, method, argv),
            Value::Map(map) => map_method(map, method, argv),
            other => Err(IdclError::runtime(format!(
                "类型 {} 不支持方法 '.{method}()'",
                other.type_name()
            ))),
        }
    }

    /// List 方法：高阶（filter/map/reduce/forEach）需对每个元素调用 lambda；其余为纯操作。
    fn list_method(&mut self, items: Vec<Value>, method: &str, argv: Vec<Value>) -> IdclResult<Value> {
        match method {
            "size" | "length" => Ok(Value::Int(items.len() as i64)),
            "isEmpty" => Ok(Value::Bool(items.is_empty())),
            "contains" => {
                let target = arg(&argv, 0, "List.contains")?;
                Ok(Value::Bool(items.iter().any(|v| v == target)))
            }
            "get" => {
                let i = arg_num(&argv, 0, "List.get")? as i64;
                if i < 0 || i as usize >= items.len() {
                    return Err(IdclError::runtime(format!("List.get 越界：{i}")));
                }
                Ok(items[i as usize].clone())
            }
            "add" => {
                let mut out = items;
                out.push(arg(&argv, 0, "List.add")?.clone());
                Ok(Value::List(out))
            }
            "filter" => {
                let f = single_lambda(&argv, "List.filter")?;
                let mut out = Vec::new();
                for it in items {
                    if self.invoke_lambda_value(&f, vec![it.clone()])?.as_bool() == Some(true) {
                        out.push(it);
                    }
                }
                Ok(Value::List(out))
            }
            "map" => {
                let f = single_lambda(&argv, "List.map")?;
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    out.push(self.invoke_lambda_value(&f, vec![it])?);
                }
                Ok(Value::List(out))
            }
            "forEach" => {
                let f = single_lambda(&argv, "List.forEach")?;
                for it in items {
                    self.invoke_lambda_value(&f, vec![it])?;
                }
                Ok(Value::Null)
            }
            "reduce" => {
                if argv.len() != 2 {
                    return Err(IdclError::runtime("List.reduce 需 (初值, lambda) 两个参数"));
                }
                let mut acc = argv[0].clone();
                let f = argv[1].clone();
                for it in items {
                    acc = self.invoke_lambda_value(&f, vec![acc, it])?;
                }
                Ok(acc)
            }
            other => Err(IdclError::runtime(format!("List 无方法 '.{other}()'"))),
        }
    }
}

/// 取单个 lambda 实参（filter/map/forEach）。
fn single_lambda(argv: &[Value], ctx: &str) -> IdclResult<Value> {
    if argv.len() != 1 {
        return Err(IdclError::runtime(format!("{ctx} 需恰好 1 个 lambda 参数")));
    }
    Ok(argv[0].clone())
}

// ===== 类型方法集（无副作用，无需能力） =====

/// String 方法（无副作用）。
fn string_method(s: &str, method: &str, argv: Vec<Value>) -> IdclResult<Value> {
    match method {
        "length" => Ok(Value::Int(s.chars().count() as i64)),
        "upper" => Ok(Value::Str(s.to_uppercase())),
        "lower" => Ok(Value::Str(s.to_lowercase())),
        "trim" => Ok(Value::Str(s.trim().to_string())),
        "contains" => Ok(Value::Bool(s.contains(&arg_str(&argv, 0, "String.contains")?))),
        "startsWith" => Ok(Value::Bool(s.starts_with(&arg_str(&argv, 0, "String.startsWith")?))),
        "endsWith" => Ok(Value::Bool(s.ends_with(&arg_str(&argv, 0, "String.endsWith")?))),
        other => Err(IdclError::runtime(format!("String 无方法 '.{other}()'"))),
    }
}

/// Map/Record 方法（无副作用；put/remove 返回新副本，保持值语义）。
fn map_method(map: &BTreeMap<String, Value>, method: &str, argv: Vec<Value>) -> IdclResult<Value> {
    match method {
        "size" => Ok(Value::Int(map.len() as i64)),
        "keys" => Ok(Value::List(map.keys().map(|k| Value::Str(k.clone())).collect())),
        "values" => Ok(Value::List(map.values().cloned().collect())),
        "containsKey" => Ok(Value::Bool(map.contains_key(&arg_str(&argv, 0, "Map.containsKey")?))),
        "get" => Ok(map
            .get(&arg_str(&argv, 0, "Map.get")?)
            .cloned()
            .unwrap_or(Value::Null)),
        "put" => {
            let mut out = map.clone();
            out.insert(arg_str(&argv, 0, "Map.put")?, arg(&argv, 1, "Map.put")?.clone());
            Ok(Value::Map(out))
        }
        "remove" => {
            let mut out = map.clone();
            out.remove(&arg_str(&argv, 0, "Map.remove")?);
            Ok(Value::Map(out))
        }
        other => Err(IdclError::runtime(format!("Map 无方法 '.{other}()'"))),
    }
}

// ===== 纯逻辑模块（无副作用，无需能力） =====

/// string 模块：字符串处理。
fn stdlib_string(name: &str, args: Vec<Value>) -> IdclResult<Value> {
    match name {
        "length" => Ok(Value::Int(arg_str(&args, 0, "string.length")?.chars().count() as i64)),
        "upper" => Ok(Value::Str(arg_str(&args, 0, "string.upper")?.to_uppercase())),
        "lower" => Ok(Value::Str(arg_str(&args, 0, "string.lower")?.to_lowercase())),
        "trim" => Ok(Value::Str(arg_str(&args, 0, "string.trim")?.trim().to_string())),
        "contains" => {
            let s = arg_str(&args, 0, "string.contains")?;
            let sub = arg_str(&args, 1, "string.contains")?;
            Ok(Value::Bool(s.contains(&sub)))
        }
        "startsWith" => {
            let s = arg_str(&args, 0, "string.startsWith")?;
            let p = arg_str(&args, 1, "string.startsWith")?;
            Ok(Value::Bool(s.starts_with(&p)))
        }
        "endsWith" => {
            let s = arg_str(&args, 0, "string.endsWith")?;
            let p = arg_str(&args, 1, "string.endsWith")?;
            Ok(Value::Bool(s.ends_with(&p)))
        }
        "replace" => {
            let s = arg_str(&args, 0, "string.replace")?;
            let from = arg_str(&args, 1, "string.replace")?;
            let to = arg_str(&args, 2, "string.replace")?;
            Ok(Value::Str(s.replace(&from, &to)))
        }
        "split" => {
            let s = arg_str(&args, 0, "string.split")?;
            let sep = arg_str(&args, 1, "string.split")?;
            let parts = s
                .split(&sep as &str)
                .map(|p| Value::Str(p.to_string()))
                .collect();
            Ok(Value::List(parts))
        }
        "toString" => Ok(Value::Str(arg(&args, 0, "string.toString")?.to_display_string())),
        other => Err(IdclError::runtime(format!("string.{other} 不存在"))),
    }
}

/// math 模块：数值运算。
fn stdlib_math(name: &str, args: Vec<Value>) -> IdclResult<Value> {
    match name {
        "abs" => match arg(&args, 0, "math.abs")? {
            Value::Int(n) => Ok(Value::Int(n.abs())),
            v => Ok(Value::Double(arg_num_of(v, "math.abs")?.abs())),
        },
        "max" => math_reduce(&args, "math.max", f64::max),
        "min" => math_reduce(&args, "math.min", f64::min),
        "floor" => Ok(Value::Int(arg_num(&args, 0, "math.floor")?.floor() as i64)),
        "ceil" => Ok(Value::Int(arg_num(&args, 0, "math.ceil")?.ceil() as i64)),
        "round" => Ok(Value::Int(arg_num(&args, 0, "math.round")?.round() as i64)),
        "sqrt" => Ok(Value::Double(arg_num(&args, 0, "math.sqrt")?.sqrt())),
        "pow" => {
            let base = arg_num(&args, 0, "math.pow")?;
            let exp = arg_num(&args, 1, "math.pow")?;
            Ok(Value::Double(base.powf(exp)))
        }
        other => Err(IdclError::runtime(format!("math.{other} 不存在"))),
    }
}

fn math_reduce(args: &[Value], ctx: &str, f: fn(f64, f64) -> f64) -> IdclResult<Value> {
    if args.len() < 2 {
        return Err(IdclError::runtime(format!("{ctx} 需至少 2 个参数")));
    }
    let mut acc = arg_num_of(&args[0], ctx)?;
    let mut all_int = matches!(args[0], Value::Int(_));
    for v in &args[1..] {
        all_int = all_int && matches!(v, Value::Int(_));
        acc = f(acc, arg_num_of(v, ctx)?);
    }
    if all_int {
        Ok(Value::Int(acc as i64))
    } else {
        Ok(Value::Double(acc))
    }
}

/// regex 模块：正则匹配（编译失败作为运行期错误抛出，可被 try/catch 捕获）。
fn stdlib_regex(name: &str, args: Vec<Value>) -> IdclResult<Value> {
    let pattern = arg_str(&args, 0, "regex 模式")?;
    let re = regex::Regex::new(&pattern)
        .map_err(|e| IdclError::runtime(format!("正则编译失败：{e}")))?;
    let input = arg_str(&args, 1, "regex 输入")?;
    match name {
        "matches" => Ok(Value::Bool(re.is_match(&input))),
        "find" => Ok(re
            .find(&input)
            .map(|m| Value::Str(m.as_str().to_string()))
            .unwrap_or(Value::Null)),
        "findAll" => {
            let all = re
                .find_iter(&input)
                .map(|m| Value::Str(m.as_str().to_string()))
                .collect();
            Ok(Value::List(all))
        }
        other => Err(IdclError::runtime(format!("regex.{other} 不存在"))),
    }
}

/// json 模块：序列化/反序列化。
fn stdlib_json(name: &str, args: Vec<Value>) -> IdclResult<Value> {
    match name {
        "stringify" => {
            let v = arg(&args, 0, "json.stringify")?;
            let json = value_to_json(v);
            Ok(Value::Str(json.to_string()))
        }
        "parse" => {
            let s = arg_str(&args, 0, "json.parse")?;
            let json: serde_json::Value = serde_json::from_str(&s)
                .map_err(|e| IdclError::runtime(format!("JSON 解析失败：{e}")))?;
            Ok(json_to_value(&json))
        }
        other => Err(IdclError::runtime(format!("json.{other} 不存在"))),
    }
}

/// list 模块：非方法形式的列表工具（方法形式见 eval_method_call）。
fn stdlib_list(name: &str, args: Vec<Value>) -> IdclResult<Value> {
    match name {
        "size" | "length" => {
            let l = arg_list(&args, 0, "list.size")?;
            Ok(Value::Int(l.len() as i64))
        }
        "range" => {
            let start = arg_num(&args, 0, "list.range")? as i64;
            let end = arg_num(&args, 1, "list.range")? as i64;
            if end.saturating_sub(start) > 1_000_000 {
                return Err(IdclError::resource_exceeded("list.range 长度超过 100 万"));
            }
            Ok(Value::List((start..end).map(Value::Int).collect()))
        }
        other => Err(IdclError::runtime(format!("list.{other} 不存在"))),
    }
}

// ===== 参数与转换辅助 =====

fn arg<'a>(args: &'a [Value], i: usize, ctx: &str) -> IdclResult<&'a Value> {
    args.get(i)
        .ok_or_else(|| IdclError::runtime(format!("{ctx}：缺少第 {} 个参数", i + 1)))
}

fn arg_str(args: &[Value], i: usize, ctx: &str) -> IdclResult<String> {
    match arg(args, i, ctx)? {
        Value::Str(s) => Ok(s.clone()),
        other => Ok(other.to_display_string()),
    }
}

fn arg_num(args: &[Value], i: usize, ctx: &str) -> IdclResult<f64> {
    arg_num_of(arg(args, i, ctx)?, ctx)
}

fn arg_num_of(v: &Value, ctx: &str) -> IdclResult<f64> {
    v.as_f64()
        .ok_or_else(|| IdclError::runtime(format!("{ctx}：期望数值，实际 {}", v.type_name())))
}

fn arg_list<'a>(args: &'a [Value], i: usize, ctx: &str) -> IdclResult<&'a Vec<Value>> {
    match arg(args, i, ctx)? {
        Value::List(l) => Ok(l),
        other => Err(IdclError::runtime(format!(
            "{ctx}：期望 List，实际 {}",
            other.type_name()
        ))),
    }
}

fn join_display(args: &[Value], sep: &str) -> String {
    args.iter()
        .map(|v| v.to_display_string())
        .collect::<Vec<_>>()
        .join(sep)
}

/// Value → serde_json::Value（Lambda 序列化为 null 占位）。
fn value_to_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Int(n) => J::from(*n),
        Value::Double(n) => serde_json::Number::from_f64(*n).map(J::Number).unwrap_or(J::Null),
        Value::Bool(b) => J::Bool(*b),
        Value::Str(s) => J::String(s.clone()),
        Value::Null | Value::Lambda { .. } => J::Null,
        Value::List(items) => J::Array(items.iter().map(value_to_json).collect()),
        Value::Map(map) => {
            let obj = map.iter().map(|(k, v)| (k.clone(), value_to_json(v))).collect();
            J::Object(obj)
        }
    }
}

/// serde_json::Value → Value（对象转 Map，键有序）。
fn json_to_value(j: &serde_json::Value) -> Value {
    use serde_json::Value as J;
    match j {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::Double(n.as_f64().unwrap_or(0.0))
            }
        }
        J::String(s) => Value::Str(s.clone()),
        J::Array(items) => Value::List(items.iter().map(json_to_value).collect()),
        J::Object(obj) => {
            let map = obj.iter().map(|(k, v)| (k.clone(), json_to_value(v))).collect();
            Value::Map(map)
        }
    }
}
