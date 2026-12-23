//! IDCL 运行时值。解释器求值产出的动态值类型。数值统一区分整数与浮点，
//! 集合类型持有 `Value` 元素。`Lambda` 捕获闭包环境以支持高阶函数（filter/map/reduce）。

use std::collections::BTreeMap;

use crate::idcl::ast::{Param, Stmt};

/// 运行时值。
#[derive(Debug, Clone)]
pub enum Value {
    Int(i64),
    Double(f64),
    Bool(bool),
    Str(String),
    Null,
    List(Vec<Value>),
    /// 映射与 Record 共用有序 map 表示（键为字符串），保证遍历顺序稳定、便于测试。
    Map(BTreeMap<String, Value>),
    /// Lambda 闭包：形参 + 函数体 + 捕获的自由变量快照。
    Lambda {
        params: Vec<Param>,
        body: Vec<Stmt>,
        captured: BTreeMap<String, Value>,
    },
}

impl Value {
    /// 类型名（用于错误信息与 type_of 内置函数）。
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Int(_) => "int",
            Value::Double(_) => "double",
            Value::Bool(_) => "boolean",
            Value::Str(_) => "String",
            Value::Null => "null",
            Value::List(_) => "List",
            Value::Map(_) => "Record",
            Value::Lambda { .. } => "Lambda",
        }
    }

    /// 真值判定：仅 boolean 参与条件判断；其余类型由类型检查器在编译期拦截，
    /// 运行期兜底把非布尔视为错误由调用方处理，这里对 Bool 直接返回，其余返回 None。
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// 取数值（int 或 double 统一为 f64），非数值返回 None。
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(n) => Some(*n as f64),
            Value::Double(n) => Some(*n),
            _ => None,
        }
    }

    /// 是否为 null。
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// 转为展示字符串（用于字符串拼接 `+` 与 log 输出）。
    pub fn to_display_string(&self) -> String {
        match self {
            Value::Int(n) => n.to_string(),
            Value::Double(n) => {
                if n.fract() == 0.0 && n.is_finite() {
                    format!("{}", *n as i64)
                } else {
                    format!("{n}")
                }
            }
            Value::Bool(b) => b.to_string(),
            Value::Str(s) => s.clone(),
            Value::Null => "null".to_string(),
            Value::List(items) => {
                let parts: Vec<String> = items.iter().map(|v| v.to_display_string()).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Map(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.to_display_string()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
            Value::Lambda { .. } => "<lambda>".to_string(),
        }
    }
}

impl Value {
    /// 由 `serde_json::Value` 构建运行时值（对象转有序 Map，键有序稳定）。用于事件参数注入：
    /// 事件调度器/编辑器试运行把事件负载（JSON）转成 Record 传入 `run_event`。整数优先 Int，
    /// 否则退化 Double；不可表示的数值退化为 Null（防 NaN 泄漏）。
    pub fn from_json(j: &serde_json::Value) -> Self {
        use serde_json::Value as J;
        match j {
            J::Null => Value::Null,
            J::Bool(b) => Value::Bool(*b),
            J::Number(n) => n
                .as_i64()
                .map(Value::Int)
                .or_else(|| n.as_f64().map(Value::Double))
                .unwrap_or(Value::Null),
            J::String(s) => Value::Str(s.clone()),
            J::Array(items) => Value::List(items.iter().map(Value::from_json).collect()),
            J::Object(obj) => {
                let map = obj
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::from_json(v)))
                    .collect();
                Value::Map(map)
            }
        }
    }
}

/// 值相等（用于 == / !=）。数值跨 int/double 比较；集合逐元素比较；Lambda 永不相等。
impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::List(a), Value::List(b)) => a == b,
            (Value::Map(a), Value::Map(b)) => a == b,
            (Value::Lambda { .. }, _) | (_, Value::Lambda { .. }) => false,
            _ => match (self.as_f64(), other.as_f64()) {
                (Some(a), Some(b)) => (a - b).abs() < f64::EPSILON,
                _ => false,
            },
        }
    }
}
