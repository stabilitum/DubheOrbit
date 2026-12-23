//! IDCL 统一错误类型。分为编译期（词法/语法/类型）与运行期（求值/能力/资源）两大类，
//! 全部携带中文可读描述，供上层映射为 `AppError::BadRequest`（编译期）或记入审计（运行期）。

/// IDCL 错误。`kind` 用于上层分类处理，`message` 为面向用户的中文描述。
#[derive(Debug, Clone, PartialEq)]
pub struct IdclError {
    pub kind: IdclErrorKind,
    pub message: String,
}

/// 错误分类。编译期错误应在保存脚本时拒绝；运行期错误在执行时记入审计并中止本次执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdclErrorKind {
    /// 词法错误（非法字符、未闭合字符串等）。
    Lex,
    /// 语法错误（结构不合法）。
    Parse,
    /// 类型错误（类型不匹配、未定义变量/函数）。
    Type,
    /// 运行期错误（求值异常、除零、越界等）。
    Runtime,
    /// 能力未授权（脚本调用了未被授权的 stdlib）。
    PermissionDenied,
    /// 禁止的操作（如 db.* 中的 DDL）。
    Forbidden,
    /// 资源超限（指令预算耗尽 / 超时）。
    ResourceExceeded,
}

impl IdclError {
    pub fn lex(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::Lex, message)
    }
    pub fn parse(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::Parse, message)
    }
    pub fn type_error(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::Type, message)
    }
    pub fn runtime(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::Runtime, message)
    }
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::PermissionDenied, message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::Forbidden, message)
    }
    pub fn resource_exceeded(message: impl Into<String>) -> Self {
        Self::new(IdclErrorKind::ResourceExceeded, message)
    }

    fn new(kind: IdclErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// 是否为编译期错误（保存脚本时应拒绝）。
    pub fn is_compile_error(&self) -> bool {
        matches!(
            self.kind,
            IdclErrorKind::Lex | IdclErrorKind::Parse | IdclErrorKind::Type
        )
    }
}

impl std::fmt::Display for IdclError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for IdclError {}

pub type IdclResult<T> = Result<T, IdclError>;
