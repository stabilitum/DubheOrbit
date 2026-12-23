//! IDCL (Intelligent Datacenter Control Language) 事件驱动脚本引擎（Phase A）。
//!
//! 安全边界（务必保持）：IDCL 是一门**受限**的、事件驱动的脚本语言，绝不 eval 任意宿主代码、
//! 绝不 spawn 进程、绝不裸访问文件系统/网络。所有副作用只能通过白名单 stdlib（notify/db/log）
//! 发生，且每个 stdlib 能力都需脚本显式授权（见 [`capability`]）。运行时携带指令预算与墙钟超时
//! （见 [`runtime`]），防止死循环与资源耗尽。词法/语法/类型检查/求值分层，核心可离线穷尽单测。
//!
//! 分层：
//! - [`lexer`]：源码 → Token 流
//! - [`ast`]：抽象语法树节点定义
//! - [`parser`]：递归下降 parser，Token 流 → AST
//! - [`type_checker`]：静态类型检查
//! - [`value`]：运行时值类型
//! - [`interpreter`]：树遍历解释器
//! - [`capability`]：能力白名单
//! - [`runtime`]：运行时上下文（能力表/指令预算/沙箱表名）
//! - [`error`]：统一错误类型
//! - `stdlib`：受限标准库（纯函数 + 受管副作用）

pub mod ast;
pub mod capability;
pub mod error;
pub mod interpreter;
pub mod lexer;
pub mod parser;
pub mod type_checker;
pub mod value;

pub use error::{IdclError, IdclResult};
pub use value::Value;

/// 解析并静态检查一段 IDCL 源码，返回程序 AST。这是"保存脚本"链路的校验入口：
/// 任何词法/语法/类型错误都在此暴露，绝不进入持久化或运行阶段。
pub fn compile(source: &str) -> IdclResult<ast::Program> {
    let tokens = lexer::tokenize(source)?;
    let program = parser::parse(tokens)?;
    type_checker::check(&program)?;
    Ok(program)
}
