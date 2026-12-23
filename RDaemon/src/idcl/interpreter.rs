//! IDCL 树遍历解释器（Phase A，纯逻辑部分）。
//!
//! 本模块只实现**无副作用**的求值：表达式、控制流、函数调用、lambda、纯 stdlib（string/math/
//! regex/json/list）。受管副作用（notify/db/log）通过 [`SideEffectHost`] trait 注入——解释器
//! 不直接触碰数据库或外发件箱，便于离线单测（测试注入一个记录调用的 mock host）。
//!
//! 资源限额：每求值一个 AST 节点调用一次 `budget.tick()`，预算耗尽即中止（防死循环）。

use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::idcl::ast::*;
use crate::idcl::capability::CapabilitySet;
use crate::idcl::error::{IdclError, IdclResult};
use crate::idcl::value::Value;

/// 指令预算计数器。`tick` 每次自增并在超限时报资源错误。
pub struct Budget {
    used: usize,
    limit: usize,
    cancellation: Option<Arc<AtomicBool>>,
}

impl Budget {
    pub fn new(limit: usize) -> Self {
        Self {
            used: 0,
            limit,
            cancellation: None,
        }
    }

    /// 为受监督执行绑定协作式取消标志。解释器在每个 AST 节点检查一次，
    /// 由执行面在墙钟超时时设置；数据库语句另由调用方设置 PostgreSQL 超时。
    pub fn with_cancellation(limit: usize, cancellation: Arc<AtomicBool>) -> Self {
        Self {
            used: 0,
            limit,
            cancellation: Some(cancellation),
        }
    }

    fn tick(&mut self) -> IdclResult<()> {
        if self
            .cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(IdclError::resource_exceeded("脚本执行被超时监视器取消"));
        }
        self.used += 1;
        if self.used > self.limit {
            return Err(IdclError::resource_exceeded(format!(
                "指令预算耗尽（上限 {}）",
                self.limit
            )));
        }
        Ok(())
    }
    pub fn used(&self) -> usize {
        self.used
    }
}

/// 受管副作用宿主。解释器把 notify/db/log 请求委托给它；真实实现落数据库/外发件箱/审计，
/// 测试实现只记录调用。async 由调用方在同步求值外围处理——Phase A 副作用改为**收集后批量执行**：
/// 求值阶段把请求 push 进 host 的缓冲，事件执行结束后由 service 层统一 flush（见 service::idcl_engine）。
pub trait SideEffectHost {
    /// 记录一次 log 输出。
    fn log(&mut self, level: &str, message: &str);
    /// 请求一次通知（email/webhook/sms）。kind 为动作类别，target 为目标，detail 为内容。
    fn notify(&mut self, kind: &str, target: &str, detail: &str) -> IdclResult<()>;
    /// 请求一次 db 写。返回受影响行数（缓冲实现可返回 0）。
    fn db_execute(&mut self, sql: &str) -> IdclResult<i64>;
    /// 请求一次 db 查询，返回行集合（每行一个 Record）。
    fn db_query(&mut self, sql: &str) -> IdclResult<Vec<Value>>;
}

/// 求值控制流信号：正常、return、break、continue、异常（throw / 运行错误）。
enum Flow {
    Normal,
    Return(Value),
    Break,
    Continue,
}

/// 解释器执行环境：全局函数表 + 当前变量作用域栈 + 预算 + 副作用宿主。
pub struct Interpreter<'h> {
    functions: BTreeMap<String, FunctionDecl>,
    scopes: Vec<BTreeMap<String, Value>>,
    budget: Budget,
    caps: CapabilitySet,
    /// 当前函数/lambda 调用深度，超上限报资源错误，防止原生栈溢出（abort）。
    depth: usize,
    host: &'h mut dyn SideEffectHost,
}

/// 调用深度上限：递归/嵌套调用超过即拒绝，兜底原生栈安全。
const MAX_CALL_DEPTH: usize = 256;

impl<'h> Interpreter<'h> {
    /// 从程序构建解释器。全局变量在此初始化求值一次。
    pub fn new(
        program: &Program,
        budget: Budget,
        caps: CapabilitySet,
        host: &'h mut dyn SideEffectHost,
    ) -> IdclResult<Self> {
        let mut functions = BTreeMap::new();
        for decl in &program.decls {
            match decl {
                Decl::Function(f) | Decl::Event(f) => {
                    functions.insert(f.name.clone(), f.clone());
                }
                Decl::GlobalVar(_) => {}
            }
        }
        let mut interp = Self {
            functions,
            scopes: vec![BTreeMap::new()],
            budget,
            caps,
            depth: 0,
            host,
        };
        // 初始化全局变量。
        for decl in &program.decls {
            if let Decl::GlobalVar(v) = decl {
                let value = interp.eval_expr(&v.init)?;
                interp.declare(&v.name, value);
            }
        }
        Ok(interp)
    }

    /// 触发一个事件处理器：按名查找 event 函数，绑定单个事件参数（Record）后执行其体。
    pub fn run_event(&mut self, handler: &str, event_arg: Value) -> IdclResult<()> {
        let decl = self
            .functions
            .get(handler)
            .cloned()
            .ok_or_else(|| IdclError::runtime(format!("事件处理器 '{handler}' 不存在")))?;
        self.scopes.push(BTreeMap::new());
        if let Some(param) = decl.params.first() {
            self.declare(&param.name, event_arg);
        }
        let result = self.exec_block(&decl.body);
        self.scopes.pop();
        match result {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn budget_used(&self) -> usize {
        self.budget.used()
    }

    // ===== 作用域管理 =====

    fn declare(&mut self, name: &str, value: Value) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.to_string(), value);
        }
    }

    fn assign(&mut self, name: &str, value: Value) -> IdclResult<()> {
        for scope in self.scopes.iter_mut().rev() {
            if scope.contains_key(name) {
                scope.insert(name.to_string(), value);
                return Ok(());
            }
        }
        Err(IdclError::runtime(format!("赋值到未声明变量 '{name}'")))
    }

    fn lookup(&self, name: &str) -> Option<Value> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Some(v.clone());
            }
        }
        None
    }
}

include!("interp_stmt.rs");
include!("interp_expr.rs");
include!("interp_stdlib.rs");
include!("interp_tests.rs");
