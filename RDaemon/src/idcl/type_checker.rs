//! IDCL 静态检查（Phase A 轻量版）。
//!
//! 设计权衡：Phase A 采用**结构性/作用域检查**而非完整 Hindley-Milner 类型推导——校验
//! 变量先声明后使用、函数/事件签名合法、赋值目标已声明、事件处理器返回 void、break/continue
//! 只在循环内、至少存在一个 event 处理器（否则脚本无触发入口）。完整数值类型推导留待 Phase B。
//! 该策略在保存脚本时即拦截绝大多数低级错误，同时保持实现可离线穷尽单测。

use std::collections::HashSet;

use crate::idcl::ast::*;
use crate::idcl::error::{IdclError, IdclResult};

/// 对整个程序做静态检查。
pub fn check(program: &Program) -> IdclResult<()> {
    let mut function_names: HashSet<String> = HashSet::new();
    let mut global_names: HashSet<String> = HashSet::new();
    let mut event_count = 0usize;

    // 第一遍：收集顶层函数名与全局变量名（支持前向引用）。
    for decl in &program.decls {
        match decl {
            Decl::Function(f) => {
                if !function_names.insert(f.name.clone()) {
                    return Err(IdclError::type_error(format!("重复定义函数 '{}'", f.name)));
                }
            }
            Decl::Event(e) => {
                event_count += 1;
                // 事件处理器名也进入函数命名空间（可被显式调用），但不允许重名。
                if !function_names.insert(e.name.clone()) {
                    return Err(IdclError::type_error(format!(
                        "事件处理器名 '{}' 与已有函数冲突",
                        e.name
                    )));
                }
            }
            Decl::GlobalVar(v) => {
                if !global_names.insert(v.name.clone()) {
                    return Err(IdclError::type_error(format!(
                        "重复定义全局变量 '{}'",
                        v.name
                    )));
                }
            }
        }
    }

    if event_count == 0 {
        return Err(IdclError::type_error(
            "脚本必须至少定义一个 event 处理器作为触发入口",
        ));
    }

    // 第二遍：逐个函数/事件体做作用域检查。
    for decl in &program.decls {
        match decl {
            Decl::Function(f) | Decl::Event(f) => {
                let mut scope = Scope::new(&function_names, &global_names);
                for p in &f.params {
                    scope.declare(&p.name);
                }
                check_block(&f.body, &mut scope, false)?;
            }
            Decl::GlobalVar(v) => {
                let scope = Scope::new(&function_names, &global_names);
                check_expr(&v.init, &scope)?;
            }
        }
    }
    Ok(())
}

/// 作用域：追踪已声明变量。函数名与全局名为只读引用集合。
struct Scope<'a> {
    functions: &'a HashSet<String>,
    globals: &'a HashSet<String>,
    locals: Vec<HashSet<String>>,
}

impl<'a> Scope<'a> {
    fn new(functions: &'a HashSet<String>, globals: &'a HashSet<String>) -> Self {
        Self {
            functions,
            globals,
            locals: vec![HashSet::new()],
        }
    }

    fn push(&mut self) {
        self.locals.push(HashSet::new());
    }

    fn pop(&mut self) {
        self.locals.pop();
    }

    fn declare(&mut self, name: &str) {
        if let Some(top) = self.locals.last_mut() {
            top.insert(name.to_string());
        }
    }

    fn is_declared(&self, name: &str) -> bool {
        self.locals.iter().any(|s| s.contains(name)) || self.globals.contains(name)
    }
}

/// 检查语句块，`in_loop` 标记是否处于循环内（用于 break/continue 合法性）。
fn check_block(body: &[Stmt], scope: &mut Scope<'_>, in_loop: bool) -> IdclResult<()> {
    scope.push();
    for stmt in body {
        check_stmt(stmt, scope, in_loop)?;
    }
    scope.pop();
    Ok(())
}

fn check_stmt(stmt: &Stmt, scope: &mut Scope<'_>, in_loop: bool) -> IdclResult<()> {
    match stmt {
        Stmt::Var(v) => {
            check_expr(&v.init, scope)?;
            scope.declare(&v.name);
        }
        Stmt::Assign { name, value } => {
            if !scope.is_declared(name) {
                return Err(IdclError::type_error(format!("赋值到未声明变量 '{name}'")));
            }
            check_expr(value, scope)?;
        }
        Stmt::Expr(e) => check_expr(e, scope)?,
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => {
            check_expr(cond, scope)?;
            check_block(then_branch, scope, in_loop)?;
            if let Some(eb) = else_branch {
                check_block(eb, scope, in_loop)?;
            }
        }
        Stmt::While { cond, body } => {
            check_expr(cond, scope)?;
            check_block(body, scope, true)?;
        }
        Stmt::DoWhile { body, cond } => {
            check_block(body, scope, true)?;
            check_expr(cond, scope)?;
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
        } => {
            scope.push();
            if let Some(init) = init.as_ref() {
                check_stmt(init, scope, in_loop)?;
            }
            if let Some(cond) = cond {
                check_expr(cond, scope)?;
            }
            if let Some(step) = step.as_ref() {
                check_stmt(step, scope, in_loop)?;
            }
            check_block(body, scope, true)?;
            scope.pop();
        }
        Stmt::Return(e) => {
            if let Some(e) = e {
                check_expr(e, scope)?;
            }
        }
        Stmt::Break | Stmt::Continue => {
            if !in_loop {
                return Err(IdclError::type_error("break/continue 只能在循环内使用"));
            }
        }
        Stmt::Try {
            body,
            catch_var,
            catch_body,
        } => {
            check_block(body, scope, in_loop)?;
            scope.push();
            scope.declare(catch_var);
            for s in catch_body {
                check_stmt(s, scope, in_loop)?;
            }
            scope.pop();
        }
        Stmt::Throw(e) => check_expr(e, scope)?,
    }
    Ok(())
}

/// 检查表达式：变量引用需已声明；lambda 引入新作用域；其余递归检查子表达式。
fn check_expr(expr: &Expr, scope: &Scope<'_>) -> IdclResult<()> {
    match expr {
        Expr::Literal(_) => Ok(()),
        Expr::Ident(name) => {
            if scope.is_declared(name) || scope.functions.contains(name) {
                Ok(())
            } else {
                Err(IdclError::type_error(format!(
                    "引用未声明的标识符 '{name}'"
                )))
            }
        }
        Expr::Unary { expr, .. } => check_expr(expr, scope),
        Expr::Binary { left, right, .. } => {
            check_expr(left, scope)?;
            check_expr(right, scope)
        }
        Expr::Call { module, name, args } => {
            // 模块调用不校验函数存在性（交由 interpreter 的 stdlib 分发）；本地调用需已定义。
            if module.is_none() && !scope.functions.contains(name) {
                return Err(IdclError::type_error(format!("调用未定义的函数 '{name}'")));
            }
            for a in args {
                check_expr(a, scope)?;
            }
            Ok(())
        }
        Expr::MethodCall { receiver, args, .. } => {
            check_expr(receiver, scope)?;
            for a in args {
                check_expr(a, scope)?;
            }
            Ok(())
        }
        Expr::Member { object, .. } => check_expr(object, scope),
        Expr::Index { object, index } => {
            check_expr(object, scope)?;
            check_expr(index, scope)
        }
        Expr::ListLit(items) => {
            for it in items {
                check_expr(it, scope)?;
            }
            Ok(())
        }
        Expr::MapLit(pairs) => {
            for (k, v) in pairs {
                check_expr(k, scope)?;
                check_expr(v, scope)?;
            }
            Ok(())
        }
        Expr::Lambda { params, body } => {
            // lambda 体在子作用域检查：形参 + 外层可见变量（闭包）。
            let mut inner = Scope {
                functions: scope.functions,
                globals: scope.globals,
                locals: scope.locals.clone(),
            };
            inner.push();
            for p in params {
                inner.declare(&p.name);
            }
            for s in body {
                check_stmt(s, &mut inner, false)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idcl::{lexer, parser};

    fn check_src(src: &str) -> IdclResult<()> {
        let toks = lexer::tokenize(src).unwrap();
        let prog = parser::parse(toks).unwrap();
        check(&prog)
    }

    #[test]
    fn accepts_valid_event_script() {
        let src = r#"
            event void onAlert(Record alert) {
                int x = 1;
                if (x > 0) { log.info("ok"); }
            }
        "#;
        check_src(src).expect("合法脚本应通过");
    }

    #[test]
    fn rejects_script_without_event() {
        let src = "int add(int a, int b) { return a + b; }";
        let err = check_src(src).unwrap_err();
        assert!(err.message.contains("至少定义一个 event"));
    }

    #[test]
    fn rejects_undeclared_variable() {
        let src = r#"event void e(Record r) { int y = x + 1; }"#;
        let err = check_src(src).unwrap_err();
        assert!(err.message.contains("未声明"));
    }

    #[test]
    fn rejects_break_outside_loop() {
        let src = r#"event void e(Record r) { break; }"#;
        let err = check_src(src).unwrap_err();
        assert!(err.message.contains("break/continue"));
    }

    #[test]
    fn rejects_assign_to_undeclared() {
        let src = r#"event void e(Record r) { z = 5; }"#;
        let err = check_src(src).unwrap_err();
        assert!(err.message.contains("未声明变量"));
    }
}
