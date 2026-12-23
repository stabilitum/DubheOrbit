// 语句执行。textually included into interpreter.rs。

impl Interpreter<'_> {
    /// 执行语句块（新建作用域），返回控制流信号。
    fn exec_block(&mut self, body: &[Stmt]) -> IdclResult<Flow> {
        self.scopes.push(BTreeMap::new());
        let flow = self.exec_stmts(body);
        self.scopes.pop();
        flow
    }

    /// 在当前作用域内顺序执行语句（不新建作用域，供 for 头共享）。
    fn exec_stmts(&mut self, body: &[Stmt]) -> IdclResult<Flow> {
        for stmt in body {
            match self.exec_stmt(stmt)? {
                Flow::Normal => continue,
                other => return Ok(other),
            }
        }
        Ok(Flow::Normal)
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> IdclResult<Flow> {
        self.budget.tick()?;
        match stmt {
            Stmt::Var(v) => {
                let value = self.eval_expr(&v.init)?;
                self.declare(&v.name, value);
                Ok(Flow::Normal)
            }
            Stmt::Assign { name, value } => {
                let v = self.eval_expr(value)?;
                self.assign(name, v)?;
                Ok(Flow::Normal)
            }
            Stmt::Expr(e) => {
                self.eval_expr(e)?;
                Ok(Flow::Normal)
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => self.exec_if(cond, then_branch, else_branch.as_deref()),
            Stmt::While { cond, body } => self.exec_while(cond, body),
            Stmt::DoWhile { body, cond } => self.exec_do_while(body, cond),
            Stmt::For {
                init,
                cond,
                step,
                body,
            } => self.exec_for((**init).as_ref(), cond.as_ref(), (**step).as_ref(), body),
            Stmt::Return(e) => {
                let value = match e {
                    Some(e) => self.eval_expr(e)?,
                    None => Value::Null,
                };
                Ok(Flow::Return(value))
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Try {
                body,
                catch_var,
                catch_body,
            } => self.exec_try(body, catch_var, catch_body),
            Stmt::Throw(e) => {
                let v = self.eval_expr(e)?;
                Err(IdclError::runtime(v.to_display_string()))
            }
        }
    }

    fn exec_if(
        &mut self,
        cond: &Expr,
        then_branch: &[Stmt],
        else_branch: Option<&[Stmt]>,
    ) -> IdclResult<Flow> {
        if self.eval_cond(cond)? {
            self.exec_block(then_branch)
        } else if let Some(eb) = else_branch {
            self.exec_block(eb)
        } else {
            Ok(Flow::Normal)
        }
    }

    fn exec_while(&mut self, cond: &Expr, body: &[Stmt]) -> IdclResult<Flow> {
        while self.eval_cond(cond)? {
            match self.exec_block(body)? {
                Flow::Break => break,
                Flow::Continue | Flow::Normal => continue,
                ret @ Flow::Return(_) => return Ok(ret),
            }
        }
        Ok(Flow::Normal)
    }

    fn exec_do_while(&mut self, body: &[Stmt], cond: &Expr) -> IdclResult<Flow> {
        loop {
            match self.exec_block(body)? {
                Flow::Break => break,
                Flow::Continue | Flow::Normal => {}
                ret @ Flow::Return(_) => return Ok(ret),
            }
            if !self.eval_cond(cond)? {
                break;
            }
        }
        Ok(Flow::Normal)
    }

    fn exec_for(
        &mut self,
        init: Option<&Stmt>,
        cond: Option<&Expr>,
        step: Option<&Stmt>,
        body: &[Stmt],
    ) -> IdclResult<Flow> {
        // for 头变量在独立作用域中，跨迭代保持。
        self.scopes.push(BTreeMap::new());
        if let Some(init) = init {
            self.exec_stmt(init)?;
        }
        let result = loop {
            let proceed = match cond {
                Some(c) => self.eval_cond(c)?,
                None => true,
            };
            if !proceed {
                break Flow::Normal;
            }
            match self.exec_block(body)? {
                Flow::Break => break Flow::Normal,
                ret @ Flow::Return(_) => break ret,
                Flow::Continue | Flow::Normal => {}
            }
            if let Some(step) = step {
                self.exec_stmt(step)?;
            }
        };
        self.scopes.pop();
        Ok(result)
    }

    /// try/catch：body 中的运行期错误被 catch 捕获，异常消息绑定到 catch_var（作为 String）。
    /// 能力/资源类错误也可被捕获（Phase A 简化：均视为可捕获异常），但预算已消耗不回退。
    fn exec_try(
        &mut self,
        body: &[Stmt],
        catch_var: &str,
        catch_body: &[Stmt],
    ) -> IdclResult<Flow> {
        match self.exec_block(body) {
            Ok(flow) => Ok(flow),
            Err(err) => {
                self.scopes.push(BTreeMap::new());
                self.declare(catch_var, Value::Str(err.message.clone()));
                let flow = self.exec_stmts(catch_body);
                self.scopes.pop();
                flow
            }
        }
    }

    /// 求值条件表达式并要求结果为 boolean。
    fn eval_cond(&mut self, cond: &Expr) -> IdclResult<bool> {
        let v = self.eval_expr(cond)?;
        v.as_bool()
            .ok_or_else(|| IdclError::runtime(format!("条件表达式需为 boolean，实际为 {}", v.type_name())))
    }
}
