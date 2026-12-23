// 表达式求值。textually included into interpreter.rs。

impl Interpreter<'_> {
    fn eval_expr(&mut self, expr: &Expr) -> IdclResult<Value> {
        self.budget.tick()?;
        match expr {
            Expr::Literal(lit) => Ok(literal_to_value(lit)),
            Expr::Ident(name) => self
                .lookup(name)
                .ok_or_else(|| IdclError::runtime(format!("未定义变量 '{name}'"))),
            Expr::Unary { op, expr } => {
                let v = self.eval_expr(expr)?;
                self.eval_unary(*op, v)
            }
            Expr::Binary { op, left, right } => self.eval_binary(*op, left, right),
            Expr::Call { module, name, args } => self.eval_call(module.as_deref(), name, args),
            Expr::MethodCall {
                receiver,
                method,
                args,
            } => self.eval_method_call(receiver, method, args),
            Expr::Member { object, field } => {
                let obj = self.eval_expr(object)?;
                self.eval_member(&obj, field)
            }
            Expr::Index { object, index } => {
                let obj = self.eval_expr(object)?;
                let idx = self.eval_expr(index)?;
                self.eval_index(&obj, &idx)
            }
            Expr::ListLit(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    out.push(self.eval_expr(it)?);
                }
                Ok(Value::List(out))
            }
            Expr::MapLit(pairs) => {
                let mut map = BTreeMap::new();
                for (k, v) in pairs {
                    let key = self.eval_expr(k)?.to_display_string();
                    let val = self.eval_expr(v)?;
                    map.insert(key, val);
                }
                Ok(Value::Map(map))
            }
            Expr::Lambda { params, body } => Ok(self.make_lambda(params, body)),
        }
    }

    /// 函数调用：有 module 前缀走 stdlib（interp_stdlib.rs）；否则本地函数或变量中的 lambda。
    fn eval_call(
        &mut self,
        module: Option<&str>,
        name: &str,
        args: &[Expr],
    ) -> IdclResult<Value> {
        let argv = self.eval_args(args)?;
        if let Some(module) = module {
            // `qualifier.func(...)`：若 qualifier 是已绑定变量，则为方法调用（如 list.filter）；
            // 否则视为 stdlib 模块调用（如 log.info）。变量优先，避免模块名遮蔽。
            if let Some(recv) = self.lookup(module) {
                return self.dispatch_method(recv, name, argv);
            }
            return self.call_stdlib(module, name, argv);
        }
        // 本地命名函数优先。
        if let Some(decl) = self.functions.get(name).cloned() {
            return self.call_function(&decl, argv);
        }
        // 变量中的 lambda。
        if let Some(Value::Lambda {
            params,
            body,
            captured,
        }) = self.lookup(name)
        {
            return self.call_lambda(&params, &body, &captured, argv);
        }
        Err(IdclError::runtime(format!("未定义函数 '{name}'")))
    }

    fn eval_args(&mut self, args: &[Expr]) -> IdclResult<Vec<Value>> {
        let mut argv = Vec::with_capacity(args.len());
        for a in args {
            argv.push(self.eval_expr(a)?);
        }
        Ok(argv)
    }

    /// 调用命名函数：新建仅含全局 + 形参的作用域栈，执行体后恢复。
    fn call_function(&mut self, decl: &FunctionDecl, argv: Vec<Value>) -> IdclResult<Value> {
        if argv.len() != decl.params.len() {
            return Err(IdclError::runtime(format!(
                "函数 '{}' 期望 {} 个参数，实际 {}",
                decl.name,
                decl.params.len(),
                argv.len()
            )));
        }
        self.enter_call()?;
        let saved = std::mem::take(&mut self.scopes);
        // 保留全局作用域（栈底），隔离调用方局部变量。
        let globals = saved.first().cloned().unwrap_or_default();
        let mut frame = BTreeMap::new();
        for (p, v) in decl.params.iter().zip(argv) {
            frame.insert(p.name.clone(), v);
        }
        self.scopes = vec![globals, frame];
        let flow = self.exec_stmts(&decl.body);
        self.scopes = saved;
        self.depth -= 1;
        Ok(flow_to_value(flow?))
    }

    /// 调用 lambda：以捕获环境为基底，叠加形参帧。
    fn call_lambda(
        &mut self,
        params: &[Param],
        body: &[Stmt],
        captured: &BTreeMap<String, Value>,
        argv: Vec<Value>,
    ) -> IdclResult<Value> {
        if argv.len() != params.len() {
            return Err(IdclError::runtime(format!(
                "lambda 期望 {} 个参数，实际 {}",
                params.len(),
                argv.len()
            )));
        }
        self.enter_call()?;
        let saved = std::mem::take(&mut self.scopes);
        let globals = saved.first().cloned().unwrap_or_default();
        let mut frame = captured.clone();
        for (p, v) in params.iter().zip(argv) {
            frame.insert(p.name.clone(), v);
        }
        self.scopes = vec![globals, frame];
        let flow = self.exec_stmts(body);
        self.scopes = saved;
        self.depth -= 1;
        Ok(flow_to_value(flow?))
    }

    fn enter_call(&mut self) -> IdclResult<()> {
        self.depth += 1;
        if self.depth > MAX_CALL_DEPTH {
            self.depth -= 1;
            return Err(IdclError::resource_exceeded(format!(
                "调用深度超过上限 {MAX_CALL_DEPTH}"
            )));
        }
        Ok(())
    }

    /// 构造 lambda 值：把当前所有作用域压平为捕获快照（后声明覆盖先声明）。
    fn make_lambda(&self, params: &[Param], body: &[Stmt]) -> Value {
        let mut captured = BTreeMap::new();
        for scope in &self.scopes {
            for (k, v) in scope {
                captured.insert(k.clone(), v.clone());
            }
        }
        Value::Lambda {
            params: params.to_vec(),
            body: body.to_vec(),
            captured,
        }
    }

    /// 以给定实参调用一个 lambda 值（供高阶方法 filter/map/reduce 使用）。
    fn invoke_lambda_value(&mut self, f: &Value, argv: Vec<Value>) -> IdclResult<Value> {
        match f {
            Value::Lambda {
                params,
                body,
                captured,
            } => self.call_lambda(params, body, captured, argv),
            other => Err(IdclError::runtime(format!(
                "期望 lambda，实际 {}",
                other.type_name()
            ))),
        }
    }

    fn eval_unary(&self, op: UnaryOp, v: Value) -> IdclResult<Value> {
        match op {
            UnaryOp::Neg => match v {
                Value::Int(n) => Ok(Value::Int(-n)),
                Value::Double(n) => Ok(Value::Double(-n)),
                other => Err(IdclError::runtime(format!(
                    "一元 '-' 不支持类型 {}",
                    other.type_name()
                ))),
            },
            UnaryOp::Not => match v.as_bool() {
                Some(b) => Ok(Value::Bool(!b)),
                None => Err(IdclError::runtime(format!(
                    "一元 '!' 需 boolean，实际 {}",
                    v.type_name()
                ))),
            },
        }
    }

    fn eval_binary(&mut self, op: BinaryOp, left: &Expr, right: &Expr) -> IdclResult<Value> {
        // 逻辑运算短路。
        match op {
            BinaryOp::And => {
                let l = self.eval_bool(left)?;
                if !l {
                    return Ok(Value::Bool(false));
                }
                return Ok(Value::Bool(self.eval_bool(right)?));
            }
            BinaryOp::Or => {
                let l = self.eval_bool(left)?;
                if l {
                    return Ok(Value::Bool(true));
                }
                return Ok(Value::Bool(self.eval_bool(right)?));
            }
            _ => {}
        }
        let l = self.eval_expr(left)?;
        let r = self.eval_expr(right)?;
        eval_binary_values(op, l, r)
    }

    fn eval_bool(&mut self, expr: &Expr) -> IdclResult<bool> {
        let v = self.eval_expr(expr)?;
        v.as_bool()
            .ok_or_else(|| IdclError::runtime(format!("逻辑运算需 boolean，实际 {}", v.type_name())))
    }

    fn eval_member(&self, obj: &Value, field: &str) -> IdclResult<Value> {
        match obj {
            Value::Map(map) => Ok(map.get(field).cloned().unwrap_or(Value::Null)),
            other => Err(IdclError::runtime(format!(
                "类型 {} 不支持成员访问 '.{field}'",
                other.type_name()
            ))),
        }
    }

    fn eval_index(&self, obj: &Value, idx: &Value) -> IdclResult<Value> {
        match obj {
            Value::List(items) => {
                let i = idx.as_f64().ok_or_else(|| {
                    IdclError::runtime(format!("列表索引需整数，实际 {}", idx.type_name()))
                })? as i64;
                if i < 0 || i as usize >= items.len() {
                    return Err(IdclError::runtime(format!(
                        "列表索引越界：{i}（长度 {}）",
                        items.len()
                    )));
                }
                Ok(items[i as usize].clone())
            }
            Value::Map(map) => {
                let key = idx.to_display_string();
                Ok(map.get(&key).cloned().unwrap_or(Value::Null))
            }
            other => Err(IdclError::runtime(format!(
                "类型 {} 不支持索引",
                other.type_name()
            ))),
        }
    }
}

/// 字面量转运行时值。
fn literal_to_value(lit: &LiteralValue) -> Value {
    match lit {
        LiteralValue::Int(n) => Value::Int(*n),
        LiteralValue::Double(n) => Value::Double(*n),
        LiteralValue::Bool(b) => Value::Bool(*b),
        LiteralValue::Str(s) => Value::Str(s.clone()),
        LiteralValue::Null => Value::Null,
    }
}

/// 把控制流信号折叠为函数返回值：Return 带值，其余（含正常结束）为 null。
fn flow_to_value(flow: Flow) -> Value {
    match flow {
        Flow::Return(v) => v,
        _ => Value::Null,
    }
}

/// 对两个已求值的值做算术/比较运算（逻辑运算已在上层短路处理）。
fn eval_binary_values(op: BinaryOp, l: Value, r: Value) -> IdclResult<Value> {
    match op {
        BinaryOp::Eq => Ok(Value::Bool(l == r)),
        BinaryOp::Ne => Ok(Value::Bool(l != r)),
        BinaryOp::Add => eval_add(l, r),
        BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => eval_arith(op, l, r),
        BinaryOp::Gt | BinaryOp::Lt | BinaryOp::Ge | BinaryOp::Le => eval_compare(op, l, r),
        BinaryOp::And | BinaryOp::Or => unreachable!("逻辑运算已短路处理"),
    }
}

/// `+`：任一操作数为字符串则拼接（转展示串），否则按数值相加。
fn eval_add(l: Value, r: Value) -> IdclResult<Value> {
    if matches!(l, Value::Str(_)) || matches!(r, Value::Str(_)) {
        return Ok(Value::Str(format!(
            "{}{}",
            l.to_display_string(),
            r.to_display_string()
        )));
    }
    eval_arith(BinaryOp::Add, l, r)
}

/// 数值算术：Int op Int 保持 Int（除法/取模除零报错）；含 Double 则提升为 Double。
fn eval_arith(op: BinaryOp, l: Value, r: Value) -> IdclResult<Value> {
    match (&l, &r) {
        (Value::Int(a), Value::Int(b)) => int_arith(op, *a, *b),
        _ => {
            let a = num_operand(&l, op)?;
            let b = num_operand(&r, op)?;
            let out = match op {
                BinaryOp::Add => a + b,
                BinaryOp::Sub => a - b,
                BinaryOp::Mul => a * b,
                BinaryOp::Div => a / b,
                BinaryOp::Mod => a % b,
                _ => unreachable!(),
            };
            Ok(Value::Double(out))
        }
    }
}

fn int_arith(op: BinaryOp, a: i64, b: i64) -> IdclResult<Value> {
    let out = match op {
        BinaryOp::Add => a.wrapping_add(b),
        BinaryOp::Sub => a.wrapping_sub(b),
        BinaryOp::Mul => a.wrapping_mul(b),
        BinaryOp::Div => {
            if b == 0 {
                return Err(IdclError::runtime("整数除以零"));
            }
            a.wrapping_div(b)
        }
        BinaryOp::Mod => {
            if b == 0 {
                return Err(IdclError::runtime("整数取模除以零"));
            }
            a.wrapping_rem(b)
        }
        _ => unreachable!(),
    };
    Ok(Value::Int(out))
}

fn num_operand(v: &Value, op: BinaryOp) -> IdclResult<f64> {
    v.as_f64().ok_or_else(|| {
        IdclError::runtime(format!("算术运算 {op:?} 不支持类型 {}", v.type_name()))
    })
}

/// 比较：数值按大小，字符串按字典序，其余类型报错。
fn eval_compare(op: BinaryOp, l: Value, r: Value) -> IdclResult<Value> {
    let ord = match (&l, &r) {
        (Value::Str(a), Value::Str(b)) => a.cmp(b),
        _ => {
            let a = num_operand(&l, op)?;
            let b = num_operand(&r, op)?;
            a.partial_cmp(&b)
                .ok_or_else(|| IdclError::runtime("比较涉及 NaN"))?
        }
    };
    let result = match op {
        BinaryOp::Gt => ord.is_gt(),
        BinaryOp::Lt => ord.is_lt(),
        BinaryOp::Ge => ord.is_ge(),
        BinaryOp::Le => ord.is_le(),
        _ => unreachable!(),
    };
    Ok(Value::Bool(result))
}
