// 表达式解析（优先级递归下降）。textually included into parser.rs。

impl Parser {
    /// 表达式入口：最低优先级 ||。
    fn parse_expr(&mut self) -> IdclResult<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> IdclResult<Expr> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next();
            let right = self.parse_and()?;
            left = binary(BinaryOp::Or, left, right);
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> IdclResult<Expr> {
        let mut left = self.parse_equality()?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next();
            let right = self.parse_equality()?;
            left = binary(BinaryOp::And, left, right);
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> IdclResult<Expr> {
        let mut left = self.parse_relational()?;
        loop {
            let op = match self.peek() {
                Some(Token::EqEq) => BinaryOp::Eq,
                Some(Token::NotEq) => BinaryOp::Ne,
                _ => break,
            };
            self.next();
            let right = self.parse_relational()?;
            left = binary(op, left, right);
        }
        Ok(left)
    }

    fn parse_relational(&mut self) -> IdclResult<Expr> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                Some(Token::Gt) => BinaryOp::Gt,
                Some(Token::Lt) => BinaryOp::Lt,
                Some(Token::Ge) => BinaryOp::Ge,
                Some(Token::Le) => BinaryOp::Le,
                _ => break,
            };
            self.next();
            let right = self.parse_additive()?;
            left = binary(op, left, right);
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> IdclResult<Expr> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => BinaryOp::Add,
                Some(Token::Minus) => BinaryOp::Sub,
                _ => break,
            };
            self.next();
            let right = self.parse_multiplicative()?;
            left = binary(op, left, right);
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> IdclResult<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => BinaryOp::Mul,
                Some(Token::Slash) => BinaryOp::Div,
                Some(Token::Percent) => BinaryOp::Mod,
                _ => break,
            };
            self.next();
            let right = self.parse_unary()?;
            left = binary(op, left, right);
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> IdclResult<Expr> {
        match self.peek() {
            Some(Token::Minus) => {
                self.next();
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                })
            }
            Some(Token::Not) => {
                self.next();
                let expr = self.parse_unary()?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                })
            }
            _ => self.parse_postfix(),
        }
    }

    /// 后缀：调用 `()`、成员 `.x`、方法 `.x()`、索引 `[i]`，可链式。
    fn parse_postfix(&mut self) -> IdclResult<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Some(Token::Dot) => {
                    self.next();
                    let name = self.expect_ident("成员访问")?;
                    if matches!(self.peek(), Some(Token::LParen)) {
                        let args = self.parse_call_args()?;
                        expr = Expr::MethodCall {
                            receiver: Box::new(expr),
                            method: name,
                            args,
                        };
                    } else {
                        expr = Expr::Member {
                            object: Box::new(expr),
                            field: name,
                        };
                    }
                }
                Some(Token::LBracket) => {
                    self.next();
                    let index = self.parse_expr()?;
                    self.expect(&Token::RBracket, "索引")?;
                    expr = Expr::Index {
                        object: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    /// 解析调用实参 `(a, b, ...)`（`(` 未消费）。
    fn parse_call_args(&mut self) -> IdclResult<Vec<Expr>> {
        self.expect(&Token::LParen, "调用参数")?;
        let mut args = Vec::new();
        if matches!(self.peek(), Some(Token::RParen)) {
            self.next();
            return Ok(args);
        }
        loop {
            args.push(self.parse_expr()?);
            match self.next() {
                Some(Token::Comma) => continue,
                Some(Token::RParen) => break,
                other => {
                    return Err(IdclError::parse(format!(
                        "调用参数：期望 ',' 或 ')'，实际得到 {}",
                        describe(other.as_ref())
                    )));
                }
            }
        }
        Ok(args)
    }

    /// 基本表达式：字面量、标识符、括号、列表/映射字面量、lambda、模块函数调用。
    fn parse_primary(&mut self) -> IdclResult<Expr> {
        match self.peek().cloned() {
            Some(Token::Int(n)) => {
                self.next();
                Ok(Expr::Literal(LiteralValue::Int(n)))
            }
            Some(Token::Double(n)) => {
                self.next();
                Ok(Expr::Literal(LiteralValue::Double(n)))
            }
            Some(Token::Str(s)) => {
                self.next();
                Ok(Expr::Literal(LiteralValue::Str(s)))
            }
            Some(Token::LBracket) => self.parse_list_lit(),
            Some(Token::LBrace) => self.parse_map_lit(),
            Some(Token::LParen) => self.parse_paren_or_lambda(),
            Some(Token::Ident(name)) => self.parse_ident_expr(name),
            other => Err(IdclError::parse(format!(
                "期望表达式，实际得到 {}",
                describe(other.as_ref())
            ))),
        }
    }

    /// 标识符起始：布尔/null 字面量、模块调用 `mod.func()`、本地函数调用 `f()`、变量引用。
    fn parse_ident_expr(&mut self, name: String) -> IdclResult<Expr> {
        self.next(); // 消费标识符
        match name.as_str() {
            "true" => return Ok(Expr::Literal(LiteralValue::Bool(true))),
            "false" => return Ok(Expr::Literal(LiteralValue::Bool(false))),
            "null" => return Ok(Expr::Literal(LiteralValue::Null)),
            _ => {}
        }
        // module.func(...) —— 仅当 `.` 后紧跟 ident 且再后是 '(' 时识别为模块调用。
        if matches!(self.peek(), Some(Token::Dot))
            && matches!(self.peek_at(1), Some(Token::Ident(_)))
            && matches!(self.peek_at(2), Some(Token::LParen))
        {
            self.next(); // .
            let func = self.expect_ident("模块函数")?;
            let args = self.parse_call_args()?;
            return Ok(Expr::Call {
                module: Some(name),
                name: func,
                args,
            });
        }
        // 本地函数调用 f(...)
        if matches!(self.peek(), Some(Token::LParen)) {
            let args = self.parse_call_args()?;
            return Ok(Expr::Call {
                module: None,
                name,
                args,
            });
        }
        Ok(Expr::Ident(name))
    }

    fn parse_list_lit(&mut self) -> IdclResult<Expr> {
        self.expect(&Token::LBracket, "列表字面量")?;
        let mut items = Vec::new();
        if matches!(self.peek(), Some(Token::RBracket)) {
            self.next();
            return Ok(Expr::ListLit(items));
        }
        loop {
            items.push(self.parse_expr()?);
            match self.next() {
                Some(Token::Comma) => {
                    if matches!(self.peek(), Some(Token::RBracket)) {
                        self.next();
                        break;
                    }
                    continue;
                }
                Some(Token::RBracket) => break,
                other => {
                    return Err(IdclError::parse(format!(
                        "列表字面量：期望 ',' 或 ']'，实际得到 {}",
                        describe(other.as_ref())
                    )));
                }
            }
        }
        Ok(Expr::ListLit(items))
    }

    /// `{ k: v, ... }` 映射/Record 字面量。键为表达式（通常字符串或标识符）。
    fn parse_map_lit(&mut self) -> IdclResult<Expr> {
        self.expect(&Token::LBrace, "映射字面量")?;
        let mut pairs = Vec::new();
        if matches!(self.peek(), Some(Token::RBrace)) {
            self.next();
            return Ok(Expr::MapLit(pairs));
        }
        loop {
            let key = self.parse_map_key()?;
            self.expect(&Token::Colon, "映射键值")?;
            let value = self.parse_expr()?;
            pairs.push((key, value));
            match self.next() {
                Some(Token::Comma) => {
                    if matches!(self.peek(), Some(Token::RBrace)) {
                        self.next();
                        break;
                    }
                    continue;
                }
                Some(Token::RBrace) => break,
                other => {
                    return Err(IdclError::parse(format!(
                        "映射字面量：期望 ',' 或 '}}'，实际得到 {}",
                        describe(other.as_ref())
                    )));
                }
            }
        }
        Ok(Expr::MapLit(pairs))
    }

    /// 映射键：裸标识符视为字符串键，或字符串字面量。
    fn parse_map_key(&mut self) -> IdclResult<Expr> {
        match self.peek().cloned() {
            Some(Token::Ident(s)) => {
                self.next();
                Ok(Expr::Literal(LiteralValue::Str(s)))
            }
            Some(Token::Str(s)) => {
                self.next();
                Ok(Expr::Literal(LiteralValue::Str(s)))
            }
            other => Err(IdclError::parse(format!(
                "映射键必须为标识符或字符串，实际得到 {}",
                describe(other.as_ref())
            ))),
        }
    }

    /// 区分括号表达式 `(expr)` 与 lambda `(params) -> { body }`。
    /// 策略：尝试按 lambda 形参解析；失败则回退为普通括号表达式。
    fn parse_paren_or_lambda(&mut self) -> IdclResult<Expr> {
        let start = self.pos;
        if let Ok(lambda) = self.try_parse_lambda() {
            return Ok(lambda);
        }
        // 回退
        self.pos = start;
        self.expect(&Token::LParen, "括号表达式")?;
        let expr = self.parse_expr()?;
        self.expect(&Token::RParen, "括号表达式")?;
        Ok(expr)
    }

    fn try_parse_lambda(&mut self) -> IdclResult<Expr> {
        self.expect(&Token::LParen, "lambda 形参")?;
        let params = self.parse_lambda_params()?;
        self.expect(&Token::Arrow, "lambda 箭头")?;
        self.expect(&Token::LBrace, "lambda 体")?;
        let body = self.parse_block()?;
        Ok(Expr::Lambda { params, body })
    }

    /// lambda 形参：支持无类型 `(n)`、`(acc, n)`，也兼容带类型 `(int n)`。类型仅记录，运行时动态。
    fn parse_lambda_params(&mut self) -> IdclResult<Vec<Param>> {
        let mut params = Vec::new();
        if matches!(self.peek(), Some(Token::RParen)) {
            self.next();
            return Ok(params);
        }
        loop {
            let first = self.expect_ident("lambda 形参")?;
            // 若紧跟另一个标识符，则 first 是类型、后者是名；否则 first 即为名（类型 Var）。
            let (type_ann, name) = if matches!(self.peek(), Some(Token::Ident(_))) {
                let name = self.expect_ident("lambda 形参名")?;
                (type_name_to_ann(&first), name)
            } else {
                (TypeAnn::Var, first)
            };
            params.push(Param { type_ann, name });
            match self.next() {
                Some(Token::Comma) => continue,
                Some(Token::RParen) => break,
                other => {
                    return Err(IdclError::parse(format!(
                        "lambda 形参：期望 ',' 或 ')'，实际得到 {}",
                        describe(other.as_ref())
                    )));
                }
            }
        }
        Ok(params)
    }
}

/// 类型名字符串到 TypeAnn 的宽松映射（lambda 带类型形参用；未知名回退 Var）。
fn type_name_to_ann(word: &str) -> TypeAnn {
    match word {
        "int" => TypeAnn::Int,
        "long" => TypeAnn::Long,
        "float" => TypeAnn::Float,
        "double" => TypeAnn::Double,
        "boolean" => TypeAnn::Boolean,
        "String" => TypeAnn::String,
        "Record" => TypeAnn::Record,
        _ => TypeAnn::Var,
    }
}

/// 构造二元表达式节点的便捷函数。
fn binary(op: BinaryOp, left: Expr, right: Expr) -> Expr {
    Expr::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
    }
}
