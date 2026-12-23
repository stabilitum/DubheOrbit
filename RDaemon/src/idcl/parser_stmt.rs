// 语句解析。textually included into parser.rs。

impl Parser {
    /// 解析一个语句块（`{` 已消费，消费到匹配 `}`）。
    fn parse_block(&mut self) -> IdclResult<Vec<Stmt>> {
        let mut stmts = Vec::new();
        loop {
            match self.peek() {
                Some(Token::RBrace) => {
                    self.next();
                    break;
                }
                None => return Err(IdclError::parse("语句块缺少闭合 '}'")),
                _ => stmts.push(self.parse_stmt()?),
            }
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> IdclResult<Stmt> {
        match self.peek() {
            Some(Token::Ident(s)) => {
                let s = s.clone();
                match s.as_str() {
                    "if" => self.parse_if(),
                    "while" => self.parse_while(),
                    "do" => self.parse_do_while(),
                    "for" => self.parse_for(),
                    "return" => self.parse_return(),
                    "break" => {
                        self.next();
                        self.expect(&Token::Semicolon, "break")?;
                        Ok(Stmt::Break)
                    }
                    "continue" => {
                        self.next();
                        self.expect(&Token::Semicolon, "continue")?;
                        Ok(Stmt::Continue)
                    }
                    "try" => self.parse_try(),
                    "throw" => {
                        self.next();
                        let expr = self.parse_expr()?;
                        self.expect(&Token::Semicolon, "throw")?;
                        Ok(Stmt::Throw(expr))
                    }
                    _ if is_type_keyword(&s) => self.parse_var_or_expr_stmt(),
                    _ => self.parse_assign_or_expr_stmt(),
                }
            }
            _ => self.parse_expr_stmt(),
        }
    }

    /// 以类型关键字开头：变量声明（`var`/`int` 等）。
    fn parse_var_or_expr_stmt(&mut self) -> IdclResult<Stmt> {
        let type_ann = self.parse_type()?;
        let name = self.expect_ident("变量声明")?;
        self.expect(&Token::Assign, "变量声明")?;
        let init = self.parse_expr()?;
        self.expect(&Token::Semicolon, "变量声明")?;
        Ok(Stmt::Var(VarDecl {
            type_ann,
            name,
            init,
        }))
    }

    /// 以普通标识符开头：赋值（`name = ...`）或表达式语句（如函数调用）。
    fn parse_assign_or_expr_stmt(&mut self) -> IdclResult<Stmt> {
        // 向前看：Ident '=' 为赋值（但排除 ==）。
        if let Some(Token::Ident(name)) = self.peek().cloned()
            && matches!(self.peek_at(1), Some(Token::Assign))
        {
            self.pos += 2;
            let value = self.parse_expr()?;
            self.expect(&Token::Semicolon, "赋值")?;
            return Ok(Stmt::Assign { name, value });
        }
        self.parse_expr_stmt()
    }

    fn parse_expr_stmt(&mut self) -> IdclResult<Stmt> {
        let expr = self.parse_expr()?;
        self.expect(&Token::Semicolon, "表达式语句")?;
        Ok(Stmt::Expr(expr))
    }

    fn parse_if(&mut self) -> IdclResult<Stmt> {
        self.next(); // if
        self.expect(&Token::LParen, "if 条件")?;
        let cond = self.parse_expr()?;
        self.expect(&Token::RParen, "if 条件")?;
        self.expect(&Token::LBrace, "if 分支")?;
        let then_branch = self.parse_block()?;
        let else_branch = if self.eat_ident_kw("else") {
            if self.is_ident_kw("if") {
                // else if：递归解析为单语句 else 分支。
                Some(vec![self.parse_if()?])
            } else {
                self.expect(&Token::LBrace, "else 分支")?;
                Some(self.parse_block()?)
            }
        } else {
            None
        };
        Ok(Stmt::If {
            cond,
            then_branch,
            else_branch,
        })
    }

    fn parse_while(&mut self) -> IdclResult<Stmt> {
        self.next(); // while
        self.expect(&Token::LParen, "while 条件")?;
        let cond = self.parse_expr()?;
        self.expect(&Token::RParen, "while 条件")?;
        self.expect(&Token::LBrace, "while 循环体")?;
        let body = self.parse_block()?;
        Ok(Stmt::While { cond, body })
    }

    fn parse_do_while(&mut self) -> IdclResult<Stmt> {
        self.next(); // do
        self.expect(&Token::LBrace, "do 循环体")?;
        let body = self.parse_block()?;
        if !self.eat_ident_kw("while") {
            return Err(IdclError::parse("do 循环缺少 while"));
        }
        self.expect(&Token::LParen, "do-while 条件")?;
        let cond = self.parse_expr()?;
        self.expect(&Token::RParen, "do-while 条件")?;
        self.expect(&Token::Semicolon, "do-while")?;
        Ok(Stmt::DoWhile { body, cond })
    }

    fn parse_for(&mut self) -> IdclResult<Stmt> {
        self.next(); // for
        self.expect(&Token::LParen, "for 头")?;
        // init: 变量声明或赋值或空
        let init = if matches!(self.peek(), Some(Token::Semicolon)) {
            self.next();
            None
        } else {
            Some(self.parse_for_init()?)
        };
        // cond
        let cond = if matches!(self.peek(), Some(Token::Semicolon)) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect(&Token::Semicolon, "for 条件后")?;
        // step
        let step = if matches!(self.peek(), Some(Token::RParen)) {
            None
        } else {
            Some(self.parse_for_step()?)
        };
        self.expect(&Token::RParen, "for 头")?;
        self.expect(&Token::LBrace, "for 循环体")?;
        let body = self.parse_block()?;
        Ok(Stmt::For {
            init: Box::new(init),
            cond,
            step: Box::new(step),
            body,
        })
    }

    /// for 的 init 段：类型声明或赋值（不消费分号，此处消费分号）。
    fn parse_for_init(&mut self) -> IdclResult<Stmt> {
        if let Some(Token::Ident(s)) = self.peek()
            && is_type_keyword(s)
        {
            return self.parse_var_or_expr_stmt();
        }
        // 赋值 name = expr;
        let name = self.expect_ident("for init")?;
        self.expect(&Token::Assign, "for init")?;
        let value = self.parse_expr()?;
        self.expect(&Token::Semicolon, "for init")?;
        Ok(Stmt::Assign { name, value })
    }

    /// for 的 step 段：`i++` / `i--` / `i = expr`（不带分号）。
    fn parse_for_step(&mut self) -> IdclResult<Stmt> {
        let name = self.expect_ident("for step")?;
        match self.peek() {
            Some(Token::PlusPlus) => {
                self.next();
                Ok(Stmt::Assign {
                    name: name.clone(),
                    value: Expr::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(Expr::Ident(name)),
                        right: Box::new(Expr::Literal(LiteralValue::Int(1))),
                    },
                })
            }
            Some(Token::MinusMinus) => {
                self.next();
                Ok(Stmt::Assign {
                    name: name.clone(),
                    value: Expr::Binary {
                        op: BinaryOp::Sub,
                        left: Box::new(Expr::Ident(name)),
                        right: Box::new(Expr::Literal(LiteralValue::Int(1))),
                    },
                })
            }
            Some(Token::Assign) => {
                self.next();
                let value = self.parse_expr()?;
                Ok(Stmt::Assign { name, value })
            }
            other => Err(IdclError::parse(format!(
                "for step 期望 ++/--/=，实际得到 {}",
                describe(other)
            ))),
        }
    }

    fn parse_return(&mut self) -> IdclResult<Stmt> {
        self.next(); // return
        if matches!(self.peek(), Some(Token::Semicolon)) {
            self.next();
            return Ok(Stmt::Return(None));
        }
        let expr = self.parse_expr()?;
        self.expect(&Token::Semicolon, "return")?;
        Ok(Stmt::Return(Some(expr)))
    }

    fn parse_try(&mut self) -> IdclResult<Stmt> {
        self.next(); // try
        self.expect(&Token::LBrace, "try 块")?;
        let body = self.parse_block()?;
        if !self.eat_ident_kw("catch") {
            return Err(IdclError::parse("try 缺少 catch"));
        }
        self.expect(&Token::LParen, "catch")?;
        // catch 支持两种形态：`catch (err)` 只有变量名；`catch (Exception e)` 类型名被忽略。
        let first = self.expect_ident("catch 变量")?;
        let catch_var = if matches!(self.peek(), Some(Token::RParen)) {
            first
        } else {
            self.expect_ident("catch 变量")?
        };
        self.expect(&Token::RParen, "catch")?;
        self.expect(&Token::LBrace, "catch 块")?;
        let catch_body = self.parse_block()?;
        Ok(Stmt::Try {
            body,
            catch_var,
            catch_body,
        })
    }
}
