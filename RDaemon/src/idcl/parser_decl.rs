// 顶层声明与类型注解解析。textually included into parser.rs（与 Parser 同模块）。

impl Parser {
    /// 顶层声明：event 处理器 / 函数 / 全局变量。
    fn parse_decl(&mut self) -> IdclResult<Decl> {
        if self.is_ident_kw("event") {
            return Ok(Decl::Event(self.parse_event_decl()?));
        }
        // 其余以类型开头：可能是函数或全局变量。先解析类型 + 名称，再看是否 '(' 区分。
        let type_ann = self.parse_type()?;
        let name = self.expect_ident("声明")?;
        if matches!(self.peek(), Some(Token::LParen)) {
            let (params, body) = self.parse_fn_rest()?;
            Ok(Decl::Function(FunctionDecl {
                name,
                params,
                return_type: type_ann,
                body,
            }))
        } else {
            self.expect(&Token::Assign, "全局变量声明")?;
            let init = self.parse_expr()?;
            self.expect(&Token::Semicolon, "全局变量声明")?;
            Ok(Decl::GlobalVar(VarDecl {
                type_ann,
                name,
                init,
            }))
        }
    }

    /// `event void name(params) { body }`。事件处理器返回类型固定 void。
    fn parse_event_decl(&mut self) -> IdclResult<FunctionDecl> {
        self.expect(&Token::Ident("event".to_string()), "事件声明")?;
        if !self.eat_ident_kw("void") {
            return Err(IdclError::parse("事件处理器返回类型必须为 void"));
        }
        let name = self.expect_ident("事件处理器名")?;
        let (params, body) = self.parse_fn_rest()?;
        Ok(FunctionDecl {
            name,
            params,
            return_type: TypeAnn::Void,
            body,
        })
    }

    /// 解析函数的 `(params) { body }` 部分。
    fn parse_fn_rest(&mut self) -> IdclResult<(Vec<Param>, Vec<Stmt>)> {
        self.expect(&Token::LParen, "参数列表")?;
        let params = self.parse_params()?;
        self.expect(&Token::LBrace, "函数体")?;
        let body = self.parse_block()?;
        Ok((params, body))
    }

    /// 解析形参列表（`(` 已消费，消费到 `)`）。
    fn parse_params(&mut self) -> IdclResult<Vec<Param>> {
        let mut params = Vec::new();
        if matches!(self.peek(), Some(Token::RParen)) {
            self.next();
            return Ok(params);
        }
        loop {
            let type_ann = self.parse_type()?;
            let name = self.expect_ident("形参名")?;
            params.push(Param { type_ann, name });
            match self.next() {
                Some(Token::Comma) => continue,
                Some(Token::RParen) => break,
                other => {
                    return Err(IdclError::parse(format!(
                        "形参列表：期望 ',' 或 ')'，实际得到 {}",
                        describe(other.as_ref())
                    )));
                }
            }
        }
        Ok(params)
    }

    /// 解析类型注解。支持基础类型与 List<T>/Map<K,V>/Set<T>/Record；`var` 待推导。
    fn parse_type(&mut self) -> IdclResult<TypeAnn> {
        let word = self.expect_ident("类型")?;
        let base = match word.as_str() {
            "int" => TypeAnn::Int,
            "long" => TypeAnn::Long,
            "float" => TypeAnn::Float,
            "double" => TypeAnn::Double,
            "boolean" => TypeAnn::Boolean,
            "String" => TypeAnn::String,
            "void" => TypeAnn::Void,
            "var" => TypeAnn::Var,
            "Record" => TypeAnn::Record,
            "List" => {
                let inner = self.parse_optional_generic_arg()?.unwrap_or(TypeAnn::Any);
                TypeAnn::List(Box::new(inner))
            }
            "Set" => {
                let inner = self.parse_optional_generic_arg()?.unwrap_or(TypeAnn::Any);
                TypeAnn::Set(Box::new(inner))
            }
            "Map" => {
                // 泛型可省略：裸 `Map` 视为 Map<Any, Any>。
                if matches!(self.peek(), Some(Token::Lt)) {
                    self.next();
                    let k = self.parse_type()?;
                    self.expect(&Token::Comma, "Map 泛型")?;
                    let v = self.parse_type()?;
                    self.expect(&Token::Gt, "Map 泛型")?;
                    TypeAnn::Map(Box::new(k), Box::new(v))
                } else {
                    TypeAnn::Map(Box::new(TypeAnn::Any), Box::new(TypeAnn::Any))
                }
            }
            other => {
                return Err(IdclError::parse(format!(
                    "未知类型 '{other}'（Phase A 不支持自定义类/接口）"
                )));
            }
        };
        Ok(base)
    }

    /// 解析可省略的单参数泛型 `<T>`；无 `<` 时返回 None（裸类型）。
    fn parse_optional_generic_arg(&mut self) -> IdclResult<Option<TypeAnn>> {
        if !matches!(self.peek(), Some(Token::Lt)) {
            return Ok(None);
        }
        self.next();
        let inner = self.parse_type()?;
        self.expect(&Token::Gt, "泛型参数")?;
        Ok(Some(inner))
    }
}
