//! IDCL 递归下降 parser：Token 流 → AST。语法见 wiki IDCL-Language-Spec.md。
//! 运算符优先级（低→高）：|| → && → 相等 → 关系 → 加减 → 乘除模 → 一元 → 后缀（调用/成员/索引）。

use crate::idcl::ast::*;
use crate::idcl::error::{IdclError, IdclResult};
use crate::idcl::lexer::Token;

/// 保留关键字集合。用作类型名/控制流的标识符不能作为变量名（部分）；此处仅用于类型解析判定。
const TYPE_KEYWORDS: &[&str] = &[
    "int", "long", "float", "double", "boolean", "char", "String", "void", "var", "List", "Map",
    "Set", "Record",
];

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

/// 解析入口：Token 流 → Program。
pub fn parse(tokens: Vec<Token>) -> IdclResult<Program> {
    let mut parser = Parser { tokens, pos: 0 };
    let mut decls = Vec::new();
    while parser.peek().is_some() {
        decls.push(parser.parse_decl()?);
    }
    Ok(Program { decls })
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: &Token, ctx: &str) -> IdclResult<()> {
        match self.next() {
            Some(ref t) if t == expected => Ok(()),
            other => Err(IdclError::parse(format!(
                "{ctx}：期望 {expected:?}，实际得到 {}",
                describe(other.as_ref())
            ))),
        }
    }

    /// 消费一个标识符 Token，返回其名称。
    fn expect_ident(&mut self, ctx: &str) -> IdclResult<String> {
        match self.next() {
            Some(Token::Ident(s)) => Ok(s),
            other => Err(IdclError::parse(format!(
                "{ctx}：期望标识符，实际得到 {}",
                describe(other.as_ref())
            ))),
        }
    }

    /// 若下一个是与 `kw` 相等的标识符则消费并返回 true。IDCL 关键字大小写敏感（类 Java）。
    fn eat_ident_kw(&mut self, kw: &str) -> bool {
        if let Some(Token::Ident(s)) = self.peek()
            && s == kw
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn is_ident_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token::Ident(s)) if s == kw)
    }
}

/// 生成 Token 的中文描述，用于报错。
fn describe(token: Option<&Token>) -> String {
    match token {
        None => "输入结束".to_string(),
        Some(Token::Ident(s)) => format!("标识符 '{s}'"),
        Some(Token::Str(s)) => format!("字符串 \"{s}\""),
        Some(Token::Int(n)) => format!("整数 {n}"),
        Some(Token::Double(n)) => format!("浮点 {n}"),
        Some(other) => format!("符号 {other:?}"),
    }
}

/// 是否为类型关键字（用于区分变量声明与其他语句）。
fn is_type_keyword(word: &str) -> bool {
    TYPE_KEYWORDS.contains(&word)
}

include!("parser_decl.rs");
include!("parser_stmt.rs");
include!("parser_expr.rs");
