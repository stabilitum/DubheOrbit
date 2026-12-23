//! IDCL 词法分析器：源码 → Token 流。支持类 C/Java 词法：标识符/关键字、整数/浮点、
//! 双引号字符串（含转义）、多字符运算符、`//` 行注释与 `/* */` 块注释。纯函数、无 I/O。

use crate::idcl::error::{IdclError, IdclResult};

/// 词法单元。关键字与标识符统一为 `Ident`，由 parser 按语义识别；运算符各自成 Token。
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // 字面量与标识符
    Ident(String),
    Int(i64),
    Double(f64),
    Str(String),
    // 分隔符
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    Dot,
    // 运算符
    Assign,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    EqEq,
    NotEq,
    Gt,
    Lt,
    Ge,
    Le,
    AndAnd,
    OrOr,
    Not,
    Arrow, // ->
    // 自增/自减（for 循环常用）
    PlusPlus,
    MinusMinus,
}

/// 词法分析入口。返回 Token 序列（不含注释与空白）。
pub fn tokenize(input: &str) -> IdclResult<Vec<Token>> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // 注释
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            i = skip_line_comment(&chars, i);
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i = skip_block_comment(&chars, i)?;
            continue;
        }
        if c == '"' {
            let (s, next) = scan_string(&chars, i)?;
            tokens.push(Token::Str(s));
            i = next;
            continue;
        }
        if c.is_ascii_digit() {
            let (tok, next) = scan_number(&chars, i)?;
            tokens.push(tok);
            i = next;
            continue;
        }
        if is_ident_start(c) {
            let (word, next) = scan_ident(&chars, i);
            tokens.push(Token::Ident(word));
            i = next;
            continue;
        }
        // 运算符与分隔符
        let (tok, next) = scan_operator(&chars, i)?;
        tokens.push(tok);
        i = next;
    }
    Ok(tokens)
}

fn skip_line_comment(chars: &[char], start: usize) -> usize {
    let mut i = start + 2;
    while i < chars.len() && chars[i] != '\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(chars: &[char], start: usize) -> IdclResult<usize> {
    let mut i = start + 2;
    while i < chars.len() {
        if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
            return Ok(i + 2);
        }
        i += 1;
    }
    Err(IdclError::lex("块注释缺少闭合 '*/'"))
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// 扫描标识符/关键字：字母或下划线开头，后续字母/数字/下划线。
fn scan_ident(chars: &[char], start: usize) -> (String, usize) {
    let mut i = start;
    let mut out = String::new();
    while i < chars.len() && is_ident_continue(chars[i]) {
        out.push(chars[i]);
        i += 1;
    }
    (out, i)
}

/// 扫描数字：连续数字为整数；含 `.` 或 `e/E` 指数则为浮点。末尾可带 `f`/`L` 后缀（忽略语义，
/// 统一归 Double/Int）。返回 (Token, 结束下标)。
fn scan_number(chars: &[char], start: usize) -> IdclResult<(Token, usize)> {
    let mut i = start;
    let mut is_float = false;
    let mut buf = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            buf.push(c);
            i += 1;
        } else if c == '.' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()) {
            is_float = true;
            buf.push(c);
            i += 1;
        } else if c == 'e' || c == 'E' {
            is_float = true;
            buf.push(c);
            i += 1;
            if matches!(chars.get(i), Some('+') | Some('-')) {
                buf.push(chars[i]);
                i += 1;
            }
        } else {
            break;
        }
    }
    // 可选后缀
    match chars.get(i) {
        Some('f') | Some('F') => {
            is_float = true;
            i += 1;
        }
        Some('L') | Some('l') => {
            i += 1;
        }
        _ => {}
    }
    if is_float {
        let n: f64 = buf
            .parse()
            .map_err(|_| IdclError::lex(format!("非法浮点字面量 '{buf}'")))?;
        Ok((Token::Double(n), i))
    } else {
        let n: i64 = buf
            .parse()
            .map_err(|_| IdclError::lex(format!("整数字面量溢出或非法 '{buf}'")))?;
        Ok((Token::Int(n), i))
    }
}

/// 从起始双引号扫描字符串字面量，支持 `\"` `\\` `\n` `\t` 转义。
fn scan_string(chars: &[char], start: usize) -> IdclResult<(String, usize)> {
    let mut i = start + 1;
    let mut out = String::new();
    while i < chars.len() {
        match chars[i] {
            '\\' => match chars.get(i + 1) {
                Some('"') => {
                    out.push('"');
                    i += 2;
                }
                Some('\\') => {
                    out.push('\\');
                    i += 2;
                }
                Some('n') => {
                    out.push('\n');
                    i += 2;
                }
                Some('t') => {
                    out.push('\t');
                    i += 2;
                }
                _ => return Err(IdclError::lex("字符串中非法转义，仅支持 \\\" \\\\ \\n \\t")),
            },
            '"' => return Ok((out, i + 1)),
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    Err(IdclError::lex("字符串字面量缺少闭合双引号"))
}

/// 扫描运算符/分隔符（含多字符）。返回 (Token, 结束下标)。
fn scan_operator(chars: &[char], i: usize) -> IdclResult<(Token, usize)> {
    let c = chars[i];
    let next = chars.get(i + 1).copied();
    let two = |tok: Token| Ok((tok, i + 2));
    let one = |tok: Token| Ok((tok, i + 1));
    match (c, next) {
        ('=', Some('=')) => two(Token::EqEq),
        ('!', Some('=')) => two(Token::NotEq),
        ('>', Some('=')) => two(Token::Ge),
        ('<', Some('=')) => two(Token::Le),
        ('&', Some('&')) => two(Token::AndAnd),
        ('|', Some('|')) => two(Token::OrOr),
        ('-', Some('>')) => two(Token::Arrow),
        ('+', Some('+')) => two(Token::PlusPlus),
        ('-', Some('-')) => two(Token::MinusMinus),
        ('=', _) => one(Token::Assign),
        ('+', _) => one(Token::Plus),
        ('-', _) => one(Token::Minus),
        ('*', _) => one(Token::Star),
        ('/', _) => one(Token::Slash),
        ('%', _) => one(Token::Percent),
        ('>', _) => one(Token::Gt),
        ('<', _) => one(Token::Lt),
        ('!', _) => one(Token::Not),
        ('(', _) => one(Token::LParen),
        (')', _) => one(Token::RParen),
        ('{', _) => one(Token::LBrace),
        ('}', _) => one(Token::RBrace),
        ('[', _) => one(Token::LBracket),
        (']', _) => one(Token::RBracket),
        (',', _) => one(Token::Comma),
        (';', _) => one(Token::Semicolon),
        (':', _) => one(Token::Colon),
        ('.', _) => one(Token::Dot),
        _ => Err(IdclError::lex(format!("非法字符 '{c}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_var_decl() {
        let toks = tokenize("int x = 42;").unwrap();
        assert_eq!(
            toks,
            vec![
                Token::Ident("int".to_string()),
                Token::Ident("x".to_string()),
                Token::Assign,
                Token::Int(42),
                Token::Semicolon,
            ]
        );
    }

    #[test]
    fn tokenizes_string_with_escapes() {
        let toks = tokenize(r#""a\"b\n""#).unwrap();
        assert_eq!(toks, vec![Token::Str("a\"b\n".to_string())]);
    }

    #[test]
    fn tokenizes_operators() {
        let toks = tokenize(">= == != && || -> ++").unwrap();
        assert_eq!(
            toks,
            vec![
                Token::Ge,
                Token::EqEq,
                Token::NotEq,
                Token::AndAnd,
                Token::OrOr,
                Token::Arrow,
                Token::PlusPlus,
            ]
        );
    }

    #[test]
    fn skips_comments() {
        let toks = tokenize("x // line\n/* block */ y").unwrap();
        assert_eq!(
            toks,
            vec![Token::Ident("x".to_string()), Token::Ident("y".to_string())]
        );
    }

    #[test]
    fn tokenizes_float_and_suffixes() {
        assert_eq!(tokenize("3.25").unwrap(), vec![Token::Double(3.25)]);
        assert_eq!(tokenize("2.5e-3").unwrap(), vec![Token::Double(2.5e-3)]);
        assert_eq!(tokenize("100L").unwrap(), vec![Token::Int(100)]);
        assert_eq!(tokenize("1.0f").unwrap(), vec![Token::Double(1.0)]);
    }

    #[test]
    fn rejects_unclosed_string() {
        let err = tokenize(r#""abc"#).unwrap_err();
        assert!(err.message.contains("闭合双引号"));
    }

    #[test]
    fn rejects_unclosed_block_comment() {
        let err = tokenize("/* unclosed").unwrap_err();
        assert!(err.message.contains("*/"));
    }
}
