//! SNMP 告警动作 DSL：一种受限的声明式语法，把"命中条件 → 执行动作"表达为纯文本规则，
//! 形如 `WHEN level >= ERROR AND source == "snmp" THEN email("ops@x.com"), escalate(after=15m)`。
//!
//! 安全边界（务必保持）：本 DSL **只能**在白名单字段上做比较、并触发一组**预定义**动作，
//! 绝不 eval 任意表达式、绝不执行外部命令、绝不访问文件系统。词法/语法/求值全为纯逻辑，
//! 无 I/O、无全局状态，可离线穷尽单测。执行动作的副作用由 alerter 侧的分发器承担，与本模块解耦。
//!
//! 语法（EBNF，关键字大小写不敏感）：
//! ```text
//! rule       := "WHEN" or_expr "THEN" action_list
//! or_expr    := and_expr ("OR" and_expr)*
//! and_expr   := primary ("AND" primary)*
//! primary    := comparison | "(" or_expr ")"
//! comparison := field cmp_op literal
//! cmp_op     := ">=" | "<=" | ">" | "<" | "==" | "!=" | "contains"
//! literal    := STRING | NUMBER | DURATION | BAREWORD
//! action_list:= action ("," action)*
//! action     := IDENT "(" arg_list? ")"
//! arg_list   := arg ("," arg)*
//! arg        := STRING | NUMBER | DURATION | IDENT "=" (STRING | NUMBER | DURATION | BAREWORD)
//! ```

/// 可比较的告警字段白名单。任何不在此集合的字段都会在解析期报错，杜绝任意字段访问。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// 告警级别（WARN/ERROR），按序数比较：WARN < ERROR。
    Level,
    /// 设备名（device_name，缺失时回落 source_name）。字符串字段。
    Device,
    /// 来源类型（source_type，如 "snmp"）。字符串字段。
    Source,
    /// 事件类型（event_type，即触发规则名）。字符串字段。
    Event,
    /// OID 名称（oid_name）。字符串字段。
    OidName,
    /// 观测值（formatted_value）。字符串字段，能解析为数值时也可参与数值比较。
    Value,
    /// 重复次数（repeat_count）。数值字段。
    Repeat,
    /// 持续时长秒数（(last_seen-first_seen)/1000）。数值字段。
    Duration,
}

/// 比较运算符。`Contains` 仅对字符串字段有意义（大小写不敏感子串匹配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Ge,
    Le,
    Gt,
    Lt,
    Eq,
    Ne,
    Contains,
}

/// 字面量：解析期区分字符串、数值与时长；BAREWORD（如 ERROR、snmp）统一并入 `Str`。
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    /// 引号字符串或裸词（级别名、来源名等）。
    Str(String),
    /// 数值字面量（如 3、0.5）。
    Num(f64),
    /// 时长字面量归一化后的秒数（如 15m → 900）。
    Duration(u64),
}

/// 条件表达式 AST。支持 AND/OR 组合与括号分组，叶子是单个字段比较。
#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    Compare {
        field: Field,
        op: CmpOp,
        value: Literal,
    },
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
}

/// 预定义动作白名单。参数在解析期即完成类型与必填校验，求值期不再解析文本。
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// 邮件通知，参数为收件地址。
    Email(String),
    /// Webhook 回调，参数为目标 URL。
    Webhook(String),
    /// 短信通知，参数为接收号码。
    Sms(String),
    /// 延迟升级：`after` 秒后升级给 `to`。
    Escalate { after_seconds: u64, to: String },
    /// 静默：在 `for_seconds` 内不再重复触发（0 表示本告警生命周期内静默）。
    Silence { for_seconds: u64 },
}

/// 一条完整规则：条件 + 命中后要执行的动作序列（至少一个）。
#[derive(Debug, Clone, PartialEq)]
pub struct ActionRule {
    pub condition: Condition,
    pub actions: Vec<Action>,
}

/// DSL 解析错误。统一携带人类可读的中文描述，供上层映射为 `AppError::BadRequest`。
#[derive(Debug, Clone, PartialEq)]
pub struct DslError {
    pub message: String,
}

impl DslError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for DslError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for DslError {}

type DslResult<T> = Result<T, DslError>;

/// 动作实参解析结果：位置参数（字面量序列）与具名参数（`key=value` 序列）两部分。
type ActionArgs = (Vec<Literal>, Vec<(String, Literal)>);

/// 求值上下文：告警的只读快照。字段与 `crate::domain::alerts::AlertRecord` 一一对应，
/// 由 alerter 在命中后组装。全部为借用/拷贝值，求值过程无副作用。
#[derive(Debug, Clone)]
pub struct AlertContext<'a> {
    /// 告警级别文本（"WARN"/"ERROR"）。
    pub level: &'a str,
    /// 设备名（缺失时上层回落为来源名）。
    pub device: &'a str,
    /// 来源类型（如 "snmp"）。
    pub source: &'a str,
    /// 事件类型（触发规则名）。
    pub event: &'a str,
    /// OID 名称。
    pub oid_name: &'a str,
    /// 观测值文本。
    pub value: &'a str,
    /// 重复次数。
    pub repeat: i64,
    /// 持续时长（秒）。
    pub duration_seconds: i64,
}

/// 级别序数：仅 WARN/ERROR 两级，未知级别归 0，保证比较全序且不 panic。
fn level_ordinal(level: &str) -> u8 {
    match level.trim().to_ascii_uppercase().as_str() {
        "WARN" => 1,
        "ERROR" => 2,
        _ => 0,
    }
}

// ===== 词法分析 =====

/// 词法单元。关键字（WHEN/THEN/AND/OR）在语法层按大小写不敏感的 `Ident` 识别。
#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Num(f64),
    Duration(u64),
    Ge,
    Le,
    Gt,
    Lt,
    EqEq,
    NotEq,
    Assign,
    LParen,
    RParen,
    Comma,
}

/// 把裸词/数字缓冲区归类为 `Num`、`Duration` 或 `Ident`。
/// 时长形如 `<非负整数><s|m|h|d>`；纯数字为 `Num`；其余为标识符/裸词。
fn classify_word(word: &str) -> Token {
    if let Ok(n) = word.parse::<f64>() {
        return Token::Num(n);
    }
    if let Some(seconds) = parse_duration(word) {
        return Token::Duration(seconds);
    }
    Token::Ident(word.to_string())
}

/// 解析时长字面量为秒；非法格式返回 None（由调用方决定是否报错）。
fn parse_duration(word: &str) -> Option<u64> {
    let bytes = word.as_bytes();
    let (unit, num_part) = bytes.split_last()?;
    if !num_part.iter().all(|b| b.is_ascii_digit()) || num_part.is_empty() {
        return None;
    }
    let value: u64 = word[..word.len() - 1].parse().ok()?;
    let factor = match unit.to_ascii_lowercase() {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86_400,
        _ => return None,
    };
    value.checked_mul(factor)
}

/// 将源文本切分为 Token 流。支持双引号字符串（含 `\"` `\\` 转义）、多字符运算符与裸词。
fn tokenize(input: &str) -> DslResult<Vec<Token>> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '"' => {
                let (s, next) = scan_string(&chars, i)?;
                tokens.push(Token::Str(s));
                i = next;
            }
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            ',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            '=' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::EqEq);
                    i += 2;
                } else {
                    tokens.push(Token::Assign);
                    i += 1;
                }
            }
            '!' => {
                if chars.get(i + 1) == Some(&'=') {
                    tokens.push(Token::NotEq);
                    i += 2;
                } else {
                    return Err(DslError::new("非法字符 '!'，应为 '!='"));
                }
            }
            '>' => {
                push_relational(&chars, &mut i, &mut tokens, Token::Ge, Token::Gt);
            }
            '<' => {
                push_relational(&chars, &mut i, &mut tokens, Token::Le, Token::Lt);
            }
            _ => {
                let (word, next) = scan_word(&chars, i);
                if word.is_empty() {
                    return Err(DslError::new(format!("非法字符 '{c}'")));
                }
                tokens.push(classify_word(&word));
                i = next;
            }
        }
    }
    Ok(tokens)
}

/// 从起始双引号处扫描字符串字面量，返回 (内容, 结束后下标)。支持 `\"` 与 `\\` 转义。
fn scan_string(chars: &[char], start: usize) -> DslResult<(String, usize)> {
    let mut i = start + 1; // 跳过起始 "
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
                _ => return Err(DslError::new("字符串中出现非法转义，仅支持 \\\" 与 \\\\")),
            },
            '"' => return Ok((out, i + 1)),
            '<' | '>' => return Err(DslError::new("字符串中不能出现尖括号")),
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    Err(DslError::new("字符串字面量缺少闭合双引号"))
}

/// 扫描裸词/数字：直到遇到空白或分隔符。返回 (词, 结束后下标)。
fn scan_word(chars: &[char], start: usize) -> (String, usize) {
    let mut i = start;
    let mut out = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || matches!(c, '(' | ')' | ',' | '=' | '!' | '>' | '<' | '"') {
            break;
        }
        out.push(c);
        i += 1;
    }
    (out, i)
}

/// 处理 `>`/`<` 的两字符（>=、<=）与单字符形态。
fn push_relational(chars: &[char], i: &mut usize, tokens: &mut Vec<Token>, two: Token, one: Token) {
    if chars.get(*i + 1) == Some(&'=') {
        tokens.push(two);
        *i += 2;
    } else {
        tokens.push(one);
        *i += 1;
    }
}

// ===== 语法分析（递归下降）=====

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

/// 解析一条完整规则文本为 `ActionRule`。这是本模块对外的唯一解析入口。
pub fn parse_rule(input: &str) -> DslResult<ActionRule> {
    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Err(DslError::new("规则为空"));
    }
    let mut parser = Parser { tokens, pos: 0 };
    let rule = parser.parse_rule()?;
    if parser.pos != parser.tokens.len() {
        return Err(DslError::new("规则结尾存在多余内容"));
    }
    Ok(rule)
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    /// 若下一个 Token 是大小写不敏感匹配 `kw` 的标识符则消费并返回 true。
    fn eat_keyword(&mut self, kw: &str) -> bool {
        if let Some(Token::Ident(s)) = self.peek()
            && s.eq_ignore_ascii_case(kw)
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn expect_keyword(&mut self, kw: &str) -> DslResult<()> {
        if self.eat_keyword(kw) {
            Ok(())
        } else {
            Err(DslError::new(format!("缺少关键字 {kw}")))
        }
    }

    fn parse_rule(&mut self) -> DslResult<ActionRule> {
        self.expect_keyword("WHEN")?;
        let condition = self.parse_or()?;
        self.expect_keyword("THEN")?;
        let actions = self.parse_action_list()?;
        Ok(ActionRule { condition, actions })
    }

    fn parse_or(&mut self) -> DslResult<Condition> {
        let mut left = self.parse_and()?;
        while self.eat_keyword("OR") {
            let right = self.parse_and()?;
            left = Condition::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> DslResult<Condition> {
        let mut left = self.parse_primary()?;
        while self.eat_keyword("AND") {
            let right = self.parse_primary()?;
            left = Condition::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_primary(&mut self) -> DslResult<Condition> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_or()?;
            match self.next() {
                Some(Token::RParen) => Ok(inner),
                _ => Err(DslError::new("括号未闭合，缺少 ')'")),
            }
        } else {
            self.parse_comparison()
        }
    }

    fn parse_comparison(&mut self) -> DslResult<Condition> {
        let field_word = match self.next() {
            Some(Token::Ident(s)) => s,
            other => {
                return Err(DslError::new(format!(
                    "期望字段名，实际得到 {}",
                    describe_token(other.as_ref())
                )));
            }
        };
        let field = resolve_field(&field_word)?;
        let op = self.parse_cmp_op()?;
        let value = self.parse_literal()?;
        check_field_op_value(field, op, &value)?;
        Ok(Condition::Compare { field, op, value })
    }

    fn parse_cmp_op(&mut self) -> DslResult<CmpOp> {
        // `contains` 是关键字形态的运算符，其余是符号 Token。
        if self.eat_keyword("contains") {
            return Ok(CmpOp::Contains);
        }
        match self.next() {
            Some(Token::Ge) => Ok(CmpOp::Ge),
            Some(Token::Le) => Ok(CmpOp::Le),
            Some(Token::Gt) => Ok(CmpOp::Gt),
            Some(Token::Lt) => Ok(CmpOp::Lt),
            Some(Token::EqEq) => Ok(CmpOp::Eq),
            Some(Token::NotEq) => Ok(CmpOp::Ne),
            other => Err(DslError::new(format!(
                "期望比较运算符，实际得到 {}",
                describe_token(other.as_ref())
            ))),
        }
    }

    fn parse_literal(&mut self) -> DslResult<Literal> {
        match self.next() {
            Some(Token::Str(s)) => Ok(Literal::Str(s)),
            Some(Token::Num(n)) => Ok(Literal::Num(n)),
            Some(Token::Duration(d)) => Ok(Literal::Duration(d)),
            Some(Token::Ident(s)) => Ok(Literal::Str(s)),
            other => Err(DslError::new(format!(
                "期望字面量，实际得到 {}",
                describe_token(other.as_ref())
            ))),
        }
    }

    fn parse_action_list(&mut self) -> DslResult<Vec<Action>> {
        let mut actions = vec![self.parse_action()?];
        while matches!(self.peek(), Some(Token::Comma)) {
            self.next();
            actions.push(self.parse_action()?);
        }
        Ok(actions)
    }

    fn parse_action(&mut self) -> DslResult<Action> {
        let name = match self.next() {
            Some(Token::Ident(s)) => s,
            other => {
                return Err(DslError::new(format!(
                    "期望动作名，实际得到 {}",
                    describe_token(other.as_ref())
                )));
            }
        };
        match self.next() {
            Some(Token::LParen) => {}
            _ => return Err(DslError::new(format!("动作 {name} 缺少 '('"))),
        }
        let (positional, named) = self.parse_args()?;
        build_action(&name, positional, named)
    }

    /// 解析动作实参，区分位置参数（字面量）与具名参数（`key=value`）。
    fn parse_args(&mut self) -> DslResult<ActionArgs> {
        let mut positional = Vec::new();
        let mut named = Vec::new();
        if matches!(self.peek(), Some(Token::RParen)) {
            self.next();
            return Ok((positional, named));
        }
        loop {
            // 具名参数：Ident '=' literal；否则为位置字面量。
            if let Some(Token::Ident(key)) = self.peek().cloned()
                && matches!(self.tokens.get(self.pos + 1), Some(Token::Assign))
            {
                self.pos += 2; // 跳过 key 与 '='
                let value = self.parse_literal()?;
                named.push((key, value));
            } else {
                positional.push(self.parse_literal()?);
            }
            match self.next() {
                Some(Token::Comma) => continue,
                Some(Token::RParen) => break,
                other => {
                    return Err(DslError::new(format!(
                        "动作参数后期望 ',' 或 ')'，实际得到 {}",
                        describe_token(other.as_ref())
                    )));
                }
            }
        }
        Ok((positional, named))
    }
}

// ===== 解析期语义校验 =====

/// 字段名（大小写不敏感）→ `Field`。支持 `oid.name`/`oid.value` 点式别名。
fn resolve_field(word: &str) -> DslResult<Field> {
    let lower = word.to_ascii_lowercase();
    let field = match lower.as_str() {
        "level" => Field::Level,
        "device" => Field::Device,
        "source" => Field::Source,
        "event" => Field::Event,
        "oid" | "oid.name" => Field::OidName,
        "oid.value" => Field::Value,
        "value" => Field::Value,
        "repeat" => Field::Repeat,
        "duration" => Field::Duration,
        _ => {
            return Err(DslError::new(format!(
                "未知字段 '{word}'，仅支持 level/device/source/event/oid/value/repeat/duration"
            )));
        }
    };
    Ok(field)
}

/// 是否为数值字段（含 level 的序数比较）。字符串字段不允许 <、> 等序关系运算。
fn is_ordered_field(field: Field) -> bool {
    matches!(field, Field::Level | Field::Repeat | Field::Duration)
}

/// 校验字段/运算符/字面量三者的类型相容性，在解析期尽早拒绝无意义组合。
fn check_field_op_value(field: Field, op: CmpOp, value: &Literal) -> DslResult<()> {
    // contains 仅用于字符串字段。
    if op == CmpOp::Contains && is_ordered_field(field) {
        return Err(DslError::new("contains 仅适用于字符串字段"));
    }
    // 数值/时长字段的序关系需要数值字面量；level 例外，用裸词级别名。
    let ordered = matches!(op, CmpOp::Ge | CmpOp::Le | CmpOp::Gt | CmpOp::Lt);
    if ordered
        && matches!(
            field,
            Field::Device | Field::Source | Field::Event | Field::OidName
        )
    {
        return Err(DslError::new("字符串字段不支持 <、>、<=、>= 比较"));
    }
    if matches!(field, Field::Repeat | Field::Duration) && matches!(value, Literal::Str(_)) {
        return Err(DslError::new("repeat/duration 字段需与数值或时长比较"));
    }
    Ok(())
}

/// 生成 Token 的中文描述，用于报错信息。
fn describe_token(token: Option<&Token>) -> String {
    match token {
        None => "输入结束".to_string(),
        Some(Token::Ident(s)) => format!("标识符 '{s}'"),
        Some(Token::Str(s)) => format!("字符串 \"{s}\""),
        Some(Token::Num(n)) => format!("数字 {n}"),
        Some(Token::Duration(d)) => format!("时长 {d}s"),
        Some(other) => format!("符号 {other:?}"),
    }
}

/// 依据动作名与实参构造强类型 `Action`，在解析期完成必填/类型/多余参数校验。
fn build_action(
    name: &str,
    positional: Vec<Literal>,
    named: Vec<(String, Literal)>,
) -> DslResult<Action> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "email" => Ok(Action::Email(single_string_arg(
            "email",
            &positional,
            &named,
        )?)),
        "webhook" => Ok(Action::Webhook(single_string_arg(
            "webhook",
            &positional,
            &named,
        )?)),
        "sms" => Ok(Action::Sms(single_string_arg("sms", &positional, &named)?)),
        "escalate" => build_escalate(positional, named),
        "silence" => build_silence(positional, named),
        _ => Err(DslError::new(format!(
            "未知动作 '{name}'，仅支持 email/webhook/sms/escalate/silence"
        ))),
    }
}

/// 校验"恰好一个字符串位置参数、无具名参数"的动作（email/webhook/sms）。
fn single_string_arg(
    action: &str,
    positional: &[Literal],
    named: &[(String, Literal)],
) -> DslResult<String> {
    if !named.is_empty() {
        return Err(DslError::new(format!("{action} 不接受具名参数")));
    }
    match positional {
        [Literal::Str(s)] => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(DslError::new(format!("{action} 参数不能为空")));
            }
            Ok(trimmed.to_string())
        }
        [_] => Err(DslError::new(format!("{action} 参数必须为字符串"))),
        _ => Err(DslError::new(format!("{action} 需要且仅需要一个参数"))),
    }
}

/// `escalate(after=<时长>, to=<字符串>)`：两者均为必填具名参数，不接受位置参数。
fn build_escalate(positional: Vec<Literal>, named: Vec<(String, Literal)>) -> DslResult<Action> {
    if !positional.is_empty() {
        return Err(DslError::new("escalate 仅接受具名参数 after= 与 to="));
    }
    let mut after_seconds: Option<u64> = None;
    let mut to: Option<String> = None;
    for (key, value) in named {
        match key.to_ascii_lowercase().as_str() {
            "after" => match value {
                Literal::Duration(d) => after_seconds = Some(d),
                _ => return Err(DslError::new("escalate 的 after 必须为时长，如 15m")),
            },
            "to" => match value {
                Literal::Str(s) if !s.trim().is_empty() => to = Some(s.trim().to_string()),
                _ => return Err(DslError::new("escalate 的 to 必须为非空字符串")),
            },
            other => return Err(DslError::new(format!("escalate 不支持参数 '{other}'"))),
        }
    }
    match (after_seconds, to) {
        (Some(after_seconds), Some(to)) => Ok(Action::Escalate { after_seconds, to }),
        _ => Err(DslError::new("escalate 需同时提供 after= 与 to=")),
    }
}

/// `silence()` 或 `silence(for=<时长>)`：可选时长，缺省 0 表示本告警生命周期内静默。
fn build_silence(positional: Vec<Literal>, named: Vec<(String, Literal)>) -> DslResult<Action> {
    if !positional.is_empty() {
        return Err(DslError::new("silence 仅接受可选具名参数 for="));
    }
    let mut for_seconds: u64 = 0;
    for (key, value) in named {
        match key.to_ascii_lowercase().as_str() {
            "for" => match value {
                Literal::Duration(d) => for_seconds = d,
                _ => return Err(DslError::new("silence 的 for 必须为时长，如 30m")),
            },
            other => return Err(DslError::new(format!("silence 不支持参数 '{other}'"))),
        }
    }
    Ok(Action::Silence { for_seconds })
}

// ===== 求值 =====

impl ActionRule {
    /// 在给定告警上下文下判断规则条件是否命中。求值纯逻辑、无副作用、不会 panic。
    pub fn matches(&self, ctx: &AlertContext<'_>) -> bool {
        eval_condition(&self.condition, ctx)
    }
}

fn eval_condition(cond: &Condition, ctx: &AlertContext<'_>) -> bool {
    match cond {
        Condition::And(a, b) => eval_condition(a, ctx) && eval_condition(b, ctx),
        Condition::Or(a, b) => eval_condition(a, ctx) || eval_condition(b, ctx),
        Condition::Compare { field, op, value } => eval_compare(*field, *op, value, ctx),
    }
}

fn eval_compare(field: Field, op: CmpOp, value: &Literal, ctx: &AlertContext<'_>) -> bool {
    match field {
        Field::Level => {
            let lhs = level_ordinal(ctx.level) as f64;
            let rhs = level_ordinal(&literal_as_string(value)) as f64;
            numeric_cmp(op, lhs, rhs)
        }
        Field::Repeat => number_field_cmp(op, ctx.repeat as f64, value),
        Field::Duration => number_field_cmp(op, ctx.duration_seconds as f64, value),
        Field::Device => string_cmp(op, ctx.device, value),
        Field::Source => string_cmp(op, ctx.source, value),
        Field::Event => string_cmp(op, ctx.event, value),
        Field::OidName => string_cmp(op, ctx.oid_name, value),
        Field::Value => value_field_cmp(op, ctx.value, value),
    }
}

/// 字面量转字符串（用于 level 名与字符串字段比较）。
fn literal_as_string(value: &Literal) -> String {
    match value {
        Literal::Str(s) => s.clone(),
        Literal::Num(n) => format_number(*n),
        Literal::Duration(d) => d.to_string(),
    }
}

/// 字面量转数值（用于数值字段）。字符串能解析则解析，否则 None。
fn literal_as_number(value: &Literal) -> Option<f64> {
    match value {
        Literal::Num(n) => Some(*n),
        Literal::Duration(d) => Some(*d as f64),
        Literal::Str(s) => s.trim().parse::<f64>().ok(),
    }
}

/// 数值比较；`contains` 在数值语境下无意义，返回 false。
fn numeric_cmp(op: CmpOp, lhs: f64, rhs: f64) -> bool {
    match op {
        CmpOp::Ge => lhs >= rhs,
        CmpOp::Le => lhs <= rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Lt => lhs < rhs,
        CmpOp::Eq => (lhs - rhs).abs() < f64::EPSILON,
        CmpOp::Ne => (lhs - rhs).abs() >= f64::EPSILON,
        CmpOp::Contains => false,
    }
}

/// repeat/duration 字段：右值必须可解析为数值，否则视为不匹配。
fn number_field_cmp(op: CmpOp, lhs: f64, value: &Literal) -> bool {
    match literal_as_number(value) {
        Some(rhs) => numeric_cmp(op, lhs, rhs),
        None => false,
    }
}

/// 字符串字段比较：eq/ne 大小写不敏感全等，contains 大小写不敏感子串，序关系不支持。
fn string_cmp(op: CmpOp, lhs: &str, value: &Literal) -> bool {
    let rhs = literal_as_string(value);
    let lhs_l = lhs.to_ascii_lowercase();
    let rhs_l = rhs.to_ascii_lowercase();
    match op {
        CmpOp::Eq => lhs_l == rhs_l,
        CmpOp::Ne => lhs_l != rhs_l,
        CmpOp::Contains => lhs_l.contains(&rhs_l),
        _ => false,
    }
}

/// value 字段：数值语境（右值为数字/时长或可解析）走数值比较，否则退化为字符串比较。
fn value_field_cmp(op: CmpOp, lhs: &str, value: &Literal) -> bool {
    let numeric = matches!(value, Literal::Num(_) | Literal::Duration(_))
        || matches!(op, CmpOp::Ge | CmpOp::Le | CmpOp::Gt | CmpOp::Lt);
    if numeric {
        match (lhs.trim().parse::<f64>().ok(), literal_as_number(value)) {
            (Some(l), Some(r)) => return numeric_cmp(op, l, r),
            _ => return false,
        }
    }
    string_cmp(op, lhs, value)
}

/// 数字格式化：整数不带小数点，其余保留原样，避免 `3.0` 与 `"3"` 比较失配。
fn format_number(n: f64) -> String {
    if n.fract() == 0.0 && n.is_finite() {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> AlertContext<'static> {
        AlertContext {
            level: "ERROR",
            device: "core-switch-01",
            source: "snmp",
            event: "接口状态异常",
            oid_name: "ifOperStatus",
            value: "2",
            repeat: 5,
            duration_seconds: 900,
        }
    }

    #[test]
    fn parses_user_blueprint_example() {
        let rule = parse_rule(
            "WHEN level >= ERROR AND source == \"snmp\" AND oid.name contains \"ifOperStatus\" \
             AND repeat >= 3 THEN email(\"ops@x.com\"), webhook(\"https://hooks.x.com/alarm\"), \
             escalate(after=15m, to=\"manager@x.com\")",
        )
        .expect("蓝图示例应解析成功");
        assert_eq!(rule.actions.len(), 3);
        assert_eq!(rule.actions[0], Action::Email("ops@x.com".to_string()));
        assert_eq!(
            rule.actions[1],
            Action::Webhook("https://hooks.x.com/alarm".to_string())
        );
        assert_eq!(
            rule.actions[2],
            Action::Escalate {
                after_seconds: 900,
                to: "manager@x.com".to_string(),
            }
        );
        assert!(rule.matches(&ctx()));
    }

    #[test]
    fn duration_units_normalize_to_seconds() {
        assert_eq!(parse_duration("30s"), Some(30));
        assert_eq!(parse_duration("15m"), Some(900));
        assert_eq!(parse_duration("2h"), Some(7200));
        assert_eq!(parse_duration("1d"), Some(86_400));
        assert_eq!(parse_duration("15"), None);
        assert_eq!(parse_duration("mm"), None);
        assert_eq!(parse_duration("m"), None);
    }

    #[test]
    fn level_ordinal_is_total() {
        assert_eq!(level_ordinal("WARN"), 1);
        assert_eq!(level_ordinal("error"), 2);
        assert_eq!(level_ordinal("INFO"), 0);
    }

    #[test]
    fn keywords_and_fields_are_case_insensitive() {
        let rule = parse_rule("when LEVEL >= warn then silence()").expect("大小写不敏感");
        assert!(rule.matches(&ctx()));
        assert_eq!(rule.actions[0], Action::Silence { for_seconds: 0 });
    }

    #[test]
    fn or_and_parentheses_precedence() {
        // (level == WARN OR repeat >= 3) AND source == snmp
        let rule =
            parse_rule("WHEN (level == WARN OR repeat >= 3) AND source == snmp THEN silence()")
                .expect("括号分组");
        assert!(rule.matches(&ctx())); // repeat=5>=3 且 source=snmp
    }

    #[test]
    fn string_contains_is_case_insensitive() {
        let rule = parse_rule("WHEN oid.name contains \"operstatus\" THEN silence()").unwrap();
        assert!(rule.matches(&ctx()));
    }

    #[test]
    fn silence_with_duration_and_escalate_named_args() {
        let rule = parse_rule("WHEN repeat >= 1 THEN silence(for=30m)").unwrap();
        assert_eq!(rule.actions[0], Action::Silence { for_seconds: 1800 });
    }

    #[test]
    fn condition_not_matching_returns_false() {
        // 上下文 repeat=5，要求 >=10，不命中。
        let rule = parse_rule("WHEN repeat >= 10 THEN silence()").unwrap();
        assert!(!rule.matches(&ctx()));
    }

    #[test]
    fn and_short_circuits_on_false_branch() {
        // source==snmp 为真，但 level==WARN 为假（ctx 为 ERROR），AND 整体不命中。
        let rule = parse_rule("WHEN source == snmp AND level == WARN THEN silence()").unwrap();
        assert!(!rule.matches(&ctx()));
    }

    #[test]
    fn rejects_unknown_field() {
        let err = parse_rule("WHEN foobar == 1 THEN silence()").unwrap_err();
        assert!(err.message.contains("未知字段"));
    }

    #[test]
    fn rejects_unknown_action() {
        let err = parse_rule("WHEN repeat >= 1 THEN reboot()").unwrap_err();
        assert!(err.message.contains("未知动作"));
    }

    #[test]
    fn rejects_missing_then() {
        let err = parse_rule("WHEN repeat >= 1 silence()").unwrap_err();
        assert!(err.message.contains("THEN"));
    }

    #[test]
    fn rejects_contains_on_numeric_field() {
        let err = parse_rule("WHEN repeat contains \"3\" THEN silence()").unwrap_err();
        assert!(err.message.contains("contains"));
    }

    #[test]
    fn rejects_ordering_on_string_field() {
        let err = parse_rule("WHEN source >= \"snmp\" THEN silence()").unwrap_err();
        assert!(err.message.contains("字符串字段"));
    }

    #[test]
    fn rejects_escalate_missing_required_arg() {
        let err = parse_rule("WHEN repeat >= 1 THEN escalate(after=15m)").unwrap_err();
        assert!(err.message.contains("after= 与 to="));
    }

    #[test]
    fn rejects_email_without_arg() {
        let err = parse_rule("WHEN repeat >= 1 THEN email()").unwrap_err();
        assert!(err.message.contains("email"));
    }

    #[test]
    fn rejects_unclosed_string() {
        let err = parse_rule("WHEN source == \"snmp THEN silence()").unwrap_err();
        assert!(err.message.contains("闭合双引号"));
    }

    #[test]
    fn rejects_empty_rule() {
        assert!(parse_rule("   ").unwrap_err().message.contains("为空"));
    }

    #[test]
    fn rejects_trailing_garbage() {
        let err = parse_rule("WHEN repeat >= 1 THEN silence() extra").unwrap_err();
        assert!(err.message.contains("多余内容"));
    }

    #[test]
    fn value_field_numeric_and_string_paths() {
        // value="2"，数值比较 >=2 命中。
        let numeric = parse_rule("WHEN value >= 2 THEN silence()").unwrap();
        assert!(numeric.matches(&ctx()));
        // value 字符串等值比较。
        let textual = parse_rule("WHEN value == \"2\" THEN silence()").unwrap();
        assert!(textual.matches(&ctx()));
    }
}
