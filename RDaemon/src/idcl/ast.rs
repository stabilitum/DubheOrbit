//! IDCL 抽象语法树（Phase A）。程序由顶层声明（函数、事件处理器、变量）组成。
//! 语句与表达式分离；表达式携带足够信息供类型检查与求值。不含 OOP（class/interface）节点——
//! Phase A 明确不做（见 wiki IDCL-Language-Spec.md 第 7 节）。

/// 类型注解。`Var` 表示 `var` 声明的待推导类型；`Any` 用于 stdlib 动态返回（如 db.query 的行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeAnn {
    Int,
    Long,
    Float,
    Double,
    Boolean,
    String,
    Void,
    Var,
    Any,
    List(Box<TypeAnn>),
    Map(Box<TypeAnn>, Box<TypeAnn>),
    Set(Box<TypeAnn>),
    Record,
}

/// 一个完整程序：顶层声明序列。
#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub decls: Vec<Decl>,
}

/// 顶层声明。
#[derive(Debug, Clone, PartialEq)]
pub enum Decl {
    /// 命名函数：`<ret> name(params) { body }`。
    Function(FunctionDecl),
    /// 事件处理器：`event void name(params) { body }`。
    Event(FunctionDecl),
    /// 顶层变量（全局，脚本执行期只读初始化）。
    GlobalVar(VarDecl),
}

/// 函数/事件处理器声明。事件处理器返回类型固定 void，由 parser 保证。
#[derive(Debug, Clone, PartialEq)]
pub struct FunctionDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: TypeAnn,
    pub body: Vec<Stmt>,
}

/// 形参：类型 + 名称。
#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub type_ann: TypeAnn,
    pub name: String,
}

/// 变量声明。
#[derive(Debug, Clone, PartialEq)]
pub struct VarDecl {
    pub type_ann: TypeAnn,
    pub name: String,
    pub init: Expr,
}

/// 语句。
#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Var(VarDecl),
    /// 赋值：`name = expr`。
    Assign {
        name: String,
        value: Expr,
    },
    /// 表达式语句（如函数调用）。
    Expr(Expr),
    If {
        cond: Expr,
        then_branch: Vec<Stmt>,
        else_branch: Option<Vec<Stmt>>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    /// do-while：先执行一次 body 再判 cond。
    DoWhile {
        body: Vec<Stmt>,
        cond: Expr,
    },
    For {
        init: Box<Option<Stmt>>,
        cond: Option<Expr>,
        step: Box<Option<Stmt>>,
        body: Vec<Stmt>,
    },
    Return(Option<Expr>),
    Break,
    Continue,
    /// try/catch：捕获运行期异常，绑定到 `catch_var`。
    Try {
        body: Vec<Stmt>,
        catch_var: String,
        catch_body: Vec<Stmt>,
    },
    /// throw：抛出一个字符串消息的异常。
    Throw(Expr),
}

/// 表达式。
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// 字面量。
    Literal(LiteralValue),
    /// 变量引用。
    Ident(String),
    /// 一元运算：`-x`、`!x`。
    Unary { op: UnaryOp, expr: Box<Expr> },
    /// 二元运算。
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    /// 函数调用：`name(args)` 或模块函数 `module.func(args)`（module 为 None 时是本地函数）。
    Call {
        module: Option<String>,
        name: String,
        args: Vec<Expr>,
    },
    /// 方法调用：`receiver.method(args)`（如 list.filter，字符串方法等）。
    MethodCall {
        receiver: Box<Expr>,
        method: String,
        args: Vec<Expr>,
    },
    /// 成员访问：`record.field`。
    Member { object: Box<Expr>, field: String },
    /// 索引：`list[i]`。
    Index { object: Box<Expr>, index: Box<Expr> },
    /// 列表字面量：`[a, b, c]`。
    ListLit(Vec<Expr>),
    /// 映射/Record 字面量：`{k: v, ...}`。
    MapLit(Vec<(Expr, Expr)>),
    /// Lambda：`(params) -> { body }`。
    Lambda { params: Vec<Param>, body: Vec<Stmt> },
}

/// 字面量值。
#[derive(Debug, Clone, PartialEq)]
pub enum LiteralValue {
    Int(i64),
    Double(f64),
    Bool(bool),
    Str(String),
    Null,
}

/// 一元运算符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

/// 二元运算符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    And,
    Or,
}
