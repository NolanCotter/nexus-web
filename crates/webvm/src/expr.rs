//! A tiny, total expression language for WebVM apps.
//!
//! Apps do not ship code the host executes directly (no WASM/JS, no
//! untrusted native code): an `App` component's `props` may carry an
//! `expr` string in this language, and [`eval`] interprets it under a
//! step budget. The language has no loops, no assignment, no function
//! definitions, and no I/O of its own — the only effects are the three
//! allowlisted host calls (`notify`, `store_get`, `store_put`), which
//! the caller services (and capability-checks) through the `host`
//! closure passed to [`eval`]. Everything is fail-closed: parse errors,
//! type errors, overflows, and budget exhaustion are [`VmError`]s,
//! never panics.

use crate::{Limits, VmError};

/// Maximum parser/evaluator nesting depth. Bounded independently of
/// input size so recursive descent and evaluation stay stack-safe.
pub const MAX_DEPTH: usize = 128;

/// Maximum AST nodes built for one expression. The evaluator already
/// rejects spines deeper than [`MAX_DEPTH`], but a long left-associative
/// chain (`1+1+1+…`) would otherwise build a deep tree whose drop
/// recurses unboundedly; capping total nodes keeps parse/drop bounded
/// by a constant regardless of the (already capped) input size.
pub const MAX_AST_NODES: usize = 1024;

/// A scalar value in the expression language. Props promote to scalars
/// only; arrays/objects used as variables are a bad-program error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    /// Signed 64-bit integer (all arithmetic is checked).
    Int(i64),
    /// Boolean.
    Bool(bool),
    /// Bounded string.
    Str(String),
    /// Prop `null` (or a missing stored value).
    Null,
}

impl Val {
    /// Promote a JSON prop value to a scalar. Numbers must be integers
    /// that fit `i64`; strings must fit the configured string cap.
    pub fn from_json(value: &serde_json::Value, limits: &Limits) -> Result<Val, VmError> {
        match value {
            serde_json::Value::Number(n) => n
                .as_i64()
                .map(Val::Int)
                .ok_or_else(|| VmError::BadProgram("non-integer number prop".into())),
            serde_json::Value::Bool(b) => Ok(Val::Bool(*b)),
            serde_json::Value::String(s) => {
                if s.len() > limits.max_string_bytes {
                    return Err(VmError::Exhausted("string prop too large".into()));
                }
                Ok(Val::Str(s.clone()))
            }
            serde_json::Value::Null => Ok(Val::Null),
            serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                Err(VmError::BadProgram("prop is not a scalar value".into()))
            }
        }
    }

    /// Human-readable rendering used for app output and stored values.
    pub fn format_bounded(&self) -> String {
        match self {
            Val::Int(i) => i.to_string(),
            Val::Bool(b) => b.to_string(),
            Val::Str(s) => s.clone(),
            Val::Null => "null".to_string(),
        }
    }
}

/// One host effect an expression can request. The host closure decides
/// (against the broker grants) whether each call is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCall {
    /// Show a notification with this (bounded) message.
    Notify(String),
    /// Read a per-backend storage key. Misses return [`Val::Null`].
    StoreGet(String),
    /// Write a per-backend storage key. Value is a non-null scalar.
    StorePut(String, Val),
}

const HOST_CALLS: [&str; 3] = ["notify", "store_get", "store_put"];

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Int(i64),
    Str(String),
    Ident(String),
    Op(&'static str),
    LParen,
    RParen,
    Comma,
}

fn bad(msg: impl Into<String>) -> VmError {
    VmError::BadProgram(msg.into())
}

fn tokenize(src: &str, limits: &Limits) -> Result<Vec<Tok>, VmError> {
    if src.len() > limits.max_expr_bytes {
        return Err(VmError::Exhausted("expression too large".into()));
    }
    let mut toks = Vec::new();
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '0'..='9' => {
                let mut text = String::new();
                text.push(c);
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_digit() {
                        text.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                let value: i64 = text
                    .parse()
                    .map_err(|_| bad("integer literal out of range"))?;
                toks.push(Tok::Int(value));
            }
            'a'..='z' | 'A'..='Z' | '_' => {
                let mut text = String::new();
                text.push(c);
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        text.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if text.len() > 64 {
                    return Err(bad("identifier too long"));
                }
                toks.push(Tok::Ident(text));
            }
            '"' => {
                let mut text = String::new();
                let mut closed = false;
                while let Some(ch) = chars.next() {
                    match ch {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            let esc = chars.next().ok_or_else(|| bad("unterminated string"))?;
                            let mapped = match esc {
                                '"' => '"',
                                '\\' => '\\',
                                'n' => '\n',
                                'r' => '\r',
                                't' => '\t',
                                _ => return Err(bad("unsupported string escape")),
                            };
                            text.push(mapped);
                        }
                        ch if ch.is_control() => {
                            return Err(bad("control character in string literal"));
                        }
                        ch => text.push(ch),
                    }
                    if text.len() > limits.max_string_bytes {
                        return Err(VmError::Exhausted("string literal too large".into()));
                    }
                }
                if !closed {
                    return Err(bad("unterminated string"));
                }
                toks.push(Tok::Str(text));
            }
            '(' => toks.push(Tok::LParen),
            ')' => toks.push(Tok::RParen),
            ',' => toks.push(Tok::Comma),
            '|' => {
                if chars.next() == Some('|') {
                    toks.push(Tok::Op("||"));
                } else {
                    return Err(bad("expected '||'"));
                }
            }
            '&' => {
                if chars.next() == Some('&') {
                    toks.push(Tok::Op("&&"));
                } else {
                    return Err(bad("expected '&&'"));
                }
            }
            '=' => {
                if chars.next() == Some('=') {
                    toks.push(Tok::Op("=="));
                } else {
                    return Err(bad("expected '=='"));
                }
            }
            '!' => {
                if chars.peek() == Some(&'=') {
                    chars.next();
                    toks.push(Tok::Op("!="));
                } else {
                    toks.push(Tok::Op("!"));
                }
            }
            '<' => {
                if chars.peek() == Some(&'=') {
                    chars.next();
                    toks.push(Tok::Op("<="));
                } else {
                    toks.push(Tok::Op("<"));
                }
            }
            '>' => {
                if chars.peek() == Some(&'=') {
                    chars.next();
                    toks.push(Tok::Op(">="));
                } else {
                    toks.push(Tok::Op(">"));
                }
            }
            '+' => toks.push(Tok::Op("+")),
            '-' => toks.push(Tok::Op("-")),
            '*' => toks.push(Tok::Op("*")),
            '/' => toks.push(Tok::Op("/")),
            '%' => toks.push(Tok::Op("%")),
            c if c.is_control() => return Err(bad("control character in expression")),
            c => return Err(bad(format!("unexpected character {c:?}"))),
        }
    }
    Ok(toks)
}

// ---------------------------------------------------------------------------
// AST + parser (precedence: || > && > comparison > additive > multiplicative)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Ast {
    Int(i64),
    Bool(bool),
    Str(String),
    Null,
    Var(String),
    Call(String, Vec<Ast>),
    Unary(&'static str, Box<Ast>),
    Binary(&'static str, Box<Ast>, Box<Ast>),
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    nodes: usize,
}

impl Parser {
    /// Count one AST node, refusing past [`MAX_AST_NODES`].
    fn mk(&mut self, ast: Ast) -> Result<Ast, VmError> {
        self.nodes += 1;
        if self.nodes > MAX_AST_NODES {
            return Err(VmError::Exhausted("expression too many nodes".into()));
        }
        Ok(ast)
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn eat_op(&mut self, op: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Op(o)) if *o == op) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse(&mut self) -> Result<Ast, VmError> {
        if self.toks.is_empty() {
            return Err(bad("empty expression"));
        }
        let ast = self.parse_or(0)?;
        if self.pos != self.toks.len() {
            return Err(bad("trailing tokens after expression"));
        }
        Ok(ast)
    }

    fn descend(
        &mut self,
        depth: usize,
        f: fn(&mut Parser, usize) -> Result<Ast, VmError>,
    ) -> Result<Ast, VmError> {
        if depth > MAX_DEPTH {
            return Err(VmError::Exhausted("expression too deep".into()));
        }
        f(self, depth + 1)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Ast, VmError> {
        let mut lhs = self.descend(depth, Parser::parse_and)?;
        while self.eat_op("||") {
            let rhs = self.descend(depth, Parser::parse_and)?;
            lhs = self.mk(Ast::Binary("||", Box::new(lhs), Box::new(rhs)))?;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Ast, VmError> {
        let mut lhs = self.descend(depth, Parser::parse_cmp)?;
        while self.eat_op("&&") {
            let rhs = self.descend(depth, Parser::parse_cmp)?;
            lhs = self.mk(Ast::Binary("&&", Box::new(lhs), Box::new(rhs)))?;
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self, depth: usize) -> Result<Ast, VmError> {
        let lhs = self.descend(depth, Parser::parse_add)?;
        let op = match self.peek() {
            Some(Tok::Op(o)) if ["==", "!=", "<", "<=", ">", ">="].contains(o) => *o,
            _ => return Ok(lhs),
        };
        self.pos += 1;
        let rhs = self.descend(depth, Parser::parse_add)?;
        if matches!(self.peek(), Some(Tok::Op(o)) if ["==", "!=", "<", "<=", ">", ">="].contains(o))
        {
            return Err(bad("chained comparisons are not allowed"));
        }
        self.mk(Ast::Binary(op, Box::new(lhs), Box::new(rhs)))
    }

    fn parse_add(&mut self, depth: usize) -> Result<Ast, VmError> {
        let mut lhs = self.descend(depth, Parser::parse_mul)?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op("+")) => "+",
                Some(Tok::Op("-")) => "-",
                _ => break,
            };
            self.pos += 1;
            let rhs = self.descend(depth, Parser::parse_mul)?;
            lhs = self.mk(Ast::Binary(op, Box::new(lhs), Box::new(rhs)))?;
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Ast, VmError> {
        let mut lhs = self.descend(depth, Parser::parse_unary)?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op("*")) => "*",
                Some(Tok::Op("/")) => "/",
                Some(Tok::Op("%")) => "%",
                _ => break,
            };
            self.pos += 1;
            let rhs = self.descend(depth, Parser::parse_unary)?;
            lhs = self.mk(Ast::Binary(op, Box::new(lhs), Box::new(rhs)))?;
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Ast, VmError> {
        if self.eat_op("!") {
            let inner = self.descend(depth, Parser::parse_unary)?;
            return self.mk(Ast::Unary("!", Box::new(inner)));
        }
        if self.eat_op("-") {
            let inner = self.descend(depth, Parser::parse_unary)?;
            return self.mk(Ast::Unary("-", Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Ast, VmError> {
        match self.next() {
            Some(Tok::Int(i)) => self.mk(Ast::Int(i)),
            Some(Tok::Str(s)) => self.mk(Ast::Str(s)),
            Some(Tok::LParen) => {
                let inner = self.descend(depth, Parser::parse_or)?;
                if self.next() != Some(Tok::RParen) {
                    return Err(bad("expected ')'"));
                }
                Ok(inner)
            }
            Some(Tok::Ident(name)) => match name.as_str() {
                "true" => self.mk(Ast::Bool(true)),
                "false" => self.mk(Ast::Bool(false)),
                "null" => self.mk(Ast::Null),
                _ if self.peek() == Some(&Tok::LParen) => {
                    if !HOST_CALLS.contains(&name.as_str()) {
                        return Err(bad(format!("unknown function {name}")));
                    }
                    self.pos += 1; // consume '('
                    let mut args = Vec::new();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            args.push(self.descend(depth, Parser::parse_or)?);
                            if args.len() > 4 {
                                return Err(bad("too many arguments"));
                            }
                            if self.peek() == Some(&Tok::Comma) {
                                self.pos += 1;
                                continue;
                            }
                            break;
                        }
                    }
                    if self.next() != Some(Tok::RParen) {
                        return Err(bad("expected ')' after arguments"));
                    }
                    self.mk(Ast::Call(name, args))
                }
                _ => self.mk(Ast::Var(name)),
            },
            other => Err(bad(match other {
                Some(t) => format!("unexpected token {t:?}"),
                None => "unexpected end of expression".to_string(),
            })),
        }
    }
}

// ---------------------------------------------------------------------------
// Evaluator (step-budgeted; && / || short-circuit)
// ---------------------------------------------------------------------------

struct Evaluator<'a> {
    vars: &'a serde_json::Map<String, serde_json::Value>,
    limits: &'a Limits,
    steps: usize,
    host: &'a mut dyn FnMut(HostCall) -> Result<Val, VmError>,
}

impl Evaluator<'_> {
    fn step(&mut self) -> Result<(), VmError> {
        self.steps = self
            .steps
            .checked_add(1)
            .ok_or_else(|| VmError::Exhausted("step budget exceeded".into()))?;
        if self.steps > self.limits.max_steps {
            return Err(VmError::Exhausted("step budget exceeded".into()));
        }
        Ok(())
    }

    fn eval(&mut self, ast: &Ast, depth: usize) -> Result<Val, VmError> {
        if depth > MAX_DEPTH {
            return Err(VmError::Exhausted("expression too deep".into()));
        }
        self.step()?;
        match ast {
            Ast::Int(i) => Ok(Val::Int(*i)),
            Ast::Bool(b) => Ok(Val::Bool(*b)),
            Ast::Str(s) => Ok(Val::Str(s.clone())),
            Ast::Null => Ok(Val::Null),
            Ast::Var(name) => {
                let raw = self
                    .vars
                    .get(name)
                    .ok_or_else(|| bad(format!("unknown variable {name}")))?;
                Val::from_json(raw, self.limits)
            }
            Ast::Unary(op, inner) => {
                let v = self.eval(inner, depth + 1)?;
                match (*op, v) {
                    ("!", Val::Bool(b)) => Ok(Val::Bool(!b)),
                    ("-", Val::Int(i)) => i
                        .checked_neg()
                        .map(Val::Int)
                        .ok_or_else(|| bad("integer overflow")),
                    ("!", _) => Err(bad("'!' requires a boolean")),
                    ("-", _) => Err(bad("unary '-' requires an integer")),
                    _ => Err(bad("unknown unary operator")),
                }
            }
            Ast::Binary(op, lhs, rhs) => self.eval_binary(op, lhs, rhs, depth),
            Ast::Call(name, args) => self.eval_call(name, args, depth),
        }
    }

    fn eval_binary(
        &mut self,
        op: &str,
        lhs: &Ast,
        rhs: &Ast,
        depth: usize,
    ) -> Result<Val, VmError> {
        match op {
            "&&" | "||" => {
                let left = self.eval(lhs, depth + 1)?;
                let left_bool = match left {
                    Val::Bool(b) => b,
                    _ => return Err(bad("logical operator requires booleans")),
                };
                // Short-circuit: the right side (and its steps) never runs.
                if (op == "&&" && !left_bool) || (op == "||" && left_bool) {
                    return Ok(Val::Bool(left_bool));
                }
                match self.eval(rhs, depth + 1)? {
                    Val::Bool(b) => Ok(Val::Bool(b)),
                    _ => Err(bad("logical operator requires booleans")),
                }
            }
            "==" | "!=" => {
                let l = self.eval(lhs, depth + 1)?;
                let r = self.eval(rhs, depth + 1)?;
                if !same_kind(&l, &r) {
                    return Err(bad("cannot compare different types"));
                }
                Ok(Val::Bool((l == r) == (op == "==")))
            }
            "<" | "<=" | ">" | ">=" => {
                let l = self.eval(lhs, depth + 1)?;
                let r = self.eval(rhs, depth + 1)?;
                let ord = match (&l, &r) {
                    (Val::Int(a), Val::Int(b)) => a.cmp(b),
                    (Val::Str(a), Val::Str(b)) => a.cmp(b),
                    _ => return Err(bad("ordering requires two integers or two strings")),
                };
                use std::cmp::Ordering;
                let result = matches!(
                    (op, ord),
                    ("<", Ordering::Less)
                        | ("<=", Ordering::Less)
                        | ("<=", Ordering::Equal)
                        | (">", Ordering::Greater)
                        | (">=", Ordering::Greater)
                        | (">=", Ordering::Equal)
                );
                Ok(Val::Bool(result))
            }
            "+" => {
                let l = self.eval(lhs, depth + 1)?;
                let r = self.eval(rhs, depth + 1)?;
                match (l, r) {
                    (Val::Int(a), Val::Int(b)) => a
                        .checked_add(b)
                        .map(Val::Int)
                        .ok_or_else(|| bad("integer overflow")),
                    (Val::Str(mut a), Val::Str(b)) => {
                        let joined = a.len().checked_add(b.len());
                        if !joined.is_some_and(|n| n <= self.limits.max_string_bytes) {
                            return Err(VmError::Exhausted("string too large".into()));
                        }
                        a.push_str(&b);
                        Ok(Val::Str(a))
                    }
                    _ => Err(bad("'+' requires two integers or two strings")),
                }
            }
            "-" | "*" | "/" | "%" => {
                let l = self.eval(lhs, depth + 1)?;
                let r = self.eval(rhs, depth + 1)?;
                let (a, b) = match (l, r) {
                    (Val::Int(a), Val::Int(b)) => (a, b),
                    _ => return Err(bad("arithmetic requires integers")),
                };
                if (op == "/" || op == "%") && b == 0 {
                    return Err(bad("division by zero"));
                }
                let out = match op {
                    "-" => a.checked_sub(b),
                    "*" => a.checked_mul(b),
                    "/" => a.checked_div(b),
                    _ => a.checked_rem(b),
                };
                out.map(Val::Int).ok_or_else(|| bad("integer overflow"))
            }
            _ => Err(bad("unknown operator")),
        }
    }

    fn eval_call(&mut self, name: &str, args: &[Ast], depth: usize) -> Result<Val, VmError> {
        let arity = match name {
            "notify" | "store_get" => 1,
            "store_put" => 2,
            _ => return Err(bad(format!("unknown function {name}"))),
        };
        if args.len() != arity {
            return Err(bad(format!("{name} takes {arity} argument(s)")));
        }
        let mut values = Vec::new();
        for arg in args {
            values.push(self.eval(arg, depth + 1)?);
        }
        let call = match (name, values.as_slice()) {
            ("notify", [Val::Str(msg)]) => HostCall::Notify(msg.clone()),
            ("notify", _) => return Err(bad("notify requires a string")),
            ("store_get", [Val::Str(key)]) if !key.is_empty() => HostCall::StoreGet(key.clone()),
            ("store_get", _) => return Err(bad("store_get requires a non-empty string key")),
            ("store_put", [Val::Str(key), value]) if !key.is_empty() => {
                if matches!(value, Val::Null) {
                    return Err(bad("store_put value must not be null"));
                }
                HostCall::StorePut(key.clone(), value.clone())
            }
            ("store_put", _) => {
                return Err(bad(
                    "store_put requires a non-empty string key and a scalar value",
                ));
            }
            _ => return Err(bad("unknown function")),
        };
        let result = (self.host)(call)?;
        // Defense in depth: the built-in host bounds every string it
        // returns, but a reused `eval` host must not smuggle an
        // oversized string into concatenation/storage downstream.
        if let Val::Str(s) = &result {
            if s.len() > self.limits.max_string_bytes {
                return Err(VmError::Exhausted("host string result too large".into()));
            }
        }
        Ok(result)
    }
}

fn same_kind(a: &Val, b: &Val) -> bool {
    matches!(
        (a, b),
        (Val::Int(_), Val::Int(_))
            | (Val::Bool(_), Val::Bool(_))
            | (Val::Str(_), Val::Str(_))
            | (Val::Null, Val::Null)
    )
}

/// Parse and evaluate `expr` against scalar `vars` (the app props object),
/// under `limits`, servicing host calls through `host`. Pure apart from
/// whatever the host closure itself does (the browser backend records
/// notifications/storage there); this function never touches the
/// filesystem or network.
pub fn eval(
    expr: &str,
    vars: &serde_json::Map<String, serde_json::Value>,
    limits: &Limits,
    host: &mut dyn FnMut(HostCall) -> Result<Val, VmError>,
) -> Result<Val, VmError> {
    let limits = limits.clamped();
    let toks = tokenize(expr, &limits)?;
    let ast = Parser {
        toks,
        pos: 0,
        nodes: 0,
    }
    .parse()?;
    let mut evaluator = Evaluator {
        vars,
        limits: &limits,
        steps: 0,
        host,
    };
    let value = evaluator.eval(&ast, 0)?;
    // Host-serviced values (e.g. a stored string) re-enter as Val; string
    // caps were enforced at write time, but a hostile host closure is
    // out of contract — re-check before handing the value back.
    if let Val::Str(s) = &value {
        if s.len() > limits.max_string_bytes {
            return Err(VmError::Exhausted("string result too large".into()));
        }
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(expr: &str) -> Result<Val, VmError> {
        run_with(expr, serde_json::Map::new())
    }

    fn run_with(
        expr: &str,
        vars: serde_json::Map<String, serde_json::Value>,
    ) -> Result<Val, VmError> {
        let limits = Limits::default();
        eval(expr, &vars, &limits, &mut |call| match call {
            HostCall::Notify(msg) => Ok(Val::Str(msg)),
            HostCall::StoreGet(_) => Ok(Val::Null),
            HostCall::StorePut(_, v) => Ok(v),
        })
    }

    #[test]
    fn arithmetic_precedence_and_parens() {
        assert_eq!(run("1 + 2 * 3").unwrap(), Val::Int(7));
        assert_eq!(run("(1 + 2) * 3").unwrap(), Val::Int(9));
        assert_eq!(run("10 - 4 % 3").unwrap(), Val::Int(9));
        assert_eq!(run("-5 + 2").unwrap(), Val::Int(-3));
    }

    #[test]
    fn variables_come_from_props() {
        let mut vars = serde_json::Map::new();
        vars.insert("start".into(), json!(3));
        assert_eq!(run_with("start * 2 + 1", vars).unwrap(), Val::Int(7));
        assert!(run("missing + 1").is_err());
    }

    #[test]
    fn non_scalar_and_float_props_rejected() {
        let mut vars = serde_json::Map::new();
        vars.insert("xs".into(), json!([1, 2]));
        assert!(matches!(run_with("xs", vars), Err(VmError::BadProgram(_))));
        let mut vars = serde_json::Map::new();
        vars.insert("f".into(), json!(1.5));
        assert!(matches!(run_with("f", vars), Err(VmError::BadProgram(_))));
    }

    #[test]
    fn comparisons_and_logic() {
        assert_eq!(run("1 < 2 && 3 >= 3").unwrap(), Val::Bool(true));
        assert_eq!(run("!false").unwrap(), Val::Bool(true));
        assert_eq!(run("\"a\" == \"a\"").unwrap(), Val::Bool(true));
        assert_eq!(run("\"a\" < \"b\"").unwrap(), Val::Bool(true));
        assert!(run("1 < \"a\"").is_err());
        assert!(run("true < false").is_err());
    }

    #[test]
    fn short_circuit_skips_right_side() {
        assert_eq!(run("false && (1 / 0 == 0)").unwrap(), Val::Bool(false));
        assert_eq!(run("true || (1 / 0 == 0)").unwrap(), Val::Bool(true));
        assert!(run("true && (1 / 0 == 0)").is_err());
    }

    #[test]
    fn checked_arithmetic_never_panics() {
        assert!(matches!(run("1 / 0"), Err(VmError::BadProgram(_))));
        assert!(matches!(run("1 % 0"), Err(VmError::BadProgram(_))));
        let mut vars = serde_json::Map::new();
        vars.insert("big".into(), json!(i64::MAX));
        assert!(matches!(
            run_with("big + 1", vars),
            Err(VmError::BadProgram(m)) if m.contains("overflow")
        ));
        assert!(run("99999999999999999999999999").is_err());
    }

    #[test]
    fn strings_concat_and_caps() {
        assert_eq!(run("\"he\" + \"llo\"").unwrap(), Val::Str("hello".into()));
        assert!(run("\"a\" + 1").is_err());
        assert!(run("\"unterminated").is_err());
        assert!(run("\"bad \\q escape\"").is_err());
        assert_eq!(
            run("\"a\\n\\t\\\"b\"").unwrap(),
            Val::Str("a\n\t\"b".into())
        );
    }

    #[test]
    fn parse_failures_are_closed() {
        for bad_expr in [
            "",
            "1 +",
            "1 2",
            "(1 + 2",
            "1 < 2 < 3",
            "foo(1)",
            "notify()",
            "store_put(\"k\")",
            "a.b",
            "1; 2",
            "@",
        ] {
            assert!(run(bad_expr).is_err(), "{bad_expr:?} must be rejected");
        }
    }

    #[test]
    fn depth_and_step_budgets() {
        let deep = format!("{}1{}", "(".repeat(100), ")".repeat(100));
        assert!(matches!(run(&deep), Err(VmError::Exhausted(_))));
        let limits = Limits {
            max_steps: 5,
            ..Limits::default()
        };
        let vars = serde_json::Map::new();
        let out = eval("1+1+1+1+1+1+1+1", &vars, &limits, &mut |_| Ok(Val::Null));
        assert!(matches!(out, Err(VmError::Exhausted(_))));
    }

    #[test]
    fn ast_node_cap_bounds_long_chains() {
        // 600 `+1` terms = ~1200 AST nodes: refused at parse time even
        // with step/expr budgets raised, so no deep tree is built/dropped.
        let limits = Limits {
            max_steps: 100_000,
            max_expr_bytes: 16 * 1024,
            ..Limits::default()
        };
        let expr = format!("1{}", "+1".repeat(600));
        let out = eval(&expr, &serde_json::Map::new(), &limits, &mut |_| {
            Ok(Val::Null)
        });
        assert!(
            matches!(out, Err(VmError::Exhausted(ref m)) if m.contains("nodes")),
            "{out:?}"
        );
        // Hostile host returning an oversized string is refused mid-eval.
        let limits = Limits::default();
        let out = eval(
            "store_get(\"k\") + \"x\"",
            &serde_json::Map::new(),
            &limits,
            &mut |_| Ok(Val::Str("y".repeat(4096))),
        );
        assert!(matches!(out, Err(VmError::Exhausted(_))), "{out:?}");
    }

    #[test]
    fn host_calls_are_allowlisted_and_typed() {
        assert_eq!(run("notify(\"hi\")").unwrap(), Val::Str("hi".into()));
        assert_eq!(run("store_get(\"k\")").unwrap(), Val::Null);
        assert_eq!(run("store_put(\"k\", 7)").unwrap(), Val::Int(7));
        assert!(run("notify(1)").is_err());
        assert!(run("store_get(\"\")").is_err());
        assert!(run("store_put(\"k\", null)").is_err());
    }

    #[test]
    fn oversized_expression_rejected() {
        let big = "1".repeat(5000);
        assert!(matches!(run(&big), Err(VmError::Exhausted(_))));
    }
}
