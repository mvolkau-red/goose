// Pure-Goose PlusCal (--algorithm / --fair algorithm) to TLA+ translator.
// Supports both P-syntax ({ ... }) and C-syntax (begin ... end), single and
// multi-process specs, fair/fair+ processes, variables, define, macro,
// procedure/call/return, :=, ||, if/elsif/else, while, either/or, with,
// await/when, skip, print, assert, goto, and nested labels.
// Uses global mark-stacks (zero dynamic locals across recursive calls).

import std, comptime;
#import std, comptime;

// ---------------------------------------------------------------- lexer
let PK_EOF = 0;
let PK_ID = 1;
let PK_STR = 2;
let PK_NUM = 3;
let PK_SYM = 4;

struct PTok { k: i64, a: i64, b: i64 }

var psrc: u8[>..] = [];
var ptoks: PTok[>..] = [];
var ppos: i64 = 0;
var pcal_out: u8[>..] = [];

fn p_is_id(c: u8) -> bool { ascii::is_alpha(c) || ascii::is_digit(c) || c == '_' }
fn p_tok_s(i: i64) -> const u8[:] { psrc[ptoks[i].a..ptoks[i].b] }
fn p_cur_k() -> i64 { if ppos < ptoks.len { ptoks[ppos].k } else { PK_EOF } }
fn p_cur_s() -> const u8[:] { if ppos < ptoks.len { p_tok_s(ppos) } else { "" } }
fn p_at(s: const u8[:]) -> bool { ppos < ptoks.len && p_tok_s(ppos) == s }
fn p_eat(s: const u8[:]) -> bool { if p_at(s) { ppos += 1; return true; } return false; }

fn p_expect(s: const u8[:]) {
    if !p_eat(s) {
        print("PlusCal parse error: expected '", s, "', got '", p_cur_s(), "'");
        exit(2);
    }
}

fn p_lex(alg: const u8[:]) {
    psrc.clear();
    psrc.append(alg);
    ptoks.clear();
    ppos = 0;
    var i: i64 = 0;
    while i < psrc.len {
        let c = psrc[i];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' { i += 1; continue; }
        if starts_with(psrc[i..], "\\*") {
            while i < psrc.len && psrc[i] != '\n' { i += 1; }
            continue;
        }
        if starts_with(psrc[i..], "(*") {
            var d = 0;
            while i < psrc.len {
                if starts_with(psrc[i..], "(*") { d += 1; i += 2; continue; }
                if starts_with(psrc[i..], "*)") { d -= 1; i += 2; if d == 0 { break; } continue; }
                i += 1;
            }
            continue;
        }
        if c == '"' {
            let a = i;
            i += 1;
            while i < psrc.len && psrc[i] != '"' { if psrc[i] == '\\' && i + 1 < psrc.len { i += 1; } i += 1; }
            if i < psrc.len { i += 1; }
            ptoks.push(PTok { k: PK_STR, a: a, b: i });
            continue;
        }
        if ascii::is_digit(c) {
            let a = i;
            while i < psrc.len && ascii::is_digit(psrc[i]) { i += 1; }
            ptoks.push(PTok { k: PK_NUM, a: a, b: i });
            continue;
        }
        if ascii::is_alpha(c) || c == '_' {
            let a = i;
            while i < psrc.len && p_is_id(psrc[i]) { i += 1; }
            ptoks.push(PTok { k: PK_ID, a: a, b: i });
            continue;
        }
        if c == '\\' {
            let a = i;
            if i + 1 < psrc.len && psrc[i + 1] == '/' {
                ptoks.push(PTok { k: PK_SYM, a: a, b: i + 2 });
                i += 2;
                continue;
            }
            var j = i + 1;
            while j < psrc.len && ascii::is_alpha(psrc[j]) { j += 1; }
            if j > i + 1 {
                ptoks.push(PTok { k: PK_SYM, a: a, b: j });
                i = j;
                continue;
            }
            ptoks.push(PTok { k: PK_SYM, a: a, b: i + 1 });
            i += 1;
            continue;
        }
        let s = psrc[i..];
        var n: i64 = 1;
        if starts_with(s, "-+->") { n = 4; }
        else if starts_with(s, "|->") || starts_with(s, "<=>") || starts_with(s, "(+)") || starts_with(s, "(-)") { n = 3; }
        else if starts_with(s, ":=") || starts_with(s, "||") || starts_with(s, "==") || starts_with(s, "/\\")
            || starts_with(s, "->") || starts_with(s, "=>") || starts_with(s, "<-") || starts_with(s, "/=")
            || starts_with(s, "<=") || starts_with(s, "=<") || starts_with(s, ">=") || starts_with(s, "<<")
            || starts_with(s, ">>") || starts_with(s, "..") || starts_with(s, ":>") || starts_with(s, "@@")
            || starts_with(s, "~>") || starts_with(s, "--") { n = 2; }
        ptoks.push(PTok { k: PK_SYM, a: i, b: i + n });
        i += n;
    }
    ptoks.push(PTok { k: PK_EOF, a: psrc.len, b: psrc.len });
}

// ---------------------------------------------------------------- text pool
var str_pool: u8[>..] = [];
struct PStr { a: i64, b: i64 }
var pstrs: PStr[>..] = [];

fn ps_add(s: const u8[:]) -> i64 {
    let a = str_pool.len;
    str_pool.append(s);
    pstrs.push(PStr { a: a, b: str_pool.len });
    return pstrs.len - 1;
}
fn ps_get(id: i64) -> const u8[:] {
    if id < 0 { return ""; }
    return str_pool[pstrs[id].a..pstrs[id].b];
}

// Identifier-boundary replacement in a TLA+ expression string.
var psub_from: i64[>..<] = [];
var psub_to: i64[>..<] = [];

fn subst_expr_range(expr: const u8[:], f0: i64, fn_: i64) -> i64 {
    if fn_ == 0 { return ps_add(expr); }
    var out: u8[>..] = [];
    var i: i64 = 0;
    while i < expr.len {
        let c = expr[i];
        if c == '"' {
            out.push(c);
            i += 1;
            while i < expr.len && expr[i] != '"' {
                if expr[i] == '\\' && i + 1 < expr.len { out.push(expr[i]); i += 1; }
                out.push(expr[i]);
                i += 1;
            }
            if i < expr.len { out.push(expr[i]); i += 1; }
            continue;
        }
        if ascii::is_alpha(c) || c == '_' {
            let prev_dot = i > 0 && expr[i - 1] == '.';
            let prev_bs = i > 0 && expr[i - 1] == '\\';
            let a = i;
            while i < expr.len && p_is_id(expr[i]) { i += 1; }
            let w = expr[a..i];
            var rep: i64 = -1;
            if !prev_dot && !prev_bs {
                for j in 0..fn_ {
                    if ps_get(psub_from[f0 + j]) == w { rep = psub_to[f0 + j]; break; }
                }
            }
            if rep >= 0 { out.append(ps_get(rep)); } else { out.append(w); }
            continue;
        }
        out.push(c);
        i += 1;
    }
    return ps_add(out);
}

// ---------------------------------------------------------------- AST
struct PVar { name: i64, init: i64, is_in: bool, proc_idx: i64 }  // proc_idx == -1 => global
struct PAssign { base: i64, path0: i64, npath: i64, rhs: i64 }

let S_SKIP = 1;
let S_ASSIGN = 2;   // a..a+b in passigns
let S_AWAIT = 3;    // expr in a
let S_ASSERT = 4;   // expr in a
let S_PRINT = 5;    // expr in a
let S_GOTO = 6;     // label name in a
let S_IF = 7;       // cond in a, s0..s0+ns = then stmts, e0..e0+ne = else stmts
let S_WHILE = 8;    // cond in a, s0..s0+ns = body stmts
let S_EITHER = 9;   // arms in peither[a..a+b)
let S_WITH = 10;    // binds in pwiths[a..a+b), s0..s0+ns = body stmts
let S_CALL = 11;    // proc name in a, args in pargs[b..b+c)
let S_RETURN = 12;
let S_MACRO = 13;   // macro name in a, args in pargs[b..b+c)

struct PStmt {
    k: i64,
    label: i64 = -1,
    fair: i8 = 0,       // 0 = inherit process/alg, 1 = lbl+: (SF), -1 = lbl-: (unfair)
    a: i64 = 0,
    b: i64 = 0,
    c: i64 = 0,
    s0: i64 = 0,
    ns: i64 = 0,
    e0: i64 = 0,
    ne: i64 = 0,
}

struct PWithBind { name: i64, expr: i64, is_in: bool }
struct PEitherArm { s0: i64, ns: i64 }
struct PMacro { name: i64, p0: i64, np: i64, s0: i64, ns: i64 }
struct PProc {
    name: i64,
    expr: i64,
    is_in: bool,
    fair: i64,       // 0 = none, 1 = fair, 2 = fair+
    is_procedure: bool,
    p0: i64,
    np: i64,
    s0: i64,
    ns: i64,
}
struct PAction {
    label: i64,
    proc_idx: i64,
    s0: i64,
    ns: i64,
    next_lbl: i64,
    fair: i8 = 0,
}

var pvars: PVar[>..] = [];
var passigns: PAssign[>..] = [];
var ppath_exprs: i64[>..] = [];
var ppath_field: bool[>..] = [];
var pstmts: PStmt[>..] = [];
var pstmt_lists: i64[>..] = [];
var pst_stk: i64[>..<] = [];      // balanced scratch stack for recursive parsing/expansion
var pwiths: PWithBind[>..] = [];
var peither: PEitherArm[>..] = [];
var pargs: i64[>..] = [];
var pmacros: PMacro[>..] = [];
var pprocs: PProc[>..] = [];
var pactions: PAction[>..] = [];
var pdefine_blocks: i64[>..] = [];
var p_is_fair_alg: bool = false;
var p_c_syntax: bool = false;
var p_uses_stack: bool = false;
var p_synth_cnt: i64 = 0;

// Flat scratch stacks for recursive `emit_stmts`
var env_vals: i64[>..<] = [];     // slices of size pvars.len per frame
var env_dirty: bool[>..<] = [];
var env_shadow: i64[>..<] = [];

fn p_reset() {
    str_pool.clear();
    pstrs.clear();
    pvars.clear();
    passigns.clear();
    ppath_exprs.clear();
    ppath_field.clear();
    pstmts.clear();
    pstmt_lists.clear();
    pst_stk.clear();
    pwiths.clear();
    peither.clear();
    pargs.clear();
    pmacros.clear();
    pprocs.clear();
    pactions.clear();
    pdefine_blocks.clear();
    psub_from.clear();
    psub_to.clear();
    env_vals.clear();
    env_dirty.clear();
    env_shadow.clear();
    pcal_out.clear();
    p_is_fair_alg = false;
    p_c_syntax = false;
    p_uses_stack = false;
    p_synth_cnt = 0;
}

fn flush_stk_to_list(mark: i64) -> i64, i64 {
    let s0 = pstmt_lists.len;
    let ns = pst_stk.len - mark;
    for i in mark..pst_stk.len { pstmt_lists.push(pst_stk[i]); }
    pst_stk.resize(mark);
    return s0, ns;
}

fn push_one_stmt_list(si: i64) -> i64, i64 {
    let s0 = pstmt_lists.len;
    pstmt_lists.push(si);
    return s0, 1;
}

// ---------------------------------------------------------------- expression capture
fn is_pcal_stop(s: const u8[:], stop_comma: bool, stop_eq_in: bool) -> bool {
    if s == ";" || s == "}" || s == ":=" || s == "||" || s == "" { return true; }
    if stop_comma && s == "," { return true; }
    if stop_eq_in && (s == "=" || s == "\\in") { return true; }
    return s == "then" || s == "else" || s == "elsif" || s == "do" || s == "end" || s == "or"
        || s == "begin" || s == "with" || s == "either" || s == "while" || s == "if"
        || s == "await" || s == "when" || s == "skip" || s == "print" || s == "assert"
        || s == "goto" || s == "call" || s == "return" || s == "process" || s == "fair"
        || s == "macro" || s == "procedure" || s == "define" || s == "variables" || s == "variable";
}

fn parse_raw_expr(stop_comma: bool, stop_eq_in: bool) -> i64 {
    let start = ptoks[ppos].a;
    var end = start;
    var depth: i64 = 0;
    while ppos < ptoks.len && p_cur_k() != PK_EOF {
        let s = p_cur_s();
        if depth == 0 && is_pcal_stop(s, stop_comma, stop_eq_in) { break; }
        if depth == 0 && (s == ")" || s == "]" || s == ">>") { break; }
        if s == "(" || s == "[" || s == "{" || s == "<<" { depth += 1; }
        else if s == ")" || s == "]" || s == "}" || s == ">>" {
            if depth == 0 { break; }
            depth -= 1;
        }
        end = ptoks[ppos].b;
        ppos += 1;
    }
    return ps_add(psrc[start..end]);
}

fn parse_cond(end_kw: const u8[:]) -> i64 {
    if p_at("(") {
        let save = ppos;
        ppos += 1;
        let a = ptoks[ppos].a;
        var b = a;
        var depth: i64 = 1;
        while ppos < ptoks.len && p_cur_k() != PK_EOF {
            let s = p_cur_s();
            if s == "(" || s == "[" || s == "{" || s == "<<" { depth += 1; }
            else if s == ")" || s == "]" || s == "}" || s == ">>" {
                depth -= 1;
                if depth == 0 { ppos += 1; break; }
            }
            b = ptoks[ppos].b;
            ppos += 1;
        }
        if p_at("{") || p_at(end_kw) {
            return ps_add(psrc[a..b]);
        }
        ppos = save;
    }
    return parse_raw_expr(false, false);
}

// ---------------------------------------------------------------- statement parser
fn parse_var_decls(proc_idx: i64) {
    while p_at("variables") || p_at("variable") {
        ppos += 1;
        loop {
            if p_cur_k() != PK_ID { break; }
            let s = p_cur_s();
            if s == "begin" || s == "define" || s == "macro" || s == "procedure" || s == "process" || s == "fair" || s == "end" { break; }
            let nm = ps_add(s);
            ppos += 1;
            var is_in = false;
            var init_e: i64 = -1;
            if p_eat("=") {
                init_e = parse_raw_expr(true, false);
            } else if p_eat("\\in") {
                is_in = true;
                init_e = parse_raw_expr(true, false);
            } else {
                init_e = ps_add("defaultInitValue");
            }
            pvars.push(PVar { name: nm, init: init_e, is_in: is_in, proc_idx: proc_idx });
            if p_eat(",") || p_eat(";") {
                if p_at("{") || p_at("begin") || p_at("define") || p_at("macro") || p_at("procedure")
                    || p_at("process") || p_at("fair") || p_at("end") || p_at("variables") || p_at("variable") { break; }
                continue;
            }
            break;
        }
        p_eat(";");
    }
}

fn parse_one_assign() -> i64 {
    let base = ps_add(p_cur_s());
    ppos += 1;
    let p0 = ppath_exprs.len;
    loop {
        if p_eat("[") {
            let idx = parse_raw_expr(false, false);
            p_expect("]");
            ppath_exprs.push(idx);
            ppath_field.push(false);
        } else if p_eat(".") {
            let fld = ps_add(p_cur_s());
            ppos += 1;
            ppath_exprs.push(fld);
            ppath_field.push(true);
        } else { break; }
    }
    p_expect(":=");
    let rhs = parse_raw_expr(false, false);
    passigns.push(PAssign { base: base, path0: p0, npath: ppath_exprs.len - p0, rhs: rhs });
    return passigns.len - 1;
}

fn parse_call_args() -> i64, i64 {
    let b0 = pargs.len;
    if p_eat("(") {
        if !p_at(")") {
            loop {
                pargs.push(parse_raw_expr(true, false));
                if !p_eat(",") { break; }
            }
        }
        p_expect(")");
    }
    return b0, pargs.len - b0;
}

recursive fn parse_block() -> i64, i64 {
    let mark = pst_stk.len;
    if p_eat("{") {
        while p_cur_k() != PK_EOF && !p_at("}") {
            if p_eat(";") { continue; }
            pst_stk.push(parse_stmt());
            p_eat(";");
        }
        p_expect("}");
        return flush_stk_to_list(mark);
    }
    p_eat("begin");
    while p_cur_k() != PK_EOF && !p_at("end") && !p_at("else") && !p_at("elsif") && !p_at("or") {
        if p_eat(";") { continue; }
        pst_stk.push(parse_stmt());
        p_eat(";");
    }
    return flush_stk_to_list(mark);
}

recursive fn parse_stmts_until_end() -> i64, i64 {
    let mark = pst_stk.len;
    while p_cur_k() != PK_EOF && !p_at("end") && !p_at("else") && !p_at("elsif") && !p_at("or") && !p_at("}") {
        if p_eat(";") { continue; }
        pst_stk.push(parse_stmt());
        p_eat(";");
    }
    return flush_stk_to_list(mark);
}

recursive fn parse_stmt() -> i64 {
    var lbl: i64 = -1;
    var lfair: i8 = 0;
    if p_cur_k() == PK_ID && ppos + 2 < ptoks.len
        && (p_tok_s(ppos + 1) == "+" || p_tok_s(ppos + 1) == "-")
        && p_tok_s(ppos + 2) == ":" {
        lbl = ps_add(p_cur_s());
        lfair = if p_tok_s(ppos + 1) == "+" { 1 } else { -1 };
        ppos += 3;
    } else if p_cur_k() == PK_ID && ppos + 1 < ptoks.len && p_tok_s(ppos + 1) == ":" {
        lbl = ps_add(p_cur_s());
        ppos += 2;
        if p_eat("+") { lfair = 1; }
        else if p_eat("-") { lfair = -1; }
    }
    let si = parse_stmt_body(lbl);
    pstmts[si].fair = lfair;
    return si;
}

recursive fn parse_stmt_body(lbl: i64) -> i64 {
    let s = p_cur_s();
    if s == "skip" {
        ppos += 1;
        pstmts.push(PStmt { k: S_SKIP, label: lbl, .. });
        return pstmts.len - 1;
    }
    if s == "await" || s == "when" {
        ppos += 1;
        let e = parse_raw_expr(false, false);
        pstmts.push(PStmt { k: S_AWAIT, label: lbl, a: e, .. });
        return pstmts.len - 1;
    }
    if s == "assert" {
        ppos += 1;
        let e = parse_raw_expr(false, false);
        pstmts.push(PStmt { k: S_ASSERT, label: lbl, a: e, .. });
        return pstmts.len - 1;
    }
    if s == "print" {
        ppos += 1;
        let e = parse_raw_expr(false, false);
        pstmts.push(PStmt { k: S_PRINT, label: lbl, a: e, .. });
        return pstmts.len - 1;
    }
    if s == "goto" {
        ppos += 1;
        let dst = ps_add(p_cur_s());
        ppos += 1;
        pstmts.push(PStmt { k: S_GOTO, label: lbl, a: dst, .. });
        return pstmts.len - 1;
    }
    if s == "return" {
        ppos += 1;
        p_uses_stack = true;
        pstmts.push(PStmt { k: S_RETURN, label: lbl, .. });
        return pstmts.len - 1;
    }
    if s == "call" {
        ppos += 1;
        p_uses_stack = true;
        let pn = ps_add(p_cur_s());
        ppos += 1;
        let a0, na = parse_call_args();
        pstmts.push(PStmt { k: S_CALL, label: lbl, a: pn, b: a0, c: na, .. });
        return pstmts.len - 1;
    }
    if s == "while" {
        ppos += 1;
        let cond = parse_cond("do");
        var s0: i64 = 0;
        var ns: i64 = 0;
        if p_at("{") {
            s0, ns = parse_block();
        } else {
            p_expect("do");
            s0, ns = parse_stmts_until_end();
            p_expect("end");
            p_expect("while");
        }
        pstmts.push(PStmt { k: S_WHILE, label: lbl, a: cond, s0: s0, ns: ns, .. });
        return pstmts.len - 1;
    }
    if s == "if" {
        ppos += 1;
        let cond = parse_cond("then");
        var s0: i64 = 0;
        var ns: i64 = 0;
        var e0: i64 = 0;
        var ne: i64 = 0;
        if p_at("{") {
            s0, ns = parse_block();
            if p_eat("else") {
                if p_at("{") {
                    e0, ne = parse_block();
                } else {
                    e0, ne = push_one_stmt_list(parse_stmt());
                }
            }
        } else {
            p_expect("then");
            s0, ns = parse_stmts_until_end();
            // Store elsif triples (cond, s0, ns) on pst_stk
            let emark = pst_stk.len;
            while p_eat("elsif") {
                let ec = parse_cond("then");
                p_expect("then");
                let es0, ens = parse_stmts_until_end();
                pst_stk.push(ec);
                pst_stk.push(es0);
                pst_stk.push(ens);
            }
            if p_eat("else") {
                e0, ne = parse_stmts_until_end();
            }
            p_expect("end");
            p_expect("if");
            var ei = pst_stk.len - 3;
            while ei >= emark {
                pstmts.push(PStmt { k: S_IF, label: -1, a: pst_stk[ei], s0: pst_stk[ei + 1], ns: pst_stk[ei + 2], e0: e0, ne: ne, .. });
                e0, ne = push_one_stmt_list(pstmts.len - 1);
                ei -= 3;
            }
            pst_stk.resize(emark);
        }
        pstmts.push(PStmt { k: S_IF, label: lbl, a: cond, s0: s0, ns: ns, e0: e0, ne: ne, .. });
        return pstmts.len - 1;
    }
    if s == "either" {
        ppos += 1;
        let amark = pst_stk.len;
        if p_at("{") {
            let s0, ns = parse_block();
            pst_stk.push(s0);
            pst_stk.push(ns);
            while p_eat("or") {
                let as0, ans = parse_block();
                pst_stk.push(as0);
                pst_stk.push(ans);
            }
        } else {
            let s0, ns = parse_stmts_until_end();
            pst_stk.push(s0);
            pst_stk.push(ns);
            while p_eat("or") {
                let as0, ans = parse_stmts_until_end();
                pst_stk.push(as0);
                pst_stk.push(ans);
            }
            p_expect("end");
            p_expect("either");
        }
        let a0 = peither.len;
        var ai = amark;
        while ai < pst_stk.len {
            peither.push(PEitherArm { s0: pst_stk[ai], ns: pst_stk[ai + 1] });
            ai += 2;
        }
        let n_arms = (pst_stk.len - amark) / 2;
        pst_stk.resize(amark);
        pstmts.push(PStmt { k: S_EITHER, label: lbl, a: a0, b: n_arms, .. });
        return pstmts.len - 1;
    }
    if s == "with" {
        ppos += 1;
        let has_lp = p_eat("(");
        let b0 = pwiths.len;
        loop {
            let bn = ps_add(p_cur_s());
            ppos += 1;
            var is_in = false;
            if p_eat("\\in") { is_in = true; }
            else { p_expect("="); }
            let be = parse_raw_expr(true, false);
            pwiths.push(PWithBind { name: bn, expr: be, is_in: is_in });
            if !p_eat(",") && !p_eat(";") { break; }
            if p_at(")") || p_at("do") || p_at("{") { break; }
        }
        let nb = pwiths.len - b0;
        if has_lp { p_expect(")"); }
        var s0: i64 = 0;
        var ns: i64 = 0;
        if p_at("{") {
            s0, ns = parse_block();
        } else {
            p_expect("do");
            s0, ns = parse_stmts_until_end();
            p_expect("end");
            p_expect("with");
        }
        pstmts.push(PStmt { k: S_WITH, label: lbl, a: b0, b: nb, s0: s0, ns: ns, .. });
        return pstmts.len - 1;
    }
    if p_cur_k() == PK_ID && ppos + 1 < ptoks.len && p_tok_s(ppos + 1) == "(" {
        let mn = ps_add(s);
        ppos += 1;
        let a0, na = parse_call_args();
        pstmts.push(PStmt { k: S_MACRO, label: lbl, a: mn, b: a0, c: na, .. });
        return pstmts.len - 1;
    }
    let a0 = passigns.len;
    parse_one_assign();
    while p_eat("||") { parse_one_assign(); }
    pstmts.push(PStmt { k: S_ASSIGN, label: lbl, a: a0, b: passigns.len - a0, .. });
    return pstmts.len - 1;
}

// ---------------------------------------------------------------- algorithm parser
fn add_dedented(a: i64, b: i64) -> i64 {
    var ls = a;
    while ls > 0 && psrc[ls - 1] != '\n' { ls -= 1; }
    var indent: i64 = 0;
    while ls + indent < a && (psrc[ls + indent] == ' ' || psrc[ls + indent] == '\t') { indent += 1; }
    var buf: u8[>..] = [];
    var i = a;
    while i < b {
        let c = psrc[i];
        buf.push(c);
        i += 1;
        if c == '\n' {
            var skip: i64 = 0;
            while i < b && skip < indent && (psrc[i] == ' ' || psrc[i] == '\t') { i += 1; skip += 1; }
        }
    }
    return ps_add(buf);
}

fn parse_algorithm() {
    p_eat("--");
    if p_eat("fair") { p_is_fair_alg = true; }
    p_expect("algorithm");
    if p_cur_k() == PK_ID { ppos += 1; }
    p_c_syntax = !p_eat("{");
    parse_var_decls(-1);
    loop {
        if p_cur_k() == PK_EOF || p_at("}") { break; }
        if p_at("end") && ppos + 1 < ptoks.len && p_tok_s(ppos + 1) == "algorithm" {
            ppos += 2;
            p_eat(";");
            break;
        }
        if p_eat("define") {
            if p_eat("{") {
                let a = ptoks[ppos].a;
                var b = a;
                var depth: i64 = 1;
                while ppos < ptoks.len && p_cur_k() != PK_EOF {
                    let s = p_cur_s();
                    if s == "{" { depth += 1; }
                    else if s == "}" { depth -= 1; if depth == 0 { ppos += 1; break; } }
                    b = ptoks[ppos].b;
                    ppos += 1;
                }
                pdefine_blocks.push(add_dedented(a, b));
            } else {
                let a = ptoks[ppos].a;
                var b = a;
                while ppos < ptoks.len && p_cur_k() != PK_EOF {
                    if p_at("end") && ppos + 1 < ptoks.len && p_tok_s(ppos + 1) == "define" {
                        ppos += 2;
                        p_eat(";");
                        break;
                    }
                    b = ptoks[ppos].b;
                    ppos += 1;
                }
                pdefine_blocks.push(add_dedented(a, b));
            }
            continue;
        }
        if p_eat("macro") {
            let mn = ps_add(p_cur_s());
            ppos += 1;
            let p0 = pargs.len;
            if p_eat("(") {
                if !p_at(")") {
                    loop {
                        pargs.push(ps_add(p_cur_s()));
                        ppos += 1;
                        if !p_eat(",") { break; }
                    }
                }
                p_expect(")");
            }
            let np = pargs.len - p0;
            var s0: i64 = 0;
            var ns: i64 = 0;
            if p_at("{") {
                s0, ns = parse_block();
            } else {
                s0, ns = parse_block();
                p_expect("end");
                p_expect("macro");
                p_eat(";");
            }
            pmacros.push(PMacro { name: mn, p0: p0, np: np, s0: s0, ns: ns });
            continue;
        }
        if p_eat("procedure") {
            p_uses_stack = true;
            let pn = ps_add(p_cur_s());
            ppos += 1;
            let p0 = pargs.len;
            if p_eat("(") {
                if !p_at(")") {
                    loop {
                        let param = ps_add(p_cur_s());
                        ppos += 1;
                        pargs.push(param);
                        pvars.push(PVar { name: param, init: ps_add("defaultInitValue"), is_in: false, proc_idx: pprocs.len });
                        if !p_eat(",") { break; }
                    }
                }
                p_expect(")");
            }
            let np = pargs.len - p0;
            parse_var_decls(pprocs.len);
            var s0: i64 = 0;
            var ns: i64 = 0;
            if p_at("{") {
                s0, ns = parse_block();
            } else {
                s0, ns = parse_block();
                p_expect("end");
                p_expect("procedure");
                p_eat(";");
            }
            pprocs.push(PProc { name: pn, expr: -1, is_in: false, fair: 0, is_procedure: true, p0: p0, np: np, s0: s0, ns: ns });
            continue;
        }
        if p_at("fair") || p_at("process") {
            var fair: i64 = 0;
            if p_eat("fair") {
                fair = if p_eat("+") { 2 } else { 1 };
            }
            p_expect("process");
            let has_lp = p_eat("(");
            let pn = ps_add(p_cur_s());
            ppos += 1;
            var is_in = false;
            if p_eat("\\in") { is_in = true; }
            else { p_expect("="); }
            let pe = parse_raw_expr(false, false);
            if has_lp { p_expect(")"); }
            let pidx = pprocs.len;
            parse_var_decls(pidx);
            var s0: i64 = 0;
            var ns: i64 = 0;
            if p_at("{") {
                s0, ns = parse_block();
            } else {
                s0, ns = parse_block();
                p_expect("end");
                p_expect("process");
                p_eat(";");
            }
            pprocs.push(PProc { name: pn, expr: pe, is_in: is_in, fair: fair, is_procedure: false, p0: 0, np: 0, s0: s0, ns: ns });
            continue;
        }
        if p_at("{") || p_at("begin") {
            let s0, ns = parse_block();
            pprocs.push(PProc { name: ps_add("_main"), expr: -1, is_in: false, fair: if p_is_fair_alg { 1 } else { 0 }, is_procedure: false, p0: 0, np: 0, s0: s0, ns: ns });
            continue;
        }
        if p_eat(";") { continue; }
        ppos += 1;
    }
}

// ---------------------------------------------------------------- macro expansion & label lifting
fn p_synth_lbl(prefix: const u8[:]) -> i64 {
    p_synth_cnt += 1;
    return ps_add(str(prefix, p_synth_cnt));
}

fn find_macro(nm: i64) -> i64 {
    let s = ps_get(nm);
    for m, i in pmacros { if ps_get(m.name) == s { return i; } }
    return -1;
}

// Clones pstmt_lists[s0..s0+ns) with substitution psub_from/psub_to[f0..f0+fn_) into a new pstmt_lists range.
recursive fn clone_stmts_subst(s0: i64, ns: i64, f0: i64, fn_: i64) -> i64, i64 {
    let mark = pst_stk.len;
    for i in 0..ns {
        let si = pstmt_lists[s0 + i];
        let st = pstmts[si];
        var nst = st;
        if st.k == S_ASSIGN {
            let na0 = passigns.len;
            for j in 0..st.b {
                let asg = passigns[st.a + j];
                var base = asg.base;
                for fi in 0..fn_ { if ps_get(psub_from[f0 + fi]) == ps_get(base) { base = psub_to[f0 + fi]; break; } }
                let np0 = ppath_exprs.len;
                for pi in 0..asg.npath {
                    let pf = ppath_field[asg.path0 + pi];
                    ppath_field.push(pf);
                    ppath_exprs.push(if pf { ppath_exprs[asg.path0 + pi] } else { subst_expr_range(ps_get(ppath_exprs[asg.path0 + pi]), f0, fn_) });
                }
                let nrhs = subst_expr_range(ps_get(asg.rhs), f0, fn_);
                passigns.push(PAssign { base: base, path0: np0, npath: asg.npath, rhs: nrhs });
            }
            nst.a = na0;
        } else if st.k == S_AWAIT || st.k == S_ASSERT || st.k == S_PRINT {
            nst.a = subst_expr_range(ps_get(st.a), f0, fn_);
        } else if st.k == S_IF {
            nst.a = subst_expr_range(ps_get(st.a), f0, fn_);
            nst.s0, nst.ns = clone_stmts_subst(st.s0, st.ns, f0, fn_);
            nst.e0, nst.ne = clone_stmts_subst(st.e0, st.ne, f0, fn_);
        } else if st.k == S_WHILE {
            nst.a = subst_expr_range(ps_get(st.a), f0, fn_);
            nst.s0, nst.ns = clone_stmts_subst(st.s0, st.ns, f0, fn_);
        } else if st.k == S_EITHER {
            let amark = pst_stk.len;
            for j in 0..st.b {
                let ar = peither[st.a + j];
                let as0, ans = clone_stmts_subst(ar.s0, ar.ns, f0, fn_);
                pst_stk.push(as0);
                pst_stk.push(ans);
            }
            let a0 = peither.len;
            var ai = amark;
            while ai < pst_stk.len { peither.push(PEitherArm { s0: pst_stk[ai], ns: pst_stk[ai + 1] }); ai += 2; }
            pst_stk.resize(amark);
            nst.a = a0;
        } else if st.k == S_WITH {
            let b0 = pwiths.len;
            for j in 0..st.b {
                let bd = pwiths[st.a + j];
                pwiths.push(PWithBind { name: bd.name, expr: subst_expr_range(ps_get(bd.expr), f0, fn_), is_in: bd.is_in });
            }
            nst.a = b0;
            nst.s0, nst.ns = clone_stmts_subst(st.s0, st.ns, f0, fn_);
        } else if st.k == S_MACRO || st.k == S_CALL {
            let na0 = pargs.len;
            for j in 0..st.c {
                pargs.push(subst_expr_range(ps_get(pargs[st.b + j]), f0, fn_));
            }
            nst.b = na0;
        }
        pstmts.push(nst);
        pst_stk.push(pstmts.len - 1);
    }
    return flush_stk_to_list(mark);
}

// Expands ALL S_MACRO calls recursively once (mutating compound statements in place)
// so synthesized labels on nested `while`/`call` are preserved through lifting and emission.
recursive fn expand_macros(s0: i64, ns: i64) -> i64, i64 {
    let mark = pst_stk.len;
    for i in 0..ns {
        let si = pstmt_lists[s0 + i];
        let st = pstmts[si];
        if st.k == S_MACRO {
            let mi = find_macro(st.a);
            if mi < 0 { print("PlusCal error: unknown macro ", ps_get(st.a)); exit(2); }
            let m = pmacros[mi];
            let f0 = psub_from.len;
            for j in 0..m.np {
                psub_from.push(pargs[m.p0 + j]);
                psub_to.push(if j < st.c { pargs[st.b + j] } else { ps_add("0") });
            }
            let cs0, cns = clone_stmts_subst(m.s0, m.ns, f0, m.np);
            psub_from.resize(f0);
            psub_to.resize(f0);
            if st.label >= 0 && cns > 0 { pstmts[pstmt_lists[cs0]].label = st.label; }
            let es0, ens = expand_macros(cs0, cns);
            for k in 0..ens { pst_stk.push(pstmt_lists[es0 + k]); }
        } else {
            if st.k == S_WHILE {
                pstmts[si].s0, pstmts[si].ns = expand_macros(st.s0, st.ns);
            } else if st.k == S_IF {
                pstmts[si].s0, pstmts[si].ns = expand_macros(st.s0, st.ns);
                pstmts[si].e0, pstmts[si].ne = expand_macros(st.e0, st.ne);
            } else if st.k == S_EITHER {
                for j in 0..st.b {
                    let ar = peither[st.a + j];
                    peither[st.a + j].s0, peither[st.a + j].ns = expand_macros(ar.s0, ar.ns);
                }
            } else if st.k == S_WITH {
                pstmts[si].s0, pstmts[si].ns = expand_macros(st.s0, st.ns);
            }
            pst_stk.push(si);
        }
    }
    return flush_stk_to_list(mark);
}

recursive fn list_has_label_or_join(s0: i64, ns: i64) -> bool {
    for i in 0..ns {
        let si = pstmt_lists[s0 + i];
        if pstmts[si].label >= 0 || stmt_needs_join_lbl(si) { return true; }
    }
    return false;
}

recursive fn stmt_needs_join_lbl(si: i64) -> bool {
    let st = pstmts[si];
    if st.k == S_CALL || st.k == S_WHILE { return true; }
    if st.k == S_IF { return list_has_label_or_join(st.s0, st.ns) || list_has_label_or_join(st.e0, st.ne); }
    if st.k == S_WITH { return list_has_label_or_join(st.s0, st.ns); }
    if st.k == S_EITHER {
        for j in 0..st.b {
            let ar = peither[st.a + j];
            if list_has_label_or_join(ar.s0, ar.ns) { return true; }
        }
    }
    return false;
}

recursive fn lift_block(s0: i64, ns: i64, proc_idx: i64, cur_lbl: i64, fallthrough: i64) {
    let mark = pst_stk.len;
    for i in 0..ns {
        let si = pstmt_lists[s0 + i];
        // Ensure any statement after a call, while, or labeled compound stmt gets a join label.
        if i > 0 && pstmts[si].label < 0 && stmt_needs_join_lbl(pstmt_lists[s0 + i - 1]) {
            pstmts[si].label = p_synth_lbl("Lbl_");
        }
        if pstmts[si].label >= 0 {
            pst_stk.push(i);
            pst_stk.push(pstmts[si].label);
        } else if pstmts[si].k == S_WHILE {
            let wl = p_synth_lbl("Lbl_");
            pstmts[si].label = wl;
            pst_stk.push(i);
            pst_stk.push(wl);
        }
    }
    let n_chunks = (pst_stk.len - mark) / 2;
    let first_a = if n_chunks > 0 { pst_stk[mark] } else { ns };
    let first_lbl = if n_chunks > 0 { pst_stk[mark + 1] } else { fallthrough };
    let act_start = pactions.len;
    for ci in 0..n_chunks {
        let a = pst_stk[mark + ci * 2];
        let lbl = pst_stk[mark + ci * 2 + 1];
        let b = if ci + 1 < n_chunks { pst_stk[mark + (ci + 1) * 2] } else { ns };
        let nxt = if ci + 1 < n_chunks { pst_stk[mark + (ci + 1) * 2 + 1] } else { fallthrough };
        let st_fair = pstmts[pstmt_lists[s0 + a]].fair;
        pactions.push(PAction { label: lbl, proc_idx: proc_idx, s0: s0 + a, ns: b - a, next_lbl: nxt, fair: st_fair });
    }
    pst_stk.resize(mark);
    // Lift nested labels inside any unlabeled leading statements too!
    if first_a > 0 {
        lift_nested(s0, first_a, proc_idx, cur_lbl, first_lbl);
    }
    for ci in 0..n_chunks {
        let act = pactions[act_start + ci];
        lift_nested(act.s0, act.ns, proc_idx, act.label, act.next_lbl);
    }
}

recursive fn lift_nested(s0: i64, ns: i64, proc_idx: i64, cur_lbl: i64, fallthrough: i64) {
    for idx in 0..ns {
        let si = pstmt_lists[s0 + idx];
        let st = pstmts[si];
        let after = if idx + 1 < ns && pstmts[pstmt_lists[s0 + idx + 1]].label >= 0 { pstmts[pstmt_lists[s0 + idx + 1]].label } else { fallthrough };
        if st.k == S_WHILE {
            let wlbl = if st.label >= 0 { st.label } else { cur_lbl };
            lift_block(st.s0, st.ns, proc_idx, wlbl, wlbl);
        } else if st.k == S_IF {
            lift_block(st.s0, st.ns, proc_idx, cur_lbl, after);
            lift_block(st.e0, st.ne, proc_idx, cur_lbl, after);
        } else if st.k == S_EITHER {
            for j in 0..st.b {
                let ar = peither[st.a + j];
                lift_block(ar.s0, ar.ns, proc_idx, cur_lbl, after);
            }
        } else if st.k == S_WITH {
            lift_block(st.s0, st.ns, proc_idx, cur_lbl, after);
        }
    }
}

// ---------------------------------------------------------------- TLA+ emitter
fn push_env_copy(ebase: i64) -> i64 {
    let nb = env_vals.len;
    for i in 0..pvars.len {
        env_vals.push(env_vals[ebase + i]);
        env_dirty.push(env_dirty[ebase + i]);
    }
    return nb;
}

fn pop_env(nb: i64) {
    env_vals.resize(nb);
    env_dirty.resize(nb);
}

fn is_shadowed(sh0: i64, nm: const u8[:]) -> bool {
    for i in sh0..env_shadow.len { if ps_get(env_shadow[i]) == nm { return true; } }
    return false;
}

fn eval_p_expr(raw: i64, ebase: i64, sh0: i64, proc_idx: i64, multi: bool) -> i64 {
    let f0 = psub_from.len;
    for pv, i in pvars {
        let nm = ps_get(pv.name);
        if is_shadowed(sh0, nm) { continue; }
        if pv.proc_idx == proc_idx && multi && pv.proc_idx >= 0 {
            psub_from.push(pv.name);
            psub_to.push(if env_dirty[ebase + i] { ps_add(str("(", ps_get(env_vals[ebase + i]), ")[self]")) } else { ps_add(str(nm, "[self]")) });
        } else if env_dirty[ebase + i] {
            psub_from.push(pv.name);
            psub_to.push(ps_add(str("(", ps_get(env_vals[ebase + i]), ")")));
        }
    }
    let r = subst_expr_range(ps_get(raw), f0, psub_from.len - f0);
    psub_from.resize(f0);
    psub_to.resize(f0);
    return r;
}

fn emit_vars_and_unchanged(ebase: i64, stack_unch: bool) {
    let umark = pst_stk.len;
    for pv, i in pvars {
        if env_dirty[ebase + i] {
            format(pcal_out, " /\\ ", ps_get(pv.name), "' = ", ps_get(env_vals[ebase + i]));
        } else {
            pst_stk.push(pv.name);
        }
    }
    let nu = pst_stk.len - umark + (if stack_unch { 1 } else { 0 });
    if nu == 1 {
        let u = if stack_unch && pst_stk.len == umark { "stack" } else { ps_get(pst_stk[umark]) };
        format(pcal_out, " /\\ UNCHANGED ", u);
    } else if nu > 1 {
        pcal_out.append(" /\\ UNCHANGED <<");
        for ui in 0..pst_stk.len - umark {
            if ui > 0 { pcal_out.append(", "); }
            pcal_out.append(ps_get(pst_stk[umark + ui]));
        }
        if stack_unch {
            if pst_stk.len > umark { pcal_out.append(", "); }
            pcal_out.append("stack");
        }
        pcal_out.append(">>");
    }
    pst_stk.resize(umark);
}

fn emit_leaf(ebase: i64, pc_val: i64, stack_val: i64, stack_dirty: bool, next_lbl: i64, multi: bool) {
    let pc_tgt = if pc_val >= 0 { ps_get(pc_val) } else { ps_get(next_lbl) };
    if multi {
        format(pcal_out, "pc' = [pc EXCEPT ![self] = \"", pc_tgt, "\"]");
    } else {
        format(pcal_out, "pc' = \"", pc_tgt, "\"");
    }
    if p_uses_stack && stack_dirty {
        format(pcal_out, " /\\ stack' = ", ps_get(stack_val));
    }
    emit_vars_and_unchanged(ebase, p_uses_stack && !stack_dirty);
}

fn find_pvar(nm: const u8[:], proc_idx: i64) -> i64 {
    for pv, i in pvars { if pv.proc_idx == proc_idx && ps_get(pv.name) == nm { return i; } }
    for pv, i in pvars { if pv.proc_idx < 0 && ps_get(pv.name) == nm { return i; } }
    return -1;
}

fn find_proc_first_lbl(proc_nm: const u8[:]) -> i64, i64 {
    for pr, pi in pprocs {
        if pr.is_procedure && ps_get(pr.name) == proc_nm {
            for act in pactions { if act.proc_idx == pi { return pi, act.label; } }
            return pi, ps_add("Done");
        }
    }
    return -1, -1;
}

fn concat_stmt_list(a0: i64, na: i64, b0: i64, nb: i64) -> i64, i64 {
    if nb == 0 { return a0, na; }
    let s0 = pstmt_lists.len;
    for i in 0..na { pstmt_lists.push(pstmt_lists[a0 + i]); }
    for i in 0..nb { pstmt_lists.push(pstmt_lists[b0 + i]); }
    return s0, na + nb;
}

recursive fn emit_stmts(s0: i64, ns: i64, idx: i64, ebase: i64, sh0: i64, pc_val: i64, stack_val: i64, stack_dirty: bool, proc_idx: i64, cur_lbl: i64, next_lbl: i64, multi: bool) {
    if idx >= ns {
        emit_leaf(ebase, pc_val, stack_val, stack_dirty, next_lbl, multi);
        return;
    }
    let st = pstmts[pstmt_lists[s0 + idx]];
    if idx > 0 && st.label >= 0 {
        emit_leaf(ebase, pc_val, stack_val, stack_dirty, st.label, multi);
        return;
    }
    if st.k == S_SKIP {
        emit_stmts(s0, ns, idx + 1, ebase, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        return;
    }
    if st.k == S_AWAIT {
        let ce = eval_p_expr(st.a, ebase, sh0, proc_idx, multi);
        format(pcal_out, "(", ps_get(ce), ") /\\ ");
        emit_stmts(s0, ns, idx + 1, ebase, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        return;
    }
    if st.k == S_ASSERT {
        let ce = eval_p_expr(st.a, ebase, sh0, proc_idx, multi);
        format(pcal_out, "Assert(", ps_get(ce), ", \"PlusCal assertion failed\") /\\ ");
        emit_stmts(s0, ns, idx + 1, ebase, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        return;
    }
    if st.k == S_PRINT {
        let ce = eval_p_expr(st.a, ebase, sh0, proc_idx, multi);
        format(pcal_out, "PrintT(", ps_get(ce), ") /\\ ");
        emit_stmts(s0, ns, idx + 1, ebase, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        return;
    }
    if st.k == S_GOTO {
        emit_leaf(ebase, st.a, stack_val, stack_dirty, st.a, multi);
        return;
    }
    if st.k == S_CALL {
        let tgt_pi, tgt_lbl = find_proc_first_lbl(ps_get(st.a));
        if tgt_pi < 0 { print("PlusCal error: unknown procedure ", ps_get(st.a)); exit(2); }
        let ret_lbl = if idx + 1 < ns && pstmts[pstmt_lists[s0 + idx + 1]].label >= 0 { pstmts[pstmt_lists[s0 + idx + 1]].label } else { next_lbl };
        let frame = ps_add(str("[procedure |-> \"", ps_get(st.a), "\", pc |-> \"", ps_get(ret_lbl), "\"]"));
        let cur_st = if stack_dirty { ps_get(stack_val) } else { "stack" };
        let new_sv = if multi {
            ps_add(str("[", cur_st, " EXCEPT ![self] = <<", ps_get(frame), ">> \\o ", cur_st, "[self]]"))
        } else {
            ps_add(str("<<", ps_get(frame), ">> \\o ", cur_st))
        };
        let amark = pst_stk.len;
        for j in 0..st.c { pst_stk.push(eval_p_expr(pargs[st.b + j], ebase, sh0, proc_idx, multi)); }
        let pr = pprocs[tgt_pi];
        for j in 0..pr.np {
            if j < st.c {
                let vi = find_pvar(ps_get(pargs[pr.p0 + j]), tgt_pi);
                if vi >= 0 {
                    let av = pst_stk[amark + j];
                    if multi {
                        env_vals[ebase + vi] = ps_add(str("[", ps_get(env_vals[ebase + vi]), " EXCEPT ![self] = ", ps_get(av), "]"));
                    } else {
                        env_vals[ebase + vi] = av;
                    }
                    env_dirty[ebase + vi] = true;
                }
            }
        }
        pst_stk.resize(amark);
        emit_leaf(ebase, tgt_lbl, new_sv, true, tgt_lbl, multi);
        return;
    }
    if st.k == S_RETURN {
        let cur_st = if stack_dirty { ps_get(stack_val) } else { "stack" };
        let new_sv = if multi {
            ps_add(str("[", cur_st, " EXCEPT ![self] = Tail(", cur_st, "[self])]"))
        } else {
            ps_add(str("Tail(", cur_st, ")"))
        };
        if multi {
            format(pcal_out, "pc' = [pc EXCEPT ![self] = Head(", cur_st, "[self]).pc]");
        } else {
            format(pcal_out, "pc' = Head(", cur_st, ").pc");
        }
        format(pcal_out, " /\\ stack' = ", ps_get(new_sv));
        emit_vars_and_unchanged(ebase, false);
        return;
    }
    if st.k == S_ASSIGN {
        // Evaluate ALL RHSs and paths before mutating env (parallel `||` semantics!)
        let mark = pst_stk.len;
        for j in 0..st.b {
            let asg = passigns[st.a + j];
            let vi = find_pvar(ps_get(asg.base), proc_idx);
            if vi < 0 { print("PlusCal error: undeclared variable ", ps_get(asg.base)); exit(2); }
            let rv = eval_p_expr(asg.rhs, ebase, sh0, proc_idx, multi);
            var pbuf: u8[>..] = [];
            if pvars[vi].proc_idx >= 0 && multi { pbuf.append("[self]"); }
            for pi in 0..asg.npath {
                if ppath_field[asg.path0 + pi] {
                    format(pbuf, ".", ps_get(ppath_exprs[asg.path0 + pi]));
                } else {
                    let pe = eval_p_expr(ppath_exprs[asg.path0 + pi], ebase, sh0, proc_idx, multi);
                    format(pbuf, "[", ps_get(pe), "]");
                }
            }
            pst_stk.push(vi);
            pst_stk.push(rv);
            pst_stk.push(ps_add(pbuf));
        }
        var k = mark;
        while k < pst_stk.len {
            let vi = pst_stk[k];
            let rv = pst_stk[k + 1];
            let pstr = ps_get(pst_stk[k + 2]);
            if pstr.len == 0 {
                env_vals[ebase + vi] = rv;
            } else {
                env_vals[ebase + vi] = ps_add(str("[", ps_get(env_vals[ebase + vi]), " EXCEPT !", pstr, " = ", ps_get(rv), "]"));
            }
            env_dirty[ebase + vi] = true;
            k += 3;
        }
        pst_stk.resize(mark);
        emit_stmts(s0, ns, idx + 1, ebase, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        return;
    }
    if st.k == S_WHILE {
        let ce = eval_p_expr(st.a, ebase, sh0, proc_idx, multi);
        let wlbl = if st.label >= 0 { st.label } else { cur_lbl };
        let bs0 = st.s0;
        let bns = st.ns;
        format(pcal_out, "(IF ", ps_get(ce), " THEN (");
        let eb_t = push_env_copy(ebase);
        if bns > 0 && pstmts[pstmt_lists[bs0]].label >= 0 {
            emit_leaf(eb_t, pc_val, stack_val, stack_dirty, pstmts[pstmt_lists[bs0]].label, multi);
        } else {
            emit_stmts(bs0, bns, 0, eb_t, sh0, pc_val, stack_val, stack_dirty, proc_idx, wlbl, wlbl, multi);
        }
        pop_env(eb_t);
        pcal_out.append(") ELSE (");
        let eb_f = push_env_copy(ebase);
        emit_stmts(s0, ns, idx + 1, eb_f, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        pop_env(eb_f);
        pcal_out.append("))");
        return;
    }
    if st.k == S_IF {
        let ce = eval_p_expr(st.a, ebase, sh0, proc_idx, multi);
        let tail0 = s0 + idx + 1;
        let tailn = ns - idx - 1;
        let ft0, ftn = concat_stmt_list(st.s0, st.ns, tail0, tailn);
        let fe0, fen = concat_stmt_list(st.e0, st.ne, tail0, tailn);
        format(pcal_out, "(IF ", ps_get(ce), " THEN (");
        let eb_t = push_env_copy(ebase);
        if ftn > 0 && pstmts[pstmt_lists[ft0]].label >= 0 {
            emit_leaf(eb_t, pc_val, stack_val, stack_dirty, pstmts[pstmt_lists[ft0]].label, multi);
        } else {
            emit_stmts(ft0, ftn, 0, eb_t, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        }
        pop_env(eb_t);
        pcal_out.append(") ELSE (");
        let eb_f = push_env_copy(ebase);
        if fen > 0 && pstmts[pstmt_lists[fe0]].label >= 0 {
            emit_leaf(eb_f, pc_val, stack_val, stack_dirty, pstmts[pstmt_lists[fe0]].label, multi);
        } else {
            emit_stmts(fe0, fen, 0, eb_f, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        }
        pop_env(eb_f);
        pcal_out.append("))");
        return;
    }
    if st.k == S_EITHER {
        let tail0 = s0 + idx + 1;
        let tailn = ns - idx - 1;
        pcal_out.append("(");
        for j in 0..st.b {
            if j > 0 { pcal_out.append(" \\/ "); }
            let ar = peither[st.a + j];
            let fa0, fan = concat_stmt_list(ar.s0, ar.ns, tail0, tailn);
            let eb_a = push_env_copy(ebase);
            pcal_out.append("(");
            if fan > 0 && pstmts[pstmt_lists[fa0]].label >= 0 {
                emit_leaf(eb_a, pc_val, stack_val, stack_dirty, pstmts[pstmt_lists[fa0]].label, multi);
            } else {
                emit_stmts(fa0, fan, 0, eb_a, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
            }
            pcal_out.append(")");
            pop_env(eb_a);
        }
        pcal_out.append(")");
        return;
    }
    if st.k == S_WITH {
        let eb_w = push_env_copy(ebase);
        let sh_save = env_shadow.len;
        for j in 0..st.b {
            let bd = pwiths[st.a + j];
            let be = eval_p_expr(bd.expr, eb_w, sh0, proc_idx, multi);
            if bd.is_in {
                format(pcal_out, "(\\E ", ps_get(bd.name), " \\in ", ps_get(be), " : ");
            } else {
                format(pcal_out, "(LET ", ps_get(bd.name), " == ", ps_get(be), " IN ");
            }
            env_shadow.push(bd.name);
        }
        let fb0, fbn = concat_stmt_list(st.s0, st.ns, s0 + idx + 1, ns - idx - 1);
        if fbn > 0 && pstmts[pstmt_lists[fb0]].label >= 0 {
            emit_leaf(eb_w, pc_val, stack_val, stack_dirty, pstmts[pstmt_lists[fb0]].label, multi);
        } else {
            emit_stmts(fb0, fbn, 0, eb_w, sh0, pc_val, stack_val, stack_dirty, proc_idx, cur_lbl, next_lbl, multi);
        }
        for c in 0..st.b { pcal_out.push(')'); }
        env_shadow.resize(sh_save);
        pop_env(eb_w);
        return;
    }
    emit_leaf(ebase, pc_val, stack_val, stack_dirty, next_lbl, multi);
}

fn emit_tla() {
    pactions.clear();
    p_synth_cnt = 0;
    var n_real_procs: i64 = 0;
    var first_real_pi: i64 = -1;
    for pr, pi in pprocs {
        if !pr.is_procedure {
            if first_real_pi < 0 { first_real_pi = pi; }
            n_real_procs += 1;
        }
    }
    if first_real_pi < 0 { print("PlusCal error: algorithm has no process or body"); exit(2); }
    let multi = n_real_procs > 1 || (n_real_procs == 1 && pprocs[first_real_pi].expr >= 0);

    var proc_first_lbl: i64[>..] = [];
    for pr, pi in pprocs {
        var es0, ens = expand_macros(pr.s0, pr.ns);
        if ens == 0 {
            pstmts.push(PStmt { k: S_SKIP, label: p_synth_lbl("Lbl_"), .. });
            es0, ens = push_one_stmt_list(pstmts.len - 1);
        } else if pstmts[pstmt_lists[es0]].label < 0 {
            pstmts[pstmt_lists[es0]].label = p_synth_lbl("Lbl_");
        }
        let fl = pstmts[pstmt_lists[es0]].label;
        proc_first_lbl.push(fl);
        lift_block(es0, ens, pi, fl, ps_add("Done"));
    }

    pcal_out.append("\n\\* BEGIN TRANSLATION (PlusCal -> TLA+ by goose pcal)\n");
    pcal_out.append("VARIABLES ");
    for pv, i in pvars {
        if i > 0 { pcal_out.append(", "); }
        pcal_out.append(ps_get(pv.name));
    }
    if pvars.len > 0 { pcal_out.append(", "); }
    pcal_out.append("pc");
    if p_uses_stack { pcal_out.append(", stack"); }
    pcal_out.append("\n\n");

    if multi {
        pcal_out.append("ProcSet == ");
        var first_p = true;
        for pr in pprocs {
            if pr.is_procedure { continue; }
            if !first_p { pcal_out.append(" \\cup "); }
            first_p = false;
            if pr.is_in { format(pcal_out, "(", ps_get(pr.expr), ")"); }
            else { format(pcal_out, "{", ps_get(pr.expr), "}"); }
        }
        pcal_out.append("\n\n");
    }

    pcal_out.append("vars == << ");
    for pv, i in pvars {
        if i > 0 { pcal_out.append(", "); }
        pcal_out.append(ps_get(pv.name));
    }
    if pvars.len > 0 { pcal_out.append(", "); }
    pcal_out.append("pc");
    if p_uses_stack { pcal_out.append(", stack"); }
    pcal_out.append(" >>\n\n");

    for db in pdefine_blocks {
        pcal_out.append(ps_get(db));
        pcal_out.append("\n\n");
    }

    pcal_out.append("Init ==\n");
    for pv in pvars {
        if pv.proc_idx >= 0 && multi {
            let pr = pprocs[pv.proc_idx];
            var dom_b: u8[>..] = [];
            if pr.is_procedure { dom_b.append("ProcSet"); }
            else if pr.is_in { dom_b.append(ps_get(pr.expr)); }
            else { format(dom_b, "{", ps_get(pr.expr), "}"); }
            if pv.is_in {
                format(pcal_out, "    /\\ ", ps_get(pv.name), " \\in [", dom_b, " -> ", ps_get(pv.init), "]\n");
            } else {
                format(pcal_out, "    /\\ ", ps_get(pv.name), " = [self \\in ", dom_b, " |-> ", ps_get(pv.init), "]\n");
            }
        } else {
            if pv.is_in {
                format(pcal_out, "    /\\ ", ps_get(pv.name), " \\in ", ps_get(pv.init), "\n");
            } else {
                format(pcal_out, "    /\\ ", ps_get(pv.name), " = ", ps_get(pv.init), "\n");
            }
        }
    }
    if p_uses_stack {
        if multi { pcal_out.append("    /\\ stack = [self \\in ProcSet |-> << >>]\n"); }
        else { pcal_out.append("    /\\ stack = << >>\n"); }
    }
    if multi {
        pcal_out.append("    /\\ pc = [self \\in ProcSet |-> ");
        if n_real_procs == 1 {
            for pr, pi in pprocs {
                if !pr.is_procedure {
                    format(pcal_out, "\"", ps_get(proc_first_lbl[pi]), "\"");
                    break;
                }
            }
        } else {
            pcal_out.append("CASE ");
            var first_c = true;
            for pr, pi in pprocs {
                if pr.is_procedure { continue; }
                if !first_c { pcal_out.append(" [] "); }
                first_c = false;
                if pr.is_in { format(pcal_out, "self \\in ", ps_get(pr.expr), " -> \"", ps_get(proc_first_lbl[pi]), "\""); }
                else { format(pcal_out, "self = ", ps_get(pr.expr), " -> \"", ps_get(proc_first_lbl[pi]), "\""); }
            }
        }
        pcal_out.append("]\n\n");
    } else {
        format(pcal_out, "    /\\ pc = \"", ps_get(proc_first_lbl[first_real_pi]), "\"\n\n");
    }

    for act in pactions {
        env_vals.clear();
        env_dirty.clear();
        env_shadow.clear();
        for pv in pvars { env_vals.push(pv.name); env_dirty.push(false); }
        if multi {
            format(pcal_out, ps_get(act.label), "(self) ==\n    /\\ pc[self] = \"", ps_get(act.label), "\"\n    /\\ ");
        } else {
            format(pcal_out, ps_get(act.label), " ==\n    /\\ pc = \"", ps_get(act.label), "\"\n    /\\ ");
        }
        emit_stmts(act.s0, act.ns, 0, 0, 0, -1, -1, false, act.proc_idx, act.label, act.next_lbl, multi);
        pcal_out.append("\n\n");
    }

    if multi {
        for pr, pi in pprocs {
            if pr.is_procedure { continue; }
            format(pcal_out, ps_get(pr.name), "(self) == ");
            var first_a = true;
            for act in pactions {
                if act.proc_idx == pi || pprocs[act.proc_idx].is_procedure {
                    if !first_a { pcal_out.append(" \\/ "); }
                    first_a = false;
                    format(pcal_out, ps_get(act.label), "(self)");
                }
            }
            pcal_out.append("\n\n");
        }
    }

    if multi {
        pcal_out.append("Terminating == (\\A self \\in ProcSet : pc[self] = \"Done\") /\\ UNCHANGED vars\n\n");
    } else {
        pcal_out.append("Terminating == (pc = \"Done\") /\\ UNCHANGED vars\n\n");
    }

    pcal_out.append("Next == ");
    if multi {
        var first_p = true;
        for pr in pprocs {
            if pr.is_procedure { continue; }
            if !first_p { pcal_out.append(" \\/ "); }
            first_p = false;
            if pr.is_in { format(pcal_out, "(\\E self \\in ", ps_get(pr.expr), " : ", ps_get(pr.name), "(self))"); }
            else { format(pcal_out, ps_get(pr.name), "(", ps_get(pr.expr), ")"); }
        }
        pcal_out.append(" \\/ Terminating\n\n");
    } else {
        var first_a = true;
        for act in pactions {
            if !first_a { pcal_out.append(" \\/ "); }
            first_a = false;
            pcal_out.append(ps_get(act.label));
        }
        pcal_out.append(" \\/ Terminating\n\n");
    }

    pcal_out.append("Spec == Init /\\ [][Next]_vars");
    if multi {
        for pr, pi in pprocs {
            if pr.is_procedure { continue; }
            let f = if pr.fair > 0 { pr.fair } else if p_is_fair_alg { 1 } else { 0 };
            var has_lbl_override = false;
            for act in pactions {
                if (act.proc_idx == pi || pprocs[act.proc_idx].is_procedure) && act.fair != 0 {
                    has_lbl_override = true;
                    break;
                }
            }
            if !has_lbl_override {
                if f == 0 { continue; }
                let wf = if f == 2 { "SF_vars" } else { "WF_vars" };
                if pr.is_in { format(pcal_out, "\n        /\\ \\A self \\in ", ps_get(pr.expr), " : ", wf, "(", ps_get(pr.name), "(self))"); }
                else { format(pcal_out, "\n        /\\ ", wf, "(", ps_get(pr.name), "(", ps_get(pr.expr), "))"); }
            } else {
                // Stage 50A-1 (`B2`): per-label `lbl+:` (SF_vars) / `lbl-:` (excluded) fairness!
                for act in pactions {
                    if !(act.proc_idx == pi || pprocs[act.proc_idx].is_procedure) { continue; }
                    if act.fair < 0 { continue; }
                    let af = if act.fair > 0 { 2 } else { f };
                    if af == 0 { continue; }
                    let wf = if af == 2 { "SF_vars" } else { "WF_vars" };
                    if pr.is_in { format(pcal_out, "\n        /\\ \\A self \\in ", ps_get(pr.expr), " : ", wf, "(", ps_get(act.label), "(self))"); }
                    else { format(pcal_out, "\n        /\\ ", wf, "(", ps_get(act.label), "(", ps_get(pr.expr), "))"); }
                }
            }
        }
    } else {
        var has_lbl_override = false;
        for act in pactions {
            if act.fair != 0 { has_lbl_override = true; break; }
        }
        if !has_lbl_override {
            if p_is_fair_alg { pcal_out.append(" /\\ WF_vars(Next)"); }
        } else {
            for act in pactions {
                if act.fair < 0 { continue; }
                let af = if act.fair > 0 { 2 } else if p_is_fair_alg { 1 } else { 0 };
                if af == 0 { continue; }
                let wf = if af == 2 { "SF_vars" } else { "WF_vars" };
                format(pcal_out, "\n        /\\ ", wf, "(", ps_get(act.label), ")");
            }
        }
    }
    pcal_out.append("\n\\* END TRANSLATION\n");
}

// ---------------------------------------------------------------- public hook
fn p_find_sub(hay: const u8[:], needle: const u8[:], from: i64) -> i64 {
    if needle.len == 0 || from < 0 || hay.len < from + needle.len { return -1; }
    let idx = find_bytes(hay[from..], needle);
    return if idx < 0 { -1 } else { from + idx };
}

// If `text` contains an untranslated PlusCal algorithm inside (* ... *),
// translates it into `pcal_out` and returns the byte offset right after `*)`;
// otherwise returns -1.
fn pcal_translate(text: const u8[:]) -> i64 {
    if p_find_sub(text, "BEGIN TRANSLATION", 0) >= 0 { return -1; }
    var alg_pos = p_find_sub(text, "--algorithm", 0);
    let fair_pos = p_find_sub(text, "--fair", 0);
    if fair_pos >= 0 && (alg_pos < 0 || fair_pos < alg_pos) {
        var fp = fair_pos + 6;
        while fp < text.len && (text[fp] == ' ' || text[fp] == '\t' || text[fp] == '\r' || text[fp] == '\n') { fp += 1; }
        if fp + 9 <= text.len && text[fp..fp + 9] == "algorithm" { alg_pos = fair_pos; }
    }
    if alg_pos < 0 { return -1; }
    var cstart = alg_pos;
    while cstart > 0 {
        if cstart >= 2 && text[cstart - 2] == '(' && text[cstart - 1] == '*' { cstart -= 2; break; }
        cstart -= 1;
    }
    if !(cstart + 1 < text.len && text[cstart] == '(' && text[cstart + 1] == '*') { return -1; }
    var i = cstart;
    var depth: i64 = 0;
    var cend: i64 = -1;
    while i + 1 < text.len {
        if text[i] == '(' && text[i + 1] == '*' { depth += 1; i += 2; continue; }
        if text[i] == '*' && text[i + 1] == ')' {
            depth -= 1;
            if depth == 0 { cend = i; break; }
            i += 2;
            continue;
        }
        i += 1;
    }
    if cend < alg_pos { return -1; }
    p_reset();
    p_lex(text[alg_pos..cend]);
    parse_algorithm();
    emit_tla();
    return cend + 2;
}

// Stage 44A (`CP-133`): Deleted 105-LOC duplicate PtrHash generator — delegates directly to
// canonical `stdlib/comptime.goose::emit_static_dispatch` (SWAR Tier-0 for <= 8B ops, PtrHash
// Tier-2 for `BI_OP` [40] and `\op` `BS_OP` [30]; 0 B overhead in compiled checkers!).
#insert #run {
    var out: u8[>..] = [];
    let u_keys: (const u8[:])[29] = [
        "∧", "∨", "¬", "∈", "∉", "∪", "∩", "⊆", "↦", "→",
        "⇒", "⇔", "≡", "≠", "∃", "∀", "□", "◇", "∘", "≤",
        "≥", "≜", "×", "⟨", "⟩", "⊕", "⊖", "⊑", "÷",
    ];
    let u_v1: i64[29] = [
        10, 11, 12, 13, 14, 15, 16, 18, 19, 20,
        21, 53, 53, 22, 25, 26, 27, 28, 29, 32,
        33, 24, 56, 47, 48, 62, 63, 64, 60,
    ];
    let u_v2: i64[29] = [
        3, 3, 2, 3, 3, 3, 3, 3, 3, 3,
        3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
        3, 3, 2, 3, 3, 3, 3, 3, 2,
    ];
    assert(emit_static_dispatch(out, "uni_op_idx", u_keys[..]));
    out.append("const UNI_OP_V1: i8[29] = [");
    for i in 0..29 { if i > 0 { out.push(','); } format(out, u_v1[i]); }
    out.append("];\nconst UNI_OP_V2: u8[29] = [");
    for i in 0..29 { if i > 0 { out.push(','); } format(out, u_v2[i]); }
    out.append("];\n");

    let a_keys: (const u8[:])[22] = [
        "/\\", "\\/", "|->", "->", "=>", "<=>", "~>", "[]", "<-", "==",
        "/=", "<=", "=<", ">=", "<<", ">>", "<>", "..", ":>", "@@",
        "(+)", "(-)",
    ];
    let a_v1: i64[22] = [
        10, 11, 19, 20, 21, 53, 57, 27, 54, 24,
        22, 32, 32, 33, 47, 48, 28, 37, 58, 59,
        62, 63,
    ];
    let a_v2: i64[22] = [
        2, 2, 3, 2, 2, 3, 2, 2, 2, 2,
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        3, 3,
    ];
    assert(emit_static_dispatch(out, "asc_op_idx", a_keys[..]));
    out.append("const ASC_OP_V1: i8[22] = [");
    for i in 0..22 { if i > 0 { out.push(','); } format(out, a_v1[i]); }
    out.append("];\nconst ASC_OP_V2: u8[22] = [");
    for i in 0..22 { if i > 0 { out.push(','); } format(out, a_v2[i]); }
    out.append("];\n");

    let b_keys: (const u8[:])[62] = [
        "Seq", "Cardinality", "ToString", "Len", "Append", "Head", "Tail", "SubSeq", "SelectSeq", "IsFiniteSet",
        "Permutations", "SortSeq", "Print", "PrintT", "Assert", "RandomElement", "IsABag", "BagToSet", "SetToBag", "BagIn",
        "CopiesIn", "BagCardinality", "BagUnion", "SubBag", "Max", "Min", "Sum", "FoldSet", "Front", "Last",
        "Cons", "Reverse", "Range", "ToSet", "RemoveAt", "InsertAt", "FoldLeft", "FoldRight", "Restrict", "IsInjective",
        "TLCNoOp", "BagAdd", "BagRemove", "BagRemoveAll", "SumBag", "Ksubsets", "Quantify", "ReduceSet", "Snoc", "IsPrefix",
        "IsSuffix", "Remove", "ReplaceAt", "SetToSeq",
        "Gen", "Guess", "Expand", "ConstCardinality", "Skolem", "ApaFoldSet", "ApaFoldSeqLeft", "SetAsFun",
    ];
    let b_v2: i64[62] = [
        1, 1, 1, 1, 2, 1, 1, 3, 2, 1,
        1, 2, 2, 1, 2, 1, 1, 1, 1, 2,
        2, 1, 1, 1, 1, 1, 1, 3, 1, 1,
        2, 1, 1, 1, 2, 3, 3, 3, 2, 1,
        1, 2, 2, 2, 1, 2, 2, 3, 2, 2,
        2, 2, 3, 1,
        1, 1, 1, 1, 1, 3, 3, 1,
    ];
    assert(emit_static_dispatch(out, "bi_op_idx", b_keys[..]));
    out.append("const BI_OP_V2: u8[62] = [");
    for i in 0..62 { if i > 0 { out.push(','); } format(out, b_v2[i]); }
    out.append("];\n");

    // Stage 50A-1 + 52A-2: `#run`-baked O(1) `BIN_PREC` & `BIN_NODE` LUTs (with `T_WHILE_PLUS` `-+->`).
    var bprec: i64[72] = [-1; 72];
    var bnode: i64[72] = [30; 72];
    bprec[21] = 1; bnode[21] = 13; // T_IMPLIES -> N_IMPLIES
    bprec[53] = 2; bnode[53] = 54; // T_EQUIV -> N_EQUIV
    bprec[57] = 2; bnode[57] = 67; // T_LEADSTO -> N_LEADSTO
    bprec[68] = 2; bnode[68] = 86; // T_WHILE_PLUS -> N_WHILE_PLUS (-+->)
    bprec[10] = 3; bnode[10] = 10; // T_AND -> N_AND
    bprec[11] = 3; bnode[11] = 11; // T_OR -> N_OR
    bprec[23] = 5; bnode[23] = 14; // T_EQ -> N_EQ
    bprec[22] = 5; bnode[22] = 15; // T_NEQ -> N_NEQ
    bprec[13] = 5; bnode[13] = 16; // T_IN -> N_IN
    bprec[14] = 5; bnode[14] = 17; // T_NOTIN -> N_NOTIN
    bprec[18] = 5; bnode[18] = 18; // T_SUBEQ -> N_SUBEQ
    bprec[65] = 5; bnode[65] = 81; // T_PSUBSET -> N_PSUBSET
    bprec[66] = 5; bnode[66] = 82; // T_PSUPSET -> N_PSUPSET
    bprec[67] = 5; bnode[67] = 83; // T_SUPSETEQ -> N_SUPSETEQ
    bprec[64] = 5; bnode[64] = 79; // T_SQSUBEQ -> N_SQSUBEQ
    bprec[30] = 5; bnode[30] = 19; // T_LT -> N_LT
    bprec[31] = 5; bnode[31] = 20; // T_GT -> N_GT
    bprec[32] = 5; bnode[32] = 21; // T_LE -> N_LE
    bprec[33] = 5; bnode[33] = 22; // T_GE -> N_GE
    bprec[59] = 6; bnode[59] = 73; // T_ATAT -> N_ATAT
    bprec[58] = 7; bnode[58] = 72; // T_COLONGT -> N_COLONGT
    bprec[15] = 8; bnode[15] = 23; // T_CUP -> N_CUP
    bprec[16] = 8; bnode[16] = 24; // T_CAP -> N_CAP
    bprec[17] = 8; bnode[17] = 25; // T_SETMINUS -> N_SETMINUS
    bprec[37] = 9; bnode[37] = 29; // T_DOTDOT -> N_DOTDOT
    bprec[34] = 10; bnode[34] = 26; // T_PLUS -> N_PLUS
    bprec[35] = 10; bnode[35] = 27; // T_MINUS -> N_MINUS (fixed: same prec as +!)
    bprec[62] = 10; bnode[62] = 77; // T_BAGADD -> N_BAGADD
    bprec[63] = 10; bnode[63] = 78; // T_BAGSUB -> N_BAGSUB
    bprec[56] = 10; bnode[56] = 66; // T_TIMES -> N_CROSS
    bprec[55] = 12; bnode[55] = 65; // T_PERCENT -> N_MOD (fixed: higher than +/- so 10 - 7 % 3 == 9!)
    bprec[36] = 13; bnode[36] = 28; // T_STAR -> N_STAR
    bprec[60] = 13; bnode[60] = 75; // T_DIV -> N_DIV
    bprec[29] = 13; bnode[29] = 30; // T_CIRC -> N_CIRC
    bprec[61] = 14; bnode[61] = 76; // T_POW -> N_POW
    out.append("const BIN_PREC: i8[72] = [");
    for i in 0..72 { if i > 0 { out.push(','); } format(out, bprec[i]); }
    out.append("];\nconst BIN_NODE: u8[72] = [");
    for i in 0..72 { if i > 0 { out.push(','); } format(out, bnode[i]); }
    out.append("];\n");

    let bs_keys: (const u8[:])[32] = [
        "in", "notin", "cup", "union", "cap", "intersect", "subseteq", "subset", "supset", "supseteq",
        "land", "lor", "lnot", "neg", "leq", "le", "geq", "ge", "neq", "equiv",
        "E", "A", "X", "times", "div", "oplus", "ominus", "sqsubseteq", "o", "circ",
        "EE", "AA",
    ];
    let bs_v1: i64[32] = [
        13, 14, 15, 15, 16, 16, 18, 65, 66, 67,
        10, 11, 12, 12, 32, 32, 33, 33, 22, 53,
        25, 26, 56, 56, 60, 62, 63, 64, 29, 29,
        69, 70,
    ];
    assert(emit_static_dispatch(out, "bs_op_idx", bs_keys[..]));
    out.append("const BS_OP_V1: i8[32] = [");
    for i in 0..32 { if i > 0 { out.push(','); } format(out, bs_v1[i]); }
    out.append("];\n");
    emit(out[..]);
};
