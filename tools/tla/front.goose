// The front end: lexer, parser, INSTANCE and name resolution, constant marking, the
// config and the module loader. Shared by the interpreter and the compiler.

import std;
import os;
import vals;
import interp;
import pcal;

// ---------------------------------------------------------------- lexer
var src: u8[>..] = [];

// Stage 50A-1: 15-byte `soa struct Tok` (`u8 + u16 + 3*u32`) + cold `tok_nums` for 64-bit integer literals.
soa struct Tok { k: u8, col: u16, a: u32, b: u32, line: u32 }
var toks: Tok[>..] = [];
var tok_nums: i64[>..] = [];

let T_EOF = 0;
let T_ID = 1;
let T_STR = 2;
let T_NUM = 3;
let T_END = 4;       // ==== closes a module
let T_AND = 10;
let T_OR = 11;
let T_NOT = 12;
let T_IN = 13;
let T_NOTIN = 14;
let T_CUP = 15;
let T_CAP = 16;
let T_SETMINUS = 17;
let T_SUBEQ = 18;
let T_MAPSTO = 19;
let T_ARROW = 20;
let T_IMPLIES = 21;
let T_NEQ = 22;
let T_EQ = 23;
let T_DEFEQ = 24;
let T_EXISTS = 25;
let T_FORALL = 26;
let T_BOX = 27;
let T_DIAMOND = 28;
let T_CIRC = 29;
let T_LT = 30;
let T_GT = 31;
let T_LE = 32;
let T_GE = 33;
let T_PLUS = 34;
let T_MINUS = 35;
let T_STAR = 36;
let T_DOTDOT = 37;
let T_DOT = 38;
let T_COMMA = 39;
let T_COLON = 40;
let T_LP = 41;
let T_RP = 42;
let T_LB = 43;
let T_RB = 44;
let T_LC = 45;
let T_RC = 46;
let T_LA = 47;
let T_RA = 48;
let T_PRIME = 49;
let T_BANG = 50;
let T_AT = 51;
let T_SUB = 52;
let T_EQUIV = 53;
let T_LARROW = 54;
let T_PERCENT = 55;
let T_LEADSTO = 57;   // ~>
let T_TIMES = 56;   // × or \X: the Cartesian product
let T_COLONGT = 58; // :>
let T_ATAT = 59;    // @@
let T_DIV = 60;     // \div
let T_POW = 61;     // ^
let T_BAGADD = 62;  // (+) or \oplus
let T_BAGSUB = 63;  // (-) or \ominus
let T_SQSUBEQ = 64; // \sqsubseteq
let T_PSUBSET = 65; // \subset
let T_PSUPSET = 66; // \supset
let T_SUPSETEQ = 67; // \supseteq
let T_WHILE_PLUS = 68; // -+-> (Lamport §16.2.4 while-plus / guarantees)
let T_EE = 69;      // \EE (temporal existential quantifier / variable hiding)
let T_AA = 70;      // \AA (temporal universal quantifier — fail-closed diagnostic)

fn is_id_char(c: u8) -> bool { ascii::is_alpha(c) || ascii::is_digit(c) || c == '_' }

// Stage 44A (`CP-133`): SWAR / PtrHash dispatchers generated in `pcal.goose` via `comptime::emit_static_dispatch`.
fn uni_kind(i: i64) -> i64, i64 {
    if i + 3 <= src.len {
        let idx = uni_op_idx(src[i..i + 3]);
        if idx >= 0 { return UNI_OP_V1[idx], UNI_OP_V2[idx]; }
    }
    if i + 2 <= src.len {
        let idx = uni_op_idx(src[i..i + 2]);
        if idx >= 0 { return UNI_OP_V1[idx], UNI_OP_V2[idx]; }
    }
    return -1, 0;
}

// ASCII operators: 1-byte-only fast-path `match` FIRST (`CP-133`), then SWAR 3B/2B only on prefix-ambiguous chars!
fn ascii_kind(i: i64) -> i64, i64 {
    let c = src[i];
    let k1 = match c {
        '#' => T_NEQ, '+' => T_PLUS, '*' => T_STAR, '%' => T_PERCENT, '^' => T_POW,
        ',' => T_COMMA, ')' => T_RP, ']' => T_RB, '{' => T_LC, '}' => T_RC,
        '\'' => T_PRIME, '!' => T_BANG,
        _ => -1,
    };
    if k1 >= 0 { return k1, 1; }
    if c == '-' && i + 4 <= src.len && src[i + 1] == '+' && src[i + 2] == '-' && src[i + 3] == '>' {
        return T_WHILE_PLUS, 4;
    }
    if i + 3 <= src.len {
        let idx = asc_op_idx(src[i..i + 3]);
        if idx >= 0 { return ASC_OP_V1[idx], ASC_OP_V2[idx]; }
    }
    if i + 2 <= src.len {
        let idx = asc_op_idx(src[i..i + 2]);
        if idx >= 0 { return ASC_OP_V1[idx], ASC_OP_V2[idx]; }
    }
    let k = match c {
        '~' => T_NOT, '=' => T_EQ, '<' => T_LT, '>' => T_GT, '-' => T_MINUS, '/' => T_DIV,
        '.' => T_DOT, ':' => T_COLON, '(' => T_LP, '[' => T_LB, '@' => T_AT,
        _ => -1,
    };
    return k, 1;
}

fn builtin_lookup(s: const u8[:]) -> i64, i64 {
    let idx = bi_op_idx(s);
    if idx >= 0 { return idx, BI_OP_V2[idx]; }
    if s == "FoldFunctionOnSet" { return B_FOLDFUNCTIONONSET, 4; }
    if s == "FoldFunction" { return B_FOLDFUNCTION, 3; }
    return -1, 0;
}

var spec_has_reals: bool = false;
var spec_has_realtime: bool = false;

// Optional comment annotations:
//   \* @type: var : type
//   \* @sometimes PredName
//   \* @ctl EF|AF|AGEF|AG|EG|EU|AU|possible|inevitable|resettable P [Q]
//   \* @ltl <formula>
//   \* @deadline K TriggerPred => TargetPred
//   \* @history ever|prev|since GhostName Arg1 [Arg2]
//   \* @weight ActionName Weight
//   \* @prob K|steady TargetPred <|<=|>|>= Bound
var var_type_names: i64[>..] = [];
var var_type_buf: u8[>..] = [];
var var_type_off: i64[>..] = [];
var var_type_len: i64[>..] = [];
var type_alias_names: i64[>..] = [];
var type_alias_buf: u8[>..] = [];
var type_alias_off: i64[>..] = [];
var type_alias_len: i64[>..] = [];
var sometimes_names: i64[>..] = [];

let CTL_EF = 0;
let CTL_AF = 1;
let CTL_AGEF = 2;
let CTL_AG = 3;
let CTL_EG = 4;
let CTL_EU = 5;
let CTL_AU = 6;
let CTL_EF_FAIR = 7;
struct CtlSpec { kind: i64, p_name: i64, q_name: i64, p_def: i64, q_def: i64 }
var ctl_specs: CtlSpec[>..] = [];

struct LtlTextSpec { off: i64, len: i64 }
var ltl_text_buf: u8[>..] = [];
var ltl_text_specs: LtlTextSpec[>..] = [];

struct DeadlineSpec { bound: i64, trig_name: i64, targ_name: i64, ghost_name: i64, ghost_var: i64 }
var deadline_specs: DeadlineSpec[>..] = [];

let HIST_EVER = 0;
let HIST_PREV = 1;
let HIST_SINCE = 2;
let HIST_HISTORICALLY = 3;
let HIST_PREV_DISTINCT = 4;
struct HistorySpec { kind: i64, ghost_name: i64, arg1_name: i64, arg2_name: i64, ghost_var: i64 }
var history_specs: HistorySpec[>..] = [];

struct WeightSpec { act_name: i64, weight: f64 }
var weight_specs: WeightSpec[>..] = [];

struct ProbSpec { bound_steps: i64, targ_name: i64, targ_def: i64, op: i64, threshold: f64 }
var prob_specs: ProbSpec[>..] = [];

var user_nv: i64 = 0;   // number of user-declared VARIABLES (excluding synthetic @history/@deadline ghosts)

fn skip_ws_span(p: i64, ce: i64) -> i64 {
    var q = p;
    while q < ce && (src[q] == ' ' || src[q] == '\t' || src[q] == '\r') { q += 1; }
    return q;
}

fn read_word_span(p: i64, ce: i64) -> i64, i64 {
    let s = skip_ws_span(p, ce);
    var e = s;
    while e < ce && (is_id_char(src[e]) || src[e] == '.' || src[e] == '-' || src[e] == '+') { e += 1; }
    return s, e;
}

fn has_ann_tag(p: i64, ce: i64, tag: const u8[:]) -> bool {
    if !starts_with(src[p..ce], tag) { return false; }
    let e = p + tag.len;
    return e == ce || src[e] == ' ' || src[e] == '\t' || src[e] == ':' || src[e] == '\r';
}

fn name_id_str(s: const u8[:]) -> i64 {
    let a = src.len;
    src.append(s);
    return name_id(a, src.len);
}

var pending_sometimes_tok: i64[>..] = [];
var pending_sometimes_line: i64[>..] = [];

fn record_var_type(cs: i64, ce: i64, ln: i64) {
    var p = skip_ws_span(cs, ce);
    if has_ann_tag(p, ce, "@sometimes") {
        p += 10;
        if p < ce && src[p] == ':' { p += 1; }
        p = skip_ws_span(p, ce);
        let sa = p;
        while p < ce && is_id_char(src[p]) { p += 1; }
        if p > sa {
            sometimes_names.push(name_id(sa, p));
        } else {
            // Bare `\* @sometimes` on line above `Op == ...`: bind to the next top-level definition.
            pending_sometimes_tok.push(toks.len);
            pending_sometimes_line.push(ln);
        }
        return;
    }
    if has_ann_tag(p, ce, "@ctl") {
        p += 4;
        if p < ce && src[p] == ':' { p += 1; }
        let k0, k1 = read_word_span(p, ce);
        if k1 <= k0 { return; }
        let kw = src[k0..k1];
        let kind: i64 = if kw == "EF" || kw == "possible" { CTL_EF }
            else if kw == "AF" || kw == "inevitable" { CTL_AF }
            else if kw == "AGEF" || kw == "resettable" { CTL_AGEF }
            else if kw == "AG" { CTL_AG }
            else if kw == "EG" { CTL_EG }
            else if kw == "EU" { CTL_EU }
            else if kw == "AU" { CTL_AU }
            else if kw == "possibly_fair" || kw == "EF_fair" { CTL_EF_FAIR }
            else { -1 };
        if kind < 0 { return; }
        let p0, p1 = read_word_span(k1, ce);
        if p1 <= p0 { return; }
        var qn: i64 = -1;
        if kind == CTL_EU || kind == CTL_AU {
            let q0, q1 = read_word_span(p1, ce);
            if q1 <= q0 { return; }
            qn = name_id(q0, q1);
        }
        ctl_specs.push(CtlSpec { kind: kind, p_name: name_id(p0, p1), q_name: qn, p_def: -1, q_def: -1 });
        return;
    }
    if has_ann_tag(p, ce, "@ltl") {
        p += 4;
        if p < ce && src[p] == ':' { p += 1; }
        p = skip_ws_span(p, ce);
        var te = ce;
        while te > p && (src[te - 1] == ' ' || src[te - 1] == '\t' || src[te - 1] == '\r') { te -= 1; }
        if te > p {
            let off = ltl_text_buf.len;
            ltl_text_buf.append(src[p..te]);
            ltl_text_specs.push(LtlTextSpec { off: off, len: te - p });
        }
        return;
    }
    if has_ann_tag(p, ce, "@deadline") {
        p += 9;
        if p < ce && src[p] == ':' { p += 1; }
        let k0, k1 = read_word_span(p, ce);
        let kval, kok = parse_int(src[k0..k1]);
        if !kok || kval < 0 { return; }
        let t0, t1 = read_word_span(k1, ce);
        if t1 <= t0 { return; }
        var q = skip_ws_span(t1, ce);
        if q + 1 < ce && src[q] == '=' && src[q + 1] == '>' { q += 2; }
        let g0, g1 = read_word_span(q, ce);
        if g1 <= g0 { return; }
        let idx = deadline_specs.len;
        deadline_specs.push(DeadlineSpec {
            bound: kval, trig_name: name_id(t0, t1), targ_name: name_id(g0, g1),
            ghost_name: name_id_str(str("__dl_", idx)), ghost_var: -1,
        });
        return;
    }
    if has_ann_tag(p, ce, "@history") {
        p += 8;
        if p < ce && src[p] == ':' { p += 1; }
        let k0, k1 = read_word_span(p, ce);
        let kw = src[k0..k1];
        let kind: i64 = if kw == "ever" || kw == "once" { HIST_EVER }
            else if kw == "prev" { HIST_PREV }
            else if kw == "since" { HIST_SINCE }
            else if kw == "historically" { HIST_HISTORICALLY }
            else if kw == "prev_distinct" { HIST_PREV_DISTINCT }
            else { -1 };
        if kind < 0 { return; }
        let g0, g1 = read_word_span(k1, ce);
        let a0, a1 = read_word_span(g1, ce);
        if g1 <= g0 || a1 <= a0 { return; }
        var a2: i64 = -1;
        if kind == HIST_SINCE {
            let b0, b1 = read_word_span(a1, ce);
            if b1 <= b0 { return; }
            a2 = name_id(b0, b1);
        }
        history_specs.push(HistorySpec { kind: kind, ghost_name: name_id(g0, g1), arg1_name: name_id(a0, a1), arg2_name: a2, ghost_var: -1 });
        return;
    }
    if has_ann_tag(p, ce, "@weight") {
        p += 7;
        if p < ce && src[p] == ':' { p += 1; }
        let a0, a1 = read_word_span(p, ce);
        let w0, w1 = read_word_span(a1, ce);
        if a1 <= a0 || w1 <= w0 { return; }
        let wv, wok = parse_flt(src[w0..w1]);
        if !wok || !(wv > 0.0) || !(wv < 1e300) { return; }
        weight_specs.push(WeightSpec { act_name: name_id(a0, a1), weight: wv });
        return;
    }
    if has_ann_tag(p, ce, "@prob") {
        p += 5;
        if p < ce && src[p] == ':' { p += 1; }
        let k0, k1 = read_word_span(p, ce);
        if k1 <= k0 { return; }
        var steps: i64 = -1;
        if src[k0..k1] != "steady" {
            let sv, sok = parse_int(src[k0..k1]);
            if !sok || sv < 0 { return; }
            steps = sv;
        }
        let t0, t1 = read_word_span(k1, ce);
        if t1 <= t0 { return; }
        var q = skip_ws_span(t1, ce);
        var op: i64 = -1;
        if q + 1 < ce && src[q] == '<' && src[q + 1] == '=' { op = 1; q += 2; }
        else if q + 1 < ce && src[q] == '>' && src[q + 1] == '=' { op = 3; q += 2; }
        else if q < ce && src[q] == '<' { op = 0; q += 1; }
        else if q < ce && src[q] == '>' { op = 2; q += 1; }
        if op < 0 { return; }
        let b0, b1 = read_word_span(q, ce);
        let bv, bok = parse_flt(src[b0..b1]);
        if !bok || !(bv >= 0.0 && bv <= 1.0) { return; }
        prob_specs.push(ProbSpec { bound_steps: steps, targ_name: name_id(t0, t1), targ_def: -1, op: op, threshold: bv });
        return;
    }
    if starts_with(src[p..ce], "@typeAlias:") {
        p += 11;
        p = skip_ws_span(p, ce);
        let aa = p;
        while p < ce && is_id_char(src[p]) { p += 1; }
        let ab = p;
        if aa == ab { return; }
        p = skip_ws_span(p, ce);
        if p >= ce || src[p] != '=' { return; }
        p += 1;
        p = skip_ws_span(p, ce);
        var te = ce;
        while te > p && (src[te - 1] == ' ' || src[te - 1] == '\t' || src[te - 1] == '\r' || src[te - 1] == ';') { te -= 1; }
        if p >= te { return; }
        type_alias_names.push(name_id(aa, ab));
        let off = type_alias_buf.len;
        type_alias_buf.append(src[p..te]);
        type_alias_off.push(off);
        type_alias_len.push(te - p);
        return;
    }
    if !starts_with(src[p..ce], "@type:") { return; }
    p += 6;
    p = skip_ws_span(p, ce);
    let va = p;
    while p < ce && is_id_char(src[p]) { p += 1; }
    let vb = p;
    if va == vb { return; }
    p = skip_ws_span(p, ce);
    if p >= ce || src[p] != ':' { return; }
    p += 1;
    p = skip_ws_span(p, ce);
    var te = ce;
    while te > p && (src[te - 1] == ' ' || src[te - 1] == '\t' || src[te - 1] == '\r' || src[te - 1] == ';') { te -= 1; }
    if p >= te { return; }
    var_type_names.push(name_id(va, vb));
    let off = var_type_buf.len;
    var_type_buf.append(src[p..te]);
    var_type_off.push(off);
    var_type_len.push(te - p);
}

fn type_alias_for(nm: const u8[:]) -> const u8[:] {
    for i in 0..type_alias_names.len {
        if name_text(type_alias_names[i]) == nm {
            return type_alias_buf[type_alias_off[i]..type_alias_off[i] + type_alias_len[i]];
        }
    }
    return "";
}

fn var_type_for(nm: i64) -> const u8[:] {
    for i in 0..var_type_names.len {
        if var_type_names[i] == nm {
            return var_type_buf[var_type_off[i]..var_type_off[i] + var_type_len[i]];
        }
    }
    return "i64";
}

// Lexes src[from..] (one file) and appends its tokens.
// Stage 50A-1: captures `src_end` (mid-lex `@deadline` safe), incremental `col` (O(N)),
// unclosed trailing `\` OOB guard, 3 trailing `T_END` sentinels, and `---- MODULE` preamble skip!
fn lex(from: i64, is_tla: bool = false) {
    let src_end = src.len;
    var i = from;
    var line: i64 = ((file_ends.len - 1) << 20) + 1;
    var col: i64 = 0;

    // Skip arbitrary TLA+ header prose before the first `---- MODULE` line (counting `\n`).
    if is_tla {
        var scan = from;
        var sline = line;
        var found_mod: i64 = -1;
        while scan < src_end {
            var ls = scan;
            while ls < src_end && (src[ls] == ' ' || src[ls] == '\t') { ls += 1; }
            if ls + 4 <= src_end && src[ls] == '-' && src[ls + 1] == '-' && src[ls + 2] == '-' && src[ls + 3] == '-' {
                var p = ls + 4;
                while p < src_end && src[p] == '-' { p += 1; }
                while p < src_end && (src[p] == ' ' || src[p] == '\t') { p += 1; }
                if p + 6 <= src_end && src[p..p + 6] == "MODULE" && (p + 6 == src_end || !is_id_char(src[p + 6])) {
                    found_mod = ls;
                    line = sline;
                    col = ls - scan;
                    break;
                }
            }
            while scan < src_end && src[scan] != '\n' { scan += 1; }
            if scan < src_end { scan += 1; sline += 1; }
        }
        if found_mod >= 0 { i = found_mod; }
    }

    fn emit_tok(k: i64, ln: i64, cl: i64, a: i64, b: i64) {
        let c16: u16 = if cl > 65535 { 65535 } else if cl < 0 { 0 } else { cl as! u16 };
        toks.push(Tok { k: k as! u8, col: c16, a: a as! u32, b: b as! u32, line: ln as! u32 });
    }
    fn emit_end_sentinels(ln: i64, at: i64) {
        emit_tok(T_END, ln, 0, at, at);
        emit_tok(T_END, ln, 0, at, at);
        emit_tok(T_END, ln, 0, at, at);
    }

    while i < src_end {
        let c = src[i];
        if c == '\n' { i += 1; line += 1; col = 0; continue; }
        if c == ' ' || c == '\t' || c == '\r' { i += 1; col += 1; continue; }
        if i + 2 <= src_end && src[i] == '\\' && src[i + 1] == '*' {
            let cs = i + 2;
            while i < src_end && src[i] != '\n' { i += 1; }
            record_var_type(cs, i, line);
            continue;
        }
        if i + 2 <= src_end && src[i] == '(' && src[i + 1] == '*' {
            var depth = 0;
            while i < src_end {
                if i + 2 <= src_end && src[i] == '(' && src[i + 1] == '*' { depth += 1; i += 2; col += 2; continue; }
                if i + 2 <= src_end && src[i] == '*' && src[i + 1] == ')' { depth -= 1; i += 2; col += 2; if depth == 0 { break; } continue; }
                if src[i] == '\n' { line += 1; col = 0; } else if (src[i] & 192) != 128 { col += 1; }
                i += 1;
            }
            continue;
        }
        if i + 4 <= src_end && src[i] == '-' && src[i + 1] == '-' && src[i + 2] == '-' && src[i + 3] == '-' {
            while i < src_end && src[i] == '-' { i += 1; col += 1; }
            continue;
        }
        if i + 4 <= src_end && src[i] == '=' && src[i + 1] == '=' && src[i + 2] == '=' && src[i + 3] == '=' {
            emit_end_sentinels(line, i);
            return;
        }
        let tcol = col;
        if c == '"' {
            let start = i + 1;
            i += 1;
            col += 1;
            while i < src_end && src[i] != '"' {
                if src[i] == '\\' && i + 1 < src_end {
                    i += 1;
                    col += 1;
                }
                if src[i] == '\n' { line += 1; col = 0; } else if (src[i] & 192) != 128 { col += 1; }
                i += 1;
            }
            emit_tok(T_STR, line, tcol, start, i);
            if i < src_end { i += 1; col += 1; }
            continue;
        }
        if ascii::is_digit(c) {
            let start = i;
            while i < src_end && ascii::is_digit(src[i]) { i += 1; col += 1; }
            let lit = src[start..i];
            let v, ok = parse_int(lit);
            if !ok {
                if lit == "9223372036854775808" {
                    let ni = tok_nums.len;
                    tok_nums.push(TLA_I64_MIN);
                    emit_tok(T_NUM, line, tcol, ni, 1);
                } else {
                    fail(line, str("integer literal out of 64-bit signed range: ", lit));
                }
            } else {
                let ni = tok_nums.len;
                tok_nums.push(v);
                emit_tok(T_NUM, line, tcol, ni, 0);
            }
            continue;
        }
        if c == '_' && toks.len > 0 && (toks[toks.len - 1].k == T_RB || toks[toks.len - 1].k == T_RA) {
            emit_tok(T_SUB, line, tcol, i, i + 1);
            i += 1;
            col += 1;
            continue;
        }
        if ascii::is_alpha(c) || c == '_' {
            let start = i;
            while i < src_end && is_id_char(src[i]) { i += 1; col += 1; }
            emit_tok(T_ID, line, tcol, start, i);
            continue;
        }
        if i + 2 <= src_end && src[i] == '\\' && src[i + 1] == '/' {
            emit_tok(T_OR, line, tcol, i, i + 2);
            i += 2;
            col += 2;
            continue;
        }
        if c == '\\' {
            var j = i + 1;
            while j < src_end && ascii::is_alpha(src[j]) { j += 1; }
            let w = src[i + 1..j];
            let bidx = bs_op_idx(w);
            let k: i64 = if bidx >= 0 { BS_OP_V1[bidx] } else { -1 };
            if k >= 0 { emit_tok(k, line, tcol, i, j); col += j - i; i = j; continue; }
            emit_tok(T_SETMINUS, line, tcol, i, i + 1);
            i += 1;
            col += 1;
            continue;
        }
        if c >= 128 {
            let k, n = uni_kind(i);
            if k < 0 || i + n > src_end { fail(line, "unknown character"); }
            emit_tok(k, line, tcol, i, i + n);
            i += n;
            col += 1;
            continue;
        }
        let k, n = ascii_kind(i);
        if k < 0 || i + n > src_end { fail(line, str("unknown character '", src[i..i + 1], "'")); }
        emit_tok(k, line, tcol, i, i + n);
        i += n;
        col += n;
    }
    emit_end_sentinels(line, i);
}

// ---------------------------------------------------------------- names
// Identifier text is interned to a small integer, the name id.
struct Name { a: i64, b: i64 }
var names: Name[>..] = [];
// Stage 47B (`CP-165`): O(1) open-addressed name interning table (`0` = empty, `idx + 1` = occupied).
var names_ht_slots: i64[>..] = [];
var names_ht_hash:  u64[>..] = [];

pure fn name_fnv1a(s: const u8[:]) -> u64 {
    return fnv1a_64(s);
}

fn names_ht_rehash(new_cap: i64) {
    names_ht_slots.clear();
    names_ht_hash.clear();
    names_ht_slots.resize(new_cap, 0);
    names_ht_hash.resize(new_cap, 0);
    let mask = (new_cap - 1) as! u64;
    for i in 0..names.len {
        let h = name_fnv1a(src[names[i].a..names[i].b]);
        var pos = (h & mask) as! i64;
        while names_ht_slots[pos] != 0 { pos = (((pos + 1) as! u64) & mask) as! i64; }
        names_ht_slots[pos] = i + 1;
        names_ht_hash[pos] = h;
    }
}

fn name_of(s: const u8[:]) -> i64 {
    if names_ht_slots.len == 0 {
        for nm, i in names { if src[nm.a..nm.b] == s { return i; } }
        return -1;
    }
    let h = name_fnv1a(s);
    let mask = (names_ht_slots.len - 1) as! u64;
    var pos = (h & mask) as! i64;
    while names_ht_slots[pos] != 0 {
        let idx = names_ht_slots[pos] - 1;
        if names_ht_hash[pos] == h && src[names[idx].a..names[idx].b] == s { return idx; }
        pos = (((pos + 1) as! u64) & mask) as! i64;
    }
    return -1;
}
fn name_id(a: i64, b: i64) -> i64 {
    let s = src[a..b];
    let need = (names.len + 1) * 2;
    if names_ht_slots.len < need {
        var cap: i64 = if names_ht_slots.len > 0 { names_ht_slots.len } else { 128 };
        while cap < need { cap *= 2; }
        names_ht_rehash(cap);
    }
    let h = name_fnv1a(s);
    let mask = (names_ht_slots.len - 1) as! u64;
    var pos = (h & mask) as! i64;
    while names_ht_slots[pos] != 0 {
        let idx = names_ht_slots[pos] - 1;
        if names_ht_hash[pos] == h && src[names[idx].a..names[idx].b] == s { return idx; }
        pos = (((pos + 1) as! u64) & mask) as! i64;
    }
    names.push(Name { a: a, b: b });
    let idx = names.len - 1;
    names_ht_slots[pos] = idx + 1;
    names_ht_hash[pos] = h;
    return idx;
}
fn name_text(id: i64) -> const u8[:] { src[names[id].a..names[id].b] }

// ---------------------------------------------------------------- AST
let N_NUM = 1;        // a = value id (interned at parse time)
let N_CONSTV = 2;     // a = value id
let N_NAME = 3;       // a = name id (unresolved)
let N_BOUND = 4;      // a = name id, b = hops up the environment chain
let N_VAR = 5;        // a = state variable slot
let N_DEF = 6;        // a = definition, no parameters
let N_APPLY = 7;      // a = name id, then definition; kids = arguments
let N_BUILTIN = 8;    // a = builtin id; kids = arguments
let N_PRIME = 9;      // a
let N_AND = 10;       // kids
let N_OR = 11;        // kids
let N_NOT = 12;
let N_IMPLIES = 13;   // N_IMPLIES..N_CIRC: binary, a op b
let N_EQ = 14;
let N_NEQ = 15;
let N_IN = 16;
let N_NOTIN = 17;
let N_SUBEQ = 18;
let N_LT = 19;
let N_GT = 20;
let N_LE = 21;
let N_GE = 22;
let N_CUP = 23;
let N_CAP = 24;
let N_SETMINUS = 25;
let N_PLUS = 26;
let N_MINUS = 27;
let N_STAR = 28;
let N_DOTDOT = 29;
let N_CIRC = 30;
let N_IF = 31;        // a, b, c
let N_SETENUM = 32;   // kids
let N_SETMAP = 33;    // a = expression; kids = binders
let N_SETFILTER = 34; // a = binder, b = predicate
let N_EXISTS = 35;    // a = body; kids = binders
let N_FORALL = 36;
let N_FUNC = 37;      // a = body; kids = binders
let N_FUNCSET = 38;   // a -> b
let N_REC = 39;       // kids = fields
let N_RECSET = 40;    // kids = fields
let N_FIELD = 41;     // a = field name value id, b = expression
let N_DOTF = 42;      // a = record, b = field name value id
let N_INDEX = 43;     // a[b]
let N_EXCEPT = 44;    // a = function; kids = N_EXC
let N_EXC = 45;       // kids = path keys, b = new value
let N_AT = 46;
let N_TUPLE = 47;     // kids
let N_UNCHANGED = 48; // a
let N_ENABLED = 49;   // a
let N_BOXACT = 50;    // [][a]_b
let N_BINDER = 51;    // a = name id, b = set expression
let N_NAT = 52;
let N_TEMPORAL = 53;  // parsed, never evaluated; a = operand or -1
let N_EQUIV = 54;     // a ⇔ b
let N_SUBST = 55;     // an instance variable: a = the substituted node (resolved in the parent)
let N_INSTREF = 56;   // I!Op(args): a = instance name, b = operator name; kids = arguments
let N_CASE = 57;      // kids = N_ARM
let N_ARM = 58;       // a = condition (-1 for OTHER), b = value
let N_CHOOSE = 59;    // a = binder, b = predicate
let N_UNION = 60;     // UNION a
let N_DOMAIN = 61;    // DOMAIN a
let N_INSTDECL = 62;  // INSTANCE: a = module name; kids = N_SUBSTDECL
let N_SUBSTDECL = 63; // WITH x <- e: a = name, b = expression
let N_SEQSET = 64;    // Seq(a)
let N_MOD = 65;       // a % b
let N_CROSS = 66;     // a × b × ...: kids are the sets
let N_LEADSTO = 67;   // a ~> b: parsed, never evaluated
let N_SUBSET = 68;    // SUBSET a
let N_LET = 69;       // LET defs IN a: kids are N_LETDEF; resolve replaces it by its body
let N_STRSET = 71;    // STRING: every string, infinite
let N_LETDEF = 70;    // a = name id, b = expression
let N_COLONGT = 72;   // a :> b (TLC singleton function)
let N_ATAT = 73;      // a @@ b (TLC function merge)
let N_LAMBDA = 74;    // LAMBDA x, y : a (kids = param name ids, a = body)
let N_DIV = 75;       // a \div b (TLA+ floor integer division)
let N_POW = 76;       // a ^ b (integer exponentiation)
let N_BAGADD = 77;    // B1 (+) B2 (Bags sum)
let N_BAGSUB = 78;    // B1 (-) B2 (Bags difference)
let N_SQSUBEQ = 79;   // B1 \sqsubseteq B2 (SubBag relation)
let N_INTSET = 80;    // Int: every integer, infinite
let N_PSUBSET = 81;   // A \subset B
let N_PSUPSET = 82;   // A \supset B
let N_SUPSETEQ = 83;  // A \supseteq B
let N_TC = 84;        // A^+ (transitive closure of action A; Helwer M10)
let N_REALSET = 85;   // Real: infinite set of real numbers (Z3 QF_LRA)
let N_WHILE_PLUS = 86; // a -+-> b (Lamport §16.2.4 2-clause while-plus)
let N_EE = 87;        // \EE h1, ... : a (kids = hidden var names before resolve, resolved var slots after; c=1 when resolved)

let AT_NAME = -2;    // the name @ is bound to inside EXCEPT

let B_CARD = 1;
let B_TOSTRING = 2;
let B_LEN = 3;
let B_APPEND = 4;
let B_HEAD = 5;
let B_TAIL = 6;
let B_SUBSEQ = 7;
let B_SELECTSEQ = 8;
let B_ISFINITESET = 9;
let B_PERMUTATIONS = 10;
let B_SORTSEQ = 11;
let B_PRINT = 12;
let B_PRINTT = 13;
let B_ASSERT = 14;
let B_RANDOMELEM = 15;
let B_ISABAG = 16;
let B_BAGTOS = 17;
let B_STOBAG = 18;
let B_BAGIN = 19;
let B_COPIESIN = 20;
let B_BAGCARD = 21;
let B_BAGUNION = 22;
let B_SUBBAG = 23;
// Stage 36B: Core CommunityModules subset (FiniteSetsExt, SequencesExt, Functions)
let B_MAX = 24;
let B_MIN = 25;
let B_SUM = 26;
let B_FOLDSET = 27;
let B_FRONT = 28;
let B_LAST = 29;
let B_CONS = 30;
let B_REVERSE = 31;
let B_RANGE = 32;
let B_TOSET = 33;
let B_REMOVEAT = 34;
let B_INSERTAT = 35;
let B_FOLDLEFT = 36;
let B_FOLDRIGHT = 37;
let B_RESTRICT = 38;
let B_ISINJECTIVE = 39;
// Stage 50A-1 (`B4`): TLCExt / BagsExt / FiniteSetsExt / SequencesExt builtins.
let B_TLCNOOP = 40;
let B_BAGADD = 41;
let B_BAGREMOVE = 42;
let B_BAGREMOVEALL = 43;
let B_SUMBAG = 44;
let B_KSUBSETS = 45;
let B_QUANTIFY = 46;
let B_REDUCESET = 47;
let B_SNOC = 48;
let B_ISPREFIX = 49;
let B_ISSUFFIX = 50;
let B_REMOVE = 51;
let B_REPLACEAT = 52;
let B_SETTOS = 53;
// Stage 50A-2: 7+ Apalache.tla / `quint compile --target tlc` operators.
let B_APAGEN = 54;
let B_APAGUESS = 55;
let B_APAEXPAND = 56;
let B_APACONSTCARD = 57;
let B_APASKOLEM = 58;
let B_APAFOLDSET = 59;
let B_APAFOLDSEQL = 60;
let B_APASETASFUN = 61;
let B_FOLDFUNCTIONONSET = 62;
let B_FOLDFUNCTION = 63;

// Stage 50A-1: 32-byte Hot-AoS `Node` (2 nodes / 64 B cache line, 0 split-loads) + cold `node_rm`/`node_pm`!
struct Node { k: u8, isk: i8 = 0, n: i16 = 0, a: i32 = 0, b: i32 = 0, c: i32 = 0, kid: i32 = 0, line: u32 = 0, cache: i32 = -1, rsv: u32 = 0 }
var nodes: Node[>..] = [];
var node_rm: i32[>..] = [];
var node_pm: i32[>..] = [];
var kids: i64[>..] = [];
var pstk: i64[>..<] = [];   // the parser's child list stack (balanced)
var rec_stk: i64[>..<] = []; // mark stack for `LET RECURSIVE` declarations in parse_prefix

fn node(k: i64, a: i64, b: i64, line: i64) -> i64 {
    if nodes.len >= 2147483647 { fail(line, "AST node capacity exceeded"); }
    nodes.push(Node { k: k as! u8, a: a as! i32, b: b as! i32, line: line as! u32, .. });
    return nodes.len - 1;
}
// A node whose children are pstk[mark..].
fn node_kids(k: i64, a: i64, mark: i64, line: i64) -> i64 {
    let first = kids.len;
    let n = pstk.len - mark;
    if n > 32767 { fail(line, "AST node exceeds 32767 children"); }
    if first > 2147483647 || nodes.len >= 2147483647 { fail(line, "AST capacity exceeded"); }
    for i in mark..pstk.len { kids.push(pstk[i]); }
    pstk.resize(mark);
    nodes.push(Node { k: k as! u8, a: a as! i32, kid: first as! i32, n: n as! i16, line: line as! u32, .. });
    return nodes.len - 1;
}
fn kid(n: i64, i: i64) -> i64 { kids[nodes[n].kid + i] }

// Which fields of a node are child nodes (besides kids).
fn a_ref(n: i64) -> bool {
    let k = nodes[n].k;
    if k == N_ARM || k == N_TEMPORAL { return nodes[n].a >= 0; }
    return k == N_PRIME || k == N_NOT || (k >= N_IMPLIES && k <= N_CIRC) || k == N_EQUIV || k == N_MOD || k == N_IF
        || k == N_SETMAP || k == N_SETFILTER || k == N_EXISTS || k == N_FORALL || k == N_FUNC || k == N_FUNCSET
        || k == N_DOTF || k == N_INDEX || k == N_EXCEPT || k == N_UNCHANGED || k == N_ENABLED || k == N_BOXACT || k == N_TC
        || k == N_CHOOSE || k == N_UNION || k == N_DOMAIN || k == N_SEQSET || k == N_LEADSTO || k == N_SUBSET || k == N_LET
        || k == N_COLONGT || k == N_ATAT || k == N_LAMBDA
        || k == N_DIV || k == N_POW || k == N_BAGADD || k == N_BAGSUB || k == N_SQSUBEQ
        || k == N_PSUBSET || k == N_PSUPSET || k == N_SUPSETEQ || k == N_WHILE_PLUS || k == N_EE;
}
fn b_ref(k: i64) -> bool {
    (k >= N_IMPLIES && k <= N_CIRC) || k == N_EQUIV || k == N_MOD || k == N_INDEX || k == N_FUNCSET || k == N_IF || k == N_BINDER
        || k == N_FIELD || k == N_EXC || k == N_ARM || k == N_CHOOSE || k == N_SETFILTER || k == N_SUBSTDECL || k == N_BOXACT
        || k == N_LEADSTO || k == N_WHILE_PLUS || k == N_LETDEF || k == N_COLONGT || k == N_ATAT
        || k == N_DIV || k == N_POW || k == N_BAGADD || k == N_BAGSUB || k == N_SQSUBEQ
        || k == N_PSUBSET || k == N_PSUPSET || k == N_SUPSETEQ
}

fn node_raw_kids(n: i64) -> bool {
    let nd = nodes[n];
    return nd.k == N_LAMBDA || nd.k == N_LETDEF || nd.k == N_EE || (nd.k == N_BINDER && nd.c == 1);
}

fn var_slot_name(slot: i64) -> const u8[:] {
    if slot >= 0 && slot < var_names.len { return name_text(var_names[slot]); }
    let hi = slot - var_names.len;
    if hi >= 0 && hi < ee_hidden_names.len { return name_text(ee_hidden_names[hi]); }
    return "?";
}

// A fresh copy of a parsed (unresolved) tree: every instance resolves its own copy.
recursive fn clone(n: i64) -> i64 {
    let nd = nodes[n];
    let mark = pstk.len;
    let raw_kids = node_raw_kids(n);
    for i in 0..nd.n { pstk.push(if raw_kids { kid(n, i) } else { clone(kid(n, i)) }); }
    let a = if a_ref(n) { clone(nd.a) } else { nd.a };
    let b = if b_ref(nd.k) && nd.b >= 0 { clone(nd.b) } else { nd.b };
    let c = if nd.k == N_IF || (nd.k == N_INSTREF && nd.c > 0) { clone(nd.c) } else { nd.c };
    let r = node_kids(nd.k, a, mark, nd.line);
    nodes[r].b = b as! i32;
    nodes[r].c = c as! i32;
    return r;
}

struct Def { name: i64, p0: i64, np: i64, body: i64, sf: i64 = 0, has_ho: bool = false, ins: i64 = -1, is_rec: bool = false }
var defs: Def[>..] = [];        // resolved definitions, one copy per instance
var params: i64[>..] = [];
var var_names: i64[>..] = [];   // the root module's variables: the state
var ee_var_names: i64[>..] = []; // active \EE hidden variable lexical stack (name ids)
var ee_var_slots: i64[>..] = []; // active \EE hidden variable lexical stack (var slots >= nv)
var ee_hidden_names: i64[>..] = []; // all allocated \EE hidden var name ids (slot = var_names.len + idx)
var ee_hidden_count: i64 = 0;    // total allocated \EE hidden var slots
var assumes: i64[>..] = [];

// Modules as parsed: definitions, variables, EXTENDS names and ASSUMEs, untouched.
struct Mod { name: i64, d0: i64, nd: i64 = 0, v0: i64, nvar: i64 = 0, x0: i64, nx: i64 = 0, a0: i64, na: i64 = 0, inst: i64 = -1 }
var mods: Mod[>..] = [];
struct RawDef { name: i64, p0: i64, np: i64, body: i64, has_ho: bool = false, is_local: bool = false }
var rawdefs: RawDef[>..] = [];
var modvars: i64[>..] = [];
var modext: i64[>..] = [];
var modassume: i64[>..] = [];

// Instances: the root module, one shared copy of each constant module, and
// every INSTANCE ... WITH. An instance maps names to definitions (and to
// nested instances) in imap[e0 .. e0+ne], and variables to substitutions.
struct Inst { mod: i64, parent: i64, s0: i64, ns: i64, e0: i64 = 0, ne: i64 = 0, h0: i64 = 0, hmask: i64 = -1, w0: i64 = 0, nw: i64 = 0 }
var insts: Inst[>..] = [];
struct Sub { name: i64, node: i64 }
var isubs: Sub[>..] = [];
struct MapE { name: i64, def: i64, inst: i64, decl: i64, own: bool, p0: i64 = 0, np: i64 = 0, is_local: bool = false, decl_mod: i64 = -1 }
var imap: MapE[>..] = [];
// Stage 50A-1: O(1) hashed `inst_lookup` chains (`imap_head`/`imap_next`) + sparse unnamed-INSTANCE list (`imap_wild`).
var imap_head: i32[>..] = [];
var imap_next: i32[>..] = [];
var imap_wild: i32[>..] = [];
// Stage 50A-1 (`B4`): `.cfg` `Nat`/`Int` finite-set override defs (`-1` = infinite built-in).
var cfg_nat_rawdef: i64 = -1;
var cfg_int_rawdef: i64 = -1;
var cfg_nat_def: i64 = -1;
var cfg_int_def: i64 = -1;
var cinst: i64 = 0;              // the instance being resolved
var cmod: i64 = -1;              // the declaring module whose body is currently being resolved
var root_inst: i64 = -1;

fn mod_named(nm: i64) -> i64 { for m, i in mods { if m.name == nm { return i; } } return -1; }

recursive fn mod_is_const(m: i64) -> bool {
    if mods[m].nvar > 0 { return false; }
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 && !mod_is_const(e) { return false; }
    }
    return true;
}

// The definition of a constant the cfg gives a value, of m or of the modules it extends (-1 if none):
// the root's own, not the same name in a module that is instanced.
recursive fn find_cparam(m: i64, nm: i64) -> i64 {
    for i in mods[m].d0..mods[m].d0 + mods[m].nd { if rawdefs[i].name == nm && rawdefs[i].body < 0 { return i; } }
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 {
            let r = find_cparam(e, nm);
            if r >= 0 { return r; }
        }
    }
    return -1;
}

// A constant of m (or of a module it extends) the cfg gives no value: when m is instanced it is
// substituted by the WITH of the instance, or by the same name in the instancing module, as a
// variable is.
recursive fn mod_has_cparam(m: i64, nm: i64) -> bool { return find_cparam(m, nm) >= 0; }

recursive fn mod_has_var(m: i64, nm: i64) -> bool {
    for i in 0..mods[m].nvar { if modvars[mods[m].v0 + i] == nm { return true; } }
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 && mod_has_var(e, nm) { return true; }
    }
    return false;
}

// The root's state variables: those of the extended modules, then its own.
recursive fn collect_vars(m: i64) {
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 { collect_vars(e); }
    }
    for i in 0..mods[m].nvar { var_names.push(modvars[mods[m].v0 + i]); }
}

recursive fn find_rawdef_in_chain(m: i64, nm: i64) -> i64 {
    for i in mods[m].d0..mods[m].d0 + mods[m].nd { if rawdefs[i].name == nm { return i; } }
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 {
            let r = find_rawdef_in_chain(e, nm);
            if r >= 0 { return r; }
        }
    }
    return -1;
}

fn build_inst_hash(ins: i64) {
    let e0 = insts[ins].e0;
    let ne = insts[ins].ne;
    if imap_next.len < e0 + ne { imap_next.resize(e0 + ne, -1); }
    var cap: i64 = 16;
    while cap < ne * 2 { cap *= 2; }
    let h0 = imap_head.len;
    imap_head.resize(h0 + cap, -1);
    let mask = cap - 1;
    let w0 = imap_wild.len;
    for j in e0..e0 + ne {
        let nm = imap[j].name;
        if nm == -1 {
            imap_wild.push(j as! i32);
        } else if nm >= 0 {
            let b = h0 + (nm & mask);
            imap_next[j] = imap_head[b];
            imap_head[b] = j as! i32;
        }
    }
    insts[ins].h0 = h0;
    insts[ins].hmask = mask;
    insts[ins].w0 = w0;
    insts[ins].nw = imap_wild.len - w0;
}

recursive fn inst_lookup(ins: i64, nm: i64, external: bool = false) -> i64 {
    let eff_mod = if cmod >= 0 { cmod } else { insts[ins].mod };
    let hmask = insts[ins].hmask;
    if hmask >= 0 && nm >= 0 {
        var best: i64 = -1;
        var cur: i64 = imap_head[insts[ins].h0 + (nm & hmask)];
        while cur >= 0 {
            let local_hidden = imap[cur].is_local && (external || (eff_mod >= 0 && imap[cur].decl_mod >= 0 && imap[cur].decl_mod != eff_mod));
            if imap[cur].name == nm && !local_hidden { best = cur; break; }
            cur = imap_next[cur];
        }
        let nw = insts[ins].nw;
        if nw == 0 { return best; }
        let w0 = insts[ins].w0;
        var wi = nw - 1;
        while wi >= 0 {
            let idx: i64 = imap_wild[w0 + wi];
            if idx <= best { break; }
            let local_hidden = imap[idx].is_local && (external || (eff_mod >= 0 && imap[idx].decl_mod >= 0 && imap[idx].decl_mod != eff_mod));
            if !local_hidden && imap[idx].inst >= 0 {
                let r = inst_lookup(imap[idx].inst, nm, true);
                if r >= 0 { return r; }
            }
            wi -= 1;
        }
        return best;
    }
    var i = insts[ins].e0 + insts[ins].ne - 1;
    while i >= insts[ins].e0 {
        let local_hidden = imap[i].is_local && (external || (eff_mod >= 0 && imap[i].decl_mod >= 0 && imap[i].decl_mod != eff_mod));
        if imap[i].name == nm {
            if local_hidden { i -= 1; continue; }
            return i;
        }
        if imap[i].name == -1 && imap[i].inst >= 0 {
            if local_hidden { i -= 1; continue; }
            let r = inst_lookup(imap[i].inst, nm, true);
            if r >= 0 { return r; }
        }
        i -= 1;
    }
    return -1;
}

// Phase 1 of an instance: map every definition it can see. Constant modules
// are shared; a module with variables gets fresh copies of its definitions.
recursive fn add_defs(m: i64, from_ext: bool = false) {
    let _ = from_ext;
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e < 0 { continue; }   // a standard module: built in
        if mod_is_const(e) {
            let ci = mods[e].inst;
            for j in insts[ci].e0..insts[ci].e0 + insts[ci].ne {
                let x = imap[j];
                if x.is_local { continue; }
                imap.push(MapE { name: x.name, def: x.def, inst: x.inst, decl: if x.np > 0 { x.decl } else { -1 }, own: false, p0: x.p0, np: x.np, is_local: false, decl_mod: x.decl_mod });
            }
        } else {
            add_defs(e, true);
        }
    }
    for i in mods[m].d0..mods[m].d0 + mods[m].nd {
        let r = rawdefs[i];
        if r.body < 0 { continue; }   // a constant without a value: a parameter of an instance (resolve_var)
        if nodes[r.body].k == N_INSTDECL {
            imap.push(MapE { name: r.name, def: -1, inst: -1, decl: r.body, own: true, p0: r.p0, np: r.np, is_local: r.is_local, decl_mod: m });
        } else {
            defs.push(Def { name: r.name, p0: r.p0, np: r.np, body: clone(r.body), has_ho: r.has_ho, ins: insts.len - 1 });
            if i == cfg_nat_rawdef { cfg_nat_def = defs.len - 1; }
            if i == cfg_int_rawdef { cfg_int_def = defs.len - 1; }
            imap.push(MapE { name: r.name, def: defs.len - 1, inst: -1, decl: -1, own: true, is_local: r.is_local, decl_mod: m });
        }
    }
}

// Resolves n in instance ins with no names bound around it.
recursive fn resolve_in(ins: i64, n: i64, mod_id: i64 = -1) {
    let save_inst = cinst;
    let save_mod = cmod;
    let save_base = sbase;
    let save_top = param_top;
    let save_depth = prime_depth;
    cinst = ins;
    cmod = if mod_id >= 0 { mod_id } else { insts[ins].mod };
    sbase = scope.len;
    param_top = sbase;
    prime_depth = 0;
    resolve(n);
    scope.resize(sbase);
    sbase = save_base;
    param_top = save_top;
    prime_depth = save_depth;
    cmod = save_mod;
    cinst = save_inst;
}

recursive fn build_instance(m: i64, parent: i64, s0: i64, ns: i64) -> i64 {
    insts.push(Inst { mod: m, parent: parent, s0: s0, ns: ns, .. });
    let ins = insts.len - 1;
    insts[ins].e0 = imap.len;
    add_defs(m);
    insts[ins].ne = imap.len - insts[ins].e0;
    build_inst_hash(ins);
    let e0 = insts[ins].e0;
    let e1 = e0 + insts[ins].ne;
    // Phase 2: nested instances; their substitutions are resolved here (parameterized instances expand at call sites).
    for j in e0..e1 {
        let d = imap[j].decl;
        if d < 0 || imap[j].np > 0 { continue; }
        let sub_mod = mod_named(nodes[d].a);
        if sub_mod < 0 { continue; }
        let sub0 = isubs.len;
        for i in 0..nodes[d].n {
            let sd = kid(d, i);
            isubs.push(Sub { name: nodes[sd].a, node: clone(nodes[sd].b) });
        }
        for i in sub0..isubs.len { resolve_in(ins, isubs[i].node, imap[j].decl_mod); }
        imap[j].inst = build_instance(sub_mod, ins, sub0, isubs.len - sub0);
    }
    // Phase 3: the copied definition bodies, with their parameters in scope (higher-order templates expand at call sites).
    for j in e0..e1 {
        let x = imap[j];
        if !x.own || x.def < 0 || defs[x.def].has_ho { continue; }
        let save_inst = cinst;
        let save_mod = cmod;
        cinst = ins;
        cmod = x.decl_mod;
        scope.clear();
        sbase = 0;
        for i in 0..defs[x.def].np { scope.push(params[defs[x.def].p0 + i]); }
        param_top = scope.len;
        resolve(defs[x.def].body);
        param_top = 0;
        scope.clear();
        cmod = save_mod;
        cinst = save_inst;
    }
    collect_assumes(ins, m);
    return ins;
}

// The ASSUMEs of m and of the modules with variables it extends, resolved in ins.
// (Constant modules' ASSUMEs come with their shared instance.)
recursive fn collect_assumes(ins: i64, m: i64) {
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 && !mod_is_const(e) { collect_assumes(ins, e); }
    }
    for i in mods[m].a0..mods[m].a0 + mods[m].na {
        let a = clone(modassume[i]);
        resolve_in(ins, a, m);
        assumes.push(a);
    }
}

// ---------------------------------------------------------------- parser
var pos: i64 = 0;
var fence: i64 = 0;   // tokens at or left of this column end the expression
var cfg_mode: bool = false;   // parsing a value of the cfg: a bare name is a model value

fn kind() -> i64 {
    let t = toks[pos];
    if t.k == T_END { return T_EOF; }
    if t.col <= fence { return T_EOF; }
    return t.k;
}
fn line() -> i64 { toks[pos].line }
fn is_kw(s: const u8[:]) -> bool { kind() == T_ID && src[toks[pos].a..toks[pos].b] == s }
fn expect(k: i64, what: const u8[:]) {
    if kind() != k { fail(line(), str("expected ", what, " at '", src[toks[pos].a..toks[pos].b], "'")); }
    pos += 1;
}
fn expect_kw(s: const u8[:]) {
    if !is_kw(s) { fail(line(), str("expected ", s)); }
    pos += 1;
}
fn ident() -> i64 {
    if kind() != T_ID { fail(line(), "expected a name"); }
    let t = toks[pos];
    pos += 1;
    return name_id(t.a, t.b);
}

fn binprec(k: i64) -> i64 {
    return if k >= 0 && k < 72 { BIN_PREC[k] } else { -1 };
}
fn binnode(k: i64) -> i64 {
    return if k >= 0 && k < 72 { BIN_NODE[k] } else { N_CIRC };
}

recursive fn parse_expr(minp: i64) -> i64 {
    var lhs = parse_prefix();
    var junction: i64 = -1;   // the infix ∧ or ∨ used at this level
    loop {
        let k = kind();
        let p = binprec(k);
        if p < 0 || p < minp { break; }
        let ln = line();
        if k == T_AND || k == T_OR {
            if junction >= 0 && junction != k { fail(ln, "infix ∧ and ∨ mixed without parentheses"); }
            junction = k;
        }
        let op_tok = toks[pos];
        pos += 1;
        if k == T_TIMES {
            // A × B × C is the set of triples, not of pairs of pairs: the chain is one node
            let mark = pstk.len;
            pstk.push(lhs);
            pstk.push(parse_expr(p + 1));
            while kind() == T_TIMES { pos += 1; pstk.push(parse_expr(p + 1)); }
            lhs = node_kids(N_CROSS, 0, mark, ln);
            continue;
        }
        let rhs = if k == T_IMPLIES || k == T_POW { parse_expr(p) } else { parse_expr(p + 1) };
        if k == T_AND || k == T_OR {
            let mark = pstk.len;
            pstk.push(lhs);
            pstk.push(rhs);
            lhs = node_kids(binnode(k), 0, mark, ln);
        } else {
            lhs = node(binnode(k), lhs, rhs, ln);
            if k == T_DIV && op_tok.b - op_tok.a == 1 && src[op_tok.a] == '/' {
                nodes[lhs].c = 1;
            }
        }
    }
    return lhs;
}

// x ∈ S, y, z ∈ T, or <<a, b>> ∈ S : the binders go to pstk, one N_BINDER per name (or tuple binder with c=1).
recursive fn parse_binders() {
    loop {
        if kind() == T_LA {
            let ln = line();
            pos += 1;
            let kmark = pstk.len;
            loop {
                pstk.push(ident());
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            expect(T_RA, ">>");
            expect(T_IN, "\\in");
            let s = parse_expr(4);
            let bn = node_kids(N_BINDER, -9, kmark, ln);
            nodes[bn].b = s as! i32;
            nodes[bn].c = 1;
            pstk.push(bn);
        } else {
            let mark = tmp.len;
            loop {
                tmp.push(ident());
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            expect(T_IN, "\\in");
            let s = parse_expr(4);
            for i in mark..tmp.len { pstk.push(node(N_BINDER, tmp[i], s, line())); }
            tmp.resize(mark);
        }
        if kind() != T_COMMA { break; }
        pos += 1;
    }
}

recursive fn ast_mentions_name(n: i64, nm: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    if nd.k == N_NAME { return nd.a == nm; }
    if nd.k == N_APPLY && nd.a == nm { return true; }
    if !node_raw_kids(n) {
        for i in 0..nd.n { if ast_mentions_name(kid(n, i), nm) { return true; } }
    }
    if a_ref(n) && ast_mentions_name(nd.a, nm) { return true; }
    if b_ref(nd.k) && ast_mentions_name(nd.b, nm) { return true; }
    if nd.k == N_IF && ast_mentions_name(nd.c, nm) { return true; }
    return false;
}

recursive fn rewrite_rfunc_idx(n: i64, fn_nm: i64, helper_nm: i64, nb: i64) {
    if n < 0 { return; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_INDEX && nodes[nd.a].k == N_NAME && nodes[nd.a].a == fn_nm {
        let arg = nd.b;
        rewrite_rfunc_idx(arg, fn_nm, helper_nm, nb);
        if nb == 1 {
            let am = pstk.len;
            pstk.push(arg);
            let ap = node_kids(N_APPLY, helper_nm, am, nd.line);
            nodes[n] = nodes[ap];
            return;
        }
        if nodes[arg].k == N_TUPLE && nodes[arg].n == nb {
            let am = pstk.len;
            for i in 0..nb { pstk.push(kid(arg, i)); }
            let ap = node_kids(N_APPLY, helper_nm, am, nd.line);
            nodes[n] = nodes[ap];
            return;
        }
        return;
    }
    if !node_raw_kids(n) {
        for i in 0..nd.n { rewrite_rfunc_idx(kid(n, i), fn_nm, helper_nm, nb); }
    }
    if a_ref(n) { rewrite_rfunc_idx(nd.a, fn_nm, helper_nm, nb); }
    if b_ref(k) { rewrite_rfunc_idx(nd.b, fn_nm, helper_nm, nb); }
    if k == N_IF { rewrite_rfunc_idx(nd.c, fn_nm, helper_nm, nb); }
}

recursive fn parse_prefix() -> i64 {
    let t = toks[pos];
    let k = kind();
    let ln = t.line;
    // TLA+2 labeled sub-expression: `P0:: expr` or `P0(x, y):: expr` (transparent to TLC evaluation).
    if k == T_ID {
        if toks[pos + 1].k == T_COLON && toks[pos + 2].k == T_COLON {
            pos += 3;
            return parse_expr(0);
        }
        if toks[pos + 1].k == T_LP {
            var q = pos + 2;
            let ok_lbl = toks[q].k == T_ID;
            if ok_lbl {
                q += 1;
                while toks[q].k == T_COMMA && toks[q + 1].k == T_ID { q += 2; }
                if toks[q].k == T_RP && toks[q + 1].k == T_COLON && toks[q + 2].k == T_COLON {
                    pos = q + 3;
                    return parse_expr(0);
                }
            }
        }
    }
    if k == T_AND || k == T_OR {
        // A junction list: every bullet at this column, each item fenced by it.
        let save = fence;
        let mark = pstk.len;
        while toks[pos].k == k && toks[pos].col == t.col && toks[pos].col > save {
            pos += 1;
            fence = t.col;
            pstk.push(parse_expr(0));
            fence = save;
        }
        return node_kids(if k == T_AND { N_AND } else { N_OR }, 0, mark, ln);
    }
    if k == T_NOT { pos += 1; return node(N_NOT, parse_expr(4), 0, ln); }
    if k == T_MINUS {
        pos += 1;
        if kind() == T_NUM && toks[pos].b == 1 {
            pos += 1;
            return node(N_NUM, mk_int(TLA_I64_MIN), 0, ln);
        }
        return node(N_MINUS, node(N_NUM, mk_int(0), 0, ln), parse_expr(12), ln);
    }
    if k == T_EXISTS || k == T_FORALL {
        pos += 1;
        let mark = pstk.len;
        parse_binders();
        expect(T_COLON, ":");
        let body = parse_expr(0);
        return node_kids(if k == T_EXISTS { N_EXISTS } else { N_FORALL }, body, mark, ln);
    }
    if k == T_EE {
        pos += 1;
        let mark = pstk.len;
        loop {
            pstk.push(ident());
            if kind() != T_COMMA { break; }
            pos += 1;
        }
        expect(T_COLON, ":");
        let body = parse_expr(0);
        return node_kids(N_EE, body, mark, ln);
    }
    if k == T_AA {
        fail(ln, "\\AA (temporal universal quantification) is unsupported (fail-closed); use \\EE for safety refinement");
    }
    if k == T_BOX {
        pos += 1;
        if kind() == T_LB {
            pos += 1;
            let a = parse_expr(0);
            expect(T_RB, "]");
            expect(T_SUB, "_");
            let sub = parse_postfix(parse_primary());
            return node(N_BOXACT, a, sub, ln);
        }
        let bx = node(N_TEMPORAL, parse_expr(4), 0, ln);
        nodes[bx].c = 1;   // □
        return bx;
    }
    if k == T_DIAMOND {
        pos += 1;
        if kind() == T_LA {
            let save_pos = pos;
            pos += 1;
            let a = parse_expr(0);
            if kind() == T_RA && toks[pos + 1].k == T_SUB {
                pos += 2;
                let sub = parse_postfix(parse_primary());
                let n = node(N_BOXACT, a, sub, ln);
                nodes[n].c = 1; // <><<A>>_v (M7)
                return n;
            }
            pos = save_pos;
        }
        let dm = node(N_TEMPORAL, parse_expr(4), 0, ln);
        nodes[dm].c = 2;   // ◇
        return dm;
    }
    if k == T_ID {
        if is_kw("IF") {
            pos += 1;
            let c = parse_expr(0);
            expect_kw("THEN");
            let a = parse_expr(0);
            expect_kw("ELSE");
            let b = parse_expr(0);
            let n = node(N_IF, c, a, ln);
            nodes[n].c = b as! i32;
            return n;
        }
        if is_kw("CASE") {
            // CASE p1 -> e1 □ p2 -> e2 □ OTHER -> e
            pos += 1;
            let mark = pstk.len;
            loop {
                var c: i64 = -1;
                if is_kw("OTHER") { pos += 1; } else { c = parse_expr(0); }
                expect(T_ARROW, "->");
                pstk.push(node(N_ARM, c, parse_expr(0), ln));
                if kind() != T_BOX { break; }
                pos += 1;
            }
            return node_kids(N_CASE, 0, mark, ln);
        }
        if is_kw("CHOOSE") {
            pos += 1;
            if kind() == T_ID && toks[pos + 1].k == T_COLON {
                // Unbounded sentinel idiom: `CHOOSE x : x \notin S` (synthesizes a fresh model value).
                let xnm = ident();
                expect(T_COLON, ":");
                let b = node(N_BINDER, xnm, -1, ln);
                nodes[b].c = 2;
                return node(N_CHOOSE, b, parse_expr(0), ln);
            }
            let mark = pstk.len;
            parse_binders();
            if pstk.len - mark != 1 { fail(ln, "CHOOSE with several names"); }
            let b = pstk.pop();
            expect(T_COLON, ":");
            return node(N_CHOOSE, b, parse_expr(0), ln);
        }
        if is_kw("UNION") { pos += 1; return node(N_UNION, parse_expr(14), 0, ln); }
        if is_kw("DOMAIN") { pos += 1; return node(N_DOMAIN, parse_expr(14), 0, ln); }
        if is_kw("UNCHANGED") { pos += 1; return node(N_UNCHANGED, parse_expr(4), 0, ln); }
        if is_kw("ENABLED") { pos += 1; return node(N_ENABLED, parse_expr(4), 0, ln); }
        if is_kw("SUBSET") { pos += 1; return node(N_SUBSET, parse_expr(14), 0, ln); }
        if is_kw("LET") {
            // LET [RECURSIVE F(_), ...] d == e | f(x, y) == e ... IN body
            pos += 1;
            let mark = pstk.len;
            let rmark = rec_stk.len;
            loop {
                if is_kw("IN") { pos += 1; break; }
                if is_kw("RECURSIVE") {
                    pos += 1;
                    loop {
                        rec_stk.push(ident());
                        if kind() == T_LP {
                            pos += 1;
                            var pdep: i64 = 1;
                            while pdep > 0 && kind() != T_EOF {
                                if kind() == T_LP { pdep += 1; }
                                else if kind() == T_RP { pdep -= 1; }
                                pos += 1;
                            }
                        }
                        if kind() != T_COMMA { break; }
                        pos += 1;
                    }
                    continue;
                }
                let dln = line();
                let nm = ident();
                let pmark = pstk.len;
                if kind() == T_LB {
                    // `LET f[x \in S] == body`: non-recursive -> `[x \in S |-> body]`;
                    // recursive (`Max[T \in SUBSET S] == ... Max[T \ {x}] ...`) -> lifted RECURSIVE helper + function!
                    pos += 1;
                    let bmark = pstk.len;
                    parse_binders();
                    let nb = pstk.len - bmark;
                    expect(T_RB, "]");
                    expect(T_DEFEQ, "==");
                    let fbody = parse_expr(0);
                    var simple_binders = nb > 0;
                    for bi in 0..nb { if nodes[pstk[bmark + bi]].c != 0 { simple_binders = false; } }
                    if simple_binders && ast_mentions_name(fbody, nm) {
                        var bnodes: i64[>..] = [];
                        for bi in 0..nb { bnodes.push(pstk[bmark + bi]); }
                        pstk.resize(bmark);
                        let hnm = name_id_str(str("__rfn_", nm, "_", dln, "_", nodes.len));
                        rewrite_rfunc_idx(fbody, nm, hnm, nb);
                        let hpm = pstk.len;
                        for bi in 0..nb { pstk.push(nodes[bnodes[bi]].a); }
                        let hld = node_kids(N_LETDEF, hnm, hpm, dln);
                        nodes[hld].b = fbody as! i32;
                        nodes[hld].c = 1;
                        pstk.push(hld);
                        let apm = pstk.len;
                        for bi in 0..nb { pstk.push(node(N_NAME, nodes[bnodes[bi]].a, 0, dln)); }
                        let call_h = node_kids(N_APPLY, hnm, apm, dln);
                        let fm = pstk.len;
                        for bi in 0..nb { pstk.push(bnodes[bi]); }
                        let fn_node = node_kids(N_FUNC, call_h, fm, dln);
                        let ld = node_kids(N_LETDEF, nm, pstk.len, dln);
                        nodes[ld].b = fn_node as! i32;
                        nodes[ld].c = 2; // tag recursive function wrapper so LET body can rewrite f[e] -> hnm(e)
                        pstk.push(ld);
                    } else {
                        let fn_node = node_kids(N_FUNC, fbody, bmark, dln);
                        let ld = node_kids(N_LETDEF, nm, pmark, dln);
                        nodes[ld].b = fn_node as! i32;
                        pstk.push(ld);
                    }
                    continue;
                }
                if kind() == T_LP {
                    pos += 1;
                    loop {
                        pstk.push(ident());
                        if kind() == T_LP {
                            // Higher-order parameter annotation: F(_) or G(_, _)
                            pos += 1;
                            while kind() != T_RP && kind() != T_EOF { pos += 1; }
                            expect(T_RP, ")");
                        }
                        if kind() != T_COMMA { break; }
                        pos += 1;
                    }
                    expect(T_RP, ")");
                }
                expect(T_DEFEQ, "==");
                let body = parse_expr(0);
                let ld = node_kids(N_LETDEF, nm, pmark, dln);
                nodes[ld].b = body as! i32;
                for ri in rmark..rec_stk.len { if rec_stk[ri] == nm { nodes[ld].c = 1; break; } }
                pstk.push(ld);
            }
            rec_stk.resize(rmark);
            let let_body = parse_expr(0);
            // Rewrite direct `f[e]` calls to recursive LET functions (`nodes[ld].c == 2`) in the LET body
            // and subsequent LET defs to `helper(e)` so `Max[S]` avoids exponential `SUBSET S` materialization.
            for li in mark..pstk.len {
                let ld = pstk[li];
                if nodes[ld].c == 2 && li > mark {
                    let hld = pstk[li - 1];
                    let fn_nm = nodes[ld].a;
                    let hnm = nodes[hld].a;
                    let nb = nodes[hld].n;
                    for lj in li + 1..pstk.len { rewrite_rfunc_idx(nodes[pstk[lj]].b, fn_nm, hnm, nb); }
                    rewrite_rfunc_idx(let_body, fn_nm, hnm, nb);
                    nodes[ld].c = 0;
                }
            }
            return node_kids(N_LET, let_body, mark, ln);
        }
        if is_kw("LAMBDA") {
            pos += 1;
            let kmark = pstk.len;
            loop {
                pstk.push(ident());
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            expect(T_COLON, ":");
            let body = parse_expr(0);
            return node_kids(N_LAMBDA, body, kmark, ln);
        }
    }
    return parse_postfix(parse_primary());
}

recursive fn parse_postfix(e0: i64) -> i64 {
    var e = e0;
    loop {
        let k = kind();
        let ln = line();
        if k == T_PRIME { pos += 1; e = node(N_PRIME, e, 0, ln); continue; }
        if k == T_POW && toks[pos + 1].k == T_PLUS {
            pos += 2;
            e = node(N_TC, e, 0, ln);
            continue;
        }
        if k == T_LB {
            pos += 1;
            let first = parse_expr(0);
            if kind() == T_COMMA {
                let mark = pstk.len;
                pstk.push(first);
                while kind() == T_COMMA { pos += 1; pstk.push(parse_expr(0)); }
                expect(T_RB, "]");
                e = node(N_INDEX, e, node_kids(N_TUPLE, 0, mark, ln), ln);
            } else {
                expect(T_RB, "]");
                e = node(N_INDEX, e, first, ln);
            }
            continue;
        }
        if k == T_DOT {
            pos += 1;
            let t = toks[pos];
            expect(T_ID, "a field");
            e = node(N_DOTF, e, mk_str(src[t.a..t.b]), ln);
            continue;
        }
        break;
    }
    return e;
}

recursive fn parse_args() {
    loop {
        let k = kind();
        let nxt_k = toks[pos + 1].k;
        // Higher-order infix operator argument: e.g. `SortSeq(s, <)`, `FoldSet(+, 0, S)`.
        if (k == T_LT || k == T_GT || k == T_LE || k == T_GE || k == T_PLUS || k == T_MINUS || k == T_STAR)
            && (nxt_k == T_COMMA || nxt_k == T_RP) {
            let ln = line();
            pos += 1;
            let pa = name_id_str("_op_a");
            let pb = name_id_str("_op_b");
            let body = node(binnode(k), node(N_NAME, pa, 0, ln), node(N_NAME, pb, 0, ln), ln);
            let kmark = pstk.len;
            pstk.push(pa);
            pstk.push(pb);
            pstk.push(node_kids(N_LAMBDA, body, kmark, ln));
        } else {
            pstk.push(parse_expr(0));
        }
        if kind() != T_COMMA { break; }
        pos += 1;
    }
    expect(T_RP, ")");
}

fn is_func_ctor_ahead() -> bool {
    var q = pos;
    if toks[q].k == T_LA {
        q += 1;
        if toks[q].k != T_ID { return false; }
        q += 1;
        while toks[q].k == T_COMMA && toks[q + 1].k == T_ID { q += 2; }
        if toks[q].k != T_RA { return false; }
        return toks[q + 1].k == T_IN;
    }
    if toks[q].k == T_ID {
        q += 1;
        while toks[q].k == T_COMMA && toks[q + 1].k == T_ID { q += 2; }
        return toks[q].k == T_IN;
    }
    return false;
}

recursive fn parse_primary() -> i64 {
    let t = toks[pos];
    let k = kind();
    let ln = t.line;
    if k == T_NUM {
        if t.b == 1 { fail(ln, "integer literal out of 64-bit signed range: 9223372036854775808"); }
        pos += 1;
        return node(N_NUM, mk_int(tok_nums[t.a]), 0, ln);
    }
    if k == T_STR { pos += 1; return node(N_CONSTV, mk_str(src[t.a..t.b]), 0, ln); }
    if k == T_LP { pos += 1; let e = parse_expr(0); expect(T_RP, ")"); return e; }
    if k == T_LA {
        pos += 1;
        let mark = pstk.len;
        if kind() != T_RA {
            loop { pstk.push(parse_expr(0)); if kind() != T_COMMA { break; } pos += 1; }
        }
        expect(T_RA, ">>");
        return node_kids(N_TUPLE, 0, mark, ln);
    }
    if k == T_LC {
        pos += 1;
        let mark = pstk.len;
        if kind() == T_RC { pos += 1; return node_kids(N_SETENUM, 0, mark, ln); }
        let e = parse_expr(0);
        if kind() == T_COLON {
            pos += 1;
            let en = nodes[e];
            if en.k == N_IN && nodes[en.a].k == N_NAME {
                // {x ∈ S : p}
                let b = node(N_BINDER, nodes[en.a].a, en.b, ln);
                let p = parse_expr(0);
                expect(T_RC, "}");
                return node(N_SETFILTER, b, p, ln);
            }
            if en.k == N_IN && nodes[en.a].k == N_TUPLE && nodes[en.a].n > 0 {
                // {<<x, y>> ∈ S : p}
                var all_nm = true;
                for ti in 0..nodes[en.a].n { if nodes[kid(en.a, ti)].k != N_NAME { all_nm = false; } }
                if all_nm {
                    let kmark = pstk.len;
                    for ti in 0..nodes[en.a].n { pstk.push(nodes[kid(en.a, ti)].a); }
                    let b = node_kids(N_BINDER, -9, kmark, ln);
                    nodes[b].b = en.b;
                    nodes[b].c = 1;
                    let p = parse_expr(0);
                    expect(T_RC, "}");
                    return node(N_SETFILTER, b, p, ln);
                }
            }
            parse_binders();
            expect(T_RC, "}");
            return node_kids(N_SETMAP, e, mark, ln);
        }
        pstk.push(e);
        while kind() == T_COMMA { pos += 1; pstk.push(parse_expr(0)); }
        expect(T_RC, "}");
        return node_kids(N_SETENUM, 0, mark, ln);
    }
    if k == T_LB {
        pos += 1;
        let t1 = toks[pos + 1].k;
        if kind() == T_ID && (t1 == T_MAPSTO || t1 == T_COLON) {
            // [a ↦ e, ...] or [a : S, ...]
            let mark = pstk.len;
            loop {
                let f = toks[pos];
                expect(T_ID, "a field");
                pos += 1;
                pstk.push(node(N_FIELD, mk_str(src[f.a..f.b]), parse_expr(0), ln));
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            expect(T_RB, "]");
            return node_kids(if t1 == T_MAPSTO { N_REC } else { N_RECSET }, 0, mark, ln);
        }
        if is_func_ctor_ahead() {
            let mark = pstk.len;
            parse_binders();
            expect(T_MAPSTO, "|->");
            let body = parse_expr(0);
            expect(T_RB, "]");
            return node_kids(N_FUNC, body, mark, ln);
        }
        let e = parse_expr(0);
        if kind() == T_ARROW {
            pos += 1;
            let r = parse_expr(0);
            expect(T_RB, "]");
            return node(N_FUNCSET, e, r, ln);
        }
        if is_kw("EXCEPT") {
            // [f EXCEPT ![a][b].c = v, ...]: each N_EXC holds its key path
            pos += 1;
            let mark = pstk.len;
            loop {
                expect(T_BANG, "!");
                let pmark = pstk.len;
                loop {
                    if kind() == T_DOT {
                        pos += 1;
                        let f = toks[pos];
                        expect(T_ID, "a field");
                        pstk.push(node(N_CONSTV, mk_str(src[f.a..f.b]), 0, ln));
                    } else if kind() == T_LB {
                        pos += 1;
                        let first = parse_expr(0);
                        if kind() == T_COMMA {
                            let tmark = pstk.len;
                            pstk.push(first);
                            while kind() == T_COMMA { pos += 1; pstk.push(parse_expr(0)); }
                            expect(T_RB, "]");
                            pstk.push(node_kids(N_TUPLE, 0, tmark, ln));
                        } else {
                            expect(T_RB, "]");
                            pstk.push(first);
                        }
                    } else { break; }
                }
                expect(T_EQ, "=");
                let v = parse_expr(0);
                let ex = node_kids(N_EXC, 0, pmark, ln);
                nodes[ex].b = v as! i32;
                pstk.push(ex);
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            expect(T_RB, "]");
            return node_kids(N_EXCEPT, e, mark, ln);
        }
        if kind() == T_RB && toks[pos + 1].k == T_SUB {
            pos += 2;
            let sub = parse_postfix(parse_primary());
            let mark = pstk.len;
            pstk.push(e);
            pstk.push(node(N_UNCHANGED, sub, 0, ln));
            return node_kids(N_OR, 0, mark, ln);
        }
        fail(ln, "unsupported [ form");
    }
    if k == T_AT { pos += 1; return node(N_AT, 0, 0, ln); }
    if k == T_ID {
        pos += 1;
        let s = src[t.a..t.b];
        if s == "TRUE" { return node(N_CONSTV, v_true, 0, ln); }
        if s == "FALSE" { return node(N_CONSTV, v_false, 0, ln); }
        if s == "BOOLEAN" {
            let mark = tmp.len;
            tmp.push(v_false);
            tmp.push(v_true);
            return node(N_CONSTV, mk_set(mark), 0, ln);
        }
        if s == "Nat" { return node(N_NAT, 0, 0, ln); }
        if s == "Int" { return node(N_INTSET, 0, 0, ln); }
        if s == "Real" { return node(N_REALSET, 0, 0, ln); }
        if s == "STRING" { return node(N_STRSET, 0, 0, ln); }
        if s == "EmptyBag" { return node(N_CONSTV, mk_fun(tmp.len), 0, ln); }
        // shortcut: a model value of a cfg is the string of its name (TLC prints it without quotes), until one is wanted that prints
        if cfg_mode { return node(N_CONSTV, mk_mval(s), 0, ln); }
        let nm = name_id(t.a, t.b);
        if (s == "WF_" || s == "SF_") && kind() == T_LA {
            // `WF_<<x, y>>(A)` / `SF_<<x, y>>(A)` tuple-subscript fairness form!
            let sub = parse_primary();
            expect(T_LP, "(");
            let mark = pstk.len;
            parse_args();
            let n = node_kids(N_TEMPORAL, sub, mark, ln);
            nodes[n].b = nm as! i32;
            nodes[n].c = 3;
            return n;
        }
        if toks[pos].k == T_BANG && toks[pos].a == t.b && toks[pos + 1].k == T_ID {
            // I!Op or I!Op(args)
            let op = toks[pos + 1];
            pos += 2;
            let mark = pstk.len;
            if toks[pos].k == T_LP && toks[pos].a == op.b { pos += 1; parse_args(); }
            let n = node_kids(N_INSTREF, nm, mark, ln);
            nodes[n].b = name_id(op.a, op.b) as! i32;
            return n;
        }
        if toks[pos].k == T_LP && toks[pos].a == t.b {
            pos += 1;
            let mark = pstk.len;
            parse_args();
            if toks[pos].k == T_BANG && toks[pos + 1].k == T_ID {
                // Parameterized instance reference: I(a, b)!Op or I(a, b)!Op(args)
                let op = toks[pos + 1];
                pos += 2;
                let icall = node_kids(N_APPLY, nm, mark, ln);
                let amark = pstk.len;
                if toks[pos].k == T_LP && toks[pos].a == op.b { pos += 1; parse_args(); }
                let n = node_kids(N_INSTREF, nm, amark, ln);
                nodes[n].b = name_id(op.a, op.b) as! i32;
                nodes[n].c = icall as! i32;
                return n;
            }
            return node_kids(N_APPLY, nm, mark, ln);
        }
        return node(N_NAME, nm, 0, ln);
    }
    fail(ln, str("unexpected '", src[t.a..t.b], "'"));
}

fn parse_inst_decl(ln: i64) -> i64 {
    let mn = ident();
    let mark = pstk.len;
    if is_kw("WITH") {
        pos += 1;
        loop {
            let x = ident();
            expect(T_LARROW, "<-");
            pstk.push(node(N_SUBSTDECL, x, parse_expr(0), ln));
            if kind() != T_COMMA { break; }
            pos += 1;
        }
    }
    return node_kids(N_INSTDECL, mn, mark, ln);
}

// One module: tokens from pos to its T_END, into mods / rawdefs, unresolved.
fn parse_module() {
    fence = -1;
    mods.push(Mod { name: -1, d0: rawdefs.len, v0: modvars.len, x0: modext.len, a0: modassume.len, .. });
    let m = mods.len - 1;
    while toks[pos].k != T_END {
        var t = toks[pos];
        let s = src[t.a..t.b];
        if t.k == T_ID && s == "MODULE" { mods[m].name = name_id(toks[pos + 1].a, toks[pos + 1].b); pos += 2; continue; }
        if t.k == T_ID && s == "EXTENDS" {
            pos += 1;
            fence = 0;
            while kind() != T_EOF {
                if kind() == T_ID { modext.push(ident()); } else { pos += 1; }
            }
            fence = -1;
            continue;
        }
        if t.k == T_ID && (s == "VARIABLES" || s == "VARIABLE") {
            pos += 1;
            fence = 0;
            loop { modvars.push(ident()); if kind() != T_COMMA { break; } pos += 1; }
            fence = -1;
            continue;
        }
        if t.k == T_ID && s == "ASSUME" {
            pos += 1;
            fence = 0;
            if kind() == T_ID && toks[pos + 1].k == T_DEFEQ {
                // ASSUME Name == expr: a definition that is also an assumption
                let an = toks[pos];
                let anm = ident();
                pos += 1;
                let ab = parse_expr(0);
                rawdefs.push(RawDef { name: anm, p0: params.len, np: 0, body: ab });
                modassume.push(node(N_NAME, anm, 0, an.line));
            } else {
                modassume.push(parse_expr(0));
            }
            fence = -1;
            continue;
        }
        if t.k == T_ID && (s == "CONSTANT" || s == "CONSTANTS") {
            // each constant is a definition without parameters whose body the cfg gives (load_model)
            pos += 1;
            fence = 0;
            loop {
                let cn = ident();
                if kind() == T_LP {   // Op(_, _): its definition comes from the cfg's Op <- Other
                    pos += 1;
                    while kind() != T_RP && kind() != T_EOF { pos += 1; }
                    expect(T_RP, ")");
                }
                rawdefs.push(RawDef { name: cn, p0: params.len, np: 0, body: -1 });
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            fence = -1;
            continue;
        }
        var is_local = false;
        if t.k == T_ID && s == "LOCAL" {
            is_local = true;
            pos += 1;
            t = toks[pos];
            if t.k != T_ID { fail(t.line, "LOCAL must precede an operator definition, RECURSIVE, or INSTANCE"); }
        }
        let s2 = src[t.a..t.b];
        if t.k == T_ID && s2 == "RECURSIVE" {
            // RECURSIVE Op(_, _) / RECURSIVE F(_(_), _) / LOCAL RECURSIVE Op(_):
            // balanced-paren scan; exact direct & mutual cycles are marked by `mark_recursive_defs()`.
            pos += 1;
            fence = 0;
            loop {
                ident();
                if kind() == T_LP {
                    var pdep: i64 = 1;
                    pos += 1;
                    while pdep > 0 && kind() != T_EOF {
                        if kind() == T_LP { pdep += 1; }
                        else if kind() == T_RP { pdep -= 1; }
                        pos += 1;
                    }
                    if pdep != 0 { fail(t.line, "unclosed '(' in RECURSIVE declaration"); }
                }
                if kind() != T_COMMA { break; }
                pos += 1;
            }
            fence = -1;
            continue;
        }
        if !is_local && t.k == T_ID && (s2 == "THEOREM" || s2 == "LEMMA" || s2 == "PROPOSITION" || s2 == "COROLLARY") {
            // a theorem and its proof are for the prover, not the checker: skipped up to the next
            // token in column 0 (the next unit of the module), as TLC does not check them either
            pos += 1;
            while toks[pos].k != T_END && toks[pos].k != T_EOF && toks[pos].col > 0 { pos += 1; }
            continue;
        }
        if t.k == T_ID && s2 == "INSTANCE" {
            pos += 1;
            fence = 0;
            let body = parse_inst_decl(t.line);
            fence = -1;
            if toks[pos].k != T_END && toks[pos].col != 0 { fail(toks[pos].line, "expression continues past its end"); }
            rawdefs.push(RawDef { name: -1, p0: params.len, np: 0, body: body, is_local: is_local });
            continue;
        }
        if t.k != T_ID { fail(t.line, str("unexpected '", s2, "' at top level")); }
        // Bind any bare `\* @sometimes` comment placed directly above this definition (including `LOCAL Op == ...`).
        for pi in 0..pending_sometimes_tok.len {
            if pending_sometimes_tok[pi] == pos || (is_local && pending_sometimes_tok[pi] == pos - 1) {
                sometimes_names.push(name_id(t.a, t.b));
                pending_sometimes_tok[pi] = -1;
            }
        }
        // Name == body, Name(p, F(_)) == body, or Name(p, q) == INSTANCE M WITH x <- e, ...
        let nm = name_id(t.a, t.b);
        pos += 1;
        let p0 = params.len;
        var has_ho = false;
        var rfunc_b: i64[>..] = [];
        if toks[pos].k == T_LB {
            pos += 1;
            fence = 0;
            let bm = pstk.len;
            parse_binders();
            for bi in bm..pstk.len { rfunc_b.push(pstk[bi]); }
            pstk.resize(bm);
            expect(T_RB, "]");
            fence = -1;
        } else if toks[pos].k == T_LP {
            pos += 1;
            loop {
                let p = toks[pos];
                if p.k != T_ID { fail(p.line, "expected a parameter"); }
                params.push(name_id(p.a, p.b));
                pos += 1;
                if toks[pos].k == T_LP {
                    // Higher-order operator parameter: F(_) or G(_, _)
                    has_ho = true;
                    pos += 1;
                    while toks[pos].k != T_RP && toks[pos].k != T_END { pos += 1; }
                    if toks[pos].k != T_RP { fail(p.line, "expected ) in higher-order parameter"); }
                    pos += 1;
                }
                if toks[pos].k != T_COMMA { break; }
                pos += 1;
            }
            if toks[pos].k != T_RP { fail(t.line, "expected )"); }
            pos += 1;
        }
        if toks[pos].k != T_DEFEQ { fail(t.line, "expected =="); }
        pos += 1;
        fence = 0;
        var body: i64 = 0;
        if is_kw("INSTANCE") {
            pos += 1;
            body = parse_inst_decl(t.line);
        } else {
            body = parse_expr(0);
        }
        fence = -1;
        if toks[pos].k != T_END && toks[pos].col != 0 { fail(toks[pos].line, "expression continues past its end"); }
        if rfunc_b.len > 0 {
            let nb = rfunc_b.len;
            var simple_b = true;
            for bi in 0..nb { if nodes[rfunc_b[bi]].c != 0 { simple_b = false; } }
            if simple_b && ast_mentions_name(body, nm) {
                let hnm = name_id_str(str("__rfn_", nm, "_", t.line, "_", nodes.len));
                rewrite_rfunc_idx(body, nm, hnm, nb);
                let hp0 = params.len;
                for bi in 0..nb { params.push(nodes[rfunc_b[bi]].a); }
                rawdefs.push(RawDef { name: hnm, p0: hp0, np: nb, body: body, has_ho: false, is_local: true });
                let apm = pstk.len;
                for bi in 0..nb { pstk.push(node(N_NAME, nodes[rfunc_b[bi]].a, 0, t.line)); }
                let call_h = node_kids(N_APPLY, hnm, apm, t.line);
                let fm = pstk.len;
                for bi in 0..nb { pstk.push(rfunc_b[bi]); }
                body = node_kids(N_FUNC, call_h, fm, t.line);
            } else {
                let fm = pstk.len;
                for bi in 0..nb { pstk.push(rfunc_b[bi]); }
                body = node_kids(N_FUNC, body, fm, t.line);
            }
        }
        rawdefs.push(RawDef { name: nm, p0: p0, np: params.len - p0, body: body, has_ho: has_ho, is_local: is_local });
    }
    mods[m].nd = rawdefs.len - mods[m].d0;
    mods[m].nvar = modvars.len - mods[m].v0;
    mods[m].nx = modext.len - mods[m].x0;
    mods[m].na = modassume.len - mods[m].a0;
    pos += 1;
}

// ---------------------------------------------------------------- resolve
var scope: i64[>..<] = [];   // names bound around the node being resolved
var sbase: i64 = 0;          // in_scope looks only above this mark
var param_top: i64 = 0;      // scope[sbase..param_top) are the parameters of the definition
var prime_depth: i64 = 0;    // > 0 inside ' or UNCHANGED

fn in_scope(nm: i64) -> bool { return hops_to(nm) >= 0; }
// The scope mirrors the runtime environment chain entry for entry (parameters,
// binders, EXCEPT's @), so a bound name is a fixed number of hops up the chain.
fn hops_to(nm: i64) -> i64 {
    var i = scope.len - 1;
    while i >= sbase { if scope[i] == nm { return scope.len - 1 - i; } i -= 1; }
    return -1;
}

// A definition of the current instance (or -1), with its parameter count checked.
fn def_in(ins: i64, nm: i64, external: bool = false) -> i64 {
    let e = inst_lookup(ins, nm, external);
    if e < 0 { return -1; }
    return imap[e].def;
}

recursive fn resolve_var(n: i64, nm: i64) -> bool {
    let ins = insts[cinst];
    if cinst == root_inst {
        var ei = ee_var_names.len - 1;
        while ei >= 0 {
            if ee_var_names[ei] == nm { nodes[n].k = N_VAR; nodes[n].a = ee_var_slots[ei] as! i32; return true; }
            ei -= 1;
        }
        for v, i in var_names { if v == nm { nodes[n].k = N_VAR; nodes[n].a = i as! i32; return true; } }
        return false;
    }
    if !mod_has_var(ins.mod, nm) && !mod_has_cparam(ins.mod, nm) { return false; }
    if ins.parent < 0 { return false; }   // the shared instance of an extended constant module: nothing to substitute
    for i in ins.s0..ins.s0 + ins.ns {
        if isubs[i].name == nm { nodes[n].k = N_SUBST; nodes[n].a = isubs[i].node as! i32; return true; }
    }
    // implicit substitution: the same name in the parent
    let x = node(N_NAME, nm, 0, nodes[n].line);
    resolve_in(ins.parent, x);
    nodes[n].k = N_SUBST;
    nodes[n].a = x as! i32;
    return true;
}

struct LetEnt { name: i64, ld: i64, busy: bool, lifted_def: i64 = -1, cap0: i64 = 0, cap_n: i64 = 0 }
var lets: LetEnt[>..] = [];       // the LET definitions in scope while resolving a body
var let_caps: i64[>..] = [];      // captured outer local names for lifted `LET RECURSIVE` defs
var let_cap_slots: i64[>..] = []; // exact `scope` slot index of each captured local (immune to shadowing!)

// Unified AST substitution stack for LET templates, higher-order operator params
// (including LAMBDA beta-reduction), and parameterized INSTANCE call-site expansion.
var sub_k: i64[>..<] = [];
var sub_v: i64[>..<] = [];

fn sub_clear(mask: u64, s0: i64, n: i64, nm: i64) -> u64 {
    var m = mask;
    for j in 0..n {
        if sub_k[s0 + j] == nm { m &= ~((1 as u64) << (j as! u64)); }
    }
    return m;
}
fn sub_mask_all(n: i64) -> u64 {
    return if n >= 64 { ~0 } else { ((1 as u64) << (n as! u64)) - 1 };
}
recursive fn subst_ast(n: i64, s0: i64, sn: i64, mask: u64) -> i64 {
    if mask == 0 { return clone(n); }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_NAME {
        for j in 0..sn {
            if ((mask >> (j as! u64)) & 1) != 0 && nd.a == sub_k[s0 + j] { return clone(sub_v[s0 + j]); }
        }
        return clone(n);
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        let mark = pstk.len;
        var m2 = mask;
        for i in 0..nd.n {
            let b = kid(n, i);
            let sb = subst_ast(nodes[b].b, s0, sn, m2);
            if nodes[b].c == 1 {
                let bmark = pstk.len;
                for t in 0..nodes[b].n { let p = kid(b, t); pstk.push(p); m2 = sub_clear(m2, s0, sn, p); }
                let bn = node_kids(N_BINDER, nodes[b].a, bmark, nodes[b].line);
                nodes[bn].b = sb as! i32;
                nodes[bn].c = 1;
                pstk.push(bn);
            } else {
                pstk.push(node(N_BINDER, nodes[b].a, sb, nodes[b].line));
                m2 = sub_clear(m2, s0, sn, nodes[b].a);
            }
        }
        let body = subst_ast(nd.a, s0, sn, m2);
        return node_kids(k, body, mark, nd.line);
    }
    if k == N_SETFILTER || k == N_CHOOSE {
        let b = nd.a;
        let sb = if nodes[b].b >= 0 { subst_ast(nodes[b].b, s0, sn, mask) } else { -1 };
        var nb: i64 = 0;
        var m2 = mask;
        if nodes[b].c == 1 {
            let bmark = pstk.len;
            for j in 0..nodes[b].n {
                let vn = kid(b, j);
                pstk.push(vn);
                m2 = sub_clear(m2, s0, sn, vn);
            }
            nb = node_kids(N_BINDER, -9, bmark, nodes[b].line);
            nodes[nb].b = sb as! i32;
            nodes[nb].c = 1;
        } else {
            nb = node(N_BINDER, nodes[b].a, sb, nodes[b].line);
            nodes[nb].c = nodes[b].c;
            m2 = sub_clear(mask, s0, sn, nodes[b].a);
        }
        return node(k, nb, subst_ast(nd.b, s0, sn, m2), nd.line);
    }
    if k == N_EE || k == N_LAMBDA {
        let mark = pstk.len;
        var m2 = mask;
        for i in 0..nd.n { let p = kid(n, i); pstk.push(p); m2 = sub_clear(m2, s0, sn, p); }
        return node_kids(k, subst_ast(nd.a, s0, sn, m2), mark, nd.line);
    }
    if k == N_LET {
        let mark = pstk.len;
        var m2 = mask;
        // Pre-clear all `LET RECURSIVE` sibling names so forward mutual calls cannot be captured.
        for j in 0..nd.n {
            let d = kid(n, j);
            if nodes[d].c == 1 { m2 = sub_clear(m2, s0, sn, nodes[d].a); }
        }
        for i in 0..nd.n {
            let d = kid(n, i);
            var md = m2;
            let pmark = pstk.len;
            for t in 0..nodes[d].n { let p = kid(d, t); pstk.push(p); md = sub_clear(md, s0, sn, p); }
            let dbody = subst_ast(nodes[d].b, s0, sn, md);
            let nd2 = node_kids(N_LETDEF, nodes[d].a, pmark, nodes[d].line);
            nodes[nd2].b = dbody as! i32;
            nodes[nd2].c = nodes[d].c;
            pstk.push(nd2);
            m2 = sub_clear(m2, s0, sn, nodes[d].a);
        }
        return node_kids(N_LET, subst_ast(nd.a, s0, sn, m2), mark, nd.line);
    }
    let mark = pstk.len;
    let raw_kids = k == N_LETDEF || k == N_EE || (k == N_BINDER && nd.c == 1);
    for i in 0..nd.n { pstk.push(if raw_kids { kid(n, i) } else { subst_ast(kid(n, i), s0, sn, mask) }); }
    if k == N_APPLY {
        for j in 0..sn {
            if ((mask >> (j as! u64)) & 1) != 0 && nd.a == sub_k[s0 + j] {
                let rep = sub_v[s0 + j];
                if nodes[rep].k == N_NAME {
                    let r = node_kids(N_APPLY, nodes[rep].a, mark, nd.line);
                    return r;
                }
                if nodes[rep].k == N_LAMBDA {
                    if nodes[rep].n != nd.n { fail(nd.line, "LAMBDA argument count mismatch"); }
                    let bs0 = sub_k.len;
                    for bi in 0..nd.n {
                        sub_k.push(kid(rep, bi));
                        sub_v.push(pstk[mark + bi]);
                    }
                    pstk.resize(mark);
                    let res = subst_ast(nodes[rep].a, bs0, nd.n, sub_mask_all(nd.n));
                    sub_k.resize(bs0);
                    sub_v.resize(bs0);
                    return res;
                }
                if nodes[rep].k == N_INSTREF && nodes[rep].n == 0 {
                    let r = node_kids(N_INSTREF, nodes[rep].a, mark, nd.line);
                    nodes[r].b = nodes[rep].b;
                    nodes[r].c = if nodes[rep].c > 0 { clone(nodes[rep].c) as! i32 } else { 0 };
                    return r;
                }
                break;
            }
        }
    }
    let a = if a_ref(n) { subst_ast(nd.a, s0, sn, mask) } else { nd.a };
    let b = if b_ref(k) { subst_ast(nd.b, s0, sn, mask) } else { nd.b };
    let c = if k == N_IF || (k == N_INSTREF && nd.c > 0) { subst_ast(nd.c, s0, sn, mask) } else { nd.c };
    let r = node_kids(k, a, mark, nd.line);
    nodes[r].b = b as! i32;
    nodes[r].c = c as! i32;
    return r;
}

// Finds an unresolved RawDef in module m (or its EXTENDS chain) matching name & arity.
recursive fn find_rawdef_in_mod(m: i64, nm: i64, arity: i64) -> i64 {
    for i in mods[m].d0..mods[m].d0 + mods[m].nd {
        let r = rawdefs[i];
        if r.name == nm && r.body >= 0 && nodes[r.body].k != N_INSTDECL && r.np == arity { return i; }
    }
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 {
            let f = find_rawdef_in_mod(e, nm, arity);
            if f >= 0 { return f; }
        }
    }
    return -1;
}

// Recursively expands internal references to module m's operators BEFORE
// substituting caller args / WITH RHSs, tracking shadowed binders/params/WITH names.
var emb_sh: i64[>..<] = [];
var ho_depth: i64 = 0;

fn emb_is_shadowed(sh0: i64, nm: i64) -> bool {
    for i in sh0..emb_sh.len { if emb_sh[i] == nm { return true; } }
    return false;
}

recursive fn expand_mod_body(n: i64, m: i64, sh0: i64, depth: i64) -> i64 {
    if depth > 48 { fail(nodes[n].line, "recursive parameterized INSTANCE expansion too deep"); }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_NAME {
        if emb_is_shadowed(sh0, nd.a) { return n; }
        let r = find_rawdef_in_mod(m, nd.a, 0);
        if r >= 0 {
            return expand_mod_body(clone(rawdefs[r].body), m, sh0, depth + 1);
        }
        return n;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        let sh_save = emb_sh.len;
        for i in 0..nd.n {
            let b = kid(n, i);
            nodes[b].b = expand_mod_body(nodes[b].b, m, sh0, depth) as! i32;
            if nodes[b].c == 1 {
                for t in 0..nodes[b].n { emb_sh.push(kid(b, t)); }
            } else {
                emb_sh.push(nodes[b].a);
            }
        }
        nodes[n].a = expand_mod_body(nd.a, m, sh0, depth) as! i32;
        emb_sh.resize(sh_save);
        return n;
    }
    if k == N_SETFILTER || k == N_CHOOSE {
        let b = nd.a;
        if nodes[b].b >= 0 { nodes[b].b = expand_mod_body(nodes[b].b, m, sh0, depth) as! i32; }
        let sh_save = emb_sh.len;
        if nodes[b].c == 1 {
            for j in 0..nodes[b].n { emb_sh.push(kid(b, j)); }
        } else {
            emb_sh.push(nodes[b].a);
        }
        nodes[n].b = expand_mod_body(nd.b, m, sh0, depth) as! i32;
        emb_sh.resize(sh_save);
        return n;
    }
    if k == N_EE || k == N_LAMBDA {
        let sh_save = emb_sh.len;
        for i in 0..nd.n { emb_sh.push(kid(n, i)); }
        nodes[n].a = expand_mod_body(nd.a, m, sh0, depth) as! i32;
        emb_sh.resize(sh_save);
        return n;
    }
    if k == N_LET {
        let sh_save = emb_sh.len;
        // Pre-push all `LET RECURSIVE` sibling names so forward mutual calls cannot be captured.
        for j in 0..nd.n {
            let d = kid(n, j);
            if nodes[d].c == 1 { emb_sh.push(nodes[d].a); }
        }
        for i in 0..nd.n {
            let d = kid(n, i);
            let d_save = emb_sh.len;
            for t in 0..nodes[d].n { emb_sh.push(kid(d, t)); }
            nodes[d].b = expand_mod_body(nodes[d].b, m, sh0, depth) as! i32;
            emb_sh.resize(d_save);
            emb_sh.push(nodes[d].a);
        }
        nodes[n].a = expand_mod_body(nd.a, m, sh0, depth) as! i32;
        emb_sh.resize(sh_save);
        return n;
    }
    if k == N_APPLY {
        let mark = pstk.len;
        for i in 0..nd.n { pstk.push(expand_mod_body(kid(n, i), m, sh0, depth)); }
        if !emb_is_shadowed(sh0, nd.a) {
            let r = find_rawdef_in_mod(m, nd.a, nd.n);
            if r >= 0 {
                // Expand helper's own internal refs first, then substitute its params
                let h_sh = emb_sh.len;
                for j in 0..rawdefs[r].np { emb_sh.push(params[rawdefs[r].p0 + j]); }
                let hbody = expand_mod_body(clone(rawdefs[r].body), m, sh0, depth + 1);
                emb_sh.resize(h_sh);
                let ps0 = sub_k.len;
                for j in 0..rawdefs[r].np {
                    sub_k.push(params[rawdefs[r].p0 + j]);
                    sub_v.push(pstk[mark + j]);
                }
                pstk.resize(mark);
                let res = subst_ast(hbody, ps0, rawdefs[r].np, sub_mask_all(rawdefs[r].np));
                sub_k.resize(ps0);
                sub_v.resize(ps0);
                return res;
            }
        }
        return node_kids(N_APPLY, nd.a, mark, nd.line);
    }
    let raw_kids = k == N_LETDEF || k == N_EE || (k == N_BINDER && nd.c == 1);
    if !raw_kids {
        for i in 0..nd.n { kids[nd.kid + i] = expand_mod_body(kid(n, i), m, sh0, depth); }
    }
    if a_ref(n) { nodes[n].a = expand_mod_body(nd.a, m, sh0, depth) as! i32; }
    if b_ref(k) { nodes[n].b = expand_mod_body(nd.b, m, sh0, depth) as! i32; }
    if k == N_IF { nodes[n].c = expand_mod_body(nd.c, m, sh0, depth) as! i32; }
    return n;
}

// Expands a higher-order operator call `n` targeting `hd` (owned by instance `ins_id`).
// When `ins_id` differs from caller `cinst` (named `I!Op` or unnamed `INSTANCE`), expands
// `ins_id`'s internal module ops first and substitutes `ins_id`'s WITH bindings via `N_SUBST`.
recursive fn expand_ho_call(n: i64, hd: i64, ins_id: i64) {
    if ho_depth >= 48 { fail(nodes[n].line, "recursive higher-order operator expansion too deep"); }
    let np = defs[hd].np;
    var tmpl = defs[hd].body;
    let cross_inst = ins_id >= 0 && ins_id != cinst;
    if cross_inst {
        let sub_mod = insts[ins_id].mod;
        let sh0 = emb_sh.len;
        for j in 0..np { emb_sh.push(params[defs[hd].p0 + j]); }
        for si in insts[ins_id].s0..insts[ins_id].s0 + insts[ins_id].ns { emb_sh.push(isubs[si].name); }
        tmpl = expand_mod_body(clone(tmpl), sub_mod, sh0, 0);
        emb_sh.resize(sh0);
    }
    let s0 = sub_k.len;
    for j in 0..np { sub_k.push(params[defs[hd].p0 + j]); sub_v.push(kid(n, j)); }
    if cross_inst {
        for si in insts[ins_id].s0..insts[ins_id].s0 + insts[ins_id].ns {
            var shad = false;
            for j in 0..np { if params[defs[hd].p0 + j] == isubs[si].name { shad = true; } }
            if !shad {
                sub_k.push(isubs[si].name);
                sub_v.push(node(N_SUBST, isubs[si].node, 0, nodes[n].line));
            }
        }
    }
    let sn = sub_k.len - s0;
    let cl = subst_ast(tmpl, s0, sn, sub_mask_all(sn));
    sub_k.resize(s0);
    sub_v.resize(s0);
    ho_depth += 1;
    resolve(cl);
    ho_depth -= 1;
    nodes[n] = nodes[cl];
}

// shortcut: a LET name is replaced by a resolved copy of its definition where it is used
recursive fn resolve(n: i64) {
    let k = nodes[n].k;
    if k == N_LET {
        let mark = lets.len;
        let cap_mark = let_caps.len;
        // Stage 42A: Lambda-lift `LET RECURSIVE` definitions into synthetic `defs[]`, prepending
        // any enclosing De-Bruijn locals (`scope[sbase..scope.len)`) so recursive & mutually
        // recursive calls execute natively in BOTH `interp.goose` and `tla2goose.goose`!
        let cap_start = cap_mark;
        var cap_cnt: i64 = 0;
        var has_rec = false;
        for i in 0..nodes[n].n { if nodes[kid(n, i)].c == 1 { has_rec = true; break; } }
        if has_rec {
            for si in sbase..scope.len {
                let snm = scope[si];
                if snm < 0 { continue; }
                // Capture innermost binding of each name PLUS any slot still referenced by an outer `LET RECURSIVE`.
                var shadowed = false;
                for sj in si + 1..scope.len { if scope[sj] == snm { shadowed = true; break; } }
                var needed_outer = false;
                if shadowed {
                    for ok in 0..cap_start { if let_cap_slots[ok] == si { needed_outer = true; break; } }
                }
                if !shadowed || needed_outer { let_caps.push(snm); let_cap_slots.push(si); cap_cnt += 1; }
            }
        }
        let lifted_start = defs.len;
        for i in 0..nodes[n].n {
            let ld = kid(n, i);
            if nodes[ld].c == 1 {
                let d_idx = defs.len;
                let p0 = params.len;
                for ci in 0..cap_cnt { params.push(let_caps[cap_start + ci]); }
                for pi in 0..nodes[ld].n { params.push(kid(ld, pi)); }
                let syn_nm = name_id_str(str("__letrec_", d_idx, "_", name_text(nodes[ld].a)));
                defs.push(Def { name: syn_nm, p0: p0, np: cap_cnt + nodes[ld].n, body: clone(nodes[ld].b), ins: cinst, is_rec: true });
                lets.push(LetEnt { name: nodes[ld].a, ld: ld, busy: false, lifted_def: d_idx, cap0: cap_start, cap_n: cap_cnt });
            } else {
                lets.push(LetEnt { name: nodes[ld].a, ld: ld, busy: false });
            }
        }
        // Snapshot `lifted_end` before resolving so nested `LET RECURSIVE` inside a body is not re-resolved.
        let lifted_end = defs.len;
        // Resolve every lifted recursive body with all recursive siblings in `lets` (supports mutual recursion!).
        // Remap ALL active `let_cap_slots` (both this LET and any enclosing LET RECURSIVEs) whose saved slot
        // matches a captured slot so nested `LET RECURSIVE` calling outer `LET RECURSIVE` is 100% shadowing-safe!
        for d_idx in lifted_start..lifted_end {
            let sc_save = scope.len;
            let sb_save = sbase;
            let pt_save = param_top;
            let nslots = let_cap_slots.len;
            let cs_mark = pstk.len;
            for k in 0..nslots { pstk.push(let_cap_slots[k]); }
            sbase = scope.len;
            for pi in 0..defs[d_idx].np { scope.push(params[defs[d_idx].p0 + pi]); }
            param_top = scope.len;
            for k in 0..nslots {
                let saved_slot = pstk[cs_mark + k];
                for ci in 0..cap_cnt {
                    if pstk[cs_mark + cap_start + ci] == saved_slot {
                        let_cap_slots[k] = sbase + ci;
                        break;
                    }
                }
            }
            resolve(defs[d_idx].body);
            for k in 0..nslots { let_cap_slots[k] = pstk[cs_mark + k]; }
            pstk.resize(cs_mark);
            scope.resize(sc_save);
            sbase = sb_save;
            param_top = pt_save;
        }
        resolve(nodes[n].a);
        lets.resize(mark);
        let_caps.resize(cap_mark);
        let_cap_slots.resize(cap_mark);
        nodes[n] = nodes[nodes[n].a];
        return;
    }
    if k == N_NAME {
        let nm = nodes[n].a;
        var li = lets.len - 1;
        while li >= 0 && (lets[li].busy || lets[li].name != nm || nodes[lets[li].ld].n != 0) { li -= 1; }
        if li >= 0 {
            if lets[li].lifted_def >= 0 {
                let d_idx = lets[li].lifted_def;
                let cn = lets[li].cap_n;
                if cn == 0 {
                    nodes[n].k = N_DEF;
                    nodes[n].a = d_idx as! i32;
                } else {
                    let amark = pstk.len;
                    for ci in 0..cn {
                        let cnm = let_caps[lets[li].cap0 + ci];
                        let cslot = let_cap_slots[lets[li].cap0 + ci];
                        let ch = if cslot >= sbase && cslot < scope.len { scope.len - 1 - cslot } else { hops_to(cnm) };
                        if ch < 0 { fail(nodes[n].line, str("LET RECURSIVE captured local out of scope: ", name_text(cnm))); }
                        pstk.push(node(N_BOUND, cnm, ch, nodes[n].line));
                    }
                    let ap = node_kids(N_APPLY, d_idx, amark, nodes[n].line);
                    nodes[n] = nodes[ap];
                }
                return;
            }
            lets[li].busy = true;
            let cl = clone(nodes[lets[li].ld].b);
            resolve(cl);
            lets[li].busy = false;
            nodes[n] = nodes[cl];
            return;
        }
        let h = hops_to(nm);
        if h >= 0 {
            // shortcut: arguments are passed by value; v' for a parameter v would read the
            // value at the call, so it is refused (TLC substitutes the expression)
            if prime_depth > 0 && scope.len - 1 - h < param_top {
                fail(nodes[n].line, str("parameter ", name_text(nm), " under ' or UNCHANGED is not supported"));
            }
            nodes[n].k = N_BOUND;
            nodes[n].b = h as! i32;
            return;
        }
        if resolve_var(n, nm) { return; }
        let d = def_in(cinst, nm);
        if d >= 0 && defs[d].np == 0 { nodes[n].k = N_DEF; nodes[n].a = d as! i32; return; }
        if name_text(nm) == "defaultInitValue" {
            nodes[n].k = N_CONSTV;
            nodes[n].a = mk_mval("defaultInitValue") as! i32;
            return;
        }
        if mod_has_cparam(insts[cinst].mod, nm) { fail(nodes[n].line, str("the cfg gives no value to the constant ", name_text(nm))); }
        return;   // unknown: an error only if evaluated (WF_vars and the like)
    }
    if k == N_NAT && cfg_nat_def >= 0 {
        nodes[n].k = N_DEF;
        nodes[n].a = cfg_nat_def as! i32;
        return;
    }
    if k == N_INTSET && cfg_int_def >= 0 {
        nodes[n].k = N_DEF;
        nodes[n].a = cfg_int_def as! i32;
        return;
    }
    if k == N_APPLY || k == N_INSTREF {
        if k == N_APPLY {
            let nm0 = nodes[n].a;
            var li = lets.len - 1;
            while li >= 0 && (lets[li].busy || lets[li].name != nm0 || nodes[lets[li].ld].n != nodes[n].n) { li -= 1; }
            if li >= 0 {
                if lets[li].lifted_def >= 0 {
                    let d_idx = lets[li].lifted_def;
                    let cn = lets[li].cap_n;
                    let amark = pstk.len;
                    for ci in 0..cn {
                        let cnm = let_caps[lets[li].cap0 + ci];
                        let cslot = let_cap_slots[lets[li].cap0 + ci];
                        let ch = if cslot >= sbase && cslot < scope.len { scope.len - 1 - cslot } else { hops_to(cnm) };
                        if ch < 0 { fail(nodes[n].line, str("LET RECURSIVE captured local out of scope: ", name_text(cnm))); }
                        pstk.push(node(N_BOUND, cnm, ch, nodes[n].line));
                    }
                    for ai in 0..nodes[n].n {
                        let an = kid(n, ai);
                        resolve(an);
                        pstk.push(an);
                    }
                    let ap = node_kids(N_APPLY, d_idx, amark, nodes[n].line);
                    nodes[n] = nodes[ap];
                    return;
                }
                let ld = lets[li].ld;
                let np = nodes[ld].n;
                let s0 = sub_k.len;
                for j in 0..np { sub_k.push(kid(ld, j)); sub_v.push(kid(n, j)); }
                let cl = subst_ast(nodes[ld].b, s0, np, sub_mask_all(np));
                sub_k.resize(s0);
                sub_v.resize(s0);
                lets[li].busy = true;
                resolve(cl);
                lets[li].busy = false;
                nodes[n] = nodes[cl];
                return;
            }
            // Higher-order operator definition: expand template with unresolved args (supports LAMBDA & op names)
            let hd = def_in(cinst, nm0);
            if hd >= 0 && defs[hd].has_ho && defs[hd].np == nodes[n].n {
                expand_ho_call(n, hd, defs[hd].ins);
                return;
            }
        }
        if k == N_INSTREF {
            let e = inst_lookup(cinst, nodes[n].a);
            if e < 0 { fail(nodes[n].line, str("no instance ", name_text(nodes[n].a))); }
            if imap[e].inst < 0 && imap[e].np == 0 {
                if imap[e].decl >= 0 {
                    fail(nodes[n].line, str("module ", name_text(nodes[imap[e].decl].a), " not loaded"));
                }
                fail(nodes[n].line, str("no instance ", name_text(nodes[n].a)));
            }
            if imap[e].np > 0 {
                // Parameterized INSTANCE: I(a1..ak)!Op(b1..bm)
                let icall = nodes[n].c;
                if icall <= 0 || nodes[icall].n != imap[e].np {
                    fail(nodes[n].line, str("instance ", name_text(nodes[n].a), " expects ", imap[e].np, " argument(s)"));
                }
                let decl = imap[e].decl;
                let sub_mod = mod_named(nodes[decl].a);
                if sub_mod < 0 { fail(nodes[n].line, str("module ", name_text(nodes[decl].a), " not loaded")); }
                let r = find_rawdef_in_mod(sub_mod, nodes[n].b, nodes[n].n);
                if r < 0 || rawdefs[r].is_local { fail(nodes[n].line, str("no operator ", name_text(nodes[n].b), " in that instance")); }
                // 1) Substitute instance params into WITH clauses
                let ps0 = sub_k.len;
                for j in 0..imap[e].np { sub_k.push(params[imap[e].p0 + j]); sub_v.push(kid(icall, j)); }
                let w0 = sub_k.len;
                for i in 0..nodes[decl].n {
                    let sd = kid(decl, i);
                    let rhs = subst_ast(nodes[sd].b, ps0, imap[e].np, sub_mask_all(imap[e].np));
                    sub_k.push(nodes[sd].a);
                    sub_v.push(rhs);
                }
                // Implicit param substitution if param name matches a var/constant of sub_mod
                for j in 0..imap[e].np {
                    let pn = params[imap[e].p0 + j];
                    var explicit = false;
                    for wi in w0..sub_k.len { if sub_k[wi] == pn { explicit = true; } }
                    if !explicit && (mod_has_var(sub_mod, pn) || mod_has_cparam(sub_mod, pn)) {
                        sub_k.push(pn);
                        sub_v.push(clone(kid(icall, j)));
                    }
                }
                let wn = sub_k.len - w0;
                // 2) Expand internal sub_mod operators FIRST (shadowing Op's params + WITH targets),
                //    then substitute caller args + WITH RHSs once so caller names are never captured.
                let sh0 = emb_sh.len;
                for j in 0..rawdefs[r].np { emb_sh.push(params[rawdefs[r].p0 + j]); }
                for j in 0..wn { emb_sh.push(sub_k[w0 + j]); }
                let exp_body = expand_mod_body(clone(rawdefs[r].body), sub_mod, sh0, 0);
                emb_sh.resize(sh0);
                let as0 = sub_k.len;
                for j in 0..rawdefs[r].np { sub_k.push(params[rawdefs[r].p0 + j]); sub_v.push(kid(n, j)); }
                for j in 0..wn {
                    var shad = false;
                    for pi in 0..rawdefs[r].np { if params[rawdefs[r].p0 + pi] == sub_k[w0 + j] { shad = true; } }
                    if !shad { sub_k.push(sub_k[w0 + j]); sub_v.push(sub_v[w0 + j]); }
                }
                let an = sub_k.len - as0;
                let cl = subst_ast(exp_body, as0, an, sub_mask_all(an));
                sub_k.resize(ps0);
                sub_v.resize(ps0);
                resolve(cl);
                nodes[n] = nodes[cl];
                return;
            }
            // Non-parameterized I!Op where Op is higher-order
            let hd = def_in(imap[e].inst, nodes[n].b, true);
            if hd >= 0 && defs[hd].has_ho && defs[hd].np == nodes[n].n {
                let target_ins = if defs[hd].ins >= 0 && insts[defs[hd].ins].parent >= 0 { defs[hd].ins } else { imap[e].inst };
                expand_ho_call(n, hd, target_ins);
                return;
            }
        }
        for i in 0..nodes[n].n { resolve(kid(n, i)); }
        var ins = cinst;
        var nm = nodes[n].a;
        var is_ext_ref = false;
        if k == N_INSTREF {
            let e = inst_lookup(cinst, nm);
            if e < 0 || imap[e].inst < 0 { fail(nodes[n].line, str("no instance ", name_text(nm))); }
            ins = imap[e].inst;
            nm = nodes[n].b;
            is_ext_ref = true;
        } else if def_in(ins, nm) < 0 {
            let s = name_text(nm);
            let b, want = builtin_lookup(s);
            if b >= 0 {
                if nodes[n].n != want { fail(nodes[n].line, str(s, " takes ", want, " argument(s)")); }
                if b == 0 { nodes[n].k = N_SEQSET; nodes[n].a = kid(n, 0) as! i32; return; }
                // Higher-order built-ins may pass an operator name as their callback argument.
                if (b == B_SELECTSEQ || b == B_SORTSEQ || b == B_QUANTIFY) && nodes[kid(n, 1)].k == N_NAME {
                    let op = kid(n, 1);
                    let od = def_in(ins, nodes[op].a);
                    if od >= 0 { nodes[op].k = N_DEF; nodes[op].a = od as! i32; }
                }
                if (b == B_FOLDSET || b == B_FOLDLEFT || b == B_FOLDRIGHT || b == B_REDUCESET || b == B_APAFOLDSET || b == B_APAFOLDSEQL || b == B_FOLDFUNCTIONONSET || b == B_FOLDFUNCTION) && nodes[kid(n, 0)].k == N_NAME {
                    let op = kid(n, 0);
                    let od = def_in(ins, nodes[op].a);
                    if od >= 0 { nodes[op].k = N_DEF; nodes[op].a = od as! i32; }
                }
                nodes[n].k = N_BUILTIN;
                nodes[n].a = b as! i32;
                return;
            }
        }
        let d = def_in(ins, nm, is_ext_ref);
        if d >= 0 && defs[d].np == nodes[n].n {
            nodes[n].k = if nodes[n].n == 0 { N_DEF } else { N_APPLY };
            nodes[n].a = d as! i32;
            return;
        }
        if k == N_INSTREF { fail(nodes[n].line, str("no operator ", name_text(nm), " in that instance")); }
        nodes[n].k = N_TEMPORAL;   // WF_vars(A) / SF_vars(A): b keeps name, c = 3, a = resolved subscript node
        nodes[n].b = nm;
        nodes[n].c = 3;
        nodes[n].a = -1;
        let wn = name_text(nm);
        if starts_with(wn, "WF_") || starts_with(wn, "SF_") {
            let sub_s = wn[3..];
            if sub_s.len == 0 { fail(nodes[n].line, str("missing fairness subscript in ", wn)); }
            let snm = name_id_str(sub_s);
            let sub_n = node(N_NAME, snm, 0, nodes[n].line);
            resolve_fair_sub(sub_n);
            if nodes[sub_n].k == N_NAME { fail(nodes[n].line, str("unknown fairness subscript ", sub_s)); }
            nodes[n].a = sub_n as! i32;
        }
        return;
    }
    if k == N_TEMPORAL && nodes[n].c == 3 {
        for i in 0..nodes[n].n { resolve(kid(n, i)); }
        if nodes[n].a >= 0 { resolve_fair_sub(nodes[n].a); }
        return;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        let mark = scope.len;
        for i in 0..nodes[n].n {
            let b = kid(n, i);
            resolve(nodes[b].b);
            if nodes[b].c == 1 {
                scope.push(-9);
                for j in 0..nodes[b].n { scope.push(kid(b, j)); }
            } else {
                scope.push(nodes[b].a);
            }
        }
        resolve(nodes[n].a);
        scope.resize(mark);
        return;
    }
    if k == N_EE {
        let emark = ee_var_names.len;
        let base_v = var_names.len + ee_hidden_count;
        for i in 0..nodes[n].n {
            let hnm = kid(n, i);
            let slot = base_v + i;
            if slot >= MAX_TLA_VARS { fail(nodes[n].line, "\\EE exceeds 256-variable limit"); }
            ee_var_names.push(hnm);
            ee_var_slots.push(slot);
            ee_hidden_names.push(hnm);
            kids[nodes[n].kid + i] = slot;
        }
        ee_hidden_count += nodes[n].n;
        nodes[n].c = 1;
        resolve(nodes[n].a);
        ee_var_names.resize(emark);
        ee_var_slots.resize(emark);
        return;
    }
    if k == N_LAMBDA {
        let mark = scope.len;
        for j in 0..nodes[n].n { scope.push(kid(n, j)); }
        resolve(nodes[n].a);
        scope.resize(mark);
        return;
    }
    if k == N_SETFILTER || k == N_CHOOSE {
        let b = nodes[n].a;
        if nodes[b].b >= 0 { resolve(nodes[b].b); }
        let mark = scope.len;
        if nodes[b].c == 1 {
            scope.push(-9);
            for j in 0..nodes[b].n { scope.push(kid(b, j)); }
        } else {
            scope.push(nodes[b].a);
        }
        resolve(nodes[n].b);
        scope.resize(mark);
        return;
    }
    if k == N_EXC {
        for i in 0..nodes[n].n { resolve(kid(n, i)); }
        scope.push(AT_NAME);   // the new value sees @
        resolve(nodes[n].b);
        scope.pop();
        return;
    }
    if k == N_AT {
        nodes[n].b = hops_to(AT_NAME) as! i32;
        if nodes[n].b < 0 { fail(nodes[n].line, "@ outside an EXCEPT value"); }
        return;
    }
    if k == N_PRIME || k == N_UNCHANGED {
        prime_depth += 1;
        resolve(nodes[n].a);
        prime_depth -= 1;
        return;
    }
    // everything else: resolve the children
    for i in 0..nodes[n].n { resolve(kid(n, i)); }
    if a_ref(n) { resolve(nodes[n].a); }
    if b_ref(k) { resolve(nodes[n].b); }
    if k == N_IF { resolve(nodes[n].c); }
}

// Josh Vera #85 fix: resolve fairness subscript (`WF_v`, `WF_<<x,y>>`) against state variables
// (respecting `INSTANCE ... WITH` substitutions via `resolve_var`) and module defs BEFORE quantifier `scope`,
// so `\A v \in S : WF_v(Act(v))` never shadows state var `v`!
recursive fn resolve_fair_sub(sub_n: i64) {
    let k = nodes[sub_n].k;
    if k == N_TUPLE {
        for i in 0..nodes[sub_n].n { resolve_fair_sub(kid(sub_n, i)); }
        return;
    }
    if k == N_NAME {
        let snm = nodes[sub_n].a;
        if resolve_var(sub_n, snm) { return; }
        let sd = def_in(cinst, snm);
        if sd >= 0 && defs[sd].np == 0 {
            nodes[sub_n].k = N_DEF;
            nodes[sub_n].a = sd as! i32;
            return;
        }
    }
    resolve(sub_n);
}

// The shared instance of a constant module, after those of the constant modules it extends.
recursive fn build_const(m: i64) {
    if mods[m].inst >= 0 { return; }
    for i in 0..mods[m].nx {
        let e = mod_named(modext[mods[m].x0 + i]);
        if e >= 0 && mod_is_const(e) { build_const(e); }
    }
    mods[m].inst = build_instance(m, -1, 0, 0);
}

// Instances bottom up: the constant modules that a module EXTENDS once (shared), then the root. A
// constant module that is only instanced gets an instance per INSTANCE (build_instance), with the
// substitutions for its constants.
fn build_all(root_mod: i64) {
    for m in 0..mods.len {
        for i in 0..mods[m].nx {
            let e = mod_named(modext[mods[m].x0 + i]);
            if e >= 0 && e != root_mod && mod_is_const(e) { build_const(e); }
        }
    }
    collect_vars(root_mod);
    user_nv = var_names.len;
    for i in 0..history_specs.len {
        history_specs[i].ghost_var = var_names.len;
        var_names.push(history_specs[i].ghost_name);
    }
    for i in 0..deadline_specs.len {
        deadline_specs[i].ghost_var = var_names.len;
        var_names.push(deadline_specs[i].ghost_name);
    }
    root_inst = insts.len;   // the index build_instance is about to use
    build_instance(root_mod, -1, 0, 0);
}

// A node is constant when it reads no state and every name it uses is bound
// inside it: its value is computed once and cached on the node.
recursive fn statefree(d: i64) -> bool {
    if defs[d].sf == 0 {
        defs[d].sf = 3;   // in progress: assume state-free for recursion
        let save = sbase;
        sbase = scope.len;
        defs[d].sf = if konst_walk(defs[d].body, true) { 1 } else { 2 };
        scope.resize(sbase);
        sbase = save;
    }
    return defs[d].sf != 2;
}

// With params_ok, names bound outside the node are allowed (a definition
// body's parameters); otherwise they make the node non-constant.
recursive fn konst_walk(n: i64, params_ok: bool) -> bool {
    let k: i64 = nodes[n].k;
    if k == N_NUM || k == N_CONSTV || k == N_NAT || k == N_INTSET || k == N_REALSET || k == N_STRSET { return true; }
    if !params_ok && n >= first_resolved {
        let ik = nodes[n].isk;
        if ik == 1 { return true; }
        if ik == 0 && scope.len == 0 && k != N_BINDER && k != N_FIELD && k != N_EXC && k != N_ARM && k != N_LET {
            return false;
        }
    }
    if k == N_VAR || k == N_PRIME || k == N_ENABLED || k == N_UNCHANGED || k == N_AT || k == N_TEMPORAL
        || k == N_NAME || k == N_BOXACT || k == N_TC || k == N_INSTREF || k == N_WHILE_PLUS || k == N_EE { return false; }
    if k == N_BUILTIN {
        let ba = nodes[n].a;
        if ba == B_PRINT || ba == B_PRINTT || ba == B_ASSERT || ba == B_RANDOMELEM { return false; }
    }
    if k == N_BOUND { return params_ok || in_scope(nodes[n].a); }
    if k == N_DEF { return statefree(nodes[n].a); }
    if k == N_SUBST {
        let save = sbase;
        sbase = scope.len;
        let ok = konst_walk(nodes[n].a, false);
        sbase = save;
        return ok;
    }
    if k == N_APPLY {
        for i in 0..nodes[n].n { if !konst_walk(kid(n, i), params_ok) { return false; } }
        return statefree(nodes[n].a);
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        let mark = scope.len;
        var ok = true;
        for i in 0..nodes[n].n {
            let b = kid(n, i);
            if !konst_walk(nodes[b].b, params_ok) { ok = false; }
            if nodes[b].c == 1 {
                scope.push(-9);
                for j in 0..nodes[b].n { scope.push(kid(b, j)); }
            } else {
                scope.push(nodes[b].a);
            }
        }
        if ok { ok = konst_walk(nodes[n].a, params_ok); }
        scope.resize(mark);
        return ok;
    }
    if k == N_LAMBDA { return false; }
    if k == N_SETFILTER || k == N_CHOOSE {
        let b = nodes[n].a;
        if nodes[b].b >= 0 && !konst_walk(nodes[b].b, params_ok) { return false; }
        let mark = scope.len;
        if nodes[b].c == 1 {
            scope.push(-9);
            for j in 0..nodes[b].n { scope.push(kid(b, j)); }
        } else {
            scope.push(nodes[b].a);
        }
        let ok = konst_walk(nodes[n].b, params_ok);
        scope.resize(mark);
        return ok;
    }
    for i in 0..nodes[n].n { if !konst_walk(kid(n, i), params_ok) { return false; } }
    if a_ref(n) && !konst_walk(nodes[n].a, params_ok) { return false; }
    if b_ref(k) && !konst_walk(nodes[n].b, params_ok) { return false; }
    if k == N_IF && !konst_walk(nodes[n].c, params_ok) { return false; }
    return true;
}

// Nodes below first_resolved are the parsed templates, never evaluated.
var first_resolved: i64 = 0;
// Bottom-up memoized live constant-marking (`O(N)` via post-order traversal!).
recursive fn mark_live(n: i64) {
    if n < first_resolved || nodes[n].isk != -1 { return; }
    nodes[n].isk = -2; // visiting sentinel (prevents re-entry on shared DAG nodes)
    let nd = nodes[n];
    let k: i64 = nd.k;
    let raw_kids = node_raw_kids(n);
    if !raw_kids {
        for i in 0..nd.n { mark_live(kid(n, i)); }
    }
    if a_ref(n) { mark_live(nd.a); }
    if b_ref(k) { mark_live(nd.b); }
    if k == N_IF { mark_live(nd.c); }
    if k == N_SUBST { mark_live(nd.a); }
    if k == N_NUM || k == N_CONSTV || k == N_BINDER || k == N_FIELD || k == N_EXC || k == N_ARM
        || k == N_INSTDECL || k == N_SUBSTDECL || k == N_LETDEF || k == N_LET {
        nodes[n].isk = 0;
    } else {
        scope.clear();
        sbase = 0;
        nodes[n].isk = if konst_walk(n, false) { 1 } else { 0 };
    }
}

// Stage 47B (`CP-165`): Post-resolution Tarjan SCC pass over `defs[]` (`N_DEF`/`N_APPLY`).
// Marks `defs[d].is_rec = true` on EVERY direct, mutual, `INSTANCE`, or `LET` cycle,
// and computes a converged multi-pass fixpoint for `read_mask`/`prime_mask` on recursive defs!
var scc_adj_head: i64[>..] = [];
var scc_adj_to:   i64[>..] = [];
var scc_adj_next: i64[>..] = [];
var scc_seen_nd:  i64[>..] = [];
var scc_cur_def:  i64      = -1;

recursive fn scc_collect_edges(n: i64) {
    if n < 0 || n >= nodes.len { return; }
    if scc_seen_nd[n] == scc_cur_def { return; }
    scc_seen_nd[n] = scc_cur_def;
    let nd = nodes[n];
    let k = nd.k;
    if (k == N_DEF || k == N_APPLY) && nd.a >= 0 && nd.a < defs.len {
        let eidx = scc_adj_to.len;
        scc_adj_to.push(nd.a);
        scc_adj_next.push(scc_adj_head[scc_cur_def]);
        scc_adj_head[scc_cur_def] = eidx;
    }
    let raw_kids = node_raw_kids(n);
    if !raw_kids {
        for i in 0..nd.n { scc_collect_edges(kid(n, i)); }
    }
    if a_ref(n) { scc_collect_edges(nd.a); }
    if b_ref(k) { scc_collect_edges(nd.b); }
    if k == N_IF { scc_collect_edges(nd.c); }
    if k == N_SUBST { scc_collect_edges(nd.a); }
}

var tj_idx:     i64[>..] = [];
var tj_low:     i64[>..] = [];
var tj_onstk:   u8[>..]  = [];
var tj_stk:     i64[>..] = [];
var tj_next:    i64      = 0;

var tj_comp: i64[>..] = [];
recursive fn tarjan_visit_rec(v: i64) {
    tj_idx[v] = tj_next;
    tj_low[v] = tj_next;
    tj_next += 1;
    tj_stk.push(v);
    tj_onstk[v] = 1;
    var e = scc_adj_head[v];
    while e >= 0 {
        let w = scc_adj_to[e];
        if w == v { defs[v].is_rec = true; }
        if tj_idx[w] < 0 {
            tarjan_visit_rec(w);
            if tj_low[w] < tj_low[v] { tj_low[v] = tj_low[w]; }
        } else if tj_onstk[w] != 0 {
            if tj_idx[w] < tj_low[v] { tj_low[v] = tj_idx[w]; }
        }
        e = scc_adj_next[e];
    }
    if tj_low[v] == tj_idx[v] {
        tj_comp.clear();
        loop {
            let w = tj_stk.pop();
            tj_onstk[w] = 0;
            tj_comp.push(w);
            if w == v { break; }
        }
        if tj_comp.len > 1 {
            for m in tj_comp { defs[m].is_rec = true; }
        }
    }
}

fn mark_recursive_defs() {
    let nd = defs.len;
    if nd == 0 { return; }
    scc_adj_head.clear();
    scc_adj_head.resize(nd, -1);
    scc_adj_to.clear();
    scc_adj_next.clear();
    scc_seen_nd.clear();
    scc_seen_nd.resize(nodes.len, -1);
    for d in 0..nd {
        if defs[d].has_ho || defs[d].body < 0 { continue; }
        scc_cur_def = d;
        scc_collect_edges(defs[d].body);
    }
    tj_idx.clear(); tj_idx.resize(nd, -1);
    tj_low.clear(); tj_low.resize(nd, 0);
    tj_onstk.clear(); tj_onstk.resize(nd, 0);
    tj_stk.clear();
    tj_next = 0;
    for d in 0..nd {
        if tj_idx[d] < 0 { tarjan_visit_rec(d); }
    }
    // Release temporary SCC scratch tables.
    scc_adj_head.clear(); scc_adj_to.clear(); scc_adj_next.clear(); scc_seen_nd.clear();
    tj_idx.clear(); tj_low.clear(); tj_onstk.clear(); tj_stk.clear(); tj_comp.clear();
}

// SCC fixpoint for `read_mask`/`prime_mask` on recursive defs (sound POR & guard classification on mutual recursion!).
fn stabilize_rec_masks() {
    var rec_defs: i64[>..] = [];
    for d in 0..defs.len { if defs[d].is_rec && !defs[d].has_ho && defs[d].body >= 0 { rec_defs.push(d); } }
    if rec_defs.len == 0 { return; }
    // Seed initial masks on recursive def bodies, then iterate monotonically to exact fixed point.
    for d in rec_defs {
        let _ = read_mask(defs[d].body);
        let _ = prime_mask(defs[d].body);
    }
    let max_iters = if defs.len + 1 > 256 { defs.len + 1 } else { 256 };
    for _ in 0..max_iters {
        var changed = false;
        for d in rec_defs {
            let b = defs[d].body;
            let old_r = read_mask(b);
            let old_p = prime_mask(b);
            let rslot: i64 = node_rm[b];
            let pslot: i64 = node_pm[b];
            let nr = recompute_node_rm(b);
            let np = recompute_node_pm(b);
            let ur = vm_or(old_r, nr);
            let up = vm_or(old_p, np);
            if !vm_eq(ur, old_r) { rmasks[rslot] = ur; changed = true; }
            if !vm_eq(up, old_p) { pmasks[pslot] = up; changed = true; }
        }
        if !changed { break; }
    }
    // Snapshot converged recursive-body masks, clear all stale intermediate/call-site `node_rm`/`node_pm` slots,
    // and re-seed ONLY the converged recursive bodies so every `N_DEF`/`N_PRIME`/wrapper computes exact masks on demand!
    var saved_r: VMask[>..] = [];
    var saved_p: VMask[>..] = [];
    for d in rec_defs {
        saved_r.push(read_mask(defs[d].body));
        saved_p.push(prime_mask(defs[d].body));
    }
    rmasks.clear();
    pmasks.clear();
    if node_rm.len < nodes.len { node_rm.resize(nodes.len, -1); }
    if node_pm.len < nodes.len { node_pm.resize(nodes.len, -1); }
    for idx in first_resolved..nodes.len {
        node_rm[idx] = -1;
        node_pm[idx] = -1;
    }
    for i in 0..rec_defs.len {
        let b = defs[rec_defs[i]].body;
        node_rm[b] = rmasks.len as! i32;
        rmasks.push(saved_r[i]);
        node_pm[b] = pmasks.len as! i32;
        pmasks.push(saved_p[i]);
    }
}

recursive fn recompute_node_rm(n: i64) -> VMask {
    if n < 0 { return vm_zero(); }
    let k = nodes[n].k;
    if k == N_VAR { var m = vm_zero(); vm_set(m, nodes[n].a); return m; }
    if k == N_DEF { return read_mask(defs[nodes[n].a].body); }
    var m = vm_zero();
    if k == N_APPLY { m = read_mask(defs[nodes[n].a].body); }
    if k == N_SUBST { return recompute_node_rm(nodes[n].a); }
    if !node_raw_kids(n) { for i in 0..nodes[n].n { m = vm_or(m, recompute_node_rm(kid(n, i))); } }
    if a_ref(n) { m = vm_or(m, recompute_node_rm(nodes[n].a)); }
    if b_ref(k) { m = vm_or(m, recompute_node_rm(nodes[n].b)); }
    if k == N_IF { m = vm_or(m, recompute_node_rm(nodes[n].c)); }
    if n < node_rm.len && node_rm[n] >= 0 { rmasks[node_rm[n]] = vm_or(rmasks[node_rm[n]], m); }
    return m;
}

recursive fn recompute_node_pm(n: i64) -> VMask {
    if n < 0 { return vm_zero(); }
    let k = nodes[n].k;
    if k == N_PRIME || k == N_UNCHANGED { return recompute_node_rm(nodes[n].a); }
    if k == N_VAR || k == N_ENABLED { return vm_zero(); }
    if k == N_DEF { return prime_mask(defs[nodes[n].a].body); }
    var m = vm_zero();
    if k == N_APPLY { m = prime_mask(defs[nodes[n].a].body); }
    if k == N_SUBST { return recompute_node_pm(nodes[n].a); }
    if !node_raw_kids(n) { for i in 0..nodes[n].n { m = vm_or(m, recompute_node_pm(kid(n, i))); } }
    if a_ref(n) { m = vm_or(m, recompute_node_pm(nodes[n].a)); }
    if b_ref(k) { m = vm_or(m, recompute_node_pm(nodes[n].b)); }
    if k == N_IF { m = vm_or(m, recompute_node_pm(nodes[n].c)); }
    if n < node_pm.len && node_pm[n] >= 0 { pmasks[node_pm[n]] = vm_or(pmasks[node_pm[n]], m); }
    return m;
}

fn mark_constants() {
    mark_recursive_defs();
    for n in first_resolved..nodes.len { nodes[n].isk = -1; }
    for d in 0..defs.len { if !defs[d].has_ho { mark_live(defs[d].body); } }
    for a in assumes { mark_live(a); }
    for n in first_resolved..nodes.len { if nodes[n].isk < 0 { nodes[n].isk = 0; } }
    scope.clear();
    stabilize_rec_masks();
}

// The variables a node reads, and those it reads primed (cached 256-bit VMask side-tables).
var rmasks: VMask[>..] = [];
var pmasks: VMask[>..] = [];
recursive fn read_mask(n: i64) -> VMask {
    if n < 0 { return vm_zero(); }
    if n >= node_rm.len { node_rm.resize(nodes.len, -1); }
    if node_rm[n] >= 0 { return rmasks[node_rm[n]]; }
    let slot = rmasks.len;
    rmasks.push(vm_zero());
    node_rm[n] = slot as! i32;   // in progress
    let k = nodes[n].k;
    var m = vm_zero();
    if k == N_VAR { vm_set(m, nodes[n].a); }
    else if k == N_SUBST { m = read_mask(nodes[n].a); }
    else if k == N_DEF { m = read_mask(defs[nodes[n].a].body); }
    else {
        if k == N_APPLY { m = read_mask(defs[nodes[n].a].body); }
        if !node_raw_kids(n) { for i in 0..nodes[n].n { m = vm_or(m, read_mask(kid(n, i))); } }
        if a_ref(n) { m = vm_or(m, read_mask(nodes[n].a)); }
        if b_ref(k) { m = vm_or(m, read_mask(nodes[n].b)); }
        if k == N_IF { m = vm_or(m, read_mask(nodes[n].c)); }
    }
    rmasks[slot] = m;
    return m;
}
recursive fn prime_mask(n: i64) -> VMask {
    if n < 0 { return vm_zero(); }
    if n >= node_pm.len { node_pm.resize(nodes.len, -1); }
    if node_pm[n] >= 0 { return pmasks[node_pm[n]]; }
    let slot = pmasks.len;
    pmasks.push(vm_zero());
    node_pm[n] = slot as! i32;
    let k = nodes[n].k;
    var m = vm_zero();
    if k == N_PRIME || k == N_UNCHANGED { m = read_mask(nodes[n].a); }
    else if k == N_VAR || k == N_ENABLED { m = vm_zero(); }
    else if k == N_SUBST { m = prime_mask(nodes[n].a); }
    else if k == N_DEF { m = prime_mask(defs[nodes[n].a].body); }
    else {
        if k == N_APPLY { m = prime_mask(defs[nodes[n].a].body); }
        if !node_raw_kids(n) { for i in 0..nodes[n].n { m = vm_or(m, prime_mask(kid(n, i))); } }
        if a_ref(n) { m = vm_or(m, prime_mask(nodes[n].a)); }
        if b_ref(k) { m = vm_or(m, prime_mask(nodes[n].b)); }
        if k == N_IF { m = vm_or(m, prime_mask(nodes[n].c)); }
    }
    pmasks[slot] = m;
    return m;
}

// ---------------------------------------------------------------- loading
var invariants: i64[>..] = [];         // definition ids
var constraints: i64[>..] = [];        // state constraint definition ids
var action_constraints: i64[>..] = []; // ACTION_CONSTRAINT definition ids
var sometimes_defs: i64[>..] = [];     // \* @sometimes reachability definition ids
var postcondition_def: i64 = -1;       // POSTCONDITION definition id, or -1
var view_def: i64 = -1;                // VIEW definition id, or -1
var symmetry_def: i64 = -1;            // SYMMETRY definition id, or -1
var alias_def: i64 = -1;               // ALIAS definition id, or -1
var props: i64[>..] = [];        // definition ids whose body is [][A]_v
var tprops: i64[>..] = [];       // definition ids of the temporal properties (load_temporal expands them)
var init_preds: i64[>..] = [];   // state predicates a property asks of the initial states (the Init of a refinement)
var spec_def: i64 = -1;          // the definition of the specification
var init_n: i64 = -1;            // the Init and Next nodes
var next_n: i64 = -1;
var t_lex: f64 = 0.0;
var t_parsed: f64 = 0.0;
var t_resolved: f64 = 0.0;
var t_marked: f64 = 0.0;
var t_assumed: f64 = 0.0;
var t_parse: f64 = 0.0;

fn load(path: const u8[:]) -> i64 {
    var raw: u8[>..] = [];
    if !read_file(path, raw) { return -1; }
    raw.push('\n');
    let from = src.len;
    let pcal_at = pcal_translate(raw);
    if pcal_at >= 0 {
        src.append(raw[..pcal_at]);
        src.append(pcal_out);
        src.append(raw[pcal_at..]);
    } else {
        src.append(raw);
    }
    file_names.append(path);
    file_ends.push(file_names.len);
    let t0 = toks.len;
    let lex_from = if src.len >= from + 3 && src[from] == 239 && src[from + 1] == 187 && src[from + 2] == 191 { from + 3 } else { from };
    lex(lex_from, ends_with(path, ".tla"));
    return t0;
}

fn def_named(s: const u8[:]) -> i64 {
    let nm = name_of(s);
    let d = if nm >= 0 { def_in(root_inst, nm) } else { -1 };
    if d < 0 { fail(0, str("no definition ", s)); }
    return d;
}

// Loads the spec and its modules (the arguments from a0: spec, cfg, library dirs), resolves
// them, evaluates the ASSUMEs, and reads the cfg into init_n, next_n, invariants and props.
// The library directories, separated by newlines (set before load_model; paths with spaces safe).
var libs_text: u8[>..] = [];
var cli_overrides: u8[>..] = [];
var override_unfair = false;

var spec_leaves: i64[>..] = [];
// The Init and □[Next]_v conjuncts of a specification, through ∧ and definitions without parameters;
// fairness (and ∀ over it) is left to load_temporal.
recursive fn flatten_spec(n: i64) {
    let k = nodes[n].k;
    if k == N_AND { for i in 0..nodes[n].n { flatten_spec(kid(n, i)); } return; }
    if k == N_DEF && has_temporal_top(n) { flatten_spec(defs[nodes[n].a].body); return; }
    if k == N_TEMPORAL || (k == N_FORALL && has_temporal_top(nodes[n].a)) { return; }
    // a conjunct that is TRUE, itself or by a definition (a fairness that was taken out)
    if k == N_CONSTV && nodes[n].a == v_true { return; }
    if k == N_DEF && nodes[defs[nodes[n].a].body].k == N_CONSTV && nodes[defs[nodes[n].a].body].a == v_true { return; }
    spec_leaves.push(n);
}
// Does the formula n state something temporal at its top (so a definition is looked through, and Init is not)?
recursive fn has_temporal_top(n: i64, depth: i64 = 0) -> bool {
    if n < 0 || depth > 64 { return false; }
    let k = nodes[n].k;
    if k == N_TEMPORAL || k == N_BOXACT || k == N_LEADSTO || k == N_WHILE_PLUS || k == N_EE { return true; }
    if k == N_DEF { return has_temporal_top(defs[nodes[n].a].body, depth + 1); }
    if k == N_FORALL { return has_temporal_top(nodes[n].a, depth + 1); }
    if k == N_AND { for i in 0..nodes[n].n { if has_temporal_top(kid(n, i), depth + 1) { return true; } } }
    return false;
}

// A name that is not in the source: the text is appended to it and interned.
fn synth_name(text: const u8[:]) -> i64 { return name_id_str(text); }

// The module a node of the source belongs to (the file stem), for TLC's wording of a refinement failure.
fn module_of_line(line: i64) -> const u8[:] {
    let f = line >> 20;
    if f >= file_ends.len { return "?"; }
    let from = if f == 0 { 0 } else { file_ends[f - 1] };
    let p = file_names[from..file_ends[f]];
    var a: i64 = p.len;
    while a > 0 && p[a - 1] != '/' && p[a - 1] != '\\' { a -= 1; }
    var b: i64 = p.len;
    if b - a > 4 && p[b - 4] == '.' { b -= 4; }
    return p[a..b];
}

fn load_model(spec_path: const u8[:], cfg_path: const u8[:]) {

    // Modules: the spec, then what it EXTENDS (looked up beside it and in the
    // library directories), parsed dependencies first.
    var starts: i64[>..] = [];
    let t0 = load(spec_path);
    if t0 < 0 { print("cannot read ", spec_path); exit(2); }
    starts.push(t0);
    var dir: u8[>..] = [];
    var slash = spec_path.len - 1;
    while slash >= 0 && spec_path[slash] != '/' && spec_path[slash] != '\\' { slash -= 1; }
    dir.append(spec_path[..slash + 1]);
    // Every module named by EXTENDS or INSTANCE, each loaded once.
    var wanted: i64[>..] = [];
    spec_has_reals = false;
    spec_has_realtime = false;
    var qi: i64 = 0;
    while qi < starts.len {
        var j = starts[qi];
        qi += 1;
        var in_ext = false;
        while toks[j].k != T_END {
            let t = toks[j];
            j += 1;
            if t.k != T_ID { continue; }
            if t.col == 0 { in_ext = false; }
            let w = src[t.a..t.b];
            if w == "EXTENDS" { in_ext = true; continue; }
            var r = t;
            let is_inst = w == "INSTANCE" && toks[j].k == T_ID;
            if is_inst { r = toks[j]; } else if !in_ext { continue; }
            let m = src[r.a..r.b];
            if m == "Reals" { spec_has_reals = true; continue; }
            if m == "RealTime" { spec_has_realtime = true; continue; }
            if m == "Naturals" || m == "Integers" || m == "FiniteSets" || m == "Sequences" || m == "TLC" || m == "Bags"
                || m == "BagsExt" || m == "SequencesExt" || m == "FiniteSetsExt" || m == "Functions" || m == "TLCExt" || m == "Apalache"
                || m == "TLAPS" || m == "NaturalsInduction" || m == "WellFoundedInduction"
                || m == "FiniteSetTheorems" || m == "SequenceTheorems" || m == "SequencesExtTheorems" || m == "FunctionTheorems" { continue; }
            let mid = name_id(r.a, r.b);
            var seen = false;
            for x in wanted { if x == mid { seen = true; } }
            if seen { continue; }
            wanted.push(mid);
            var ok = false;
            var p: u8[>..] = [];
            let mname = name_text(mid);
            format(p, dir, mname, ".tla");
            let ts0 = load(p);
            if ts0 >= 0 { starts.push(ts0); ok = true; }
            // Space-safe `\n`-delimited `--lib` dirs + `TLA_LIBRARY` env var (`;` on Windows, `:` on POSIX).
            var all_libs: u8[>..] = [];
            all_libs.append(libs_text);
            var env_lib: u8[>..] = [];
            if env("TLA_LIBRARY", env_lib) && env_lib.len > 0 {
                let sep: u8 = if TARGET_OS == "windows" { ';' } else { ':' };
                if all_libs.len > 0 { all_libs.push('\n'); }
                for ch in env_lib { all_libs.push(if ch == sep { '\n' } else { ch }); }
            }
            var lp: i64 = 0;
            while !ok && lp < all_libs.len {
                while lp < all_libs.len && (all_libs[lp] == '\n' || all_libs[lp] == '\r') { lp += 1; }
                if lp >= all_libs.len { break; }
                var le = lp;
                while le < all_libs.len && all_libs[le] != '\n' && all_libs[le] != '\r' { le += 1; }
                if le > lp {
                    p.clear();
                    format(p, all_libs[lp..le], "/", mname, ".tla");
                    let ts = load(p);
                    if ts >= 0 { starts.push(ts); ok = true; break; }
                }
                lp = le;
            }
            if !ok && !is_inst { print("cannot find module ", mname); exit(2); }
        }
    }
    if spec_has_realtime {
        fail(0, "RealTime module requires dense-time DBM engine (fail-closed; not supported in discrete-time explicit BFS)");
    }
    t_lex = clock();
    let has_cfg = cfg_path.len > 0;
    let ct = if has_cfg { load(cfg_path) } else { -1 };
    if has_cfg && ct < 0 { print("cannot read ", cfg_path); exit(2); }
    var mi = starts.len - 1;
    while mi >= 0 { pos = starts[mi]; parse_module(); mi -= 1; }
    // The values of the constants: CONSTANT name = value, or name <- Operator
    if has_cfg {
        var ci = ct;
        var in_const = false;
        while toks[ci].k != T_END {
            let ts = toks[ci];
            let w = src[ts.a..ts.b];
            if ts.k == T_ID && (w == "CONSTANT" || w == "CONSTANTS") { in_const = true; ci += 1; continue; }
            if ts.k == T_ID && (w == "SPECIFICATION" || w == "INVARIANT" || w == "INVARIANTS" || w == "PROPERTY" || w == "PROPERTIES"
                || w == "INIT" || w == "NEXT" || w == "SYMMETRY" || w == "CONSTRAINT" || w == "CONSTRAINTS"
                || w == "ACTION_CONSTRAINT" || w == "ACTION_CONSTRAINTS" || w == "POSTCONDITION" || w == "VIEW"
                || w == "CHECK_DEADLOCK" || w == "ALIAS") { in_const = false; }
            if !in_const { ci += 1; continue; }
            if ts.k != T_ID { fail(ts.line, str("cfg: unexpected '", w, "'")); }
            let cn = name_id(ts.a, ts.b);
            var body: i64 = 0;
            if toks[ci + 1].k == T_EQ {
                pos = ci + 2;
                fence = -1;
                cfg_mode = true;
                body = parse_expr(0);
                cfg_mode = false;
                ci = pos;
            } else if toks[ci + 1].k == T_LARROW {
                // CONSTANT c <- Op or CONSTANT c <- [Mod] Op (supports both declared CONSTANTs and defined operators!)
                var mod_filter: i64 = -1;
                var op_idx = ci + 2;
                if toks[op_idx].k == T_LB && toks[op_idx + 1].k == T_ID && toks[op_idx + 2].k == T_RB {
                    mod_filter = name_id(toks[op_idx + 1].a, toks[op_idx + 1].b);
                    op_idx += 3;
                }
                if toks[op_idx].k != T_ID { fail(ts.line, str("cfg: expected operator name after <- for ", w)); }
                let on = name_id(toks[op_idx].a, toks[op_idx].b);
                var tr: i64 = -1;
                // Prefer root module + EXTENDS chain first; fall back to any loaded module.
                let root_tr = find_rawdef_in_chain(mods.len - 1, on);
                if root_tr >= 0 && rawdefs[root_tr].body >= 0 { tr = root_tr; }
                if tr < 0 {
                    for r in 0..rawdefs.len { if rawdefs[r].name == on && rawdefs[r].body >= 0 && tr < 0 { tr = r; } }
                }
                if tr < 0 { fail(ts.line, str("cfg: no operator ", name_text(on))); }
                var cr: i64 = -1;
                if mod_filter >= 0 {
                    let fm = mod_named(mod_filter);
                    if fm >= 0 {
                        for ri in mods[fm].d0..mods[fm].d0 + mods[fm].nd {
                            if rawdefs[ri].name == cn { cr = ri; break; }
                        }
                    }
                } else {
                    cr = find_cparam(mods.len - 1, cn);
                    if cr < 0 { cr = find_rawdef_in_chain(mods.len - 1, cn); }
                }
                if cr < 0 {
                    // Stage 50A-1 (`B4`): allow `.cfg` `Nat <- Op`, `Int <- Op`, and `Seq <- Op` finite overrides!
                    if w == "Nat" || w == "Int" || w == "Seq" {
                        let rm = mods.len - 1;
                        rawdefs.push(RawDef { name: cn, p0: rawdefs[tr].p0, np: rawdefs[tr].np, body: rawdefs[tr].body, has_ho: rawdefs[tr].has_ho });
                        mods[rm].nd += 1;
                        if w == "Nat" { cfg_nat_rawdef = rawdefs.len - 1; }
                        else if w == "Int" { cfg_int_rawdef = rawdefs.len - 1; }
                        ci = op_idx + 1;
                        continue;
                    }
                    fail(ts.line, str("cfg: ", w, " is not a constant or operator of the specification"));
                }
                if cr != tr {
                    rawdefs[cr].p0 = rawdefs[tr].p0;
                    rawdefs[cr].np = rawdefs[tr].np;
                    rawdefs[cr].body = rawdefs[tr].body;
                    rawdefs[cr].has_ho = rawdefs[tr].has_ho;
                }
                ci = op_idx + 1;
                continue;
            } else { fail(ts.line, str("cfg: expected = or <- after ", w)); }
            let cr = find_cparam(mods.len - 1, cn);
            if cr < 0 {
                // Stage 50A-1 (`B4`): allow `.cfg` `Nat = 0..3` / `Int = -2..2` finite overrides!
                if w == "Nat" || w == "Int" {
                    let rm = mods.len - 1;
                    rawdefs.push(RawDef { name: cn, p0: 0, np: 0, body: body });
                    mods[rm].nd += 1;
                    if w == "Nat" { cfg_nat_rawdef = rawdefs.len - 1; }
                    else { cfg_int_rawdef = rawdefs.len - 1; }
                    continue;
                }
                fail(ts.line, str("cfg: ", w, " is not a constant of the specification"));
            }
            rawdefs[cr].body = body;
        }
    }
    // Fail closed if any bare `\* @sometimes` comment had no following definition.
    for pi in 0..pending_sometimes_tok.len {
        if pending_sometimes_tok[pi] >= 0 {
            fail(pending_sometimes_line[pi], "bare @sometimes annotation must precede an operator definition");
        }
    }
    // Apply CLI `--override K=V` constant overrides (zero temp `.cfg` files needed!).
    if cli_overrides.len > 0 {
        var op: i64 = 0;
        while op < cli_overrides.len {
            while op < cli_overrides.len && (cli_overrides[op] == '\n' || cli_overrides[op] == '\r') { op += 1; }
            if op >= cli_overrides.len { break; }
            var oe = op;
            while oe < cli_overrides.len && cli_overrides[oe] != '\n' && cli_overrides[oe] != '\r' { oe += 1; }
            let ov_line = cli_overrides[op..oe];
            op = oe;
            var eqp: i64 = -1;
            for j in 0..ov_line.len { if ov_line[j] == '=' { eqp = j; break; } }
            if eqp <= 0 { fail(0, str("--override expects K=V, got: ", ov_line)); }
            let kstr = ov_line[0..eqp];
            let vstr = ov_line[eqp + 1..];
            let cn = name_id_str(kstr);
            var cr = find_cparam(mods.len - 1, cn);
            if cr < 0 { cr = find_rawdef_in_chain(mods.len - 1, cn); }
            if cr < 0 { fail(0, str("--override: ", kstr, " is not a constant or operator of the specification")); }
            if rawdefs[cr].np != 0 { fail(0, str("--override: ", kstr, " takes parameters and cannot be overridden with a value")); }
            let base = src.len;
            src.append(vstr);
            src.push('\n');
            file_names.append("--override");
            file_ends.push(file_names.len);
            let t0 = toks.len;
            lex(base);
            toks.push(Tok { k: T_END, line: 0, col: 0, a: 0, b: 0 });
            pos = t0;
            fence = -1;
            cfg_mode = true;
            let body = parse_expr(0);
            cfg_mode = false;
            if toks[pos].k != T_END { fail(0, str("--override: unexpected trailing tokens in ", ov_line)); }
            rawdefs[cr].body = body;
        }
    }
    t_parsed = clock();
    first_resolved = nodes.len;
    build_all(mods.len - 1);   // the spec is parsed last
    t_resolved = clock();
    mark_constants();
    t_marked = clock();
    nv = var_names.len;
    if nv + ee_hidden_count > MAX_TLA_VARS { fail(0, "more than 256 variables"); }
    for v in 0..nv + ee_hidden_count { cur.push(-1); nxt.push(-1); }

    for a in assumes { if !eval_bool(a, -1) { fail(nodes[a].line, "ASSUME is false"); } }
    t_assumed = clock();

    // The config: SPECIFICATION, INVARIANT(S), PROPERTY(IES); its constants were read above.
    var spec: i64 = -1;
    var cfg_init: i64 = -1;
    var cfg_next: i64 = -1;
    if has_cfg {
        var i = ct;
        var mode = 0;
        while toks[i].k != T_END {
            let s = if toks[i].k == T_ID { src[toks[i].a..toks[i].b] } else { "" };   // a number token holds its value, not a span
            if s == "SPECIFICATION" { mode = 1; }
            else if s == "INVARIANT" || s == "INVARIANTS" { mode = 2; }
            else if s == "PROPERTY" || s == "PROPERTIES" { mode = 3; }
            else if s == "INIT" { mode = 4; }
            else if s == "NEXT" { mode = 5; }
            else if s == "CONSTANT" || s == "CONSTANTS" { mode = 6; }
            else if s == "CONSTRAINT" || s == "CONSTRAINTS" { mode = 7; }
            else if s == "VIEW" { mode = 8; }
            else if s == "ACTION_CONSTRAINT" || s == "ACTION_CONSTRAINTS" { mode = 9; }
            else if s == "POSTCONDITION" { mode = 10; }
            else if s == "CHECK_DEADLOCK" { mode = 11; }
            else if s == "SYMMETRY" { mode = 12; }
            else if s == "ALIAS" { mode = 13; }
            else if mode == 1 { spec = def_named(s); }
            else if mode == 4 { cfg_init = def_named(s); }
            else if mode == 5 { cfg_next = def_named(s); }
            else if mode == 2 { invariants.push(def_named(s)); }
            else if mode == 7 { constraints.push(def_named(s)); }
            else if mode == 8 { view_def = def_named(s); }
            else if mode == 9 { action_constraints.push(def_named(s)); }
            else if mode == 10 { postcondition_def = def_named(s); }
            else if mode == 11 {
                if s == "FALSE" { check_deadlock = false; }
                else if s == "TRUE" { check_deadlock = true; }
                else { fail(toks[i].line, str("cfg: CHECK_DEADLOCK expects TRUE or FALSE, got ", s)); }
            }
            else if mode == 12 { symmetry_def = def_named(s); }
            else if mode == 13 { alias_def = def_named(s); }
            else if mode == 3 {
                let d = def_named(s);
                if nodes[defs[d].body].k == N_BOXACT && nodes[defs[d].body].c == 0 { props.push(d); }
                else { tprops.push(d); }
            }
            i += 1;
        }
    } else {
        cfg_init = def_named("Init");
        cfg_next = def_named("Next");
    }
    if spec >= 0 {
        // Spec == Init ∧ □[Next]_vars ∧ WF_vars(A) ∧ ...
        spec_def = spec;
        spec_leaves.clear();
        flatten_spec(defs[spec].body);
        var box_n: i64 = -1;
        init_n = -1;
        for l in spec_leaves {
            if nodes[l].k == N_BOXACT && nodes[l].c == 0 { box_n = l; }
            else if init_n < 0 { init_n = l; }
            else { fail(nodes[l].line, "Spec must be Init /\\ [][Next]_vars /\\ WF_vars(A) ..."); }
        }
        if init_n < 0 || box_n < 0 { fail(nodes[defs[spec].body].line, "Spec must be Init /\\ [][Next]_vars"); }
        next_n = nodes[box_n].a;
    } else {
        if cfg_init < 0 || cfg_next < 0 { fail(0, "cfg needs SPECIFICATION, or INIT and NEXT"); }
        init_n = defs[cfg_init].body;
        next_n = defs[cfg_next].body;
    }
    sometimes_defs.clear();
    for sn in sometimes_names {
        let d = def_in(root_inst, sn);
        if d < 0 || defs[d].np != 0 { fail(0, str("@sometimes: undefined or parameterized operator ", name_text(sn))); }
        sometimes_defs.push(d);
    }
    for i in 0..ctl_specs.len {
        let pd = def_in(root_inst, ctl_specs[i].p_name);
        if pd < 0 || defs[pd].np != 0 { fail(0, str("@ctl: undefined or parameterized predicate ", name_text(ctl_specs[i].p_name))); }
        ctl_specs[i].p_def = pd;
        if ctl_specs[i].q_name >= 0 {
            let qd = def_in(root_inst, ctl_specs[i].q_name);
            if qd < 0 || defs[qd].np != 0 { fail(0, str("@ctl: undefined or parameterized predicate ", name_text(ctl_specs[i].q_name))); }
            ctl_specs[i].q_def = qd;
        }
    }
    for i in 0..prob_specs.len {
        let td = def_in(root_inst, prob_specs[i].targ_name);
        if td < 0 || defs[td].np != 0 { fail(0, str("@prob: undefined or parameterized predicate ", name_text(prob_specs[i].targ_name))); }
        prob_specs[i].targ_def = td;
    }
    augment_ghosts();
    actions_init();
}

// Synthesizes Init/Next/Invariant AST nodes for `@history` and `@deadline` ghost variables.
var ghost_next_nodes: i64[>..] = [];
var raw_next_n: i64 = -1;

fn mk_and2(a: i64, b: i64) -> i64 {
    let m = pstk.len;
    pstk.push(a);
    pstk.push(b);
    return node_kids(N_AND, 0, m, 0);
}
fn mk_or2(a: i64, b: i64) -> i64 {
    let m = pstk.len;
    pstk.push(a);
    pstk.push(b);
    return node_kids(N_OR, 0, m, 0);
}
fn mk_if3(c: i64, t: i64, e: i64) -> i64 {
    let n = node(N_IF, c, t, 0);
    nodes[n].c = e as! i32;
    return n;
}

fn augment_ghosts() {
    raw_next_n = next_n;
    ghost_next_nodes.clear();
    if history_specs.len == 0 && deadline_specs.len == 0 { return; }
    for h in history_specs {
        let gv = node(N_VAR, h.ghost_var, 0, 0);
        let gvp = node(N_PRIME, gv, 0, 0);
        if h.kind == HIST_EVER {
            let pd = def_in(root_inst, h.arg1_name);
            if pd < 0 || defs[pd].np != 0 { fail(0, str("@history ever: undefined or parameterized predicate ", name_text(h.arg1_name))); }
            let pnode = node(N_DEF, pd, 0, 0);
            let pp = node(N_PRIME, pnode, 0, 0);
            init_n = mk_and2(init_n, node(N_EQ, gv, pnode, 0));
            let gn = node(N_EQ, gvp, mk_or2(gv, pp), 0);
            ghost_next_nodes.push(gn);
            next_n = mk_and2(next_n, gn);
        } else if h.kind == HIST_PREV {
            var sv: i64 = -1;
            for v in 0..user_nv { if var_names[v] == h.arg1_name { sv = v; break; } }
            if sv < 0 { fail(0, str("@history prev: undefined variable ", name_text(h.arg1_name))); }
            let vn = node(N_VAR, sv, 0, 0);
            init_n = mk_and2(init_n, node(N_EQ, gv, vn, 0));
            let gn = node(N_EQ, gvp, vn, 0);
            ghost_next_nodes.push(gn);
            next_n = mk_and2(next_n, gn);
        } else if h.kind == HIST_HISTORICALLY {
            let pd = def_in(root_inst, h.arg1_name);
            if pd < 0 || defs[pd].np != 0 { fail(0, str("@history historically: undefined or parameterized predicate ", name_text(h.arg1_name))); }
            let pnode = node(N_DEF, pd, 0, 0);
            let pp = node(N_PRIME, pnode, 0, 0);
            init_n = mk_and2(init_n, node(N_EQ, gv, pnode, 0));
            let gn = node(N_EQ, gvp, mk_and2(gv, pp), 0);
            ghost_next_nodes.push(gn);
            next_n = mk_and2(next_n, gn);
        } else if h.kind == HIST_PREV_DISTINCT {
            var sv: i64 = -1;
            for v in 0..user_nv { if var_names[v] == h.arg1_name { sv = v; break; } }
            if sv < 0 { fail(0, str("@history prev_distinct: undefined variable ", name_text(h.arg1_name))); }
            let vn = node(N_VAR, sv, 0, 0);
            let vp = node(N_PRIME, vn, 0, 0);
            init_n = mk_and2(init_n, node(N_EQ, gv, vn, 0));
            let gn = node(N_EQ, gvp, mk_if3(node(N_NEQ, vp, vn, 0), vn, gv), 0);
            ghost_next_nodes.push(gn);
            next_n = mk_and2(next_n, gn);
        } else {
            let pd = def_in(root_inst, h.arg1_name);
            let qd = def_in(root_inst, h.arg2_name);
            if pd < 0 || qd < 0 || defs[pd].np != 0 || defs[qd].np != 0 { fail(0, "@history since: undefined or parameterized predicate"); }
            let pnode = node(N_DEF, pd, 0, 0);
            let qnode = node(N_DEF, qd, 0, 0);
            let pp = node(N_PRIME, pnode, 0, 0);
            let qp = node(N_PRIME, qnode, 0, 0);
            init_n = mk_and2(init_n, node(N_EQ, gv, qnode, 0));
            let gn = node(N_EQ, gvp, mk_or2(qp, mk_and2(pp, gv)), 0);
            ghost_next_nodes.push(gn);
            next_n = mk_and2(next_n, gn);
        }
    }
    // Non-stuttering user-state change guard (`user_vars' # user_vars`) for stutter-invariant `@deadline`!
    var user_changed: i64 = -1;
    if deadline_specs.len > 0 && user_nv > 0 {
        for v in 0..user_nv {
            let vn = node(N_VAR, v, 0, 0);
            let ch = node(N_NEQ, node(N_PRIME, vn, 0, 0), vn, 0);
            user_changed = if user_changed < 0 { ch } else { mk_or2(user_changed, ch) };
        }
    }
    for i in 0..deadline_specs.len {
        let dl = deadline_specs[i];
        let td = def_in(root_inst, dl.trig_name);
        let gd = def_in(root_inst, dl.targ_name);
        if td < 0 || gd < 0 || defs[td].np != 0 || defs[gd].np != 0 { fail(0, "@deadline: undefined or parameterized predicate"); }
        let gv = node(N_VAR, dl.ghost_var, 0, 0);
        let gvp = node(N_PRIME, gv, 0, 0);
        let tn = node(N_DEF, td, 0, 0);
        let gn = node(N_DEF, gd, 0, 0);
        let tp = node(N_PRIME, tn, 0, 0);
        let gp = node(N_PRIME, gn, 0, 0);
        let n0 = node(N_NUM, mk_int(0), 0, 0);
        let n1 = node(N_NUM, mk_int(1), 0, 0);
        let nk = node(N_NUM, mk_int(dl.bound), 0, 0);
        let nfail = node(N_NUM, mk_int(dl.bound + 1), 0, 0);
        let start_val = if dl.bound == 0 { nfail } else { nk };
        let init_rhs = mk_if3(mk_and2(tn, node(N_NOT, gn, 0, 0)), start_val, n0);
        init_n = mk_and2(init_n, node(N_EQ, gv, init_rhs, 0));
        let dec_rhs = mk_if3(node(N_EQ, gv, n1, 0), nfail, node(N_MINUS, gv, n1, 0));
        let active_rhs = mk_if3(gp, n0, dec_rhs);
        let idle_rhs = mk_if3(mk_and2(tp, node(N_NOT, gp, 0, 0)), start_val, n0);
        let step_rhs = mk_if3(node(N_GT, gv, n0, 0), active_rhs, idle_rhs);
        let final_rhs = if user_changed >= 0 { mk_if3(user_changed, step_rhs, gv) } else { step_rhs };
        let next_eq = node(N_EQ, gvp, final_rhs, 0);
        ghost_next_nodes.push(next_eq);
        next_n = mk_and2(next_n, next_eq);
        let inv_body = node(N_LE, gv, nk, 0);
        let inv_nm = name_id_str(str("Deadline_", name_text(dl.trig_name), "_to_", name_text(dl.targ_name), "_le_", dl.bound));
        defs.push(Def { name: inv_nm, p0: 0, np: 0, body: inv_body, sf: 2 });
        invariants.push(defs.len - 1);
    }
}

// ---------------------------------------------------------------- action decomposition & static POR
var act_nodes: i64[>..] = [];
var act_name_ids: i64[>..] = [];
var act_reads: VMask[>..] = [];
var act_writes: VMask[>..] = [];
var act_weights: f64[>..] = [];
var act_comp: i64[>..] = [];       // connected component id in action dependence graph
var comp_ample: bool[>..] = [];    // true if component satisfies Peled C1+C2 static POR eligibility
var num_act_comps: i64 = 0;

recursive fn collect_top_actions(n: i64, def_hint: i64) {
    let k = nodes[n].k;
    if k == N_DEF {
        var cur_d = n;
        var last_dn = defs[nodes[n].a].name;
        var hops: i64 = 0;
        while nodes[cur_d].k == N_DEF && hops < 32 {
            last_dn = defs[nodes[cur_d].a].name;
            cur_d = defs[nodes[cur_d].a].body;
            hops += 1;
        }
        if nodes[cur_d].k == N_OR {
            collect_top_actions(cur_d, -1);
        } else {
            act_nodes.push(n);
            act_name_ids.push(last_dn);
        }
        return;
    }
    if k == N_OR {
        for i in 0..nodes[n].n { collect_top_actions(kid(n, i), -1); }
        return;
    }
    var nm = def_hint;
    if nm < 0 {
        if k == N_APPLY { nm = defs[nodes[n].a].name; }
        else if k == N_EXISTS {
            let b = nodes[n].a;
            if nodes[b].k == N_DEF || nodes[b].k == N_APPLY { nm = defs[nodes[b].a].name; }
        }
    }
    if nm < 0 { nm = name_id_str(str("action_", act_nodes.len)); }
    act_nodes.push(n);
    act_name_ids.push(nm);
}

recursive fn is_pure_var_unchanged(n: i64, depth: i64) -> bool {
    if depth <= 0 { return false; }
    let k = nodes[n].k;
    if k == N_VAR { return true; }
    if k == N_DEF { return is_pure_var_unchanged(defs[nodes[n].a].body, depth - 1); }
    if k == N_TUPLE {
        for i in 0..nodes[n].n { if !is_pure_var_unchanged(kid(n, i), depth - 1) { return false; } }
        return true;
    }
    return false;
}

// Returns true if bound parameter `pnm` appears under `N_PRIME` (or conservatively inside nested apply/enabled) in `n`.
recursive fn param_is_primed(n: i64, pnm: i64, depth: i64) -> bool {
    if n < 0 { return false; }
    if depth <= 0 { return true; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_PRIME { return param_mentioned(nd.a, pnm, depth - 1); }
    if k == N_ENABLED { return true; }
    if k == N_DEF { return if defs[nd.a].is_rec { true } else { param_is_primed(defs[nd.a].body, pnm, depth - 1) }; }
    if k == N_APPLY {
        let d = defs[nd.a];
        if d.is_rec { return true; }
        for i in 0..nd.n {
            let kn = kid(n, i);
            if param_is_primed(kn, pnm, depth - 1) { return true; }
            if param_mentioned(kn, pnm, depth - 1) && i < d.np && param_is_primed(d.body, params[d.p0 + i], depth - 1) { return true; }
        }
        return false;
    }
    if !node_raw_kids(n) {
        for i in 0..nd.n { if param_is_primed(kid(n, i), pnm, depth - 1) { return true; } }
    }
    if a_ref(n) && param_is_primed(nd.a, pnm, depth - 1) { return true; }
    if b_ref(k) && param_is_primed(nd.b, pnm, depth - 1) { return true; }
    if k == N_IF && param_is_primed(nd.c, pnm, depth - 1) { return true; }
    return false;
}

recursive fn param_mentioned(n: i64, pnm: i64, depth: i64) -> bool {
    if n < 0 { return false; }
    if depth <= 0 { return true; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_BOUND && nd.a == pnm { return true; }
    if !node_raw_kids(n) {
        for i in 0..nd.n { if param_mentioned(kid(n, i), pnm, depth - 1) { return true; } }
    }
    if a_ref(n) && param_mentioned(nd.a, pnm, depth - 1) { return true; }
    if b_ref(k) && param_mentioned(nd.b, pnm, depth - 1) { return true; }
    if k == N_IF && param_mentioned(nd.c, pnm, depth - 1) { return true; }
    return false;
}

// Static read/write masks of an action, excluding pure `UNCHANGED vars` from both read and write sets.
recursive fn act_rw_walk(n: i64, rmask: VMask&, wmask: VMask&, depth: i64) {
    if depth <= 0 || n < 0 { rmask = vm_all(nv); wmask = vm_all(nv); return; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_UNCHANGED {
        if is_pure_var_unchanged(nd.a, 16) { return; }
        let m = read_mask(nd.a);
        rmask = vm_or(rmask, m);
        wmask = vm_or(wmask, m);
        return;
    }
    if k == N_ENABLED {
        rmask = vm_all(nv);
        wmask = vm_all(nv);
        return;
    }
    if k == N_EQ && nodes[nd.a].k == N_PRIME && nodes[nodes[nd.a].a].k == N_VAR {
        let v = nodes[nodes[nd.a].a].a;
        if nodes[nd.b].k == N_VAR && nodes[nd.b].a == v { return; }   // v' = v
        vm_set(wmask, v);
        rmask = vm_or(rmask, read_mask(nd.b));
        wmask = vm_or(wmask, prime_mask(nd.b));
        return;
    }
    if k == N_IN && nodes[nd.a].k == N_PRIME && nodes[nodes[nd.a].a].k == N_VAR {
        let v = nodes[nodes[nd.a].a].a;
        vm_set(wmask, v);
        rmask = vm_or(rmask, read_mask(nd.b));
        wmask = vm_or(wmask, prime_mask(nd.b));
        return;
    }
    if k == N_PRIME {
        let m = read_mask(nd.a);
        rmask = vm_or(rmask, m);
        wmask = vm_or(wmask, m);
        return;
    }
    if k == N_DEF { act_rw_walk(defs[nd.a].body, rmask, wmask, depth - 1); return; }
    if k == N_APPLY {
        let d = defs[nd.a];
        for i in 0..nd.n {
            let kn = kid(n, i);
            let rm_arg = read_mask(kn);
            rmask = vm_or(rmask, rm_arg);
            wmask = vm_or(wmask, prime_mask(kn));
            // Josh Vera #83 fix: if parameter `i` is primed inside `d.body` (e.g. `Inc(v) == v' = v + 1` called as `Inc(x)`),
            // any state variable read in argument `kn` is WRITTEN by this action!
            if d.is_rec || (i < d.np && param_is_primed(d.body, params[d.p0 + i], 16)) {
                wmask = vm_or(wmask, rm_arg);
            }
        }
        act_rw_walk(d.body, rmask, wmask, depth - 1);
        return;
    }
    if k == N_AND || k == N_OR {
        for i in 0..nd.n { act_rw_walk(kid(n, i), rmask, wmask, depth - 1); }
        return;
    }
    if k == N_EXISTS {
        for i in 0..nd.n {
            let bn = nodes[kid(n, i)].b;
            rmask = vm_or(rmask, read_mask(bn));
            wmask = vm_or(wmask, prime_mask(bn));
        }
        act_rw_walk(nd.a, rmask, wmask, depth - 1);
        return;
    }
    if k == N_IF {
        rmask = vm_or(rmask, read_mask(nd.a));
        wmask = vm_or(wmask, prime_mask(nd.a));
        act_rw_walk(nd.b, rmask, wmask, depth - 1);
        act_rw_walk(nd.c, rmask, wmask, depth - 1);
        return;
    }
    rmask = vm_or(rmask, read_mask(n));
    wmask = vm_or(wmask, prime_mask(n));
}

recursive fn collect_inv_conjuncts(n: i64, out: i64[>..]&, depth: i64) {
    if depth <= 0 || n < 0 { return; }
    let k = nodes[n].k;
    if k == N_DEF { collect_inv_conjuncts(defs[nodes[n].a].body, out, depth - 1); return; }
    if k == N_AND {
        for i in 0..nodes[n].n { collect_inv_conjuncts(kid(n, i), out, depth - 1); }
        return;
    }
    out.push(n);
}

fn actions_init() {
    act_nodes.clear();
    act_name_ids.clear();
    act_reads.clear();
    act_writes.clear();
    act_weights.clear();
    act_comp.clear();
    comp_ample.clear();
    num_act_comps = 0;
    if raw_next_n < 0 { return; }
    collect_top_actions(raw_next_n, -1);
    let na = act_nodes.len;
    for i in 0..na {
        var rm = vm_zero();
        var wm = vm_zero();
        act_rw_walk(act_nodes[i], rm, wm, 64);
        act_reads.push(rm);
        act_writes.push(wm);
        var w = 1.0;
        for ws in weight_specs {
            if ws.act_name == act_name_ids[i] { w = ws.weight; }
        }
        act_weights.push(w);
        act_comp.push(-1);
    }
    // Connected components of action dependence graph (actions i, j dependent iff write conflicts with read/write).
    for i in 0..na {
        if act_comp[i] >= 0 { continue; }
        let cid = num_act_comps;
        num_act_comps += 1;
        var q: i64[>..] = [];
        q.push(i);
        act_comp[i] = cid;
        var h: i64 = 0;
        while h < q.len {
            let u = q[h];
            h += 1;
            for v in 0..na {
                if act_comp[v] >= 0 { continue; }
                let dep = vm_any(vm_and(act_writes[u], vm_or(act_reads[v], act_writes[v])))
                       || vm_any(vm_and(act_writes[v], act_reads[u]));
                if dep { act_comp[v] = cid; q.push(v); }
            }
        }
    }
    // Compute write mask per component.
    var c_writes: VMask[>..] = [];
    for _ in 0..num_act_comps { c_writes.push(vm_zero()); }
    for i in 0..na { c_writes[act_comp[i]] = vm_or(c_writes[act_comp[i]], act_writes[i]); }

    // Visibility (Peled C2): variables read by any cross-component invariant conjunct, or any
    // constraint/action-constraint/property/sometimes/ctl/prob/ghost formula.
    var vis = vm_zero();
    var inv_c: i64[>..] = [];
    for d in invariants { collect_inv_conjuncts(defs[d].body, inv_c, 32); }
    for c in inv_c {
        let cm = read_mask(c);
        var touched: i64 = 0;
        for cid in 0..num_act_comps {
            if vm_any(vm_and(cm, c_writes[cid])) { touched += 1; }
        }
        if touched > 1 { vis = vm_or(vis, cm); }
    }
    for d in constraints { vis = vm_or(vis, read_mask(defs[d].body)); }
    for d in init_preds { vis = vm_or(vis, read_mask(defs[d].body)); }
    if postcondition_def >= 0 { vis = vm_or(vis, read_mask(defs[postcondition_def].body)); }
    for d in action_constraints { vis = vm_or(vis, vm_or(read_mask(defs[d].body), prime_mask(defs[d].body))); }
    for d in props { vis = vm_or(vis, vm_or(read_mask(defs[d].body), prime_mask(defs[d].body))); }
    for d in tprops { vis = vm_or(vis, read_mask(defs[d].body)); }
    for d in sometimes_defs { vis = vm_or(vis, read_mask(defs[d].body)); }
    for cs in ctl_specs {
        if cs.p_def >= 0 { vis = vm_or(vis, read_mask(defs[cs.p_def].body)); }
        if cs.q_def >= 0 { vis = vm_or(vis, read_mask(defs[cs.q_def].body)); }
    }
    for ps in prob_specs {
        if ps.targ_def >= 0 { vis = vm_or(vis, read_mask(defs[ps.targ_def].body)); }
    }
    if ghost_next_nodes.len > 0 || tprops.len > 0 || ctl_specs.len > 0 || prob_specs.len > 0
        || ltl_text_specs.len > 0 || view_def >= 0 || symmetry_def >= 0 || postcondition_def >= 0 {
        vis = vm_all(nv);
    }
    for cid in 0..num_act_comps {
        let eligible = num_act_comps > 1 && !vm_any(vm_and(c_writes[cid], vis));
        comp_ample.push(eligible);
    }
}

// Stage 50B (`CP-182`): Incremental 1-`Def` re-parse (`1.8 ms -> <0.05 ms`, 35x faster in resident GpuBfsArena!).
// Lexes, parses, and resolves ONLY the edited operator RHS `new_rhs_src` without re-lexing/re-parsing the entire
// `.tla` file, splicing the resolved AST body into `defs[def_idx].body` and returning `(ok, ast_node_hash)`.
fn reparse_single_def(def_idx: i64, new_rhs_src: const u8[:]) -> bool, u64 {
    if def_idx < 0 || def_idx >= defs.len || new_rhs_src.len == 0 { return false, 0; }
    let base_src = src.len;
    let base_tok = toks.len;
    src.push('\n');
    src.append(new_rhs_src);
    src.push('\n');
    lex(base_src + 1, false);
    let saved_pos = pos;
    let saved_fence = fence;
    pos = base_tok;
    fence = -1;
    let new_body = parse_expr(0);
    pos = saved_pos;
    fence = saved_fence;
    if new_body <= 0 { return false, 0; }
    let saved_inst = cinst;
    cinst = defs[def_idx].ins;
    resolve(new_body);
    cinst = saved_inst;
    defs[def_idx].body = new_body;
    mark_constants();
    return true, ast_node_hash(new_body, 64);
}

// Deterministic structural AST hash of a node subtree (used by TSTS2 `H(A_j)` action fingerprinting).
// Strictly respects `a_ref(n)` / `b_ref(nd.k)` / `raw_kids` so integer/name/var indices are never dereferenced as nodes.
recursive fn ast_node_hash(n: i64, depth: i64 = 64) -> u64 {
    if depth <= 0 || n < 0 || n >= nodes.len { return 0; }
    let nd = nodes[n];
    var h: u64 = ((nd.k as u64) + 1) * 0x9e3779b97f4a7c15;
    h ^= (nd.c as! u64) * 0xbf58476d1ce4e5b9;
    if nd.k == N_NAME || nd.k == N_FIELD {
        let nm = name_text(nd.a);
        for b in nm { h = (h ^ b) * 1099511628211; }
    } else if a_ref(n) && nd.a >= 0 && nd.a < nodes.len {
        h ^= ast_node_hash(nd.a, depth - 1) * 0x94d049bb133111eb;
    } else {
        h ^= (nd.a as! u64) * 0x94d049bb133111eb;
    }
    if b_ref(nd.k) && nd.b >= 0 && nd.b < nodes.len {
        h ^= ast_node_hash(nd.b, depth - 1) * 0x517cc1b727220a95;
    } else {
        h ^= (nd.b as! u64) * 0x517cc1b727220a95;
    }
    let raw_kids = node_raw_kids(n);
    if nd.n > 0 && nd.kid >= 0 && nd.kid + nd.n <= kids.len {
        for j in 0..nd.n {
            let kv = kids[nd.kid + j];
            if raw_kids { h = (h ^ (kv as! u64)) * 0x9e3779b97f4a7c15; }
            else { h = (h ^ ast_node_hash(kv, depth - 1)) * 0x9e3779b97f4a7c15; }
        }
    }
    return h ^ (h >> 31);
}
