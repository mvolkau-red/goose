// Pure-Goose high-speed streaming text & field processor (`gawk`, Phase 32C — vs frawk / mawk / gawk / bawk).
// 0 C deps, 0 unsafe, lazy SIMD/SWAR field splitting (stops at `max_const_field`), zero-copy `$0..$N`
// slices directly into the input buffer, pre-interned scalar/array slots, and compact stack bytecode VM.
import std, os, regex, math, csv, vsimd, json, cli;

// ---- Runtime Values & Associative Arrays -------------------------------------------------

const VK_UNINIT: u8 = 0;
const VK_NUM:    u8 = 1;
const VK_STR:    u8 = 2; // slice into `rt.strs` (or `rt.src` when `in_src == true`)
const VK_STRNUM: u8 = 3; // numeric string (field/stdin coercion: compares numerically if both numeric!)

struct AwkVal {
    kind:   u8   = 0,
    in_src: bool = false,
    is_int: bool = false,
    inum:   i64  = 0,
    num:    f64  = 0.0,
    off:    i32  = 0,
    len:    i32  = 0,
}

pure fn cmp_bytes(a: const u8[:], b: const u8[:]) -> i64 {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return (a[i] as i64) - b[i]; }
    }
    return a.len - b.len;
}

pure fn fnv1a_arr_key(aid: i32, s: const u8[:]) -> u64 {
    return hash(s) ^ ((aid as! u64) * 11400714819323198485);
}

const SAFE_INT_MAX: i64 = 4503599627370495; // 2^52 - 1
const SAFE_MUL_MAX: i64 = 3000000000;

pure fn safe_awk_add(lf: f64, l_int: bool, li: i64, rf: f64, r_int: bool, ri: i64) -> AwkVal {
    if l_int && r_int && li >= -SAFE_INT_MAX && li <= SAFE_INT_MAX && ri >= -SAFE_INT_MAX && ri <= SAFE_INT_MAX {
        let s = li + ri;
        return AwkVal { kind: VK_NUM, is_int: true, inum: s, num: s, .. };
    }
    return AwkVal { kind: VK_NUM, is_int: false, num: lf + rf, .. };
}

pure fn safe_awk_sub(lf: f64, l_int: bool, li: i64, rf: f64, r_int: bool, ri: i64) -> AwkVal {
    if l_int && r_int && li >= -SAFE_INT_MAX && li <= SAFE_INT_MAX && ri >= -SAFE_INT_MAX && ri <= SAFE_INT_MAX {
        let d = li - ri;
        return AwkVal { kind: VK_NUM, is_int: true, inum: d, num: d, .. };
    }
    return AwkVal { kind: VK_NUM, is_int: false, num: lf - rf, .. };
}

pure fn safe_awk_mul(lf: f64, l_int: bool, li: i64, rf: f64, r_int: bool, ri: i64) -> AwkVal {
    if l_int && r_int && li >= -SAFE_MUL_MAX && li <= SAFE_MUL_MAX && ri >= -SAFE_MUL_MAX && ri <= SAFE_MUL_MAX {
        let p = li * ri;
        return AwkVal { kind: VK_NUM, is_int: true, inum: p, num: p, .. };
    }
    return AwkVal { kind: VK_NUM, is_int: false, num: lf * rf, .. };
}

pure fn safe_f64_to_i64(v: f64) -> i64, bool {
    if v == v && v >= -9007199254740992.0 && v <= 9007199254740992.0 {
        return v as! i64, true;
    }
    return 0, false;
}

// ---- Bytecode Instruction Set ------------------------------------------------------------

const OP_PUSH_NUM:   u8 = 1;  // a = num_const idx
const OP_PUSH_STR:   u8 = 2;  // a = str_const idx
const OP_LOAD_VAR:   u8 = 3;  // a = var slot
const OP_STORE_VAR:  u8 = 4;  // a = var slot (leaves value on stack)
const OP_LOAD_FLD:   u8 = 5;  // pops field index, pushes field slice
const OP_LOAD_FLDC:  u8 = 6;  // a = const field index (0..N), pushes zero-copy slice!
const OP_STORE_FLD:  u8 = 8;  // pops value, field index; updates $k / rebuilds $0
const OP_LOAD_ARR:   u8 = 9;  // a = arr slot, pops key
const OP_STORE_ARR:  u8 = 10; // a = arr slot, pops val, key
const OP_IN_ARR:     u8 = 11; // a = arr slot, pops key -> bool num (0/1)
const OP_DEL_ARR:    u8 = 12; // a = arr slot, pops key
const OP_POP:        u8 = 13;
const OP_DUP:        u8 = 14;
const OP_ADD:        u8 = 15;
const OP_SUB:        u8 = 16;
const OP_MUL:        u8 = 17;
const OP_DIV:        u8 = 18;
const OP_MOD:        u8 = 19;
const OP_POW:        u8 = 20;
const OP_NEG:        u8 = 21;
const OP_NOT:        u8 = 22;
const OP_CONCAT:     u8 = 23;
const OP_EQ:         u8 = 24;
const OP_NE:         u8 = 25;
const OP_LT:         u8 = 26;
const OP_LE:         u8 = 27;
const OP_GT:         u8 = 28;
const OP_GE:         u8 = 29;
const OP_MATCH:      u8 = 30; // a = regex idx (-1 = dynamic pop pattern), b = 1 if `!~`
const OP_JMP:        u8 = 31; // a = target ip
const OP_JMP_FALSE:  u8 = 32; // pops cond, jumps to a if falsy
const OP_JMP_TRUE:   u8 = 33; // pops cond, jumps to a if truthy
const OP_PRINT:      u8 = 34; // a = arg count (0 => print $0)
const OP_PRINTF:     u8 = 35; // a = arg count (includes format string)
const OP_NEXT:       u8 = 36;
const OP_EXIT:       u8 = 37; // a = 1 if exit code on stack else 0
const OP_VAR_INC:    u8 = 38; // a = var slot, b = delta (+1/-1), c = 1 if post-inc
const OP_VAR_ADD_FC: u8 = 39; // superinstruction: vars[a] += num($b)!
const OP_ARR_ADD_FC: u8 = 40; // superinstruction: arrs[a][$b] += num($c) (or +1 if c == -1)!
const OP_CALL_BI:    u8 = 41; // a = builtin id, b = arg count, c = 1 when sub/gsub targets a `$field`
const OP_FORIN_INIT: u8 = 42; // a = arr slot, b = iter var slot -> pushes iter state idx
const OP_FORIN_STEP: u8 = 43; // a = iter var slot, b = jump-on-done ip
const OP_ARR_INC:    u8 = 44; // a = arr slot, b = delta (+1/-1), c = 1 if post-inc (pops key)
const OP_ARR_OP_ASN: u8 = 45; // a = arr slot, b = op (OP_ADD..OP_MOD), pops val, key
const OP_FORIN_POP:  u8 = 46; // pops active for-in iterator on break
const OP_ARR_INC_FC: u8 = 47; // superinstruction: (++|--)? arrs[a][$b] (++|--)? (c bit0: +1/-1, bit1: post)

const ARR_EMPTY:   u8 = 128; // SwissTable empty control byte (MSB 1)
const ARR_DELETED: u8 = 254; // SwissTable tombstone control byte (MSB 1)

const BI_LENGTH:  i32 = 1;
const BI_SUBSTR:  i32 = 2;
const BI_INDEX:   i32 = 3;
const BI_TOLOWER: i32 = 4;
const BI_TOUPPER: i32 = 5;
const BI_INT:     i32 = 6;
const BI_SQRT:    i32 = 7;
const BI_SPRINTF: i32 = 8;
const BI_SPLIT:   i32 = 9;
const BI_SUB:     i32 = 10;
const BI_GSUB:    i32 = 11;
const BI_MATCH:   i32 = 12;
const BI_ARR_LEN: i32 = 13;

// Built-in variable slots (always 0..9).
const VAR_NR:       i32 = 0;
const VAR_FNR:      i32 = 1;
const VAR_NF:       i32 = 2;
const VAR_FS:       i32 = 3;
const VAR_OFS:      i32 = 4;
const VAR_ORS:      i32 = 5;
const VAR_FILENAME: i32 = 6;
const VAR_SUBSEP:   i32 = 7;
const VAR_RSTART:   i32 = 8;
const VAR_RLENGTH:  i32 = 9;

struct Instr {
    op: u8  = 0,
    a:  i32 = 0,
    b:  i32 = 0,
    c:  i32 = 0,
}

struct RuleSpan {
    pat_start: i32  = -1, // -1 => always match (or BEGIN/END)
    pat_end:   i32  = -1,
    act_start: i32  = -1,
    act_end:   i32  = -1,
    is_begin:  bool = false,
    is_end:    bool = false,
    // Inline prefilter for leading `/lit/` / `/^lit/` / `/lit$/` / `/^lit$/` patterns.
    pf_kind: u8   = 0,      // 0=none, 1=contains, 2=prefix(^), 3=suffix($), 4=exact(^$)
    pf_only: bool = false, // true when pattern IS just the prefilter (skip pat VM completely!)
    pf_off:  i32  = 0,
    pf_len:  i32  = 0,
}

root struct AwkProg {
    code:            Instr[>..],
    nums:            f64[>..],
    num_ints:        i64[>..],
    num_is_int:      u8[>..],
    strs_buf:        u8[>..],
    s_offs:          i32[>..],
    s_lens:          i32[>..],
    var_names_buf:   u8[>..],
    vn_offs:         i32[>..],
    vn_lens:         i32[>..],
    arr_names_buf:   u8[>..],
    an_offs:         i32[>..],
    an_lens:         i32[>..],
    re_pats_buf:     u8[>..],
    re_offs:         i32[>..],
    re_lens:         i32[>..],
    rules:           RuleSpan[>..],
    max_const_field: i64  = 0,
    has_dyn_field:   bool = false,
}

fn ap_add_var(pr: AwkProg&, name: const u8[:]) -> i32 {
    for i in 0..pr.vn_offs.len {
        if pr.var_names_buf[pr.vn_offs[i]..pr.vn_offs[i] + pr.vn_lens[i]] == name {
            return i as! i32;
        }
    }
    let id = pr.vn_offs.len as! i32;
    let off = pr.var_names_buf.len as! i32;
    pr.var_names_buf.append(name);
    pr.vn_offs.push(off);
    pr.vn_lens.push(name.len as! i32);
    return id;
}

fn ap_add_arr(pr: AwkProg&, name: const u8[:]) -> i32 {
    for i in 0..pr.an_offs.len {
        if pr.arr_names_buf[pr.an_offs[i]..pr.an_offs[i] + pr.an_lens[i]] == name {
            return i as! i32;
        }
    }
    let id = pr.an_offs.len as! i32;
    let off = pr.arr_names_buf.len as! i32;
    pr.arr_names_buf.append(name);
    pr.an_offs.push(off);
    pr.an_lens.push(name.len as! i32);
    return id;
}

fn ap_add_num(pr: AwkProg&, v: f64, is_i: bool, iv: i64) -> i32 {
    let id = pr.nums.len as! i32;
    pr.nums.push(v);
    pr.num_ints.push(iv);
    pr.num_is_int.push(if is_i { 1 } else { 0 });
    return id;
}

fn ap_add_str(pr: AwkProg&, s: const u8[:]) -> i32 {
    let id = pr.s_offs.len as! i32;
    let off = pr.strs_buf.len as! i32;
    pr.strs_buf.append(s);
    pr.s_offs.push(off);
    pr.s_lens.push(s.len as! i32);
    return id;
}

fn ap_add_re(pr: AwkProg&, pat: const u8[:]) -> i32 {
    let id = pr.re_offs.len as! i32;
    let off = pr.re_pats_buf.len as! i32;
    pr.re_pats_buf.append(pat);
    pr.re_offs.push(off);
    pr.re_lens.push(pat.len as! i32);
    return id;
}

fn ap_emit(pr: AwkProg&, op: u8, a: i32 = 0, b: i32 = 0, c: i32 = 0) -> i32 {
    let idx = pr.code.len as! i32;
    pr.code.push(Instr { op: op, a: a, b: b, c: c });
    return idx;
}

fn ap_init_builtins(pr: AwkProg&) {
    let _ = ap_add_var(pr, "NR");
    let _ = ap_add_var(pr, "FNR");
    let _ = ap_add_var(pr, "NF");
    let _ = ap_add_var(pr, "FS");
    let _ = ap_add_var(pr, "OFS");
    let _ = ap_add_var(pr, "ORS");
    let _ = ap_add_var(pr, "FILENAME");
    let _ = ap_add_var(pr, "SUBSEP");
    let _ = ap_add_var(pr, "RSTART");
    let _ = ap_add_var(pr, "RLENGTH");
}

fn ap_find_arr(pr: const AwkProg&, name: const u8[:]) -> i32 {
    for i in 0..pr.an_offs.len {
        if pr.arr_names_buf[pr.an_offs[i]..pr.an_offs[i] + pr.an_lens[i]] == name {
            return i as! i32;
        }
    }
    return -1;
}

// ---- Lexer & Recursive-Descent Compiler --------------------------------------------------

struct Lexer {
    pos: i64  = 0,
    err: bool = false,
}

pure fn is_id_s(b: u8) -> bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'; }
pure fn is_id_c(b: u8) -> bool { return is_id_s(b) || (b >= '0' && b <= '9'); }

fn lex_skip_hws(src: const u8[:], lx: Lexer&) {
    while lx.pos < src.len {
        let c = src[lx.pos];
        if c == ' ' || c == '\t' || c == '\r' {
            lx.pos += 1;
        } else if c == '\\' && lx.pos + 1 < src.len && src[lx.pos + 1] == '\n' {
            lx.pos += 2;
        } else if c == '#' {
            while lx.pos < src.len && src[lx.pos] != '\n' { lx.pos += 1; }
        } else {
            break;
        }
    }
}

fn lex_skip_all(src: const u8[:], lx: Lexer&) {
    while lx.pos < src.len {
        lex_skip_hws(src, lx);
        if lx.pos < src.len && src[lx.pos] == '\n' { lx.pos += 1; } else { break; }
    }
}

fn lex_skip_sep(src: const u8[:], lx: Lexer&) {
    while lx.pos < src.len {
        lex_skip_hws(src, lx);
        if lx.pos < src.len && (src[lx.pos] == ';' || src[lx.pos] == '\n') { lx.pos += 1; }
        else { break; }
    }
}

fn lex_match_kw(src: const u8[:], lx: Lexer&, kw: const u8[:]) -> bool {
    lex_skip_hws(src, lx);
    if lx.pos + kw.len > src.len { return false; }
    if src[lx.pos..lx.pos + kw.len] != kw { return false; }
    if lx.pos + kw.len < src.len && is_id_c(src[lx.pos + kw.len]) { return false; }
    lx.pos += kw.len;
    return true;
}

pure fn hex_digit(b: u8) -> i64 { ascii::hex_value(b) }

fn lex_read_str(src: const u8[:], lx: Lexer&, out: u8[>..]&) -> bool {
    // Assumes src[lx.pos] == '"'.
    out.clear();
    lx.pos += 1;
    while lx.pos < src.len {
        let c = src[lx.pos];
        lx.pos += 1;
        if c == '"' { return true; }
        if c == '\\' && lx.pos < src.len {
            let e = src[lx.pos];
            lx.pos += 1;
            if e == 'n' { out.push('\n'); }
            else if e == 't' { out.push('\t'); }
            else if e == 'r' { out.push('\r'); }
            else if e == 'b' { out.push(8); }
            else if e == 'f' { out.push(12); }
            else if e == 'v' { out.push(11); }
            else if e == 'x' {
                var v:  i64 = 0;
                var nd: i64 = 0;
                while lx.pos < src.len && nd < 2 {
                    let h = hex_digit(src[lx.pos]);
                    if h < 0 { break; }
                    v = v * 16 + h;
                    lx.pos += 1;
                    nd += 1;
                }
                if nd > 0 { out.push(v as! u8); } else { out.push('x'); }
            }
            else if e == '\\' { out.push('\\'); }
            else if e == '"' { out.push('"'); }
            else { out.push(e); }
        } else {
            out.push(c);
        }
    }
    lx.err = true;
    return false;
}

fn lex_read_regex(src: const u8[:], lx: Lexer&, out: u8[>..]&) -> bool {
    // Assumes src[lx.pos] == '/'.
    out.clear();
    lx.pos += 1;
    // cls_state: 0 = outside [...], 1 = right after `[`, 2 = right after `[^`, 3 = inside class.
    var cls_state: u8 = 0;
    while lx.pos < src.len {
        let c = src[lx.pos];
        lx.pos += 1;
        if c == '\\' && lx.pos < src.len {
            let e = src[lx.pos];
            lx.pos += 1;
            if cls_state != 0 { cls_state = 3; }
            if e == '/' { out.push('/'); } else { out.push('\\'); out.push(e); }
        } else if c == '[' && cls_state == 0 {
            cls_state = 1;
            out.push(c);
        } else if cls_state == 1 && c == '^' {
            // `[^]` still treats the immediately following `]` as literal, while `[^^]` closes on `]`.
            cls_state = 2;
            out.push(c);
        } else if c == ']' && cls_state == 3 {
            cls_state = 0;
            out.push(c);
        } else if c == '/' && cls_state == 0 {
            return true;
        } else {
            if cls_state != 0 { cls_state = 3; }
            out.push(c);
        }
    }
    lx.err = true;
    return false;
}

fn builtin_id(name: const u8[:]) -> i32 {
    if name == "length" { return BI_LENGTH; }
    if name == "substr" { return BI_SUBSTR; }
    if name == "index" { return BI_INDEX; }
    if name == "tolower" { return BI_TOLOWER; }
    if name == "toupper" { return BI_TOUPPER; }
    if name == "int" { return BI_INT; }
    if name == "sqrt" { return BI_SQRT; }
    if name == "sprintf" { return BI_SPRINTF; }
    if name == "split" { return BI_SPLIT; }
    if name == "sub" { return BI_SUB; }
    if name == "gsub" { return BI_GSUB; }
    if name == "match" { return BI_MATCH; }
    return 0;
}

root struct LoopCtx {
    break_j: i32[>..],
    cont_j:  i32[>..],
    depths:  i32[>..], // break_j.len / cont_j.len marks
    cdepths: i32[>..],
}

fn lctx_push(lc: LoopCtx&) {
    lc.depths.push(lc.break_j.len as! i32);
    lc.cdepths.push(lc.cont_j.len as! i32);
}

fn lctx_patch(lc: LoopCtx&, pr: AwkProg&, cont_ip: i32, break_ip: i32) {
    let bm = lc.depths.pop();
    let cm = lc.cdepths.pop();
    while lc.break_j.len > bm {
        let ji = lc.break_j.pop();
        pr.code[ji].a = break_ip;
    }
    while lc.cont_j.len > cm {
        let ji = lc.cont_j.pop();
        pr.code[ji].a = cont_ip;
    }
}

recursive fn parse_expr(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_assign(src, lx, pr);
}

recursive fn parse_assign(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    lex_skip_hws(src, lx);
    let save = lx.pos;
    // Check for `ident = / += / -= / *= / /= / %= ...` or `ident[key] = / += ...` or `$expr = ...`.
    if lx.pos < src.len && is_id_s(src[lx.pos]) {
        let ns = lx.pos;
        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
        let name = src[ns..lx.pos];
        lex_skip_hws(src, lx);
        // Array element assignment `arr[k] op= rhs`?
        if lx.pos < src.len && src[lx.pos] == '[' {
            lx.pos += 1;
            let aid = ap_add_arr(pr, name);
            let code_mark = pr.code.len;
            parse_expr(src, lx, pr);
            lex_skip_hws(src, lx);
            // Multi-dim `arr[i, j]` -> concat with SUBSEP.
            while lx.pos < src.len && src[lx.pos] == ',' {
                lx.pos += 1;
                let _ = ap_emit(pr, OP_LOAD_VAR, VAR_SUBSEP);
                let _ = ap_emit(pr, OP_CONCAT);
                parse_expr(src, lx, pr);
                let _ = ap_emit(pr, OP_CONCAT);
                lex_skip_hws(src, lx);
            }
            if lx.pos < src.len && src[lx.pos] == ']' {
                lx.pos += 1;
                lex_skip_hws(src, lx);
                var aop: u8 = 0;
                if lx.pos < src.len && src[lx.pos] == '=' && (lx.pos + 1 >= src.len || src[lx.pos + 1] != '=') {
                    aop = 1;
                    lx.pos += 1;
                } else if lx.pos + 1 < src.len && src[lx.pos + 1] == '=' {
                    let c = src[lx.pos];
                    if c == '+' { aop = OP_ADD; lx.pos += 2; }
                    else if c == '-' { aop = OP_SUB; lx.pos += 2; }
                    else if c == '*' { aop = OP_MUL; lx.pos += 2; }
                    else if c == '/' { aop = OP_DIV; lx.pos += 2; }
                    else if c == '%' { aop = OP_MOD; lx.pos += 2; }
                }
                if aop != 0 {
                    let rhs_mark = pr.code.len;
                    parse_assign(src, lx, pr);
                    // Peephole `arr[$k] += $v` -> OP_ARR_ADD_FC (zero-copy key hash + direct int parse!).
                    if aop == OP_ADD && rhs_mark == code_mark + 1 && pr.code.len == rhs_mark + 1
                       && pr.code[code_mark].op == OP_LOAD_FLDC && pr.code[rhs_mark].op == OP_LOAD_FLDC {
                        let kf = pr.code[code_mark].a;
                        let vf = pr.code[rhs_mark].a;
                        pr.code.resize(code_mark, Instr { .. });
                        let _ = ap_emit(pr, OP_ARR_ADD_FC, aid, kf, vf);
                    } else if aop == 1 {
                        let _ = ap_emit(pr, OP_STORE_ARR, aid);
                    } else {
                        let _ = ap_emit(pr, OP_ARR_OP_ASN, aid, aop);
                    }
                    return;
                }
            }
            // Not an assignment — rewind and parse normally as expression.
            pr.code.resize(code_mark, Instr { .. });
            lx.pos = save;
        } else {
            // Scalar assignment `var op= rhs`?
            var aop: u8 = 0;
            if lx.pos < src.len && src[lx.pos] == '=' && (lx.pos + 1 >= src.len || src[lx.pos + 1] != '=') {
                aop = 1;
                lx.pos += 1;
            } else if lx.pos + 1 < src.len && src[lx.pos + 1] == '=' {
                let c = src[lx.pos];
                if c == '+' { aop = OP_ADD; lx.pos += 2; }
                else if c == '-' { aop = OP_SUB; lx.pos += 2; }
                else if c == '*' { aop = OP_MUL; lx.pos += 2; }
                else if c == '/' { aop = OP_DIV; lx.pos += 2; }
                else if c == '%' { aop = OP_MOD; lx.pos += 2; }
            }
            if aop != 0 {
                let vid = ap_add_var(pr, name);
                if vid == VAR_NF { pr.has_dyn_field = true; }
                if aop == 1 {
                    parse_assign(src, lx, pr);
                    let _ = ap_emit(pr, OP_STORE_VAR, vid);
                } else {
                    // Peephole `sum += $k` -> OP_VAR_ADD_FC (zero-alloc numeric field accumulate!).
                    let before_rhs = pr.code.len;
                    let _ = ap_emit(pr, OP_LOAD_VAR, vid);
                    parse_assign(src, lx, pr);
                    if aop == OP_ADD && pr.code.len == before_rhs + 2
                       && pr.code[before_rhs + 1].op == OP_LOAD_FLDC {
                        let fidx = pr.code[before_rhs + 1].a;
                        pr.code.resize(before_rhs, Instr { .. });
                        let _ = ap_emit(pr, OP_VAR_ADD_FC, vid, fidx);
                    } else {
                        let _ = ap_emit(pr, aop);
                        let _ = ap_emit(pr, OP_STORE_VAR, vid);
                    }
                }
                return;
            }
            lx.pos = save;
        }
    }
    // Field assignment `$k = rhs`?
    if lx.pos < src.len && src[lx.pos] == '$' {
        let code_mark = pr.code.len;
        lx.pos += 1;
        parse_unary(src, lx, pr);
        lex_skip_hws(src, lx);
        if lx.pos < src.len && src[lx.pos] == '=' && (lx.pos + 1 >= src.len || src[lx.pos + 1] != '=') {
            lx.pos += 1;
            pr.has_dyn_field = true;
            parse_assign(src, lx, pr);
            let _ = ap_emit(pr, OP_STORE_FLD);
            return;
        }
        pr.code.resize(code_mark, Instr { .. });
        lx.pos = save;
    }
    parse_ternary(src, lx, pr);
}

recursive fn parse_ternary(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_or(src, lx, pr);
    lex_skip_hws(src, lx);
    if lx.pos < src.len && src[lx.pos] == '?' {
        lx.pos += 1;
        let jf = ap_emit(pr, OP_JMP_FALSE, 0);
        parse_expr(src, lx, pr);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ':' { lx.err = true; return; }
        lx.pos += 1;
        let je = ap_emit(pr, OP_JMP, 0);
        pr.code[jf].a = pr.code.len as! i32;
        parse_ternary(src, lx, pr);
        pr.code[je].a = pr.code.len as! i32;
    }
}

recursive fn parse_or(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_and(src, lx, pr);
    loop {
        lex_skip_hws(src, lx);
        if lx.pos + 1 < src.len && src[lx.pos] == '|' && src[lx.pos + 1] == '|' {
            lx.pos += 2;
            let _ = ap_emit(pr, OP_DUP);
            let jt = ap_emit(pr, OP_JMP_TRUE, 0);
            let _ = ap_emit(pr, OP_POP);
            parse_and(src, lx, pr);
            pr.code[jt].a = pr.code.len as! i32;
        } else {
            break;
        }
    }
}

recursive fn parse_and(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_in(src, lx, pr);
    loop {
        lex_skip_hws(src, lx);
        if lx.pos + 1 < src.len && src[lx.pos] == '&' && src[lx.pos + 1] == '&' {
            lx.pos += 2;
            let _ = ap_emit(pr, OP_DUP);
            let jf = ap_emit(pr, OP_JMP_FALSE, 0);
            let _ = ap_emit(pr, OP_POP);
            parse_in(src, lx, pr);
            pr.code[jf].a = pr.code.len as! i32;
        } else {
            break;
        }
    }
}

recursive fn parse_in(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_match(src, lx, pr);
    lex_skip_hws(src, lx);
    if lex_match_kw(src, lx, "in") {
        lex_skip_hws(src, lx);
        let ns = lx.pos;
        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
        if lx.pos == ns { lx.err = true; return; }
        let aid = ap_add_arr(pr, src[ns..lx.pos]);
        let _ = ap_emit(pr, OP_IN_ARR, aid);
    }
}

recursive fn parse_match(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_cmp(src, lx, pr);
    loop {
        lex_skip_hws(src, lx);
        var neg: i32 = -1;
        if lx.pos < src.len && src[lx.pos] == '~' { neg = 0; lx.pos += 1; }
        else if lx.pos + 1 < src.len && src[lx.pos] == '!' && src[lx.pos + 1] == '~' { neg = 1; lx.pos += 2; }
        if neg < 0 { break; }
        lex_skip_hws(src, lx);
        if lx.pos < src.len && src[lx.pos] == '/' {
            var pat: u8[>..] = [];
            if !lex_read_regex(src, lx, pat) { return; }
            let rid = ap_add_re(pr, pat[..]);
            let _ = ap_emit(pr, OP_MATCH, rid, neg);
        } else {
            parse_cmp(src, lx, pr);
            let _ = ap_emit(pr, OP_MATCH, -1, neg);
        }
    }
}

recursive fn parse_cmp(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_concat(src, lx, pr);
    lex_skip_hws(src, lx);
    var op: u8 = 0;
    if lx.pos + 1 < src.len {
        let a = src[lx.pos];
        let b = src[lx.pos + 1];
        if a == '=' && b == '=' { op = OP_EQ; lx.pos += 2; }
        else if a == '!' && b == '=' { op = OP_NE; lx.pos += 2; }
        else if a == '<' && b == '=' { op = OP_LE; lx.pos += 2; }
        else if a == '>' && b == '=' { op = OP_GE; lx.pos += 2; }
    }
    if op == 0 && lx.pos < src.len {
        let a = src[lx.pos];
        if a == '<' { op = OP_LT; lx.pos += 1; }
        else if a == '>' { op = OP_GT; lx.pos += 1; }
    }
    if op != 0 {
        parse_concat(src, lx, pr);
        let _ = ap_emit(pr, op);
    }
}

pure fn can_start_concat(src: const u8[:], pos: i64) -> bool {
    if pos >= src.len { return false; }
    let c = src[pos];
    if c == '"' || c == '$' || c == '(' || (c >= '0' && c <= '9') { return true; }
    if is_id_s(c) {
        // Don't consume statement keywords (`in`, `else`) as string concatenation!
        var e = pos;
        while e < src.len && is_id_c(src[e]) { e += 1; }
        let w = src[pos..e];
        if w == "in" || w == "else" { return false; }
        return true;
    }
    return false;
}

recursive fn parse_concat(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_add(src, lx, pr);
    loop {
        lex_skip_hws(src, lx);
        if can_start_concat(src, lx.pos) {
            parse_add(src, lx, pr);
            let _ = ap_emit(pr, OP_CONCAT);
        } else {
            break;
        }
    }
}

recursive fn parse_add(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_mul(src, lx, pr);
    loop {
        lex_skip_hws(src, lx);
        if lx.pos < src.len && (src[lx.pos] == '+' || src[lx.pos] == '-') {
            // Avoid consuming `++`/`--` or `+=`/`-=`.
            if lx.pos + 1 < src.len && (src[lx.pos + 1] == src[lx.pos] || src[lx.pos + 1] == '=') { break; }
            let op = if src[lx.pos] == '+' { OP_ADD } else { OP_SUB };
            lx.pos += 1;
            parse_mul(src, lx, pr);
            let _ = ap_emit(pr, op);
        } else {
            break;
        }
    }
}

recursive fn parse_mul(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_unary(src, lx, pr);
    loop {
        lex_skip_hws(src, lx);
        if lx.pos < src.len && (src[lx.pos] == '*' || src[lx.pos] == '/' || src[lx.pos] == '%') {
            if lx.pos + 1 < src.len && src[lx.pos + 1] == '=' { break; }
            let c = src[lx.pos];
            let op = if c == '*' { OP_MUL } else if c == '/' { OP_DIV } else { OP_MOD };
            lx.pos += 1;
            parse_unary(src, lx, pr);
            let _ = ap_emit(pr, op);
        } else {
            break;
        }
    }
}

recursive fn parse_pow(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    parse_primary(src, lx, pr);
    lex_skip_hws(src, lx);
    if lx.pos < src.len && src[lx.pos] == '^' && (lx.pos + 1 >= src.len || src[lx.pos + 1] != '=') {
        lx.pos += 1;
        // Right-associative: `2 ^ 3 ^ 2 == 512`, `2 ^ -1 == 0.5`.
        parse_unary(src, lx, pr);
        let _ = ap_emit(pr, OP_POW);
    }
}

recursive fn parse_unary(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    lex_skip_hws(src, lx);
    if lx.pos >= src.len { lx.err = true; return; }
    let c = src[lx.pos];
    if c == '!' {
        lx.pos += 1;
        parse_unary(src, lx, pr);
        let _ = ap_emit(pr, OP_NOT);
        return;
    }
    if c == '-' && (lx.pos + 1 >= src.len || src[lx.pos + 1] != '-') {
        lx.pos += 1;
        parse_unary(src, lx, pr);
        let _ = ap_emit(pr, OP_NEG);
        return;
    }
    if c == '+' && (lx.pos + 1 >= src.len || src[lx.pos + 1] != '+') {
        lx.pos += 1;
        parse_unary(src, lx, pr);
        return;
    }
    // Pre-increment / pre-decrement `++x` / `--x`.
    if lx.pos + 1 < src.len && ((c == '+' && src[lx.pos + 1] == '+') || (c == '-' && src[lx.pos + 1] == '-')) {
        let delta: i32 = if c == '+' { 1 } else { -1 };
        lx.pos += 2;
        lex_skip_hws(src, lx);
        let ns = lx.pos;
        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
        let name = src[ns..lx.pos];
        lex_skip_hws(src, lx);
        if lx.pos < src.len && src[lx.pos] == '[' {
            lx.pos += 1;
            let aid = ap_add_arr(pr, name);
            let code_mark = pr.code.len;
            parse_expr(src, lx, pr);
            lex_skip_hws(src, lx);
            if lx.pos >= src.len || src[lx.pos] != ']' { lx.err = true; return; }
            lx.pos += 1;
            if pr.code.len == code_mark + 1 && pr.code[code_mark].op == OP_LOAD_FLDC {
                let kf = pr.code[code_mark].a;
                pr.code.resize(code_mark, Instr { .. });
                let _ = ap_emit(pr, OP_ARR_INC_FC, aid, kf, if delta > 0 { 1 } else { 0 });
            } else {
                let _ = ap_emit(pr, OP_ARR_INC, aid, delta, 0);
            }
        } else {
            let vid = ap_add_var(pr, name);
            if vid == VAR_NF { pr.has_dyn_field = true; }
            let _ = ap_emit(pr, OP_VAR_INC, vid, delta, 0);
        }
        return;
    }
    if c == '$' {
        lx.pos += 1;
        lex_skip_hws(src, lx);
        // Constant field `$0..$N` fast path!
        if lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' {
            let ds = lx.pos;
            while lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' { lx.pos += 1; }
            let iv, ok = parse_int(src[ds..lx.pos]);
            if ok && iv >= 0 && iv <= 65536 {
                if iv > pr.max_const_field { pr.max_const_field = iv; }
                let _ = ap_emit(pr, OP_LOAD_FLDC, iv as! i32);
                return;
            }
            lx.pos = ds;
        }
        pr.has_dyn_field = true;
        parse_unary(src, lx, pr);
        let _ = ap_emit(pr, OP_LOAD_FLD);
        return;
    }
    parse_pow(src, lx, pr);
}

recursive fn parse_primary(src: const u8[:], lx: Lexer&, pr: AwkProg&) {
    lex_skip_hws(src, lx);
    if lx.pos >= src.len { lx.err = true; return; }
    let c = src[lx.pos];
    if c == '(' {
        lx.pos += 1;
        parse_expr(src, lx, pr);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ')' { lx.err = true; return; }
        lx.pos += 1;
        return;
    }
    if c == '"' {
        var s: u8[>..] = [];
        if !lex_read_str(src, lx, s) { return; }
        let sid = ap_add_str(pr, s[..]);
        let _ = ap_emit(pr, OP_PUSH_STR, sid);
        return;
    }
    if c == '/' {
        var pat: u8[>..] = [];
        if !lex_read_regex(src, lx, pat) { return; }
        let rid = ap_add_re(pr, pat[..]);
        let _ = ap_emit(pr, OP_LOAD_FLDC, 0);
        let _ = ap_emit(pr, OP_MATCH, rid, 0);
        return;
    }
    if (c >= '0' && c <= '9') || (c == '.' && lx.pos + 1 < src.len && src[lx.pos + 1] >= '0' && src[lx.pos + 1] <= '9') {
        let ns = lx.pos;
        var is_flt = false;
        while lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' { lx.pos += 1; }
        if lx.pos < src.len && src[lx.pos] == '.' {
            is_flt = true;
            lx.pos += 1;
            while lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' { lx.pos += 1; }
        }
        if lx.pos < src.len && (src[lx.pos] == 'e' || src[lx.pos] == 'E') {
            is_flt = true;
            lx.pos += 1;
            if lx.pos < src.len && (src[lx.pos] == '+' || src[lx.pos] == '-') { lx.pos += 1; }
            while lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' { lx.pos += 1; }
        }
        let nstr = src[ns..lx.pos];
        if !is_flt {
            let iv, ok_i = parse_int(nstr);
            if ok_i {
                let nid = ap_add_num(pr, iv, true, iv);
                let _ = ap_emit(pr, OP_PUSH_NUM, nid);
                return;
            }
        }
        let fv, ok_f = parse_flt(nstr);
        if !ok_f { lx.err = true; return; }
        let nid = ap_add_num(pr, fv, false, 0);
        let _ = ap_emit(pr, OP_PUSH_NUM, nid);
        return;
    }
    if is_id_s(c) {
        let ns = lx.pos;
        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
        let name = src[ns..lx.pos];
        let bi = builtin_id(name);
        lex_skip_hws(src, lx);
        if bi != 0 && (lx.pos < src.len && src[lx.pos] == '(') {
            lx.pos += 1;
            var argc: i32 = 0;
            var call_bi = bi;
            var bi_c: i32 = 0;
            lex_skip_hws(src, lx);
            if lx.pos < src.len && src[lx.pos] != ')' {
                loop {
                    lex_skip_hws(src, lx);
                    // `length(arr)` when argument is a bare known array name!
                    if bi == BI_LENGTH && argc == 0 && lx.pos < src.len && is_id_s(src[lx.pos]) {
                        let ls0 = lx.pos;
                        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
                        let an = src[ls0..lx.pos];
                        lex_skip_hws(src, lx);
                        let found_a = if lx.pos < src.len && src[lx.pos] == ')' { ap_find_arr(pr, an) } else { -1 };
                        if found_a >= 0 {
                            let nid = ap_add_num(pr, found_a, true, found_a);
                            let _ = ap_emit(pr, OP_PUSH_NUM, nid);
                            call_bi = BI_ARR_LEN;
                        } else {
                            lx.pos = ls0;
                            parse_expr(src, lx, pr);
                        }
                    } else if bi == BI_SPLIT && argc == 1 {
                        let ans = lx.pos;
                        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
                        let aid = ap_add_arr(pr, src[ans..lx.pos]);
                        let nid = ap_add_num(pr, aid, true, aid);
                        let _ = ap_emit(pr, OP_PUSH_NUM, nid);
                    } else if bi == BI_SPLIT && argc == 2 && lx.pos < src.len && src[lx.pos] == '/' {
                        var pat: u8[>..] = [];
                        if !lex_read_regex(src, lx, pat) { return; }
                        let sid = ap_add_str(pr, pat[..]);
                        let _ = ap_emit(pr, OP_PUSH_STR, sid);
                    } else if (bi == BI_SUB || bi == BI_GSUB) && argc == 0 && lx.pos < src.len && src[lx.pos] == '/' {
                        var pat: u8[>..] = [];
                        if !lex_read_regex(src, lx, pat) { return; }
                        let sid = ap_add_str(pr, pat[..]);
                        let _ = ap_emit(pr, OP_PUSH_STR, sid);
                    } else if (bi == BI_SUB || bi == BI_GSUB) && argc == 2 {
                        // Target for `sub(re, repl, target)`: `bi_c = 1` for `$field` (index pushed directly), `0` for var `vid`.
                        if lx.pos < src.len && src[lx.pos] == '$' {
                            lx.pos += 1;
                            lex_skip_hws(src, lx);
                            pr.has_dyn_field = true;
                            bi_c = 1;
                            if lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' {
                                let ds = lx.pos;
                                while lx.pos < src.len && src[lx.pos] >= '0' && src[lx.pos] <= '9' { lx.pos += 1; }
                                let fidx, ok_f = parse_int(src[ds..lx.pos]);
                                if !ok_f || fidx < 0 || fidx > 65536 { lx.err = true; return; }
                                if fidx > pr.max_const_field { pr.max_const_field = fidx; }
                                let nid = ap_add_num(pr, fidx, true, fidx);
                                let _ = ap_emit(pr, OP_PUSH_NUM, nid);
                            } else {
                                parse_unary(src, lx, pr);
                            }
                        } else if lx.pos < src.len && is_id_s(src[lx.pos]) {
                            let vns = lx.pos;
                            while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
                            let vid = ap_add_var(pr, src[vns..lx.pos]);
                            let nid = ap_add_num(pr, vid, true, vid);
                            let _ = ap_emit(pr, OP_PUSH_NUM, nid);
                        } else {
                            lx.err = true;
                            return;
                        }
                    } else if bi == BI_MATCH && argc == 1 && lx.pos < src.len && src[lx.pos] == '/' {
                        var pat: u8[>..] = [];
                        if !lex_read_regex(src, lx, pat) { return; }
                        let sid = ap_add_str(pr, pat[..]);
                        let _ = ap_emit(pr, OP_PUSH_STR, sid);
                    } else {
                        parse_expr(src, lx, pr);
                    }
                    argc += 1;
                    lex_skip_hws(src, lx);
                    if lx.pos < src.len && src[lx.pos] == ',' { lx.pos += 1; continue; }
                    break;
                }
            }
            if lx.pos >= src.len || src[lx.pos] != ')' { lx.err = true; return; }
            lx.pos += 1;
            let _ = ap_emit(pr, OP_CALL_BI, call_bi, argc, bi_c);
            return;
        }
        if bi == BI_LENGTH {
            let _ = ap_emit(pr, OP_CALL_BI, BI_LENGTH, 0);
            return;
        }
        // Array read `arr[k]` (or `arr[k]++` / `arr[k]--`).
        if lx.pos < src.len && src[lx.pos] == '[' {
            lx.pos += 1;
            let aid = ap_add_arr(pr, name);
            let code_mark = pr.code.len;
            parse_expr(src, lx, pr);
            lex_skip_hws(src, lx);
            while lx.pos < src.len && src[lx.pos] == ',' {
                lx.pos += 1;
                let _ = ap_emit(pr, OP_LOAD_VAR, VAR_SUBSEP);
                let _ = ap_emit(pr, OP_CONCAT);
                parse_expr(src, lx, pr);
                let _ = ap_emit(pr, OP_CONCAT);
                lex_skip_hws(src, lx);
            }
            if lx.pos >= src.len || src[lx.pos] != ']' { lx.err = true; return; }
            lx.pos += 1;
            lex_skip_hws(src, lx);
            if lx.pos + 1 < src.len && ((src[lx.pos] == '+' && src[lx.pos + 1] == '+')
               || (src[lx.pos] == '-' && src[lx.pos + 1] == '-')) {
                let delta: i32 = if src[lx.pos] == '+' { 1 } else { -1 };
                lx.pos += 2;
                if pr.code.len == code_mark + 1 && pr.code[code_mark].op == OP_LOAD_FLDC {
                    let kf = pr.code[code_mark].a;
                    pr.code.resize(code_mark, Instr { .. });
                    let _ = ap_emit(pr, OP_ARR_INC_FC, aid, kf, (if delta > 0 { 1 } else { 0 }) | 2);
                } else {
                    let _ = ap_emit(pr, OP_ARR_INC, aid, delta, 1);
                }
            } else {
                let _ = ap_emit(pr, OP_LOAD_ARR, aid);
            }
            return;
        }
        let vid = ap_add_var(pr, name);
        if vid == VAR_NF { pr.has_dyn_field = true; }
        // Post-increment / post-decrement `x++` / `x--`.
        if lx.pos + 1 < src.len && ((src[lx.pos] == '+' && src[lx.pos + 1] == '+')
           || (src[lx.pos] == '-' && src[lx.pos + 1] == '-')) {
            let delta: i32 = if src[lx.pos] == '+' { 1 } else { -1 };
            lx.pos += 2;
            let _ = ap_emit(pr, OP_VAR_INC, vid, delta, 1);
            return;
        }
        let _ = ap_emit(pr, OP_LOAD_VAR, vid);
        return;
    }
    lx.err = true;
}

pure fn at_stmt_end(src: const u8[:], pos: i64) -> bool {
    if pos >= src.len { return true; }
    let c = src[pos];
    return c == ';' || c == '\n' || c == '}';
}

recursive fn parse_stmt(src: const u8[:], lx: Lexer&, pr: AwkProg&, lc: LoopCtx&) {
    lex_skip_sep(src, lx);
    if lx.pos >= src.len || src[lx.pos] == '}' { return; }
    if src[lx.pos] == '{' {
        lx.pos += 1;
        loop {
            lex_skip_sep(src, lx);
            if lx.pos >= src.len || src[lx.pos] == '}' { break; }
            parse_stmt(src, lx, pr, lc);
            if lx.err { return; }
        }
        if lx.pos < src.len && src[lx.pos] == '}' { lx.pos += 1; } else { lx.err = true; }
        return;
    }
    if lex_match_kw(src, lx, "if") {
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != '(' { lx.err = true; return; }
        lx.pos += 1;
        parse_expr(src, lx, pr);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ')' { lx.err = true; return; }
        lx.pos += 1;
        let jf = ap_emit(pr, OP_JMP_FALSE, 0);
        lex_skip_all(src, lx);
        parse_stmt(src, lx, pr, lc);
        lex_skip_sep(src, lx);
        if lex_match_kw(src, lx, "else") {
            let je = ap_emit(pr, OP_JMP, 0);
            pr.code[jf].a = pr.code.len as! i32;
            lex_skip_all(src, lx);
            parse_stmt(src, lx, pr, lc);
            pr.code[je].a = pr.code.len as! i32;
        } else {
            pr.code[jf].a = pr.code.len as! i32;
        }
        return;
    }
    if lex_match_kw(src, lx, "while") {
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != '(' { lx.err = true; return; }
        lx.pos += 1;
        let top = pr.code.len as! i32;
        parse_expr(src, lx, pr);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ')' { lx.err = true; return; }
        lx.pos += 1;
        let jf = ap_emit(pr, OP_JMP_FALSE, 0);
        lctx_push(lc);
        lex_skip_all(src, lx);
        parse_stmt(src, lx, pr, lc);
        let _ = ap_emit(pr, OP_JMP, top);
        let end_ip = pr.code.len as! i32;
        pr.code[jf].a = end_ip;
        lctx_patch(lc, pr, top, end_ip);
        return;
    }
    if lex_match_kw(src, lx, "for") {
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != '(' { lx.err = true; return; }
        lx.pos += 1;
        lex_skip_hws(src, lx);
        // Check `for (k in arr)`.
        let save = lx.pos;
        if lx.pos < src.len && is_id_s(src[lx.pos]) {
            let ks = lx.pos;
            while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
            let kname = src[ks..lx.pos];
            if lex_match_kw(src, lx, "in") {
                lex_skip_hws(src, lx);
                let ans = lx.pos;
                while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
                let aname = src[ans..lx.pos];
                lex_skip_hws(src, lx);
                if lx.pos >= src.len || src[lx.pos] != ')' { lx.err = true; return; }
                lx.pos += 1;
                let vid = ap_add_var(pr, kname);
                let aid = ap_add_arr(pr, aname);
                let _ = ap_emit(pr, OP_FORIN_INIT, aid, vid);
                let top = pr.code.len as! i32;
                let jdone = ap_emit(pr, OP_FORIN_STEP, vid, 0);
                lctx_push(lc);
                lex_skip_all(src, lx);
                parse_stmt(src, lx, pr, lc);
                let _ = ap_emit(pr, OP_JMP, top);
                let break_ip = pr.code.len as! i32;
                let _ = ap_emit(pr, OP_FORIN_POP);
                let done_ip = pr.code.len as! i32;
                pr.code[jdone].b = done_ip;
                lctx_patch(lc, pr, top, break_ip);
                return;
            }
            lx.pos = save;
        }
        // C-style `for (init; cond; step) body`.
        if lx.pos < src.len && src[lx.pos] != ';' {
            parse_expr(src, lx, pr);
            let _ = ap_emit(pr, OP_POP);
        }
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ';' { lx.err = true; return; }
        lx.pos += 1;
        let cond_ip = pr.code.len as! i32;
        lex_skip_hws(src, lx);
        var jf: i32 = -1;
        if lx.pos < src.len && src[lx.pos] != ';' {
            parse_expr(src, lx, pr);
            jf = ap_emit(pr, OP_JMP_FALSE, 0);
        }
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ';' { lx.err = true; return; }
        lx.pos += 1;
        let jbody = ap_emit(pr, OP_JMP, 0);
        let step_ip = pr.code.len as! i32;
        lex_skip_hws(src, lx);
        if lx.pos < src.len && src[lx.pos] != ')' {
            parse_expr(src, lx, pr);
            let _ = ap_emit(pr, OP_POP);
        }
        let _ = ap_emit(pr, OP_JMP, cond_ip);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ')' { lx.err = true; return; }
        lx.pos += 1;
        pr.code[jbody].a = pr.code.len as! i32;
        lctx_push(lc);
        lex_skip_all(src, lx);
        parse_stmt(src, lx, pr, lc);
        let _ = ap_emit(pr, OP_JMP, step_ip);
        let end_ip = pr.code.len as! i32;
        if jf >= 0 { pr.code[jf].a = end_ip; }
        lctx_patch(lc, pr, step_ip, end_ip);
        return;
    }
    if lex_match_kw(src, lx, "break") {
        if lc.depths.len == 0 { lx.err = true; return; }
        let j = ap_emit(pr, OP_JMP, 0);
        lc.break_j.push(j);
        return;
    }
    if lex_match_kw(src, lx, "continue") {
        if lc.depths.len == 0 { lx.err = true; return; }
        let j = ap_emit(pr, OP_JMP, 0);
        lc.cont_j.push(j);
        return;
    }
    if lex_match_kw(src, lx, "next") {
        let _ = ap_emit(pr, OP_NEXT);
        return;
    }
    if lex_match_kw(src, lx, "exit") {
        lex_skip_hws(src, lx);
        if !at_stmt_end(src, lx.pos) {
            parse_expr(src, lx, pr);
            let _ = ap_emit(pr, OP_EXIT, 1);
        } else {
            let _ = ap_emit(pr, OP_EXIT, 0);
        }
        return;
    }
    if lex_match_kw(src, lx, "delete") {
        lex_skip_hws(src, lx);
        let ns = lx.pos;
        while lx.pos < src.len && is_id_c(src[lx.pos]) { lx.pos += 1; }
        let aid = ap_add_arr(pr, src[ns..lx.pos]);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != '[' { lx.err = true; return; }
        lx.pos += 1;
        parse_expr(src, lx, pr);
        lex_skip_hws(src, lx);
        if lx.pos >= src.len || src[lx.pos] != ']' { lx.err = true; return; }
        lx.pos += 1;
        let _ = ap_emit(pr, OP_DEL_ARR, aid);
        return;
    }
    if lex_match_kw(src, lx, "print") {
        lex_skip_hws(src, lx);
        var argc: i32 = 0;
        if !at_stmt_end(src, lx.pos) {
            loop {
                parse_expr(src, lx, pr);
                argc += 1;
                lex_skip_hws(src, lx);
                if lx.pos < src.len && src[lx.pos] == ',' { lx.pos += 1; continue; }
                break;
            }
        }
        let _ = ap_emit(pr, OP_PRINT, argc);
        return;
    }
    if lex_match_kw(src, lx, "printf") {
        lex_skip_hws(src, lx);
        var argc: i32 = 0;
        if !at_stmt_end(src, lx.pos) {
            loop {
                parse_expr(src, lx, pr);
                argc += 1;
                lex_skip_hws(src, lx);
                if lx.pos < src.len && src[lx.pos] == ',' { lx.pos += 1; continue; }
                break;
            }
        }
        let _ = ap_emit(pr, OP_PRINTF, argc);
        return;
    }
    parse_expr(src, lx, pr);
    let _ = ap_emit(pr, OP_POP);
}

fn compile_awk(src: const u8[:], pr: AwkProg&) -> bool {
    ap_init_builtins(pr);
    var lx = Lexer { .. };
    var lc = LoopCtx { .. };
    loop {
        lex_skip_sep(src, lx);
        if lx.pos >= src.len { break; }
        var rule = RuleSpan { .. };
        if lex_match_kw(src, lx, "BEGIN") {
            rule.is_begin = true;
            lex_skip_all(src, lx);
            if lx.pos >= src.len || src[lx.pos] != '{' { return false; }
            rule.act_start = pr.code.len as! i32;
            parse_stmt(src, lx, pr, lc);
            rule.act_end = pr.code.len as! i32;
        } else if lex_match_kw(src, lx, "END") {
            rule.is_end = true;
            lex_skip_all(src, lx);
            if lx.pos >= src.len || src[lx.pos] != '{' { return false; }
            rule.act_start = pr.code.len as! i32;
            parse_stmt(src, lx, pr, lc);
            rule.act_end = pr.code.len as! i32;
        } else if src[lx.pos] == '{' {
            rule.act_start = pr.code.len as! i32;
            parse_stmt(src, lx, pr, lc);
            rule.act_end = pr.code.len as! i32;
        } else {
            rule.pat_start = pr.code.len as! i32;
            parse_expr(src, lx, pr);
            rule.pat_end = pr.code.len as! i32;
            lex_skip_hws(src, lx);
            if lx.pos < src.len && src[lx.pos] == '{' {
                rule.act_start = pr.code.len as! i32;
                parse_stmt(src, lx, pr, lc);
                rule.act_end = pr.code.len as! i32;
            } else {
                // Default action `{ print $0 }`.
                rule.act_start = pr.code.len as! i32;
                let _ = ap_emit(pr, OP_PRINT, 0);
                rule.act_end = pr.code.len as! i32;
            }
        }
        if lx.err { return false; }
        pr.rules.push(rule);
    }
    return !lx.err;
}

// ---- VM Runtime & Lazy SIMD Field Splitter -----------------------------------------------

struct ForInIter {
    arr_id: i32 = 0,
    slot:   i64 = 0,
}

root struct AwkRt {
    vars: AwkVal[>..],
    // Unified flat SwissTable associative array table keyed by `(arr_id, key_bytes)`.
    arr_keys_buf: u8[>..],
    arr_ids:      i32[>..],
    arr_k_offs:   i32[>..],
    arr_k_lens:   i32[>..],
    arr_vals:     AwkVal[>..],
    arr_ctrl:        u8[>..],
    arr_len:         i64 = 0,
    arr_tomb:        i64 = 0,
    arr_dead_kbytes: i64 = 0,
    strs:         u8[>..],        // persistent string storage (vars, constants, modified $0)
    strs_gc_lim:  i64 = 4194304,  // compacting GC threshold for `rt.strs` (4 MiB initial)
    line_strs:    u8[>..],        // per-line scratch strings (cleared every line => O(1) RAM!)
    last_line:    u8[>..],        // saved last `$0` for POSIX-compliant `END { print $0, NF }`
    stack:        AwkVal[>..],
    iters:        ForInIter[>..],
    out:          u8[>..],
    tmp1:         u8[>..],
    tmp2:         u8[>..],
    // Current line & lazy field table (`f_off[k], f_len[k]` point into `src` or `line_strs`).
    line_off:      i64  = 0,
    line_len:      i64  = 0,
    line_dirty:    bool = false,  // true if $0 was rewritten into `line_strs`
    line_sm:       u64  = 0,      // cached single-byte FS bitmask for current `<64B` line (0 rescan!)
    line_sm_valid: bool = false,
    f_offs:        i32[>..],
    f_lens:        i32[>..],
    fields_ok:     bool = false,
    nf:            i64  = 0,
    nr:            i64  = 0,
    fnr:           i64  = 0,
    exiting:       bool = false,
    exit_code:     i64  = 0,
    next_line:     bool = false,
    // FS configuration.
    fs_single: bool = false,
    fs_ws:     bool = true,
    fs_byte:   u8   = ' ',
    fs_re_ok:  bool = false,
    // Dynamic regex cache (64-slot generational FIFO ring stored in `res` — avoids per-line `regex::compile`!).
    dyn_re_pats: u8[>..],
    dyn_re_offs: i32[>..],
    dyn_re_lens: i32[>..],
    dyn_re_ids:  i32[>..],
    dyn_re_base: i32 = -1,
}

fn arr_first_open(rt: const AwkRt&, h: u64) -> i64 {
    let gmask = (rt.arr_ctrl.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        let nf = match_high_bit16(rt.arr_ctrl[..], base);
        if nf != 0 { return base + ctz(nf); }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn arr_compact_keys(rt: AwkRt&) {
    var n_keys: u8[>..] = [];
    for i in 0..rt.arr_ctrl.len {
        if rt.arr_ctrl[i] < 128 {
            let ko = n_keys.len as! i32;
            let kl = rt.arr_k_lens[i];
            n_keys.append(rt.arr_keys_buf[rt.arr_k_offs[i]..rt.arr_k_offs[i] + kl]);
            rt.arr_k_offs[i] = ko;
        }
    }
    rt.arr_keys_buf = copy(n_keys);
    rt.arr_dead_kbytes = 0;
}

// In-place SwissTable cycle-chasing rehash (zero secondary table allocation or `copy()`).
fn arr_grow(rt: AwkRt&) {
    let old_cap = rt.arr_ctrl.len;
    let new_cap = if old_cap == 0 { 64 } else if rt.arr_len * 4 < old_cap { old_cap } else { old_cap * 2 };
    if old_cap == 0 {
        rt.arr_ids.resize(new_cap, 0);
        rt.arr_k_offs.resize(new_cap, 0);
        rt.arr_k_lens.resize(new_cap, 0);
        rt.arr_vals.resize(new_cap, AwkVal { .. });
        rt.arr_ctrl.resize(new_cap, ARR_EMPTY);
        rt.arr_tomb = 0;
        rt.arr_dead_kbytes = 0;
        return;
    }
    if rt.arr_len == 0 {
        for i in 0..old_cap { rt.arr_ctrl[i] = ARR_EMPTY; }
        rt.arr_keys_buf.clear();
        rt.arr_tomb = 0;
        rt.arr_dead_kbytes = 0;
        return;
    }
    // Compact dead key bytes whenever deleted bytes dominate so delete-heavy loops stay O(live) and <2 GiB.
    if rt.arr_dead_kbytes > 65536 && rt.arr_dead_kbytes * 2 >= rt.arr_keys_buf.len {
        arr_compact_keys(rt);
    }
    if new_cap > old_cap {
        rt.arr_ids.resize(new_cap, 0);
        rt.arr_k_offs.resize(new_cap, 0);
        rt.arr_k_lens.resize(new_cap, 0);
        rt.arr_vals.resize(new_cap, AwkVal { .. });
        rt.arr_ctrl.resize(new_cap, ARR_EMPTY);
    }
    for i in 0..old_cap {
        let c = rt.arr_ctrl[i];
        if c < 128 {
            rt.arr_ctrl[i] = ARR_DELETED;
        } else if c == ARR_DELETED {
            rt.arr_ctrl[i] = ARR_EMPTY;
        }
    }
    for i in 0..old_cap {
        if rt.arr_ctrl[i] != ARR_DELETED { continue; }
        var cur_id = rt.arr_ids[i];
        var cur_ko = rt.arr_k_offs[i];
        var cur_kl = rt.arr_k_lens[i];
        var cur_val = rt.arr_vals[i];
        rt.arr_ctrl[i] = ARR_EMPTY;
        loop {
            let ks = rt.arr_keys_buf[cur_ko..cur_ko + cur_kl];
            let h = fnv1a_arr_key(cur_id, ks);
            let h2 = (h >> 57) as! u8;
            let j = arr_first_open(rt, h);
            if rt.arr_ctrl[j] == ARR_EMPTY {
                rt.arr_ctrl[j] = h2;
                rt.arr_ids[j] = cur_id;
                rt.arr_k_offs[j] = cur_ko;
                rt.arr_k_lens[j] = cur_kl;
                rt.arr_vals[j] = cur_val;
                break;
            }
            let nid = rt.arr_ids[j];
            let nko = rt.arr_k_offs[j];
            let nkl = rt.arr_k_lens[j];
            let nval = rt.arr_vals[j];
            rt.arr_ctrl[j] = h2;
            rt.arr_ids[j] = cur_id;
            rt.arr_k_offs[j] = cur_ko;
            rt.arr_k_lens[j] = cur_kl;
            rt.arr_vals[j] = cur_val;
            cur_id = nid;
            cur_ko = nko;
            cur_kl = nkl;
            cur_val = nval;
        }
    }
    rt.arr_tomb = 0;
}

fn arr_slot(rt: AwkRt&, aid: i32, key: const u8[:], create: bool) -> i64 {
    if rt.arr_ctrl.len == 0 {
        if !create { return -1; }
        arr_grow(rt);
    } else if create && (rt.arr_len + rt.arr_tomb + 1) * 8 >= rt.arr_ctrl.len * 7 {
        arr_grow(rt);
    }
    let h = fnv1a_arr_key(aid, key);
    let h2 = (h >> 57) as! u8;
    let gmask = (rt.arr_ctrl.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    var first_open: i64 = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(rt.arr_ctrl[..], base, h2);
        while m != 0 {
            let idx = base + ctz(m);
            if rt.arr_ids[idx] == aid && rt.arr_k_lens[idx] == key.len
               && rt.arr_keys_buf[rt.arr_k_offs[idx]..rt.arr_k_offs[idx] + rt.arr_k_lens[idx]] == key {
                return idx;
            }
            m &= m - 1;
        }
        if create && first_open < 0 {
            let nf = match_high_bit16(rt.arr_ctrl[..], base);
            if nf != 0 { first_open = base + ctz(nf); }
        }
        if match_byte16(rt.arr_ctrl[..], base, ARR_EMPTY) != 0 {
            if !create { return -1; }
            let dst = first_open;
            if rt.arr_ctrl[dst] == ARR_DELETED { rt.arr_tomb -= 1; }
            let ko = rt.arr_keys_buf.len as! i32;
            rt.arr_keys_buf.append(key);
            rt.arr_ids[dst] = aid;
            rt.arr_k_offs[dst] = ko;
            rt.arr_k_lens[dst] = key.len as! i32;
            rt.arr_vals[dst] = AwkVal { .. };
            rt.arr_ctrl[dst] = h2;
            rt.arr_len += 1;
            return dst;
        }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn arr_slot_val(rt: AwkRt&, src: const u8[:], aid: i32, kv: AwkVal, create: bool) -> i64 {
    if kv.kind == VK_STR || kv.kind == VK_STRNUM {
        if kv.in_src { return arr_slot(rt, aid, src[kv.off..kv.off + kv.len], create); }
        if kv.off < 0 {
            let lo = -(kv.off + 1);
            return arr_slot(rt, aid, rt.line_strs[lo..lo + kv.len], create);
        }
        return arr_slot(rt, aid, rt.strs[kv.off..kv.off + kv.len], create);
    }
    rt.tmp1.clear();
    val_append_str(rt.tmp1, rt, src, kv);
    return arr_slot(rt, aid, rt.tmp1[..], create);
}

fn arr_delete_slot(rt: AwkRt&, s: i64) {
    if s >= 0 {
        let gbase = s & ~15;
        if match_byte16(rt.arr_ctrl[..], gbase, ARR_EMPTY) != 0 {
            rt.arr_ctrl[s] = ARR_EMPTY;
        } else {
            rt.arr_ctrl[s] = ARR_DELETED;
            rt.arr_tomb += 1;
        }
        rt.arr_dead_kbytes += rt.arr_k_lens[s];
        rt.arr_vals[s] = AwkVal { .. };
        rt.arr_len -= 1;
        if rt.arr_len == 0 {
            rt.arr_keys_buf.clear();
            rt.arr_dead_kbytes = 0;
        } else if rt.arr_dead_kbytes > 65536 && rt.arr_dead_kbytes * 2 >= rt.arr_keys_buf.len {
            arr_compact_keys(rt);
        }
    }
}

fn arr_delete_val(rt: AwkRt&, src: const u8[:], aid: i32, kv: AwkVal) {
    let s = arr_slot_val(rt, src, aid, kv, false);
    arr_delete_slot(rt, s);
}

fn arr_clear(rt: AwkRt&, aid: i32) {
    for i in 0..rt.arr_ctrl.len {
        if rt.arr_ctrl[i] < 128 && rt.arr_ids[i] == aid {
            arr_delete_slot(rt, i);
        }
    }
}

pure fn awk_str_slice(rt: const AwkRt&, src: const u8[:], v: AwkVal) -> const u8[:] {
    if v.in_src { return src[v.off..v.off + v.len]; }
    if v.off < 0 {
        let lo = -(v.off + 1);
        return rt.line_strs[lo..lo + v.len];
    }
    return rt.strs[v.off..v.off + v.len];
}

fn rt_put_line_str(rt: AwkRt&, s: const u8[:]) -> AwkVal {
    let lo = rt.line_strs.len as! i32;
    rt.line_strs.append(s);
    return AwkVal { kind: VK_STR, in_src: false, off: -(lo + 1), len: s.len as! i32, .. };
}

fn rt_persist_val(rt: AwkRt&, src: const u8[:], v: AwkVal) -> AwkVal {
    if v.kind != VK_STR && v.kind != VK_STRNUM { return v; }
    if !v.in_src && v.off >= 0 { return v; }
    let s = awk_str_slice(rt, src, v);
    let off = rt.strs.len as! i32;
    rt.strs.append(s);
    return AwkVal {
        kind: v.kind, in_src: false, is_int: v.is_int, inum: v.inum, num: v.num,
        off:  off, len: s.len as! i32,
    };
}

// Threshold-triggered compacting sweep for `rt.strs`: preserves all aliased string slices in
// `rt.vars`, `rt.arr_vals`, and `rt.stack` safely with zero dangling offsets.
fn rt_compact_strs(rt: AwkRt&) {
    var nstrs: u8[>..] = [];
    for i in 0..rt.vars.len {
        let v = rt.vars[i];
        if (v.kind == VK_STR || v.kind == VK_STRNUM) && !v.in_src && v.off >= 0 {
            let noff = nstrs.len as! i32;
            nstrs.append(rt.strs[v.off..v.off + v.len]);
            rt.vars[i].off = noff;
        }
    }
    for i in 0..rt.arr_ctrl.len {
        if rt.arr_ctrl[i] < 128 {
            let v = rt.arr_vals[i];
            if (v.kind == VK_STR || v.kind == VK_STRNUM) && !v.in_src && v.off >= 0 {
                let noff = nstrs.len as! i32;
                nstrs.append(rt.strs[v.off..v.off + v.len]);
                rt.arr_vals[i].off = noff;
            }
        }
    }
    for i in 0..rt.stack.len {
        let v = rt.stack[i];
        if (v.kind == VK_STR || v.kind == VK_STRNUM) && !v.in_src && v.off >= 0 {
            let noff = nstrs.len as! i32;
            nstrs.append(rt.strs[v.off..v.off + v.len]);
            rt.stack[i].off = noff;
        }
    }
    rt.strs = copy(nstrs);
    rt.strs_gc_lim = if rt.strs.len * 2 > 4194304 { rt.strs.len * 2 } else { 4194304 };
}

fn parse_awk_num_prefix(s: const u8[:]) -> f64, bool, i64, bool {
    // Returns (f64_val, is_int, i64_val, looks_numeric_whole).
    var p: i64 = 0;
    while p < s.len && (s[p] == ' ' || s[p] == '\t') { p += 1; }
    if p >= s.len { return 0.0, true, 0, false; }
    let start = p;
    var neg = false;
    if s[p] == '-' { neg = true; p += 1; } else if s[p] == '+' { p += 1; }
    if p >= s.len { return 0.0, true, 0, false; }
    let dstart = p;
    // POSIX AWK numeric prefixes must start with a digit or `.digit` (never `inf`/`nan`).
    let c0 = s[p];
    if c0 < '0' || c0 > '9' {
        if c0 != '.' || p + 1 >= s.len || s[p + 1] < '0' || s[p + 1] > '9' {
            return 0.0, true, 0, false;
        }
        let fv, consumed, ok_f = parse_flt_prefix(s[start..]);
        if !ok_f || consumed == 0 { return 0.0, true, 0, false; }
        var tp = start + consumed;
        while tp < s.len && (s[tp] == ' ' || s[tp] == '\t') { tp += 1; }
        return fv, false, 0, tp == s.len;
    }
    var acc: i64 = 0;
    while p < s.len && s[p] >= '0' && s[p] <= '9' {
        if p - dstart >= 18 {
            // >18 digits: 1-pass `parse_flt_prefix` (or exact int if no `.`/exp).
            let fv, consumed, ok_f = parse_flt_prefix(s[start..]);
            if !ok_f || consumed == 0 { return 0.0, true, 0, false; }
            var tp = start + consumed;
            while tp < s.len && (s[tp] == ' ' || s[tp] == '\t') { tp += 1; }
            let sub = s[start..start + consumed];
            if find_byte(sub, '.') < 0 && find_byte(sub, 'e') < 0 && find_byte(sub, 'E') < 0 {
                let iv, ok_i = parse_int(sub);
                if ok_i { return iv, true, iv, tp == s.len; }
            }
            return fv, false, 0, tp == s.len;
        }
        acc = acc * 10 + (s[p] - '0');
        p += 1;
    }
    if p < s.len && s[p] == '.' && p - dstart <= 15 {
        // Single-pass fast decimal float parse (avoids re-scanning from `start` via `parse_flt_prefix`).
        var q = p + 1;
        var frac_u: u64 = 0;
        var frac_d: i64 = 0;
        while q < s.len && s[q] >= '0' && s[q] <= '9' && (p - dstart) + frac_d < 15 {
            frac_u = frac_u * 10 + (s[q] - '0');
            frac_d += 1;
            q += 1;
        }
        let no_more_num = q >= s.len ||
                          ((s[q] < '0' || s[q] > '9') && s[q] != 'e' && s[q] != 'E');
        if no_more_num {
            let ipow10: i64[16] = [
                1, 10, 100, 1000, 10000, 100000, 1000000, 10000000,
                100000000, 1000000000, 10000000000, 100000000000,
                1000000000000, 10000000000000, 100000000000000, 1000000000000000,
            ];
            let pow10: f64[16] = [
                1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7,
                1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15,
            ];
            // Single-rounding Clinger fast path: total mantissa `< 10^15 < 2^53` -> exact 0-ULP division!
            let mant: i64 = acc * ipow10[frac_d] + (frac_u as! i64);
            let mag: f64 = mant / pow10[frac_d];
            let fv = if neg { -mag } else { mag };
            var tp = q;
            while tp < s.len && (s[tp] == ' ' || s[tp] == '\t') { tp += 1; }
            return fv, false, 0, tp == s.len;
        }
    }
    if p < s.len && (s[p] == '.' || s[p] == 'e' || s[p] == 'E') {
        let is_dot = s[p] == '.';
        let fv, consumed, ok_f = parse_flt_prefix(s[start..]);
        if !ok_f || consumed == 0 { return 0.0, true, 0, false; }
        var tp = start + consumed;
        while tp < s.len && (s[tp] == ' ' || s[tp] == '\t') { tp += 1; }
        if !is_dot && start + consumed == p {
            // Trailing `e`/`E` without exponent digits (e.g. `"12e"`): exact integer prefix.
            let iv = if neg { -acc } else { acc };
            return iv, true, iv, tp == s.len;
        }
        return fv, false, 0, tp == s.len;
    }
    var tp = p;
    while tp < s.len && (s[tp] == ' ' || s[tp] == '\t') { tp += 1; }
    let iv = if neg { -acc } else { acc };
    return iv, true, iv, tp == s.len;
}

fn val_to_num(rt: const AwkRt&, src: const u8[:], v: AwkVal) -> f64, bool, i64 {
    if v.kind == VK_UNINIT { return 0.0, true, 0; }
    if v.kind == VK_NUM { return v.num, v.is_int, v.inum; }
    let s = awk_str_slice(rt, src, v);
    let f, isi, iv, _ = parse_awk_num_prefix(s);
    return f, isi, iv;
}

fn val_append_str(out: u8[>..]&, rt: const AwkRt&, src: const u8[:], v: AwkVal) {
    if v.kind == VK_UNINIT { return; }
    if v.kind == VK_STR || v.kind == VK_STRNUM {
        out.append(awk_str_slice(rt, src, v));
        return;
    }
    if v.is_int {
        format(out, v.inum);
    } else {
        let iv, ok_i = safe_f64_to_i64(v.num);
        if ok_i && iv == v.num {
            format(out, iv);
        } else {
            format(out, v.num);
        }
    }
}

// POSIX AWK truthiness: uninit is false, numbers test `!= 0`, strings/strnums test non-empty (so `"0"` is true!).
pure fn val_truthy(v: AwkVal) -> bool {
    if v.kind == VK_UNINIT { return false; }
    if v.kind == VK_NUM { return if v.is_int { v.inum != 0 } else { v.num != 0.0 }; }
    return v.len > 0;
}

fn val_cmp(rt: const AwkRt&, src: const u8[:], a: AwkVal, b: AwkVal) -> i64 {
    var a_num = a.kind == VK_NUM || a.kind == VK_UNINIT;
    var b_num = b.kind == VK_NUM || b.kind == VK_UNINIT;
    var af = a.num;
    var bf = b.num;
    var ai = a.inum;
    var bi = b.inum;
    var a_int = a.kind == VK_UNINIT || a.is_int;
    var b_int = b.kind == VK_UNINIT || b.is_int;
    if a.kind == VK_STRNUM {
        let f, isi, iv, w = parse_awk_num_prefix(awk_str_slice(rt, src, a));
        if w { a_num = true; af = f; a_int = isi; ai = iv; }
    }
    if b.kind == VK_STRNUM {
        let f, isi, iv, w = parse_awk_num_prefix(awk_str_slice(rt, src, b));
        if w { b_num = true; bf = f; b_int = isi; bi = iv; }
    }
    if a_num && b_num {
        if a_int && b_int { return if ai < bi { -1 } else if ai > bi { 1 } else { 0 }; }
        return if af < bf { -1 } else if af > bf { 1 } else { 0 };
    }
    var sa_buf: u8[>..] = [];
    var sb_buf: u8[>..] = [];
    let sa = if a.kind == VK_STR || a.kind == VK_STRNUM { awk_str_slice(rt, src, a) }
             else { val_append_str(sa_buf, rt, src, a); sa_buf[..] };
    let sb = if b.kind == VK_STR || b.kind == VK_STRNUM { awk_str_slice(rt, src, b) }
             else { val_append_str(sb_buf, rt, src, b); sb_buf[..] };
    return cmp_bytes(sa, sb);
}

// Stage 44A (`CP-133`): Single-dispatch AVX2 `FS=" "` whitespace splitter & single-byte delimiter splitter
// (eliminates per-64B `csv::scan_delim_nl_64` `vzeroupper` dispatch cliff -> 1 dispatch per line!).
simd fn split_fields_ws_simd(line: const u8[:], base_off: i64, limit: i64,
                             f_offs: i32[>..]&, f_lens: i32[>..]&) {
    let n = line.len;
    var blk: i64 = 0;
    var in_tok = false;
    var tok_start: i64 = 0;
    while blk + 64 <= n && f_offs.len < limit {
        let ws = vsimd::mask64_pair(line, blk, ' ', '\t');
        if ws == 0 {
            if !in_tok { in_tok = true; tok_start = blk; }
        } else if ws == ~0 {
            if in_tok {
                f_offs.push((base_off + tok_start) as! i32);
                f_lens.push((blk - tok_start) as! i32);
                in_tok = false;
            }
        } else {
            var pos: i64 = 0;
            while pos < 64 && f_offs.len < limit {
                if !in_tok {
                    let non_ws = (~ws) >> (pos as! u64);
                    if non_ws == 0 { break; }
                    let adv = ctz(non_ws);
                    pos += adv;
                    if pos >= 64 { break; }
                    in_tok = true;
                    tok_start = blk + pos;
                }
                let rem_ws = ws >> (pos as! u64);
                if rem_ws == 0 { break; }
                let adv = ctz(rem_ws);
                pos += adv;
                f_offs.push((base_off + tok_start) as! i32);
                f_lens.push((blk + pos - tok_start) as! i32);
                in_tok = false;
            }
        }
        blk += 64;
    }
    var p = blk;
    while p < n && f_offs.len < limit {
        let is_w = line[p] == ' ' || line[p] == '\t';
        if !in_tok {
            if !is_w { in_tok = true; tok_start = p; }
        } else if is_w {
            f_offs.push((base_off + tok_start) as! i32);
            f_lens.push((p - tok_start) as! i32);
            in_tok = false;
        }
        p += 1;
    }
    if in_tok && f_offs.len < limit {
        f_offs.push((base_off + tok_start) as! i32);
        f_lens.push((n - tok_start) as! i32);
    }
}

simd fn split_fields_single_simd(line: const u8[:], base_off: i64, sep: u8, limit: i64,
                                 f_offs: i32[>..]&, f_lens: i32[>..]&) -> i64 {
    var p: i64 = 0;
    var blk: i64 = 0;
    while blk + 64 <= line.len && f_offs.len < limit {
        var sm = vsimd::match_byte64_in(line, blk, sep);
        while sm != 0 {
            let bit = ctz(sm);
            let pos = blk + bit;
            f_offs.push((base_off + p) as! i32);
            f_lens.push((pos - p) as! i32);
            p = pos + 1;
            if f_offs.len >= limit { break; }
            sm &= sm - 1;
        }
        blk += 64;
    }
    return p;
}

fn ensure_fields(rt: AwkRt&, src: const u8[:], pr: const AwkProg&, fs_res: regex::Regex[>..]&) {
    if rt.fields_ok { return; }
    rt.fields_ok = true;
    rt.f_offs.clear();
    rt.f_lens.clear();
    let line = if rt.line_dirty { rt.line_strs[rt.line_off..rt.line_off + rt.line_len] }
               else { src[rt.line_off..rt.line_off + rt.line_len] };
    let base_off = rt.line_off;
    let limit: i64 = if pr.has_dyn_field { 1000000 } else { pr.max_const_field };

    if rt.fs_ws {
        if line.len >= 64 {
            split_fields_ws_simd(line, base_off, limit, rt.f_offs, rt.f_lens);
        } else {
            var p: i64 = 0;
            let n = line.len;
            while p < n {
                while p < n && (line[p] == ' ' || line[p] == '\t') { p += 1; }
                if p >= n { break; }
                let s = p;
                while p < n && line[p] != ' ' && line[p] != '\t' { p += 1; }
                rt.f_offs.push((base_off + s) as! i32);
                rt.f_lens.push((p - s) as! i32);
                if rt.f_offs.len >= limit { break; }
            }
        }
    } else if rt.fs_single {
        if line.len > 0 {
            let sep = rt.fs_byte;
            var p: i64 = 0;
            if rt.line_sm_valid && !rt.line_dirty {
                var sm = rt.line_sm;
                while sm != 0 && rt.f_offs.len < limit {
                    let pos = ctz(sm);
                    rt.f_offs.push((base_off + p) as! i32);
                    rt.f_lens.push((pos - p) as! i32);
                    p = pos + 1;
                    sm &= sm - 1;
                }
                if rt.f_offs.len < limit {
                    rt.f_offs.push((base_off + p) as! i32);
                    rt.f_lens.push((line.len - p) as! i32);
                }
            } else {
                if line.len >= 64 {
                    p = split_fields_single_simd(line, base_off, sep, limit, rt.f_offs, rt.f_lens);
                }
                if rt.f_offs.len < limit {
                    loop {
                        let hit = find_byte(line[p..], sep);
                        if hit < 0 {
                            rt.f_offs.push((base_off + p) as! i32);
                            rt.f_lens.push((line.len - p) as! i32);
                            break;
                        }
                        rt.f_offs.push((base_off + p) as! i32);
                        rt.f_lens.push(hit as! i32);
                        if rt.f_offs.len >= limit { break; }
                        p += hit + 1;
                    }
                }
            }
        }
    } else if rt.fs_re_ok && fs_res.len > 0 && line.len > 0 {
        for fre in fs_res {
            var p: i64 = 0;
            loop {
                let ms, me = regex::find_from(fre, line, p);
                if me < 0 || ms == me {
                    rt.f_offs.push((base_off + p) as! i32);
                    rt.f_lens.push((line.len - p) as! i32);
                    break;
                }
                rt.f_offs.push((base_off + p) as! i32);
                rt.f_lens.push((ms - p) as! i32);
                if rt.f_offs.len >= limit { break; }
                p = me;
            }
            break;
        }
    }
    rt.nf = rt.f_offs.len;
}

fn get_field_val(rt: AwkRt&, src: const u8[:], pr: const AwkProg&, fs_res: regex::Regex[>..]&, idx: i64) -> AwkVal {
    if idx <= 0 {
        if rt.line_dirty {
            return AwkVal { kind: VK_STRNUM, in_src: false, off: -((rt.line_off as! i32) + 1), len: rt.line_len as! i32, .. };
        }
        return AwkVal { kind: VK_STRNUM, in_src: true, off: rt.line_off as! i32, len: rt.line_len as! i32, .. };
    }
    ensure_fields(rt, src, pr, fs_res);
    if idx > rt.f_offs.len { return AwkVal { kind: VK_STR, in_src: false, off: 0, len: 0, .. }; }
    let fo = rt.f_offs[idx - 1];
    let fl = rt.f_lens[idx - 1];
    if rt.line_dirty { return AwkVal { kind: VK_STRNUM, in_src: false, off: -(fo + 1), len: fl, .. }; }
    return AwkVal { kind: VK_STRNUM, in_src: true, off: fo, len: fl, .. };
}

fn format_printf(out: u8[>..]&, rt: const AwkRt&, src: const u8[:], fmt: const u8[:], args: const AwkVal[:]) {
    var ai: i64 = 0;
    var p:  i64 = 0;
    while p < fmt.len {
        let pct = find_byte(fmt[p..], '%');
        if pct < 0 { out.append(fmt[p..]); break; }
        if pct > 0 { out.append(fmt[p..p + pct]); }
        p += pct + 1;
        if p >= fmt.len { out.push('%'); break; }
        if fmt[p] == '%' { out.push('%'); p += 1; continue; }
        var left_adj = false;
        var zero_pad = false;
        while p < fmt.len && (fmt[p] == '-' || fmt[p] == '0' || fmt[p] == '+' || fmt[p] == ' ') {
            if fmt[p] == '-' { left_adj = true; }
            if fmt[p] == '0' { zero_pad = true; }
            p += 1;
        }
        var width: i64 = 0;
        while p < fmt.len && fmt[p] >= '0' && fmt[p] <= '9' { width = width * 10 + (fmt[p] - '0'); p += 1; }
        var prec: i64 = -1;
        if p < fmt.len && fmt[p] == '.' {
            p += 1;
            prec = 0;
            while p < fmt.len && fmt[p] >= '0' && fmt[p] <= '9' { prec = prec * 10 + (fmt[p] - '0'); p += 1; }
        }
        if p >= fmt.len { break; }
        let spec = fmt[p];
        p += 1;
        let v = if ai < args.len { ai += 1; args[ai - 1] } else { AwkVal { .. } };
        var tmp: u8[>..] = [];
        if spec == 's' {
            val_append_str(tmp, rt, src, v);
            if prec >= 0 && prec < tmp.len { tmp.resize(prec, 0); }
        } else if spec == 'd' || spec == 'i' {
            let fv, isi, iv = val_to_num(rt, src, v);
            let sv, ok_sv = safe_f64_to_i64(fv);
            let n = if isi { iv } else if ok_sv { sv } else { 0 };
            format(tmp, n);
        } else if spec == 'u' {
            let fv, isi, iv = val_to_num(rt, src, v);
            let sv, ok_sv = safe_f64_to_i64(fv);
            let u = (if isi { iv } else if ok_sv { sv } else { 0 }) as! u64;
            format(tmp, u);
        } else if spec == 'x' || spec == 'X' {
            let fv, isi, iv = val_to_num(rt, src, v);
            let sv, ok_sv = safe_f64_to_i64(fv);
            var u = (if isi { iv } else if ok_sv { sv } else { 0 }) as! u64;
            let digs = if spec == 'X' { "0123456789ABCDEF" } else { "0123456789abcdef" };
            if u == 0 { tmp.push('0'); }
            else {
                var rev: u8[>..] = [];
                while u > 0 { rev.push(digs[(u & 15) as i64]); u >>= 4; }
                var j = rev.len;
                while j > 0 { j -= 1; tmp.push(rev[j]); }
            }
        } else if spec == 'f' || spec == 'g' || spec == 'e' || spec == 'E' {
            let fv, _, _ = val_to_num(rt, src, v);
            var dp = if prec >= 0 { prec } else { 6 };
            if dp > 15 { dp = 15; }
            if fv != fv || fv > 1.0e308 || fv < -1.0e308 {
                format(tmp, fv);
            } else if spec == 'g' && prec < 0 {
                let iv, ok_iv = safe_f64_to_i64(fv);
                if ok_iv && iv == fv { format(tmp, iv); } else { format(tmp, fv); }
            } else if spec == 'e' || spec == 'E' {
                var x = fv;
                if x < 0.0 { tmp.push('-'); x = -x; }
                var exp: i64 = 0;
                if x != 0.0 {
                    while x >= 10.0 { x /= 10.0; exp += 1; }
                    while x < 1.0 { x *= 10.0; exp -= 1; }
                }
                var scale:  f64 = 1.0;
                var iscale: i64 = 1;
                for _ in 0..dp { scale *= 10.0; iscale *= 10; }
                var scaled = (x * scale + 0.5) as! i64;
                if scaled >= 10 * iscale { scaled /= 10; exp += 1; }
                let whole = scaled / iscale;
                let frac = scaled % iscale;
                format(tmp, whole);
                if dp > 0 {
                    tmp.push('.');
                    var dbuf: u8[>..] = [];
                    var f = frac;
                    for _ in 0..dp { dbuf.push(('0' + (f % 10)) as! u8); f /= 10; }
                    var j = dbuf.len;
                    while j > 0 { j -= 1; tmp.push(dbuf[j]); }
                }
                tmp.push(if spec == 'E' { 'E' } else { 'e' });
                if exp < 0 { tmp.push('-'); exp = -exp; } else { tmp.push('+'); }
                if exp < 10 { tmp.push('0'); }
                format(tmp, exp);
            } else {
                var x = fv;
                if x < 0.0 { tmp.push('-'); x = -x; }
                var scale:  f64 = 1.0;
                var iscale: i64 = 1;
                for _ in 0..dp { scale *= 10.0; iscale *= 10; }
                if x * scale >= 9.0e17 {
                    format(tmp, x);
                } else {
                    let scaled = (x * scale + 0.5) as! i64;
                    let whole = scaled / iscale;
                    let frac = scaled % iscale;
                    format(tmp, whole);
                    if dp > 0 {
                        tmp.push('.');
                        var dbuf: u8[>..] = [];
                        var f = frac;
                        for _ in 0..dp { dbuf.push(('0' + (f % 10)) as! u8); f /= 10; }
                        var j = dbuf.len;
                        while j > 0 { j -= 1; tmp.push(dbuf[j]); }
                    }
                }
            }
        } else if spec == 'c' {
            if v.kind == VK_NUM {
                let fv, isi, ii = val_to_num(rt, src, v);
                let sv, ok_sv = safe_f64_to_i64(fv);
                let ch = if isi { ii } else if ok_sv { sv } else { 0 };
                tmp.push((ch & 255) as! u8);
            } else {
                let s = awk_str_slice(rt, src, v);
                if s.len > 0 { tmp.push(s[0]); }
            }
        }
        let pad_n = width - tmp.len;
        if pad_n > 0 && !left_adj {
            if zero_pad && tmp.len > 0 && (tmp[0] == '-' || tmp[0] == '+') {
                out.push(tmp[0]);
                for _ in 0..pad_n { out.push('0'); }
                out.append(tmp[1..]);
                continue;
            }
            let pc: u8 = if zero_pad { '0' } else { ' ' };
            for _ in 0..pad_n { out.push(pc); }
        }
        out.append(tmp[..]);
        if pad_n > 0 && left_adj {
            for _ in 0..pad_n { out.push(' '); }
        }
    }
}

fn match_re_at(res: regex::Regex[>..]&, idx: i32, text: const u8[:]) -> bool {
    var ri: i32 = 0;
    for re in res {
        if ri == idx { return regex::is_match(re, text); }
        ri += 1;
    }
    return false;
}

fn find_re_at(res: regex::Regex[>..]&, idx: i32, text: const u8[:], at: i64) -> i64, i64 {
    var ri: i32 = 0;
    for re in res {
        if ri == idx { return regex::find_from(re, text, at); }
        ri += 1;
    }
    return -1, -1;
}

fn sub_with_re(re: regex::Regex&, is_gsub: bool, tgt: const u8[:],
               repl: const u8[:], rebuilt: u8[>..]&) -> i64 {
    if !is_gsub {
        let ms, me = regex::find(re, tgt);
        if me >= 0 {
            rebuilt.append(tgt[..ms]);
            append_sub_repl(rebuilt, repl, tgt[ms..me]);
            rebuilt.append(tgt[me..]);
            return 1;
        }
        rebuilt.append(tgt);
        return 0;
    }
    var rep_cnt: i64 = 0;
    var last:    i64 = 0;
    regex::each_match(re, tgt) { ms, me =>
        rebuilt.append(tgt[last..ms]);
        append_sub_repl(rebuilt, repl, tgt[ms..me]);
        last = me;
        rep_cnt += 1;
    };
    rebuilt.append(tgt[last..]);
    return rep_cnt;
}

fn sub_re_at(res: regex::Regex[>..]&, idx: i32, is_gsub: bool, tgt: const u8[:],
             repl: const u8[:], rebuilt: u8[>..]&) -> i64 {
    var ri: i32 = 0;
    for re in res {
        if ri == idx { return sub_with_re(re, is_gsub, tgt, repl, rebuilt); }
        ri += 1;
    }
    rebuilt.append(tgt);
    return 0;
}

fn split_with_re(rt: AwkRt&, re: regex::Regex&, aid: i32, text: const u8[:]) -> i64 {
    var cnt: i64 = 0;
    var p:   i64 = 0;
    loop {
        let ms, me = regex::find_from(re, text, p);
        let e = if me < 0 || ms == me { text.len } else { ms };
        cnt += 1;
        var kb: u8[>..] = [];
        format(kb, cnt);
        let sl = arr_slot(rt, aid, kb[..], true);
        let vo = rt.strs.len as! i32;
        rt.strs.append(text[p..e]);
        rt.arr_vals[sl] = AwkVal { kind: VK_STRNUM, off: vo, len: (e - p) as! i32, .. };
        if me < 0 || ms == me { break; }
        p = me;
    }
    return cnt;
}

// Returns cached index into `res` (bounded 64-slot FIFO cache, evicts oldest 32 on fill), or `-1` on invalid regex.
fn get_cached_dyn_re(rt: AwkRt&, res: regex::Regex[>..]&, pat: const u8[:]) -> i32 {
    for i in 0..rt.dyn_re_offs.len {
        let o = rt.dyn_re_offs[i];
        let l = rt.dyn_re_lens[i];
        if rt.dyn_re_pats[o..o + l] == pat { return rt.dyn_re_ids[i]; }
    }
    if rt.dyn_re_base < 0 { rt.dyn_re_base = res.len as! i32; }
    if rt.dyn_re_offs.len >= 64 {
        // FIFO half-ring eviction: preserve static `0..dyn_re_base` + newest 32 compiled dynamic regexes (0 recompile!).
        let keep_from: i64 = 32;
        var min_keep_rid: i32 = 2147483647;
        for i in keep_from..rt.dyn_re_offs.len {
            let rid = rt.dyn_re_ids[i];
            if rid >= 0 && rid < min_keep_rid { min_keep_rid = rid; }
        }
        var nres:  regex::Regex[>..] = [];
        var ri:    i32 = 0;
        for re in res {
            if ri < rt.dyn_re_base || ri >= min_keep_rid { nres.push(copy(re)); }
            ri += 1;
        }
        let shift: i32 = if min_keep_rid < 2147483647 { min_keep_rid - rt.dyn_re_base } else { 0 };
        var npats: u8[>..]  = [];
        var noffs: i32[>..] = [];
        var nlens: i32[>..] = [];
        var nids:  i32[>..] = [];
        for i in keep_from..rt.dyn_re_offs.len {
            let o = rt.dyn_re_offs[i];
            let l = rt.dyn_re_lens[i];
            let po = npats.len as! i32;
            npats.append(rt.dyn_re_pats[o..o + l]);
            noffs.push(po);
            nlens.push(l);
            let old_rid = rt.dyn_re_ids[i];
            nids.push(if old_rid >= 0 { old_rid - shift } else { -1 });
        }
        res.clear();
        for re in nres { res.push(copy(re)); }
        rt.dyn_re_pats = copy(npats);
        rt.dyn_re_offs = copy(noffs);
        rt.dyn_re_lens = copy(nlens);
        rt.dyn_re_ids  = copy(nids);
    }
    var rerr: u8[>..] = [];
    let cre = regex::compile(pat, rerr);
    var out_id: i32 = -1;
    if rerr.len == 0 {
        out_id = res.len as! i32;
        res.push(copy(cre));
    }
    let po = rt.dyn_re_pats.len as! i32;
    rt.dyn_re_pats.append(pat);
    rt.dyn_re_offs.push(po);
    rt.dyn_re_lens.push(pat.len as! i32);
    rt.dyn_re_ids.push(out_id);
    return out_id;
}

fn sync_fs_rt(rt: AwkRt&, fs_res: regex::Regex[>..]&) {
    rt.line_sm_valid = false;
    var fs_buf: u8[>..] = [];
    val_append_str(fs_buf, rt, "", rt.vars[VAR_FS]);
    let fs_s = fs_buf[..];
    if fs_s == " " {
        rt.fs_ws = true;
        rt.fs_single = false;
        rt.fs_re_ok = false;
    } else if fs_s.len == 1 {
        rt.fs_ws = false;
        rt.fs_single = true;
        rt.fs_byte = fs_s[0];
        rt.fs_re_ok = false;
    } else {
        rt.fs_ws = false;
        rt.fs_single = false;
        var err: u8[>..] = [];
        fs_res.clear();
        fs_res.push(regex::compile(fs_s, err));
        rt.fs_re_ok = err.len == 0;
    }
}

fn rt_load_var(rt: AwkRt&, src: const u8[:], pr: const AwkProg&, fs_res: regex::Regex[>..]&, vid: i32) -> AwkVal {
    if vid == VAR_NR { return AwkVal { kind: VK_NUM, is_int: true, inum: rt.nr, num: rt.nr, .. }; }
    if vid == VAR_FNR { return AwkVal { kind: VK_NUM, is_int: true, inum: rt.fnr, num: rt.fnr, .. }; }
    if vid == VAR_NF {
        ensure_fields(rt, src, pr, fs_res);
        return AwkVal { kind: VK_NUM, is_int: true, inum: rt.nf, num: rt.nf, .. };
    }
    return rt.vars[vid];
}

fn rt_rebuild_fields(rt: AwkRt&, src: const u8[:], pr: const AwkProg&, fs_res: regex::Regex[>..]&,
                     req_nf: i64, set_idx: i64, set_text: const u8[:]) {
    let new_nf = if req_nf < 0 { 0 } else if req_nf > 65536 { 65536 } else { req_nf };
    var out_b:   u8[>..]  = [];
    var nf_offs: i32[>..] = [];
    var nf_lens: i32[>..] = [];
    let keep = if new_nf < rt.f_offs.len { new_nf } else { rt.f_offs.len };
    let lo = rt.line_strs.len;
    for k in 1..new_nf + 1 {
        if k > 1 { val_append_str(out_b, rt, src, rt.vars[VAR_OFS]); }
        let fs0 = out_b.len;
        if k == set_idx {
            out_b.append(set_text);
        } else if k <= keep {
            let fv2 = get_field_val(rt, src, pr, fs_res, k);
            out_b.append(awk_str_slice(rt, src, fv2));
        }
        nf_offs.push((lo + fs0) as! i32);
        nf_lens.push((out_b.len - fs0) as! i32);
    }
    rt.line_strs.append(out_b[..]);
    rt.line_off = lo;
    rt.line_len = out_b.len;
    rt.line_dirty = true;
    rt.f_offs = copy(nf_offs);
    rt.f_lens = copy(nf_lens);
    rt.nf = new_nf;
    rt.fields_ok = true;
}

fn rt_store_var(rt: AwkRt&, src: const u8[:], pr: const AwkProg&, fs_res: regex::Regex[>..]&, vid: i32, v: AwkVal) {
    if vid == VAR_NR || vid == VAR_FNR || vid == VAR_NF {
        let fv, isi, ii = val_to_num(rt, src, v);
        let sv, ok_sv = safe_f64_to_i64(fv);
        let iv = if isi { ii } else if ok_sv { sv } else { 0 };
        if vid == VAR_NR { rt.nr = iv; }
        else if vid == VAR_FNR { rt.fnr = iv; }
        else {
            ensure_fields(rt, src, pr, fs_res);
            let new_nf = if iv < 0 { 0 } else if iv > 65536 { 65536 } else { iv };
            if new_nf != rt.nf { rt_rebuild_fields(rt, src, pr, fs_res, new_nf, 0, ""); }
        }
        return;
    }
    rt.vars[vid] = rt_persist_val(rt, src, v);
    if vid == VAR_FS { sync_fs_rt(rt, fs_res); }
    if rt.strs.len >= rt.strs_gc_lim { rt_compact_strs(rt); }
}

fn rt_set_field(rt: AwkRt&, src: const u8[:], pr: const AwkProg&, fs_res: regex::Regex[>..]&,
                idx: i64, text: const u8[:]) {
    if idx == 0 {
        let lo = rt.line_strs.len;
        rt.line_strs.append(text);
        rt.line_off = lo;
        rt.line_len = text.len;
        rt.line_dirty = true;
        rt.line_sm_valid = false;
        rt.fields_ok = false;
    } else if idx > 0 && idx <= 65536 {
        ensure_fields(rt, src, pr, fs_res);
        let new_nf = if idx > rt.f_offs.len { idx } else { rt.f_offs.len };
        rt_rebuild_fields(rt, src, pr, fs_res, new_nf, idx, text);
    }
}

fn append_sub_repl(out: u8[>..]&, repl: const u8[:], matched: const u8[:]) {
    var i: i64 = 0;
    while i < repl.len {
        let c = repl[i];
        if c == '\\' && i + 1 < repl.len && (repl[i + 1] == '&' || repl[i + 1] == '\\') {
            out.push(repl[i + 1]);
            i += 2;
        } else if c == '&' {
            out.append(matched);
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
}

fn exec_range(pr: const AwkProg&, rt: AwkRt&, src: const u8[:], res: regex::Regex[>..]&,
              fs_res: regex::Regex[>..]&, ip0: i32, ip_end: i32) {
    var ip = ip0;
    while ip < ip_end {
        let ins = pr.code[ip];
        ip += 1;
        let op = ins.op;
        if op == OP_VAR_ADD_FC {
            // Superinstruction: `vars[a] += num($b)` (0 allocations, overflow-safe, handles built-in vars!).
            let fv = get_field_val(rt, src, pr, fs_res, ins.b);
            let rf, r_int, ri = val_to_num(rt, src, fv);
            let cur = rt_load_var(rt, src, pr, fs_res, ins.a);
            let lf, l_int, li = val_to_num(rt, src, cur);
            let nv = safe_awk_add(lf, l_int, li, rf, r_int, ri);
            rt_store_var(rt, src, pr, fs_res, ins.a, nv);
            rt.stack.push(nv);
            continue;
        }
        if op == OP_ARR_INC_FC {
            let kv = get_field_val(rt, src, pr, fs_res, ins.b);
            let s = arr_slot_val(rt, src, ins.a, kv, true);
            let cur = rt.arr_vals[s];
            let delta: i64 = if (ins.c & 1) != 0 { 1 } else { -1 };
            let is_post = (ins.c & 2) != 0;
            if cur.kind == VK_NUM && cur.is_int && cur.inum >= -SAFE_INT_MAX && cur.inum <= SAFE_INT_MAX {
                let ni = cur.inum + delta;
                let nv = AwkVal { kind: VK_NUM, is_int: true, inum: ni, num: ni, .. };
                rt.arr_vals[s] = nv;
                rt.stack.push(if is_post { cur } else { nv });
            } else {
                let lf, l_int, li = val_to_num(rt, src, cur);
                let nv = safe_awk_add(lf, l_int, li, delta, true, delta);
                rt.arr_vals[s] = nv;
                rt.stack.push(if is_post { AwkVal { kind: VK_NUM, is_int: l_int, inum: li, num: lf, .. } } else { nv });
            }
            continue;
        }
        if op == OP_ARR_ADD_FC {
            // Superinstruction: `arrs[a][$b] += num($c)` (zero-copy key slice + inline int parse!).
            let kv = get_field_val(rt, src, pr, fs_res, ins.b);
            let vv = get_field_val(rt, src, pr, fs_res, ins.c);
            let rf, r_int, ri = val_to_num(rt, src, vv);
            let s = arr_slot_val(rt, src, ins.a, kv, true);
            let lf, l_int, li = val_to_num(rt, src, rt.arr_vals[s]);
            let nv = safe_awk_add(lf, l_int, li, rf, r_int, ri);
            rt.arr_vals[s] = nv;
            rt.stack.push(nv);
            continue;
        }
        if op == OP_POP {
            let _ = rt.stack.pop();
            continue;
        }
        if op == OP_VAR_INC {
            let cur = rt_load_var(rt, src, pr, fs_res, ins.a);
            let lf, l_int, li = val_to_num(rt, src, cur);
            let nv = safe_awk_add(lf, l_int, li, ins.b, true, ins.b);
            rt_store_var(rt, src, pr, fs_res, ins.a, nv);
            rt.stack.push(if ins.c != 0 { AwkVal { kind: VK_NUM, is_int: l_int, inum: li, num: lf, .. } } else { nv });
            continue;
        }
        if op == OP_PUSH_NUM {
            let is_i = pr.num_is_int[ins.a] != 0;
            rt.stack.push(AwkVal { kind: VK_NUM, is_int: is_i, inum: pr.num_ints[ins.a], num: pr.nums[ins.a], .. });
        } else if op == OP_PUSH_STR {
            let s = pr.strs_buf[pr.s_offs[ins.a]..pr.s_offs[ins.a] + pr.s_lens[ins.a]];
            rt.stack.push(rt_put_line_str(rt, s));
        } else if op == OP_LOAD_VAR {
            rt.stack.push(rt_load_var(rt, src, pr, fs_res, ins.a));
        } else if op == OP_STORE_VAR {
            let v = rt.stack[rt.stack.len - 1];
            rt_store_var(rt, src, pr, fs_res, ins.a, v);
        } else if op == OP_LOAD_FLDC {
            rt.stack.push(get_field_val(rt, src, pr, fs_res, ins.a));
        } else if op == OP_LOAD_FLD {
            let iv = rt.stack.pop();
            let fv, isi, ii = val_to_num(rt, src, iv);
            let sv, ok_sv = safe_f64_to_i64(fv);
            let idx = if isi { ii } else if ok_sv { sv } else { 0 };
            rt.stack.push(get_field_val(rt, src, pr, fs_res, idx));
        } else if op == OP_STORE_FLD {
            let val = rt.stack.pop();
            let iv = rt.stack.pop();
            let fv, isi, ii = val_to_num(rt, src, iv);
            let sv, ok_sv = safe_f64_to_i64(fv);
            let idx = if isi { ii } else if ok_sv { sv } else { 0 };
            rt.tmp1.clear();
            val_append_str(rt.tmp1, rt, src, val);
            rt_set_field(rt, src, pr, fs_res, idx, rt.tmp1[..]);
            rt.stack.push(val);
        } else if op == OP_LOAD_ARR {
            let kv = rt.stack.pop();
            let s = arr_slot_val(rt, src, ins.a, kv, false);
            rt.stack.push(if s >= 0 { rt.arr_vals[s] } else { AwkVal { .. } });
        } else if op == OP_STORE_ARR {
            let val = rt.stack.pop();
            let kv = rt.stack.pop();
            let s = arr_slot_val(rt, src, ins.a, kv, true);
            let pv = rt_persist_val(rt, src, val);
            rt.arr_vals[s] = pv;
            rt.stack.push(pv);
            if rt.strs.len >= rt.strs_gc_lim { rt_compact_strs(rt); }
        } else if op == OP_ARR_OP_ASN {
            let rhs = rt.stack.pop();
            let kv = rt.stack.pop();
            let s = arr_slot_val(rt, src, ins.a, kv, true);
            let lf, l_int, li = val_to_num(rt, src, rt.arr_vals[s]);
            let rf, r_int, ri = val_to_num(rt, src, rhs);
            var nv = AwkVal { .. };
            if ins.b == OP_ADD {
                nv = safe_awk_add(lf, l_int, li, rf, r_int, ri);
            } else if ins.b == OP_SUB {
                nv = safe_awk_sub(lf, l_int, li, rf, r_int, ri);
            } else if ins.b == OP_MUL {
                nv = safe_awk_mul(lf, l_int, li, rf, r_int, ri);
            } else if ins.b == OP_DIV {
                let q = if rf == 0.0 { 0.0 } else { lf / rf };
                nv = AwkVal { kind: VK_NUM, is_int: false, num: q, .. };
            } else {
                if l_int && r_int && ri != 0 {
                    let m: i64 = if ri == -1 && li == -9223372036854775807 - 1 { 0 } else { li % ri };
                    nv = AwkVal { kind: VK_NUM, is_int: true, inum: m, num: m, .. };
                } else {
                    let q = if rf == 0.0 { 0.0 } else { lf % rf };
                    nv = AwkVal { kind: VK_NUM, is_int: false, num: q, .. };
                }
            }
            rt.arr_vals[s] = nv;
            rt.stack.push(nv);
        } else if op == OP_ARR_INC {
            let kv = rt.stack.pop();
            let s = arr_slot_val(rt, src, ins.a, kv, true);
            let lf, l_int, li = val_to_num(rt, src, rt.arr_vals[s]);
            let nv = safe_awk_add(lf, l_int, li, ins.b, true, ins.b);
            rt.arr_vals[s] = nv;
            rt.stack.push(if ins.c != 0 { AwkVal { kind: VK_NUM, is_int: l_int, inum: li, num: lf, .. } } else { nv });
        } else if op == OP_IN_ARR {
            let kv = rt.stack.pop();
            let hit: i64 = if arr_slot_val(rt, src, ins.a, kv, false) >= 0 { 1 } else { 0 };
            rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: hit, num: hit, .. });
        } else if op == OP_DEL_ARR {
            let kv = rt.stack.pop();
            arr_delete_val(rt, src, ins.a, kv);
        } else if op == OP_DUP {
            rt.stack.push(rt.stack[rt.stack.len - 1]);
        } else if op == OP_ADD || op == OP_SUB || op == OP_MUL || op == OP_DIV || op == OP_MOD || op == OP_POW {
            let b = rt.stack.pop();
            let a = rt.stack.pop();
            let lf, l_int, li = val_to_num(rt, src, a);
            let rf, r_int, ri = val_to_num(rt, src, b);
            if op == OP_ADD {
                rt.stack.push(safe_awk_add(lf, l_int, li, rf, r_int, ri));
            } else if op == OP_SUB {
                rt.stack.push(safe_awk_sub(lf, l_int, li, rf, r_int, ri));
            } else if op == OP_MUL {
                rt.stack.push(safe_awk_mul(lf, l_int, li, rf, r_int, ri));
            } else if op == OP_DIV {
                let q = if rf == 0.0 { 0.0 } else { lf / rf };
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: false, num: q, .. });
            } else if op == OP_MOD {
                if l_int && r_int && ri != 0 {
                    let m: i64 = if ri == -1 && li == -9223372036854775807 - 1 { 0 } else { li % ri };
                    rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: m, num: m, .. });
                } else {
                    let q = if rf == 0.0 { 0.0 } else { lf % rf };
                    rt.stack.push(AwkVal { kind: VK_NUM, is_int: false, num: q, .. });
                }
            } else if op == OP_POW {
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: false, num: pow(lf, rf), .. });
            }
        } else if op == OP_NEG {
            let a = rt.stack.pop();
            let lf, l_int, li = val_to_num(rt, src, a);
            let ok_i = l_int && li >= -SAFE_INT_MAX && li <= SAFE_INT_MAX;
            rt.stack.push(AwkVal { kind: VK_NUM, is_int: ok_i, inum: if ok_i { -li } else { 0 }, num: -lf, .. });
        } else if op == OP_NOT {
            let a = rt.stack.pop();
            let r: i64 = if val_truthy(a) { 0 } else { 1 };
            rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: r, num: r, .. });
        } else if op == OP_CONCAT {
            let b = rt.stack.pop();
            let a = rt.stack.pop();
            rt.tmp1.clear();
            val_append_str(rt.tmp1, rt, src, a);
            val_append_str(rt.tmp1, rt, src, b);
            rt.stack.push(rt_put_line_str(rt, rt.tmp1[..]));
        } else if op >= OP_EQ && op <= OP_GE {
            let b = rt.stack.pop();
            let a = rt.stack.pop();
            let c = val_cmp(rt, src, a, b);
            let ok = if op == OP_EQ { c == 0 }
                     else if op == OP_NE { c != 0 }
                     else if op == OP_LT { c < 0 }
                     else if op == OP_LE { c <= 0 }
                     else if op == OP_GT { c > 0 }
                     else { c >= 0 };
            let r: i64 = if ok { 1 } else { 0 };
            rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: r, num: r, .. });
        } else if op == OP_MATCH {
            var hit = false;
            if ins.a >= 0 {
                let target = rt.stack.pop();
                if target.kind == VK_STR || target.kind == VK_STRNUM {
                    hit = match_re_at(res, ins.a, awk_str_slice(rt, src, target));
                } else {
                    rt.tmp1.clear();
                    val_append_str(rt.tmp1, rt, src, target);
                    hit = match_re_at(res, ins.a, rt.tmp1[..]);
                }
            } else {
                let pat_v = rt.stack.pop();
                let target = rt.stack.pop();
                rt.tmp1.clear();
                val_append_str(rt.tmp1, rt, src, pat_v);
                rt.tmp2.clear();
                val_append_str(rt.tmp2, rt, src, target);
                let rid = get_cached_dyn_re(rt, res, rt.tmp1[..]);
                if rid >= 0 {
                    hit = match_re_at(res, rid, rt.tmp2[..]);
                }
            }
            if ins.b != 0 { hit = !hit; }
            let r: i64 = if hit { 1 } else { 0 };
            rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: r, num: r, .. });
        } else if op == OP_JMP {
            ip = ins.a;
        } else if op == OP_JMP_FALSE {
            let cond = rt.stack.pop();
            if !val_truthy(cond) { ip = ins.a; }
        } else if op == OP_JMP_TRUE {
            let cond = rt.stack.pop();
            if val_truthy(cond) { ip = ins.a; }
        } else if op == OP_PRINT {
            if ins.a == 0 {
                let f0 = get_field_val(rt, src, pr, fs_res, 0);
                rt.out.append(awk_str_slice(rt, src, f0));
            } else {
                let base = rt.stack.len - ins.a;
                for k in 0..ins.a {
                    if k > 0 { val_append_str(rt.out, rt, src, rt.vars[VAR_OFS]); }
                    val_append_str(rt.out, rt, src, rt.stack[base + k]);
                }
                rt.stack.resize(base, AwkVal { .. });
            }
            val_append_str(rt.out, rt, src, rt.vars[VAR_ORS]);
        } else if op == OP_PRINTF {
            let base = rt.stack.len - ins.a;
            if ins.a > 0 {
                rt.tmp1.clear();
                val_append_str(rt.tmp1, rt, src, rt.stack[base]);
                format_printf(rt.out, rt, src, rt.tmp1[..], rt.stack[base + 1..base + ins.a]);
            }
            rt.stack.resize(base, AwkVal { .. });
        } else if op == OP_NEXT {
            rt.next_line = true;
            return;
        } else if op == OP_EXIT {
            if ins.a != 0 {
                let v = rt.stack.pop();
                let fv, isi, ii = val_to_num(rt, src, v);
                let sv, ok_sv = safe_f64_to_i64(fv);
                rt.exit_code = if isi { ii } else if ok_sv { sv } else { 0 };
            }
            rt.exiting = true;
            return;
        } else if op == OP_FORIN_INIT {
            rt.iters.push(ForInIter { arr_id: ins.a, slot: 0 });
        } else if op == OP_FORIN_POP {
            if rt.iters.len > 0 { let _ = rt.iters.pop(); }
        } else if op == OP_FORIN_STEP {
            let ii = rt.iters.len - 1;
            let aid = rt.iters[ii].arr_id;
            var s = rt.iters[ii].slot;
            let cap = rt.arr_ctrl.len;
            while s < cap && (rt.arr_ctrl[s] >= 128 || rt.arr_ids[s] != aid) { s += 1; }
            if s >= cap {
                let _ = rt.iters.pop();
                ip = ins.b;
            } else {
                rt.iters[ii].slot = s + 1;
                let kv = rt_put_line_str(rt, rt.arr_keys_buf[rt.arr_k_offs[s]..rt.arr_k_offs[s] + rt.arr_k_lens[s]]);
                rt_store_var(rt, src, pr, fs_res, ins.a, kv);
            }
        } else if op == OP_CALL_BI {
            let bi = ins.a;
            let argc = ins.b;
            let base = rt.stack.len - argc;
            if bi == BI_ARR_LEN {
                let aid = if argc >= 1 { rt.stack[base].inum as! i32 } else { -1 };
                rt.stack.resize(base, AwkVal { .. });
                var cnt: i64 = 0;
                for si in 0..rt.arr_ctrl.len {
                    if rt.arr_ctrl[si] < 128 && rt.arr_ids[si] == aid { cnt += 1; }
                }
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: cnt, num: cnt, .. });
            } else if bi == BI_LENGTH {
                let len: i64 = if argc == 0 {
                    rt.line_len
                } else {
                    rt.tmp1.clear();
                    val_append_str(rt.tmp1, rt, src, rt.stack[base]);
                    rt.tmp1.len
                };
                rt.stack.resize(base, AwkVal { .. });
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: len, num: len, .. });
            } else if bi == BI_SUBSTR {
                rt.tmp1.clear();
                if argc >= 1 { val_append_str(rt.tmp1, rt, src, rt.stack[base]); }
                var st: i64 = 1;
                if argc >= 2 {
                    let f, i, iv = val_to_num(rt, src, rt.stack[base + 1]);
                    let sv, ok_sv = safe_f64_to_i64(f);
                    st = if i { iv } else if ok_sv { sv } else if f > 0.0 { rt.tmp1.len + 1 } else { 1 };
                }
                var ln = rt.tmp1.len;
                if argc >= 3 {
                    let f, i, iv = val_to_num(rt, src, rt.stack[base + 2]);
                    let sv, ok_sv = safe_f64_to_i64(f);
                    ln = if i { iv } else if ok_sv { sv } else if f > 0.0 { rt.tmp1.len } else { 0 };
                }
                rt.stack.resize(base, AwkVal { .. });
                if st < 1 { st = 1; }
                let s0 = st - 1;
                if s0 >= rt.tmp1.len || ln <= 0 {
                    rt.stack.push(rt_put_line_str(rt, ""));
                } else {
                    let rem = rt.tmp1.len - s0;
                    let e0 = if ln > rem { rt.tmp1.len } else { s0 + ln };
                    rt.stack.push(rt_put_line_str(rt, rt.tmp1[s0..e0]));
                }
            } else if bi == BI_INDEX {
                rt.tmp1.clear();
                rt.tmp2.clear();
                if argc >= 1 { val_append_str(rt.tmp1, rt, src, rt.stack[base]); }
                if argc >= 2 { val_append_str(rt.tmp2, rt, src, rt.stack[base + 1]); }
                rt.stack.resize(base, AwkVal { .. });
                let pos = if rt.tmp2.len == 0 { 1 } else {
                    let hit = find_bytes(rt.tmp1[..], rt.tmp2[..]);
                    if hit < 0 { 0 } else { hit + 1 }
                };
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: pos, num: pos, .. });
            } else if bi == BI_TOLOWER || bi == BI_TOUPPER {
                rt.tmp1.clear();
                if argc >= 1 { val_append_str(rt.tmp1, rt, src, rt.stack[base]); }
                rt.stack.resize(base, AwkVal { .. });
                rt.tmp2.clear();
                if bi == BI_TOLOWER {
                    for b in rt.tmp1 { rt.tmp2.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }
                } else {
                    for b in rt.tmp1 { rt.tmp2.push(if b >= 'a' && b <= 'z' { b - 32 } else { b }); }
                }
                rt.stack.push(rt_put_line_str(rt, rt.tmp2[..]));
            } else if bi == BI_INT {
                var fv = 0.0;
                var isi = true;
                var iv: i64 = 0;
                if argc >= 1 { fv, isi, iv = val_to_num(rt, src, rt.stack[base]); }
                rt.stack.resize(base, AwkVal { .. });
                if isi {
                    rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: iv, num: iv, .. });
                } else {
                    let sv, ok_sv = safe_f64_to_i64(fv);
                    if ok_sv {
                        rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: sv, num: sv, .. });
                    } else {
                        rt.stack.push(AwkVal { kind: VK_NUM, is_int: false, num: trunc(fv), .. });
                    }
                }
            } else if bi == BI_SQRT {
                var fv = 0.0;
                if argc >= 1 { let f2, _, _ = val_to_num(rt, src, rt.stack[base]); fv = f2; }
                let r = if fv > 0.0 { sqrt(fv) } else { 0.0 };
                rt.stack.resize(base, AwkVal { .. });
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: false, num: r, .. });
            } else if bi == BI_SPRINTF {
                rt.tmp2.clear();
                if argc >= 1 {
                    rt.tmp1.clear();
                    val_append_str(rt.tmp1, rt, src, rt.stack[base]);
                    format_printf(rt.tmp2, rt, src, rt.tmp1[..], rt.stack[base + 1..base + argc]);
                }
                rt.stack.resize(base, AwkVal { .. });
                rt.stack.push(rt_put_line_str(rt, rt.tmp2[..]));
            } else if bi == BI_SPLIT {
                rt.tmp1.clear();
                if argc >= 1 { val_append_str(rt.tmp1, rt, src, rt.stack[base]); }
                let aid = if argc >= 2 { rt.stack[base + 1].inum as! i32 } else { -1 };
                rt.tmp2.clear();
                if argc >= 3 { val_append_str(rt.tmp2, rt, src, rt.stack[base + 2]); }
                else { val_append_str(rt.tmp2, rt, src, rt.vars[VAR_FS]); }
                rt.stack.resize(base, AwkVal { .. });
                var cnt: i64 = 0;
                if aid >= 0 {
                    // Clear array before populating.
                    arr_clear(rt, aid);
                    if rt.tmp1.len > 0 {
                        if rt.tmp2[..] == " " {
                            var p: i64 = 0;
                            while p < rt.tmp1.len {
                                while p < rt.tmp1.len && (rt.tmp1[p] == ' ' || rt.tmp1[p] == '\t') { p += 1; }
                                if p >= rt.tmp1.len { break; }
                                let s = p;
                                while p < rt.tmp1.len && rt.tmp1[p] != ' ' && rt.tmp1[p] != '\t' { p += 1; }
                                cnt += 1;
                                var kb: u8[>..] = [];
                                format(kb, cnt);
                                let sl = arr_slot(rt, aid, kb[..], true);
                                let vo = rt.strs.len as! i32;
                                rt.strs.append(rt.tmp1[s..p]);
                                rt.arr_vals[sl] = AwkVal { kind: VK_STRNUM, off: vo, len: (p - s) as! i32, .. };
                            }
                        } else if rt.tmp2.len == 0 {
                            for p in 0..rt.tmp1.len {
                                cnt += 1;
                                var kb: u8[>..] = [];
                                format(kb, cnt);
                                let sl = arr_slot(rt, aid, kb[..], true);
                                let vo = rt.strs.len as! i32;
                                rt.strs.push(rt.tmp1[p]);
                                rt.arr_vals[sl] = AwkVal { kind: VK_STRNUM, off: vo, len: 1, .. };
                            }
                        } else if rt.tmp2.len == 1 {
                            var p: i64 = 0;
                            loop {
                                let hit = find_byte(rt.tmp1[p..], rt.tmp2[0]);
                                let e = if hit < 0 { rt.tmp1.len } else { p + hit };
                                cnt += 1;
                                var kb: u8[>..] = [];
                                format(kb, cnt);
                                let sl = arr_slot(rt, aid, kb[..], true);
                                let vo = rt.strs.len as! i32;
                                rt.strs.append(rt.tmp1[p..e]);
                                rt.arr_vals[sl] = AwkVal { kind: VK_STRNUM, off: vo, len: (e - p) as! i32, .. };
                                if hit < 0 { break; }
                                p = e + 1;
                            }
                        } else {
                            let rid = get_cached_dyn_re(rt, res, rt.tmp2[..]);
                            if rid >= 0 {
                                var ri: i32 = 0;
                                for re in res {
                                    if ri == rid { cnt = split_with_re(rt, re, aid, rt.tmp1[..]); break; }
                                    ri += 1;
                                }
                            }
                        }
                    }
                    if rt.strs.len >= rt.strs_gc_lim { rt_compact_strs(rt); }
                }
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: cnt, num: cnt, .. });
            } else if bi == BI_SUB || bi == BI_GSUB {
                rt.tmp1.clear();
                rt.tmp2.clear();
                if argc >= 1 { val_append_str(rt.tmp1, rt, src, rt.stack[base]); }
                if argc >= 2 { val_append_str(rt.tmp2, rt, src, rt.stack[base + 1]); }
                let is_fld = argc < 3 || ins.c != 0;
                var idx_v: i64 = 0; // default `$0` when `argc < 3`
                if argc >= 3 {
                    let fv, isi, ii = val_to_num(rt, src, rt.stack[base + 2]);
                    let sv, ok_sv = safe_f64_to_i64(fv);
                    idx_v = if isi { ii } else if ok_sv { sv } else { -1 };
                }
                rt.stack.resize(base, AwkVal { .. });
                if is_fld && idx_v < 0 {
                    rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: 0, num: 0.0, .. });
                    continue;
                }
                var tgt: u8[>..] = [];
                if is_fld {
                    let fv = get_field_val(rt, src, pr, fs_res, idx_v);
                    tgt.append(awk_str_slice(rt, src, fv));
                } else if idx_v >= 0 && idx_v < rt.vars.len {
                    let vv = rt_load_var(rt, src, pr, fs_res, idx_v as! i32);
                    val_append_str(tgt, rt, src, vv);
                }
                let rid = get_cached_dyn_re(rt, res, rt.tmp1[..]);
                var rep_cnt: i64     = 0;
                var rebuilt: u8[>..] = [];
                if rid >= 0 {
                    rep_cnt = sub_re_at(res, rid, bi == BI_GSUB, tgt[..], rt.tmp2[..], rebuilt);
                } else {
                    rebuilt.append(tgt[..]);
                }
                if rep_cnt > 0 {
                    if is_fld {
                        if idx_v >= 0 { rt_set_field(rt, src, pr, fs_res, idx_v, rebuilt[..]); }
                    } else if idx_v >= 0 && idx_v < rt.vars.len {
                        rt_store_var(rt, src, pr, fs_res, idx_v as! i32, rt_put_line_str(rt, rebuilt[..]));
                    }
                }
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: rep_cnt, num: rep_cnt, .. });
            } else if bi == BI_MATCH {
                rt.tmp1.clear();
                rt.tmp2.clear();
                if argc >= 1 { val_append_str(rt.tmp1, rt, src, rt.stack[base]); }
                if argc >= 2 { val_append_str(rt.tmp2, rt, src, rt.stack[base + 1]); }
                rt.stack.resize(base, AwkVal { .. });
                let rid = get_cached_dyn_re(rt, res, rt.tmp2[..]);
                var pos:  i64 = 0;
                var mlen: i64 = -1;
                if rid >= 0 {
                    let ms, me = find_re_at(res, rid, rt.tmp1[..], 0);
                    if me >= 0 { pos = ms + 1; mlen = me - ms; }
                }
                rt.vars[VAR_RSTART] = AwkVal { kind: VK_NUM, is_int: true, inum: pos, num: pos, .. };
                rt.vars[VAR_RLENGTH] = AwkVal { kind: VK_NUM, is_int: true, inum: mlen, num: mlen, .. };
                rt.stack.push(AwkVal { kind: VK_NUM, is_int: true, inum: pos, num: pos, .. });
            } else {
                rt.stack.resize(base, AwkVal { .. });
                rt.stack.push(AwkVal { .. });
            }
        }
    }
}

fn set_var_str(rt: AwkRt&, vid: i32, s: const u8[:]) {
    let off = rt.strs.len as! i32;
    rt.strs.append(s);
    rt.vars[vid] = AwkVal { kind: VK_STRNUM, off: off, len: s.len as! i32, .. };
}

fn process_awk_chunk(src: const u8[:], pr: const AwkProg&, rt: AwkRt&,
                     res: regex::Regex[>..]&, fs_res: regex::Regex[>..]&, save_last: bool,
                     allow_flush: bool = true) {
    // Detect single-rule anchored prefix prefilter (`/^lit/`) for AVX2 `\n<lit>` chunk skipping.
    var main_rule_cnt: i64 = 0;
    var single_ri:     i64 = -1;
    for ri in 0..pr.rules.len {
        let rl = pr.rules[ri];
        if !rl.is_begin && !rl.is_end {
            main_rule_cnt += 1;
            single_ri = ri;
        }
    }
    var nl_lit: u8[>..] = [];
    var use_nl_skip = false;
    if main_rule_cnt == 1 && pr.rules[single_ri].pf_kind == 2 && pr.rules[single_ri].pf_len > 0 {
        let rl0 = pr.rules[single_ri];
        nl_lit.push('\n');
        nl_lit.append(pr.strs_buf[rl0.pf_off..rl0.pf_off + rl0.pf_len]);
        use_nl_skip = true;
    }

    var p: i64 = 0;
    var saw_line = false;
    var skipped_to_eof = false;
    // Cached 64B `(sm, nm)` block scanner for single-byte `FS` (guarded against `\r\n`, empty lines & `FS` mutations!).
    var blk_valid = false;
    var blk_off: i64 = 0;
    var blk_sm:  u64 = 0;
    var blk_nm:  u64 = 0;
    var blk_sep: u8  = 0;

    while p < src.len && !rt.exiting {
        if use_nl_skip && p > 0 {
            let lit = nl_lit[1..];
            if src.len - p < lit.len || src[p..p + lit.len] != lit {
                let hit = find_bytes(src[p - 1..], nl_lit[..]);
                if hit < 0 {
                    var rem = vsimd::count_byte(src[p..], '\n');
                    if src[src.len - 1] != '\n' { rem += 1; }
                    rt.nr += rem;
                    rt.fnr += rem;
                    saw_line = true;
                    skipped_to_eof = true;
                    break;
                }
                let next_p = (p - 1) + hit + 1;
                let skipped = vsimd::count_byte(src[p..next_p], '\n');
                rt.nr += skipped;
                rt.fnr += skipped;
                p = next_p;
            }
        }
        saw_line = true;
        var le_raw: i64 = src.len;
        var has_nl = false;
        rt.line_sm_valid = false;
        var used_blk_nl = false;
        var blk_sh: u64 = 0;
        let can_blk = !use_nl_skip && rt.fs_single && !rt.fs_ws && rt.fs_byte != '\n' && rt.fs_byte != '\r';
        if can_blk {
            if !blk_valid || blk_sep != rt.fs_byte || p < blk_off || p >= blk_off + 64 {
                if p + 64 <= src.len {
                    let s64, n64 = csv::scan_delim_nl_64(src, p, rt.fs_byte);
                    blk_off = p;
                    blk_sm = s64;
                    blk_nm = n64;
                    blk_sep = rt.fs_byte;
                    blk_valid = true;
                } else {
                    blk_valid = false;
                }
            }
            if blk_valid {
                blk_sh = (p - blk_off) as! u64;
                let rem_nm = blk_nm >> blk_sh;
                if rem_nm != 0 {
                    le_raw = p + ctz(rem_nm);
                    has_nl = true;
                    used_blk_nl = true;
                } else {
                    let nl = find_byte(src[blk_off + 64..], '\n');
                    if nl >= 0 { le_raw = blk_off + 64 + nl; has_nl = true; }
                }
            }
        } else {
            blk_valid = false;
        }
        if !blk_valid {
            let nl = find_byte(src[p..], '\n');
            if nl >= 0 { le_raw = p + nl; has_nl = true; }
        }
        let le = if le_raw > p && src[le_raw - 1] == '\r' { le_raw - 1 } else { le_raw };
        if used_blk_nl && le > p {
            let mask = ((1 as u64) << ((le - p) as! u64)) - 1;
            rt.line_sm = (blk_sm >> blk_sh) & mask;
            rt.line_sm_valid = true;
        }
        rt.nr += 1;
        rt.fnr += 1;
        rt.line_off = p;
        rt.line_len = le - p;
        rt.line_dirty = false;
        rt.fields_ok = false;
        rt.next_line = false;
        if rt.line_strs.len > 0 { rt.line_strs.clear(); }
        if rt.stack.len > 0 { rt.stack.clear(); }
        if rt.iters.len > 0 { rt.iters.clear(); }
        p = if has_nl { le_raw + 1 } else { src.len };

        for ri in 0..pr.rules.len {
            let rl = pr.rules[ri];
            if rl.is_begin || rl.is_end { continue; }
            if rl.pf_kind != 0 {
                // Re-read current `$0` live so mutations by earlier rules are always observed.
                let line_s = if rt.line_dirty {
                    rt.line_strs[rt.line_off..rt.line_off + rt.line_len]
                } else {
                    src[rt.line_off..rt.line_off + rt.line_len]
                };
                let lit = pr.strs_buf[rl.pf_off..rl.pf_off + rl.pf_len];
                let hit = if rl.pf_kind == 2 {
                    line_s.len >= lit.len && line_s[..lit.len] == lit
                } else if rl.pf_kind == 3 {
                    line_s.len >= lit.len && line_s[line_s.len - lit.len..] == lit
                } else if rl.pf_kind == 4 {
                    line_s == lit
                } else {
                    find_bytes(line_s, lit) >= 0
                };
                if !hit { continue; }
            }
            var run_act = true;
            if rl.pat_start >= 0 && !rl.pf_only {
                exec_range(pr, rt, src, res, fs_res, rl.pat_start, rl.pat_end);
                let cond = if rt.stack.len > 0 { rt.stack.pop() } else { AwkVal { .. } };
                run_act = val_truthy(cond);
            }
            if run_act {
                exec_range(pr, rt, src, res, fs_res, rl.act_start, rl.act_end);
            }
            if rt.next_line || rt.exiting { break; }
        }
        // Flush output in 64 KiB chunks to keep memory flat on giant streams (disabled on parallel workers!).
        if allow_flush && rt.out.len >= 65536 {
            write_stdout(rt.out[..]);
            rt.out.clear();
        }
    }
    if save_last && saw_line {
        rt.last_line.clear();
        if skipped_to_eof && src.len > 0 {
            let end_idx = if src[src.len - 1] == '\n' { src.len - 1 } else { src.len };
            let prev_nl = if end_idx > 0 { rfind_byte(src[..end_idx], '\n') } else { -1 };
            let ls = if prev_nl >= 0 { prev_nl + 1 } else { 0 };
            let le = if end_idx > ls && src[end_idx - 1] == '\r' { end_idx - 1 } else { end_idx };
            rt.last_line.append(src[ls..le]);
        } else if rt.line_dirty {
            rt.last_line.append(rt.line_strs[rt.line_off..rt.line_off + rt.line_len]);
        } else {
            rt.last_line.append(src[rt.line_off..rt.line_off + rt.line_len]);
        }
    }
}

// ---- Hardened @monoid Parallel Integer Aggregation ---------------------------------------

fn push_i32_le(out: u8[>..]&, v: i32) {
    let u = v as! u32;
    out.push((u & 255) as! u8);
    out.push(((u >> 8) & 255) as! u8);
    out.push(((u >> 16) & 255) as! u8);
    out.push(((u >> 24) & 255) as! u8);
}

pure fn read_i32_le(b: const u8[:], off: i64) -> i32 {
    let b0: u32 = b[off];
    let b1: u32 = b[off + 1];
    let b2: u32 = b[off + 2];
    let b3: u32 = b[off + 3];
    return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) as! i32;
}

fn push_i64_le(out: u8[>..]&, v: i64) {
    var u = v as! u64;
    for _ in 0..8 {
        out.push((u & 255) as! u8);
        u >>= 8;
    }
}

pure fn read_i64_le(b: const u8[:], off: i64) -> i64 {
    return load_le64(b, off) as! i64;
}

fn check_monoid_range(pr: const AwkProg&, s: i32, e: i32,
                      w_vars: u8[64]&, r_vars: u8[64]&, w_arrs: u8[64]&, r_arrs: u8[64]&) -> bool {
    if s < 0 || e <= s { return true; }
    for ip in s..e {
        let ins = pr.code[ip];
        let op = ins.op;
        if op == OP_PRINT || op == OP_PRINTF || op == OP_EXIT || op == OP_DEL_ARR
           || op == OP_STORE_FLD || op == OP_FORIN_INIT || op == OP_FORIN_STEP
           || op == OP_FORIN_POP || op == OP_STORE_VAR || op == OP_STORE_ARR {
            return false;
        }
        if op == OP_CALL_BI {
            if ins.a == BI_SUB || ins.a == BI_GSUB || ins.a == BI_SPLIT
               || ins.a == BI_MATCH || ins.a == BI_ARR_LEN {
                return false;
            }
        } else if op == OP_LOAD_VAR {
            if ins.a <= VAR_RLENGTH && ins.a != VAR_NF { return false; }
            if ins.a >= 0 && ins.a < 64 { r_vars[ins.a] = 1; } else { return false; }
        } else if op == OP_VAR_INC {
            if ins.a <= VAR_RLENGTH || ins.a >= 64 { return false; }
            if ip + 1 >= e || pr.code[ip + 1].op != OP_POP { return false; }
            w_vars[ins.a] = 1;
        } else if op == OP_VAR_ADD_FC {
            if ins.a <= VAR_RLENGTH || ins.a >= 64 { return false; }
            if ip + 1 >= e || pr.code[ip + 1].op != OP_POP { return false; }
            w_vars[ins.a] = 1;
        } else if op == OP_ARR_ADD_FC {
            if ins.a < 0 || ins.a >= 64 { return false; }
            if ip + 1 >= e || pr.code[ip + 1].op != OP_POP { return false; }
            w_arrs[ins.a] = 1;
        } else if op == OP_ARR_INC || op == OP_ARR_INC_FC {
            if ins.a < 0 || ins.a >= 64 { return false; }
            if ip + 1 >= e || pr.code[ip + 1].op != OP_POP { return false; }
            w_arrs[ins.a] = 1;
        } else if op == OP_ARR_OP_ASN {
            if ins.a < 0 || ins.a >= 64 { return false; }
            if ins.b != OP_ADD && ins.b != OP_SUB { return false; }
            if ip + 1 >= e || pr.code[ip + 1].op != OP_POP { return false; }
            w_arrs[ins.a] = 1;
        } else if op == OP_LOAD_ARR || op == OP_IN_ARR {
            if ins.a < 0 || ins.a >= 64 { return false; }
            r_arrs[ins.a] = 1;
        }
    }
    return true;
}

// Checks that every written scalar/array accumulator in `rt` is currently either uninitialized
// or an exact integer within `[-SAFE_INT_MAX, SAFE_INT_MAX]` (re-checked before every file!).
fn rt_monoid_state_ok(pr: const AwkProg&, rt: const AwkRt&,
                      w_vars: u8[64], w_arrs: u8[64]) -> bool {
    for v in 0..pr.vn_offs.len {
        if w_vars[v] != 0 {
            let cur = rt.vars[v];
            if cur.kind != VK_UNINIT && !(cur.kind == VK_NUM && cur.is_int
               && cur.inum >= -SAFE_INT_MAX && cur.inum <= SAFE_INT_MAX) {
                return false;
            }
        }
    }
    for i in 0..rt.arr_ctrl.len {
        if rt.arr_ctrl[i] < 128 {
            let aid = rt.arr_ids[i];
            if aid >= 0 && aid < 64 && w_arrs[aid] != 0 {
                let cv = rt.arr_vals[i];
                if cv.kind != VK_UNINIT && !(cv.kind == VK_NUM && cv.is_int
                   && cv.inum >= -SAFE_INT_MAX && cv.inum <= SAFE_INT_MAX) {
                    return false;
                }
            }
        }
    }
    return true;
}

// Verifies every main rule only performs strictly write-only additive/subtractive monoid
// updates (`(Z, +, 0)`) on accumulators and never depends on record order (`NR`/`FNR`/side effects).
fn can_par_monoid(pr: const AwkProg&, rt: const AwkRt&,
                  w_vars: u8[64]&, w_arrs: u8[64]&) -> bool {
    if pr.vn_offs.len > 64 || pr.an_offs.len > 64 { return false; }
    var r_vars: u8[64] = [0; 64];
    var r_arrs: u8[64] = [0; 64];
    for i in 0..64 { w_vars[i] = 0; w_arrs[i] = 0; }
    var has_main = false;
    for ri in 0..pr.rules.len {
        let rl = pr.rules[ri];
        if rl.is_begin || rl.is_end { continue; }
        has_main = true;
        if !check_monoid_range(pr, rl.pat_start, rl.pat_end, w_vars, r_vars, w_arrs, r_arrs) {
            return false;
        }
        if !check_monoid_range(pr, rl.act_start, rl.act_end, w_vars, r_vars, w_arrs, r_arrs) {
            return false;
        }
    }
    if !has_main { return false; }
    var any_w = false;
    for v in 0..pr.vn_offs.len {
        if w_vars[v] != 0 {
            if r_vars[v] != 0 { return false; }
            any_w = true;
        }
    }
    for a in 0..pr.an_offs.len {
        if w_arrs[a] != 0 {
            if r_arrs[a] != 0 { return false; }
            any_w = true;
        }
        // Reject if any read-only array was populated in BEGIN (workers don't clone arrays).
        if r_arrs[a] != 0 && rt.arr_len > 0 { return false; }
    }
    if !any_w { return false; }
    return rt_monoid_state_ok(pr, rt, w_vars, w_arrs);
}

// `53C-CLI-HONEST-PERF`: Verifies main rules are purely stateless filter+print (no cross-row state,
// no `NR`/`FNR`/`FILENAME`/`EXIT`, emits output via `OP_PRINT`/`OP_PRINTF`) for ordered chunk-parallel execution!
fn check_stateless_range(pr: const AwkProg&, s: i32, e: i32, has_print: bool&) -> bool {
    if s < 0 || e <= s { return true; }
    for ip in s..e {
        let ins = pr.code[ip];
        let op = ins.op;
        if op == OP_PRINT || op == OP_PRINTF {
            has_print = true;
            continue;
        }
        if op == OP_EXIT || op == OP_DEL_ARR || op == OP_FORIN_INIT || op == OP_FORIN_STEP
           || op == OP_FORIN_POP || op == OP_STORE_VAR || op == OP_STORE_ARR
           || op == OP_VAR_INC || op == OP_VAR_ADD_FC || op == OP_ARR_ADD_FC
           || op == OP_ARR_INC || op == OP_ARR_INC_FC || op == OP_ARR_OP_ASN || op == OP_LOAD_ARR || op == OP_IN_ARR {
            return false;
        }
        if op == OP_CALL_BI {
            if ins.a == BI_SPLIT || ins.a == BI_MATCH || ins.a == BI_ARR_LEN { return false; }
            if (ins.a == BI_SUB || ins.a == BI_GSUB) && ins.b == 3 && ins.c == 0 { return false; }
        } else if op == OP_LOAD_VAR {
            if ins.a <= VAR_RLENGTH && ins.a != VAR_NF && ins.a != VAR_FS && ins.a != VAR_OFS && ins.a != VAR_ORS {
                return false;
            }
        }
    }
    return true;
}

fn can_par_stateless(pr: const AwkProg&, rt: const AwkRt&) -> bool {
    if pr.vn_offs.len > 64 || rt.arr_len > 0 { return false; }
    var has_main = false;
    var has_print = false;
    for ri in 0..pr.rules.len {
        let rl = pr.rules[ri];
        if rl.is_begin || rl.is_end { continue; }
        has_main = true;
        if !check_stateless_range(pr, rl.pat_start, rl.pat_end, has_print) { return false; }
        if rl.act_start < 0 {
            has_print = true;
        } else if !check_stateless_range(pr, rl.act_start, rl.act_end, has_print) {
            return false;
        }
    }
    return has_main && has_print;
}

#if TARGET_OS != "wasi" {
    struct AwkStatelessJobMsg {
        idx:      i64 = 0,
        page_h:   u64 = 0,
        page_tot: i64 = 0,
        page_off: i64 = 0,
        page_len: i64 = 0,
        payload:  u8[>..],
    }
    struct AwkStatelessOutMsg {
        idx:     i64 = 0,
        ok:      bool = false,
        out:     u8[>..],
    }

    fn run_par_stateless_slice(prog_src: const u8[:], fs_str: const u8[:], ofs_str: const u8[:],
                               ors_str: const u8[:], subsep_str: const u8[:], init_blob: const u8[:],
                               slice: const u8[:], out_buf: u8[>..]&) -> bool {
        out_buf.clear();
        var pr = AwkProg { .. };
        if !compile_awk(prog_src, pr) { return false; }
        var res: regex::Regex[>..] = [];
        var rerr: u8[>..] = [];
        for ri in 0..pr.re_offs.len {
            let pat = pr.re_pats_buf[pr.re_offs[ri]..pr.re_offs[ri] + pr.re_lens[ri]];
            rerr.clear();
            res.push(regex::compile(pat, rerr));
            if rerr.len > 0 { return false; }
        }
        attach_prefilters(pr, res);
        var rt = AwkRt { .. };
        rt.vars.resize(pr.vn_offs.len, AwkVal { .. });
        set_var_str(rt, VAR_FS, fs_str);
        set_var_str(rt, VAR_OFS, ofs_str);
        set_var_str(rt, VAR_ORS, ors_str);
        set_var_str(rt, VAR_SUBSEP, subsep_str);
        set_var_str(rt, VAR_FILENAME, "");
        var off: i64 = 0;
        let n_init = read_i32_le(init_blob, off) as i64;
        off += 4;
        for _ in 0..n_init {
            let vid = read_i32_le(init_blob, off) as i64;
            let vk = init_blob[off + 4];
            let isi = init_blob[off + 5] != 0;
            let slen = read_i32_le(init_blob, off + 6) as i64;
            off += 10;
            if vk == VK_NUM {
                let inum = read_i64_le(init_blob, off);
                let nbits = load_le64(init_blob, off + 8);
                off += 16;
                if vid >= 0 && vid < rt.vars.len {
                    rt.vars[vid] = AwkVal { kind: VK_NUM, is_int: isi, inum: inum, num: float_text::f64_from_bits(nbits), .. };
                }
            } else {
                let sv = init_blob[off..off + slen];
                off += slen;
                if vid >= 0 && vid < rt.vars.len {
                    let so = rt.strs.len as! i32;
                    rt.strs.append(sv);
                    rt.vars[vid] = AwkVal { kind: vk, off: so, len: slen as! i32, .. };
                }
            }
        }
        var fs_res: regex::Regex[>..] = [];
        sync_fs_rt(rt, fs_res);
        process_awk_chunk(slice, pr, rt, res, fs_res, false, false);
        if rt.out.len > 0 { out_buf.append(rt.out[..]); }
        return true;
    }

    thread_fn awk_stateless_worker(reply_to: i64) {
        let job = mget<AwkStatelessJobMsg>();
        let p = job.payload[..];
        var off: i64 = 0;
        let plen = read_i32_le(p, off) as i64; off += 4;
        let prog_src = p[off..off + plen]; off += plen;
        let flen = read_i32_le(p, off) as i64; off += 4;
        let fs_str = p[off..off + flen]; off += flen;
        let oflen = read_i32_le(p, off) as i64; off += 4;
        let ofs_str = p[off..off + oflen]; off += oflen;
        let orlen = read_i32_le(p, off) as i64; off += 4;
        let ors_str = p[off..off + orlen]; off += orlen;
        let sslen = read_i32_le(p, off) as i64; off += 4;
        let subsep_str = p[off..off + sslen]; off += sslen;
        let ilen = read_i32_le(p, off) as i64; off += 4;
        let init_blob = p[off..off + ilen]; off += ilen;
        var out_b: u8[>..] = [];
        var ok = false;
        if job.page_h != 0 {
            let sp = shared_from_raw<u8>(job.page_h, job.page_tot);
            defer shared_release<u8>(sp);
            let mv = shared_view<u8>(sp);
            ok = run_par_stateless_slice(prog_src, fs_str, ofs_str, ors_str, subsep_str, init_blob, mv[job.page_off..job.page_off + job.page_len], out_b);
        } else {
            ok = run_par_stateless_slice(prog_src, fs_str, ofs_str, ors_str, subsep_str, init_blob, p[off..], out_b);
        }
        let _ = mput(reply_to, AwkStatelessOutMsg { idx: job.idx, ok: ok, out: copy(out_b) });
    }
}

fn try_run_file_par_stateless(f: const u8[:], prog_src: const u8[:], pr: const AwkProg&,
                              rt: AwkRt&, par_buf: u8[>..]&, json_out: bool) -> bool {
    #if TARGET_OS == "wasi" { return false; }
    #if TARGET_OS != "wasi" {
        let nw = min(hardware_threads(), 6);
        if nw <= 1 { return false; }
        let st, ok_st = stat(f);
        if !ok_st || st.size < 524288 || st.size > 134217728 { return false; }
        let sp, ok_mm = mmap_open_shared(f);
        defer shared_release<u8>(sp);
        var use_mm = false;
        if ok_mm {
            let mv = shared_view<u8>(sp);
            if mv.len >= 524288 && mv.len <= 134217728 { use_mm = true; }
        }
        if !use_mm {
            par_buf.clear();
            if !read_file(f, par_buf) || par_buf.len < 524288 || par_buf.len > 134217728 {
                if par_buf.len > 134217728 { par_buf.clear(); }
                return false;
            }
        }
        let src_all: const u8[:] = if use_mm { shared_view<u8>(sp) } else { par_buf[..] };
        var sl_s: i64[8] = [0; 8];
        var sl_e: i64[8] = [0; 8];
        var ns: i64 = 0;
        var cur_p: i64 = 0;
        let n = src_all.len;
        for pi in 0..nw {
            if cur_p >= n { break; }
            var end_p = n;
            if pi + 1 < nw {
                let target = ((pi + 1) * n) / nw;
                if target > cur_p && target < n {
                    let nl_off = find_byte(src_all[target..n], '\n');
                    end_p = if nl_off >= 0 { target + nl_off + 1 } else { n };
                } else {
                    let nl_off = find_byte(src_all[cur_p..n], '\n');
                    end_p = if nl_off >= 0 { cur_p + nl_off + 1 } else { n };
                }
            }
            sl_s[ns] = cur_p; sl_e[ns] = end_p; ns += 1; cur_p = end_p;
        }
        if ns <= 1 { return false; }
        var init_blob: u8[>..] = [];
        var n_init: i32 = 0;
        for v in (VAR_RLENGTH + 1)..pr.vn_offs.len {
            if rt.vars[v].kind != VK_UNINIT { n_init += 1; }
        }
        push_i32_le(init_blob, n_init);
        for v in (VAR_RLENGTH + 1)..pr.vn_offs.len {
            if rt.vars[v].kind != VK_UNINIT {
                let cv = rt.vars[v];
                push_i32_le(init_blob, v as! i32);
                init_blob.push(cv.kind);
                init_blob.push(if cv.is_int { 1 } else { 0 });
                if cv.kind == VK_NUM {
                    push_i32_le(init_blob, 0);
                    push_i64_le(init_blob, cv.inum);
                    push_i64_le(init_blob, float_text::bits_of(cv.num) as! i64);
                } else {
                    let sv = awk_str_slice(rt, "", cv);
                    push_i32_le(init_blob, sv.len as! i32);
                    init_blob.append(sv);
                }
            }
        }
        var fs_buf: u8[>..] = [];
        var ofs_buf: u8[>..] = [];
        var ors_buf: u8[>..] = [];
        var subsep_buf: u8[>..] = [];
        val_append_str(fs_buf, rt, "", rt.vars[VAR_FS]);
        val_append_str(ofs_buf, rt, "", rt.vars[VAR_OFS]);
        val_append_str(ors_buf, rt, "", rt.vars[VAR_ORS]);
        val_append_str(subsep_buf, rt, "", rt.vars[VAR_SUBSEP]);
        let fs_str: const u8[:] = fs_buf[..];
        let ofs_str: const u8[:] = ofs_buf[..];
        let ors_str: const u8[:] = ors_buf[..];
        let subsep_str: const u8[:] = subsep_buf[..];
        let reply_to = worker_id();
        var wids: i64[>..] = [];
        var pay: u8[>..] = [];
        var sent_w: i64 = 0;
        var all_ok = true;
        for k in 1..ns {
            let tid = thread_spawn(awk_stateless_worker, reply_to);
            wids.push(tid);
            pay.clear();
            push_i32_le(pay, prog_src.len as! i32); pay.append(prog_src);
            push_i32_le(pay, fs_str.len as! i32); pay.append(fs_str);
            push_i32_le(pay, ofs_str.len as! i32); pay.append(ofs_str);
            push_i32_le(pay, ors_str.len as! i32); pay.append(ors_str);
            push_i32_le(pay, subsep_str.len as! i32); pay.append(subsep_str);
            push_i32_le(pay, init_blob.len as! i32); pay.append(init_blob[..]);
            let ph: u64 = if use_mm { shared_into_raw(shared_clone(sp)) } else { 0 };
            if ph != 0 {
                if mput(tid, AwkStatelessJobMsg {
                    idx: k, page_h: ph, page_tot: n, page_off: sl_s[k], page_len: sl_e[k] - sl_s[k],
                    payload: copy(pay),
                }) { sent_w += 1; } else { shared_release<u8>(shared_from_raw<u8>(ph, n)); all_ok = false; }
            } else {
                pay.append(src_all[sl_s[k]..sl_e[k]]);
                if mput(tid, AwkStatelessJobMsg { idx: k, payload: copy(pay) }) { sent_w += 1; } else { all_ok = false; }
            }
        }
        var out0: u8[>..] = [];
        if !run_par_stateless_slice(prog_src, fs_str, ofs_str, ors_str, subsep_str, init_blob[..], src_all[sl_s[0]..sl_e[0]], out0) { all_ok = false; }
        var w_pool: u8[>..] = [];
        var w_off: i64[8] = [0; 8];
        var w_len: i64[8] = [0; 8];
        w_off[0] = 0; w_len[0] = out0.len; w_pool.append(out0[..]);
        for _ in 0..sent_w {
            let msg = mget<AwkStatelessOutMsg>();
            if !msg.ok { all_ok = false; }
            w_off[msg.idx] = w_pool.len;
            w_len[msg.idx] = msg.out.len;
            w_pool.append(msg.out[..]);
        }
        for tid in wids { thread_wait(tid); }
        if !all_ok { return false; }
        if !json_out {
            if rt.out.len > 0 { write_stdout(rt.out[..]); rt.out.clear(); }
            for k in 0..ns {
                if w_len[k] > 0 { write_stdout(w_pool[w_off[k]..w_off[k] + w_len[k]]); }
            }
        } else {
            for k in 0..ns {
                if w_len[k] > 0 { rt.out.append(w_pool[w_off[k]..w_off[k] + w_len[k]]); }
            }
        }
        return true;
    }
}

fn attach_prefilters(pr: AwkProg&, res: const regex::Regex[>..]& ) {
    for ri in 0..pr.rules.len {
        let rl = pr.rules[ri];
        if rl.is_begin || rl.is_end || rl.pat_start < 0 { continue; }
        let ps = rl.pat_start;
        let pe = rl.pat_end;
        if pe >= ps + 2 && pr.code[ps].op == OP_LOAD_FLDC && pr.code[ps].a == 0
           && pr.code[ps + 1].op == OP_MATCH && pr.code[ps + 1].a >= 0 && pr.code[ps + 1].b == 0 {
            let is_only = pe == ps + 2;
            let is_and = pe > ps + 4 && pr.code[ps + 2].op == OP_DUP
                         && pr.code[ps + 3].op == OP_JMP_FALSE && pr.code[ps + 3].a == pe
                         && pr.code[ps + 4].op == OP_POP;
            if is_only || is_and {
                let re_id = pr.code[ps + 1].a;
                var idx_r: i32 = 0;
                for re in res {
                    if idx_r == re_id {
                        if re.literal.len > 0 {
                            let loff = pr.strs_buf.len as! i32;
                            pr.strs_buf.append(re.literal);
                            pr.rules[ri].pf_kind = re.lit_anchor + 1;
                            pr.rules[ri].pf_only = is_only;
                            pr.rules[ri].pf_off = loff;
                            pr.rules[ri].pf_len = re.literal.len as! i32;
                            if is_and { pr.rules[ri].pat_start = ps + 5; }
                        }
                        break;
                    }
                    idx_r += 1;
                }
            }
        }
    }
}

struct AwkParJobMsg {
    idx:      i64  = 0,
    has_end:  bool = false,
    page_h:   u64  = 0,
    page_tot: i64  = 0,
    page_off: i64  = 0,
    page_len: i64  = 0,
    payload:  u8[>..],
}

struct AwkParOutMsg {
    idx:     i64  = 0,
    par_ok:  bool = false,
    nr:      i64  = 0,
    payload: u8[>..],
}

// Evaluates a chunk with zero-initialized write-only accumulators and verifies exact integer
// bounds (`|v| <= SAFE_INT_MAX`) for sound monoid reduction (falls back to sequential on float/overflow).
fn run_par_monoid_slice(prog_src: const u8[:], fs_str: const u8[:], init_blob: const u8[:],
                        w_vars: u8[64], w_arrs: u8[64], chunk: const u8[:], has_end: bool,
                        out_pay: u8[>..]&) -> bool, i64 {
    var pr = AwkProg { .. };
    if !compile_awk(prog_src, pr) { return false, 0; }
    var res:  regex::Regex[>..] = [];
    var rerr: u8[>..]           = [];
    for ri in 0..pr.re_offs.len {
        let pat = pr.re_pats_buf[pr.re_offs[ri]..pr.re_offs[ri] + pr.re_lens[ri]];
        rerr.clear();
        res.push(regex::compile(pat, rerr));
        if rerr.len > 0 { return false, 0; }
    }
    attach_prefilters(pr, res);

    var rt = AwkRt { .. };
    rt.vars.resize(pr.vn_offs.len, AwkVal { .. });
    set_var_str(rt, VAR_FS, fs_str);
    set_var_str(rt, VAR_OFS, " ");
    set_var_str(rt, VAR_ORS, "\n");
    set_var_str(rt, VAR_SUBSEP, "\x1c");
    set_var_str(rt, VAR_FILENAME, "");

    // Restore read-only scalar vars from BEGIN/`-v`; accumulators stay strictly 0!
    var off: i64 = 0;
    let n_init = read_i32_le(init_blob, off) as i64;
    off += 4;
    for _ in 0..n_init {
        let vid = read_i32_le(init_blob, off);
        let kind = init_blob[off + 4];
        let is_i = init_blob[off + 5] != 0;
        let slen = read_i32_le(init_blob, off + 6) as i64;
        off += 10;
        if kind == VK_NUM {
            let iv = read_i64_le(init_blob, off);
            let fbits = load_le64(init_blob, off + 8);
            off += 16;
            if vid >= 0 && vid < rt.vars.len && w_vars[vid] == 0 {
                rt.vars[vid] = AwkVal {
                    kind: VK_NUM, is_int: is_i, inum: iv, num: float_text::f64_from_bits(fbits), ..
                };
            }
        } else if kind == VK_STR || kind == VK_STRNUM {
            let sv = init_blob[off..off + slen];
            off += slen;
            if vid >= 0 && vid < rt.vars.len && w_vars[vid] == 0 {
                let so = rt.strs.len as! i32;
                rt.strs.append(sv);
                rt.vars[vid] = AwkVal { kind: kind, off: so, len: slen as! i32, .. };
            }
        }
    }
    var fs_res: regex::Regex[>..] = [];
    sync_fs_rt(rt, fs_res);

    process_awk_chunk(chunk, pr, rt, res, fs_res, has_end);
    if rt.exiting || rt.out.len > 0 { return false, 0; }

    // Verify strict integer monoid invariant across every written var and array entry.
    var n_wv: i32 = 0;
    for v in 0..pr.vn_offs.len {
        if w_vars[v] != 0 {
            let cv = rt.vars[v];
            if cv.kind == VK_UNINIT { continue; }
            if !(cv.kind == VK_NUM && cv.is_int && cv.inum >= -SAFE_INT_MAX && cv.inum <= SAFE_INT_MAX) {
                return false, 0;
            }
            n_wv += 1;
        }
    }
    var n_wa: i32 = 0;
    for i in 0..rt.arr_ctrl.len {
        if rt.arr_ctrl[i] < 128 {
            let aid = rt.arr_ids[i];
            if aid < 0 || aid >= 64 || w_arrs[aid] == 0 { return false, 0; }
            let cv = rt.arr_vals[i];
            if cv.kind == VK_UNINIT { continue; }
            if !(cv.kind == VK_NUM && cv.is_int && cv.inum >= -SAFE_INT_MAX && cv.inum <= SAFE_INT_MAX) {
                return false, 0;
            }
            n_wa += 1;
        }
    }

    // Pack `[last_line_len][last_line][n_wv][vid,inum]*[n_wa][aid,klen,key,inum]*`.
    out_pay.clear();
    push_i32_le(out_pay, rt.last_line.len as! i32);
    out_pay.append(rt.last_line[..]);
    push_i32_le(out_pay, n_wv);
    for v in 0..pr.vn_offs.len {
        if w_vars[v] != 0 && rt.vars[v].kind == VK_NUM {
            push_i32_le(out_pay, v as! i32);
            push_i64_le(out_pay, rt.vars[v].inum);
        }
    }
    push_i32_le(out_pay, n_wa);
    for i in 0..rt.arr_ctrl.len {
        if rt.arr_ctrl[i] < 128 && rt.arr_vals[i].kind == VK_NUM {
            let ks = rt.arr_keys_buf[rt.arr_k_offs[i]..rt.arr_k_offs[i] + rt.arr_k_lens[i]];
            push_i32_le(out_pay, rt.arr_ids[i]);
            push_i32_le(out_pay, ks.len as! i32);
            out_pay.append(ks);
            push_i64_le(out_pay, rt.arr_vals[i].inum);
        }
    }
    return true, rt.nr;
}

#if TARGET_OS != "wasi" {
    thread_fn awk_par_worker(reply_to: i64) {
        let job = mget<AwkParJobMsg>();
        let p = job.payload[..];
        var off: i64 = 0;
        let plen = read_i32_le(p, off) as i64;
        off += 4;
        let prog_src = p[off..off + plen];
        off += plen;
        let flen = read_i32_le(p, off) as i64;
        off += 4;
        let fs_str = p[off..off + flen];
        off += flen;
        let ilen = read_i32_le(p, off) as i64;
        off += 4;
        let init_blob = p[off..off + ilen];
        off += ilen;
        var w_vars: u8[64] = [0; 64];
        var w_arrs: u8[64] = [0; 64];
        for i in 0..64 { w_vars[i] = p[off + i]; }
        off += 64;
        for i in 0..64 { w_arrs[i] = p[off + i]; }
        off += 64;
        var out_pay: u8[>..] = [];
        var ok = false;
        var nr: i64 = 0;
        if job.page_h != 0 {
            let sp = shared_from_raw<u8>(job.page_h, job.page_tot);
            defer shared_release<u8>(sp);
            let mv = shared_view<u8>(sp);
            let chunk = mv[job.page_off..job.page_off + job.page_len];
            ok, nr = run_par_monoid_slice(prog_src, fs_str, init_blob, w_vars, w_arrs,
                                          chunk, job.has_end, out_pay);
        } else {
            let chunk = p[off..];
            ok, nr = run_par_monoid_slice(prog_src, fs_str, init_blob, w_vars, w_arrs,
                                          chunk, job.has_end, out_pay);
        }
        let _ = mput(reply_to, AwkParOutMsg {
            idx: job.idx, par_ok: ok, nr: nr, payload: copy(out_pay),
        });
    }
}

fn try_run_file_par_monoid(f: const u8[:], prog_src: const u8[:], pr: const AwkProg&,
                           rt: AwkRt&, w_vars: u8[64], w_arrs: u8[64], has_end: bool,
                           par_buf: u8[>..]&) -> bool {
    #if TARGET_OS == "wasi" {
        return false;
    }
    #if TARGET_OS != "wasi" {
        // Re-check accumulator state before every file so earlier float/overflowed files are never clobbered.
        if !rt_monoid_state_ok(pr, rt, w_vars, w_arrs) { return false; }
        let nw = min(hardware_threads(), 6);
        if nw <= 1 { return false; }
        let st, ok_st = stat(f);
        // Cap whole-file parallel load at 128 MiB to preserve O(1) streaming RSS and safe i32 field offsets.
        if !ok_st || st.size < 524288 || st.size > 134217728 { return false; }

        // CP-169a: Zero-copy single-file `mmap_open_shared` + `shared_clone` (eliminates 22.5 MiB copy!).
        let sp, ok_mm = mmap_open_shared(f);
        defer shared_release<u8>(sp);
        var use_mm = false;
        if ok_mm {
            let mv = shared_view<u8>(sp);
            if mv.len >= 524288 && mv.len <= 134217728 { use_mm = true; }
        }
        if !use_mm {
            par_buf.clear();
            if !read_file(f, par_buf) {
                par_buf.clear();
                return false;
            }
            if par_buf.len < 524288 || par_buf.len > 134217728 {
                if par_buf.len > 134217728 { par_buf.clear(); }
                return false;
            }
        }
        let src_all: const u8[:] = if use_mm { shared_view<u8>(sp) } else { par_buf[..] };

        var sl_s: i64[8] = [0; 8];
        var sl_e: i64[8] = [0; 8];
        var ns:   i64    = 0;
        var cur_p: i64 = 0;
        let n = src_all.len;
        for pi in 0..nw {
            if cur_p >= n { break; }
            var end_p = n;
            if pi + 1 < nw {
                let target = ((pi + 1) * n) / nw;
                if target > cur_p && target < n {
                    let nl_off = find_byte(src_all[target..n], '\n');
                    end_p = if nl_off >= 0 { target + nl_off + 1 } else { n };
                } else {
                    let nl_off = find_byte(src_all[cur_p..n], '\n');
                    end_p = if nl_off >= 0 { cur_p + nl_off + 1 } else { n };
                }
            }
            sl_s[ns] = cur_p;
            sl_e[ns] = end_p;
            ns += 1;
            cur_p = end_p;
        }
        if ns <= 1 { return false; }

        // Pack read-only scalar vars (after BEGIN/`-v`, excluding accumulators & built-ins).
        var init_blob: u8[>..] = [];
        var n_init: i32 = 0;
        for v in (VAR_RLENGTH + 1)..pr.vn_offs.len {
            if w_vars[v] == 0 && rt.vars[v].kind != VK_UNINIT { n_init += 1; }
        }
        push_i32_le(init_blob, n_init);
        for v in (VAR_RLENGTH + 1)..pr.vn_offs.len {
            if w_vars[v] == 0 && rt.vars[v].kind != VK_UNINIT {
                let cv = rt.vars[v];
                push_i32_le(init_blob, v as! i32);
                init_blob.push(cv.kind);
                init_blob.push(if cv.is_int { 1 } else { 0 });
                if cv.kind == VK_NUM {
                    push_i32_le(init_blob, 0);
                    push_i64_le(init_blob, cv.inum);
                    push_i64_le(init_blob, float_text::bits_of(cv.num) as! i64);
                } else {
                    let sv = awk_str_slice(rt, "", cv);
                    push_i32_le(init_blob, sv.len as! i32);
                    init_blob.append(sv);
                }
            }
        }
        var fs_buf: u8[>..] = [];
        val_append_str(fs_buf, rt, "", rt.vars[VAR_FS]);
        let fs_str: const u8[:] = fs_buf[..];

        // `53C-CLI-HONEST-PERF`: 4 KiB / first-8-lines early float probe before spawning workers!
        var probe_end: i64 = 0;
        var probe_lines: i64 = 0;
        let probe_lim = min(n, 4096);
        while probe_end < probe_lim && probe_lines < 8 {
            let nl_p = find_byte(src_all[probe_end..probe_lim], '\n');
            if nl_p < 0 { probe_end = probe_lim; break; }
            probe_end += nl_p + 1;
            probe_lines += 1;
        }
        if probe_end > 0 {
            var probe_out: u8[>..] = [];
            let ok_pr, _ = run_par_monoid_slice(prog_src, fs_str, init_blob[..], w_vars, w_arrs,
                                                src_all[..probe_end], false, probe_out);
            if !ok_pr { return false; }
        }

        let reply_to = worker_id();
        var wids: i64[>..] = [];
        var pay:  u8[>..]  = [];
        var sent_w: i64 = 0;
        var all_ok = true;
        for k in 1..ns {
            let tid = thread_spawn(awk_par_worker, reply_to);
            wids.push(tid);
            pay.clear();
            push_i32_le(pay, prog_src.len as! i32);
            pay.append(prog_src);
            push_i32_le(pay, fs_str.len as! i32);
            pay.append(fs_str);
            push_i32_le(pay, init_blob.len as! i32);
            pay.append(init_blob[..]);
            for i in 0..64 { pay.push(w_vars[i]); }
            for i in 0..64 { pay.push(w_arrs[i]); }
            let ph: u64 = if use_mm { shared_into_raw(shared_clone(sp)) } else { 0 };
            if ph != 0 {
                if mput(tid, AwkParJobMsg {
                    idx: k, has_end: has_end && (k == ns - 1),
                    page_h: ph, page_tot: n, page_off: sl_s[k], page_len: sl_e[k] - sl_s[k],
                    payload: copy(pay),
                }) {
                    sent_w += 1;
                } else {
                    shared_release<u8>(shared_from_raw<u8>(ph, n));
                    all_ok = false;
                }
            } else {
                pay.append(src_all[sl_s[k]..sl_e[k]]);
                if mput(tid, AwkParJobMsg {
                    idx: k, has_end: has_end && (k == ns - 1), payload: copy(pay),
                }) {
                    sent_w += 1;
                } else {
                    all_ok = false;
                }
            }
        }
        var pay0: u8[>..] = [];
        let ok0, nr0 = run_par_monoid_slice(prog_src, fs_str, init_blob[..], w_vars, w_arrs,
                                            src_all[sl_s[0]..sl_e[0]], false, pay0);
        if !ok0 { all_ok = false; }
        var w_pool: u8[>..] = [];
        var w_off:  i64[8]  = [0; 8];
        var w_len:  i64[8]  = [0; 8];
        var w_nr:   i64[8]  = [0; 8];
        w_off[0] = 0;
        w_len[0] = pay0.len;
        w_nr[0] = nr0;
        w_pool.append(pay0[..]);
        for _ in 0..sent_w {
            let msg = mget<AwkParOutMsg>();
            let k = msg.idx;
            if !msg.par_ok { all_ok = false; }
            w_nr[k] = msg.nr;
            w_off[k] = w_pool.len;
            w_len[k] = msg.payload.len;
            w_pool.append(msg.payload[..]);
        }
        for tid in wids { thread_wait(tid); }
        if !all_ok { return false; }

        // Dry-run merge overflow check before mutating `rt` (fail-closed -> sequential fallback!).
        var var_sums: i64[64] = [0; 64];
        var var_hit:  u8[64]  = [0; 64];
        for v in 0..pr.vn_offs.len {
            if w_vars[v] != 0 && rt.vars[v].kind == VK_NUM {
                var_sums[v] = rt.vars[v].inum;
                var_hit[v] = 1;
            }
        }
        var m_rt = AwkRt { .. };
        for i in 0..rt.arr_ctrl.len {
            if rt.arr_ctrl[i] < 128 {
                let aid = rt.arr_ids[i];
                if aid >= 0 && aid < 64 && w_arrs[aid] != 0 && rt.arr_vals[i].kind == VK_NUM {
                    let ks = rt.arr_keys_buf[rt.arr_k_offs[i]..rt.arr_k_offs[i] + rt.arr_k_lens[i]];
                    let ms = arr_slot(m_rt, aid, ks, true);
                    m_rt.arr_vals[ms] = rt.arr_vals[i];
                }
            }
        }
        var total_nr: i64 = 0;
        var last_off: i64 = 0;
        var last_len: i64 = 0;
        for k in 0..ns {
            total_nr += w_nr[k];
            let p = w_pool[w_off[k]..w_off[k] + w_len[k]];
            var off: i64 = 0;
            let lll = read_i32_le(p, off) as i64;
            off += 4;
            if k == ns - 1 {
                last_off = w_off[k] + off;
                last_len = lll;
            }
            off += lll;
            let n_wv = read_i32_le(p, off) as i64;
            off += 4;
            for _ in 0..n_wv {
                let vid = read_i32_le(p, off);
                let delta = read_i64_le(p, off + 4);
                off += 12;
                let s = var_sums[vid] + delta;
                if s < -SAFE_INT_MAX || s > SAFE_INT_MAX { return false; }
                var_sums[vid] = s;
                var_hit[vid] = 1;
            }
            let n_wa = read_i32_le(p, off) as i64;
            off += 4;
            for _ in 0..n_wa {
                let aid = read_i32_le(p, off);
                let klen = read_i32_le(p, off + 4) as i64;
                off += 8;
                let ks = p[off..off + klen];
                off += klen;
                let delta = read_i64_le(p, off);
                off += 8;
                let ms = arr_slot(m_rt, aid, ks, true);
                let base = if m_rt.arr_vals[ms].kind == VK_NUM { m_rt.arr_vals[ms].inum } else { 0 };
                let s = base + delta;
                if s < -SAFE_INT_MAX || s > SAFE_INT_MAX { return false; }
                m_rt.arr_vals[ms] = AwkVal { kind: VK_NUM, is_int: true, inum: s, num: s, .. };
            }
        }

        // All checks passed: commit merged monoid deltas into `rt`!
        for v in 0..pr.vn_offs.len {
            if w_vars[v] != 0 && var_hit[v] != 0 {
                let s = var_sums[v];
                rt.vars[v] = AwkVal { kind: VK_NUM, is_int: true, inum: s, num: s, .. };
            }
        }
        for i in 0..m_rt.arr_ctrl.len {
            if m_rt.arr_ctrl[i] < 128 {
                let ks = m_rt.arr_keys_buf[m_rt.arr_k_offs[i]..m_rt.arr_k_offs[i] + m_rt.arr_k_lens[i]];
                let ds = arr_slot(rt, m_rt.arr_ids[i], ks, true);
                rt.arr_vals[ds] = m_rt.arr_vals[i];
            }
        }
        rt.nr += total_nr;
        rt.fnr = total_nr;
        if has_end && total_nr > 0 {
            rt.last_line.clear();
            rt.last_line.append(w_pool[last_off..last_off + last_len]);
        }
        return true;
    }
}

fn drain_chunk_lines(fbuf: u8[>..]&, carry: u8[>..]&, is_eof: bool, pr: const AwkProg&,
                     rt: AwkRt&, res: regex::Regex[>..]&, fs_res: regex::Regex[>..]&, save_last: bool) {
    if is_eof {
        if fbuf.len > 0 {
            process_awk_chunk(fbuf[..], pr, rt, res, fs_res, save_last);
            fbuf.clear();
        }
        return;
    }
    let last_nl = rfind_byte(fbuf[..], '\n');
    if last_nl >= 0 {
        let cut = last_nl + 1;
        process_awk_chunk(fbuf[..cut], pr, rt, res, fs_res, save_last);
        if rt.exiting { return; }
        carry.clear();
        if cut < fbuf.len { carry.append(fbuf[cut..]); }
        fbuf.clear();
        if carry.len > 0 { fbuf.append(carry[..]); }
    }
}

fn print_help() {
    write_stdout("gawk — pure-Goose fast POSIX-subset streaming text/field processor (Phase 32C)\nUsage: gawk [OPTIONS] 'PROGRAM' [FILE...]\nOptions:\n  -F fs                     Field separator (char, whitespace, or regex)\n  -v var=val                Assign variable before BEGIN\n  -f progfile               Read AWK program from file\n");
}

fn main() {
    let av = args();
    var fs_arg: u8[>..] = [];
    var has_fs = false;
    var prog_src: u8[>..] = [];
    var has_prog = false;
    var v_names: (const u8[:])[>..] = [];
    var v_vals:  (const u8[:])[>..] = [];
    var files:   (const u8[:])[>..] = [];
    var end_flags = false;
    var json_out = false;

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        i += 1;
        if !end_flags && a == "--" { end_flags = true; continue; }
        if !end_flags {
            let cf = cli::parse_common_flag(a);
            if cf == cli::CommonFlag.Help { print_help(); exit(0); }
            if cf == cli::CommonFlag.FormatJson { json_out = true; continue; }
            if cf == cli::CommonFlag.FormatText { json_out = false; continue; }
        }
        if !end_flags && a.len >= 2 && a[0] == '-' {
            let c = a[1];
            if c == 'F' {
                let val = if a.len > 2 { a[2..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                fs_arg.clear();
                fs_arg.append(val);
                has_fs = true;
            } else if c == 'v' {
                let val = if a.len > 2 { a[2..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                let eq = find_byte(val, '=');
                if eq <= 0 { write_stderr("gawk: -v requires var=val\n"); exit(2); }
                v_names.push(val[..eq]);
                v_vals.push(val[eq + 1..]);
            } else if c == 'f' {
                let fp = if a.len > 2 { a[2..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                prog_src.clear();
                if fp.len == 0 || !read_file(fp, prog_src) {
                    write_stderr("gawk: cannot read -f program file\n");
                    exit(2);
                }
                has_prog = true;
            } else {
                write_stderr(str("gawk: unknown option: ", a, "\n")[..]);
                exit(2);
            }
            continue;
        }
        if !has_prog {
            prog_src.append(a);
            has_prog = true;
        } else {
            files.push(a);
        }
    }

    if !has_prog { print_help(); exit(2); }

    var pr = AwkProg { .. };
    if !compile_awk(prog_src[..], pr) {
        write_stderr("gawk: syntax error in program\n");
        exit(2);
    }

    // Pre-compile all regex literals once.
    var res:  regex::Regex[>..] = [];
    var rerr: u8[>..]           = [];
    for ri in 0..pr.re_offs.len {
        let pat = pr.re_pats_buf[pr.re_offs[ri]..pr.re_offs[ri] + pr.re_lens[ri]];
        rerr.clear();
        res.push(regex::compile(pat, rerr));
        if rerr.len > 0 { write_stderr(str("gawk: regex error: ", rerr[..], "\n")[..]); exit(2); }
    }

    // Attach inline literal/prefix/suffix prefilters for rules starting with `/regex/`.
    attach_prefilters(pr, res);

    var rt = AwkRt { .. };
    rt.vars.resize(pr.vn_offs.len, AwkVal { .. });
    set_var_str(rt, VAR_FS, if has_fs { fs_arg[..] } else { " " });
    set_var_str(rt, VAR_OFS, " ");
    set_var_str(rt, VAR_ORS, "\n");
    set_var_str(rt, VAR_SUBSEP, "\x1c");
    set_var_str(rt, VAR_FILENAME, "");
    var fs_res: regex::Regex[>..] = [];
    for vi in 0..v_names.len {
        let vid = ap_add_var(pr, v_names[vi]);
        if vid >= rt.vars.len { rt.vars.resize(vid + 1, AwkVal { .. }); }
        let off = rt.strs.len as! i32;
        rt.strs.append(v_vals[vi]);
        let vv = AwkVal { kind: VK_STRNUM, off: off, len: v_vals[vi].len as! i32, .. };
        rt_store_var(rt, "", pr, fs_res, vid, vv);
    }
    sync_fs_rt(rt, fs_res);

    // Run BEGIN rules.
    var has_main_rules = false;
    var has_end_rules = false;
    for ri in 0..pr.rules.len {
        let rl = pr.rules[ri];
        if rl.is_begin {
            exec_range(pr, rt, "", res, fs_res, rl.act_start, rl.act_end);
            if rt.exiting { break; }
        } else if rl.is_end {
            has_end_rules = true;
        } else {
            has_main_rules = true;
        }
    }
    // Re-sync FS in case BEGIN modified FS.
    sync_fs_rt(rt, fs_res);

    // Process input files / stdin in streaming 256 KiB chunks (or parallel @monoid on >= 512 KiB files!).
    if !rt.exiting && (has_main_rules || has_end_rules) {
        if files.len == 0 && (has_main_rules || !is_tty(0)) { files.push("-"); }
        var par_w_vars: u8[64] = [0; 64];
        var par_w_arrs: u8[64] = [0; 64];
        let par_elig = has_main_rules && can_par_monoid(pr, rt, par_w_vars, par_w_arrs);
        let par_stateless = !par_elig && has_main_rules && !has_end_rules && can_par_stateless(pr, rt);
        var fbuf:  u8[>..] = [];
        var carry: u8[>..] = [];
        for f in files {
            if rt.exiting { break; }
            rt.fnr = 0;
            fbuf.clear();
            carry.clear();
            if f == "-" {
                set_var_str(rt, VAR_FILENAME, "");
                loop {
                    let got = read_stdin(fbuf, 262144);
                    drain_chunk_lines(fbuf, carry, !got, pr, rt, res, fs_res, has_end_rules);
                    if !got || rt.exiting { break; }
                }
            } else {
                set_var_str(rt, VAR_FILENAME, f);
                if par_elig && try_run_file_par_monoid(f, prog_src[..], pr, rt, par_w_vars, par_w_arrs,
                                                       has_end_rules, fbuf) {
                    continue;
                }
                if par_stateless && try_run_file_par_stateless(f, prog_src[..], pr, rt, fbuf, json_out) {
                    continue;
                }
                if fbuf.len > 0 {
                    // Already read into `fbuf` during parallel float/overflow fallback: execute sequentially!
                    process_awk_chunk(fbuf[..], pr, rt, res, fs_res, has_end_rules);
                    fbuf.clear();
                    continue;
                }
                var fh, ok_f = open_file(f, FILE_READ);
                if !ok_f {
                    let _ = close_file(fh);
                    write_stderr(str("gawk: cannot open ", f, "\n")[..]);
                    exit(2);
                }
                loop {
                    let nr = file_read(fh, fbuf, 2097152);
                    drain_chunk_lines(fbuf, carry, nr <= 0, pr, rt, res, fs_res, has_end_rules);
                    if nr <= 0 || rt.exiting { break; }
                }
                let _ = close_file(fh);
            }
        }
    }

    // Run END rules with last input record preserved in `$0` / `NF` (POSIX AWK semantics, 0 OOB!).
    if has_end_rules {
        rt.exiting = false;
        rt.line_strs.clear();
        rt.line_strs.append(rt.last_line[..]);
        rt.line_off = 0;
        rt.line_len = rt.last_line.len;
        rt.line_dirty = true;
        rt.fields_ok = false;
        rt.nf = 0;
        rt.stack.clear();
        rt.iters.clear();
        for ri in 0..pr.rules.len {
            let rl = pr.rules[ri];
            if rl.is_end {
                exec_range(pr, rt, "", res, fs_res, rl.act_start, rl.act_end);
                if rt.exiting { break; }
            }
        }
    }

    if rt.out.len > 0 {
        if json_out {
            var jout: u8[>..] = [];
            var p: i64 = 0;
            while p < rt.out.len {
                let nl = find_byte(rt.out[p..], '\n');
                let end = if nl < 0 { rt.out.len } else { p + nl };
                jout.append("{\"line\":");
                json::format_string(jout, rt.out[p..end]);
                jout.append("}\n");
                p = if nl < 0 { rt.out.len } else { end + 1 };
            }
            write_stdout(jout[..]);
        } else {
            write_stdout(rt.out[..]);
        }
    }
    exit(rt.exit_code);
}
