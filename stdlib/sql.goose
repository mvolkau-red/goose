// Roux-style compile-time `STRICT` SQLite query checker + safe parameterized
// value-level `sql"""..."""` DSL.
//
// Tier 1 (value-level):
//   let q = sql"""SELECT id, name FROM users WHERE id = ${uid}""";
//   Builds a parameterized SqlQuery (`SELECT ... WHERE id = ?1`) with static
//   `@const_check` rejecting raw string-concatenation/multi-statement injection.
//
// Tier 2 (comptime `#insert #run sql::define_query(...)` or `#sql"""..."""`):
//   Parses `CREATE TABLE ... (...) STRICT;` from `#import_file "schema.sql" as schema;`,
//   validates every table & column name at compile time (reporting errors at the
//   caller's file/line via `comptime::fail`), and emits a typed Goose row struct
//   + query metadata function.

import std;
import comptime;

namespace sql;

root struct SqlQuery {
    text:        u8[>..]  = [],
    param_count: i64      = 0,
    param_buf:   u8[>..]  = [],
    param_off:   i64[>..] = [],
    param_len:   i64[>..] = [],
}

pure fn has_semicolon_injection(s: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < s.len {
        if s[i] == ';' {
            var j = i + 1;
            while j < s.len && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n') { j += 1; }
            if j < s.len { return true; }
        }
        i += 1;
    }
    return false;
}

@const_check
pure fn check_quote(s: const u8[:]) -> bool {
    return s.len > 0 && !has_semicolon_injection(s);
}

@const_check
pure fn check_segments(segs: (const u8[:])[:]) -> bool {
    for seg in segs {
        if has_semicolon_injection(seg) { return false; }
    }
    return segs.len > 0;
}

fn from_quote(s: const u8[:], out: SqlQuery&) {
    out.text.clear();
    out.text.append(s);
    out.param_count = 0;
    out.param_buf.clear();
    out.param_off.clear();
    out.param_len.clear();
}

fn push_param_str(out: SqlQuery&, val: const u8[:]) {
    let off = out.param_buf.len;
    out.param_buf.append(val);
    out.param_off.push(off);
    out.param_len.push(val.len);
    out.param_count += 1;
}

fn push_param<T>(out: SqlQuery&, val: T) {
    let off = out.param_buf.len;
    format(out.param_buf, val);
    out.param_off.push(off);
    out.param_len.push(out.param_buf.len - off);
    out.param_count += 1;
}

fn from_interpolation<H>(segs: (const u8[:])[:], holes: H) -> u8[>..] {
    var sql_out: u8[>..] = [];
    var idx:     i64     = 0;
    const for <N, A> in fields<H> {
        sql_out.append(segs[idx]);
        format(sql_out, "?", idx + 1);
        idx += 1;
    }
    if idx < segs.len { sql_out.append(segs[idx]); }
    return sql_out;
}

// ------------------------------------------------------------------
// Compile-time STRICT SQLite schema parser & typed query generator
// ------------------------------------------------------------------

pure fn is_ident_c(c: u8) -> bool {
    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

root struct Schema {
    buf:          u8[>..]  = [],
    tbl_off:      i64[>..] = [],
    tbl_len:      i64[>..] = [],
    col_tbl:      i64[>..] = [],
    col_name_off: i64[>..] = [],
    col_name_len: i64[>..] = [],
    col_ty_off:   i64[>..] = [],
    col_ty_len:   i64[>..] = [],
}

fn add_word(sc: Schema&, s: const u8[:]) -> i64, i64 {
    let off = sc.buf.len;
    sc.buf.append(s);
    return off, s.len;
}

fn next_tok(s: const u8[:], p: i64&) -> i64, i64 {
    while p < s.len {
        if is_space(s[p]) { p += 1; continue; }
        if s[p] == '-' && p + 1 < s.len && s[p + 1] == '-' {
            let nl = find_byte(s[p..], '\n');
            p = if nl < 0 { s.len } else { p + nl };
            continue;
        }
        break;
    }
    if p >= s.len { return p, p; }
    let a = p;
    if s[p] == '\'' {
        p += 1;
        while p < s.len {
            if s[p] == '\'' {
                p += 1;
                if p < s.len && s[p] == '\'' { p += 1; continue; }
                break;
            }
            p += 1;
        }
        return a, p;
    }
    if is_ident_c(s[p]) {
        while p < s.len && is_ident_c(s[p]) { p += 1; }
        return a, p;
    }
    p += 1;
    return a, p;
}

fn parse_schema(schema_sql: const u8[:], sc: Schema&, file: const u8[:], line: i64) {
    var p: i64 = 0;
    loop {
        let a, b = next_tok(schema_sql, p);
        if a == b { break; }
        if !eq_ignore_ascii_case(schema_sql[a..b], "CREATE") { continue; }
        let a2, b2 = next_tok(schema_sql, p);
        if !eq_ignore_ascii_case(schema_sql[a2..b2], "TABLE") { continue; }
        let ta, tb = next_tok(schema_sql, p);
        if ta == tb { fail("sql: expected table name after CREATE TABLE", file, line); }
        let toff, tlen = add_word(sc, schema_sql[ta..tb]);
        let tid = sc.tbl_off.len;
        sc.tbl_off.push(toff);
        sc.tbl_len.push(tlen);
        let lp_a, lp_b = next_tok(schema_sql, p);
        if lp_a == lp_b || schema_sql[lp_a] != '(' {
            fail("sql: expected '(' after table name", file, line);
        }
        // Parse column definitions until matching ')'.
        loop {
            let ca, cb = next_tok(schema_sql, p);
            if ca == cb || schema_sql[ca] == ')' { break; }
            let cname = schema_sql[ca..cb];
            // Skip table-level constraints (PRIMARY, UNIQUE, FOREIGN, CHECK).
            if eq_ignore_ascii_case(cname, "PRIMARY") || eq_ignore_ascii_case(cname, "UNIQUE")
                || eq_ignore_ascii_case(cname, "FOREIGN") || eq_ignore_ascii_case(cname, "CHECK") {
                var depth: i64 = 0;
                loop {
                    let xa, xb = next_tok(schema_sql, p);
                    if xa == xb { break; }
                    if schema_sql[xa] == '(' { depth += 1; }
                    else if schema_sql[xa] == ')' {
                        if depth == 0 { p = xa; break; }
                        depth -= 1;
                    } else if schema_sql[xa] == ',' && depth == 0 { break; }
                }
                continue;
            }
            let tya, tyb = next_tok(schema_sql, p);
            if tya == tyb { fail("sql: expected column type", file, line); }
            let tyn = schema_sql[tya..tyb];
            if !eq_ignore_ascii_case(tyn, "INTEGER") && !eq_ignore_ascii_case(tyn, "INT")
                && !eq_ignore_ascii_case(tyn, "REAL") && !eq_ignore_ascii_case(tyn, "TEXT")
                && !eq_ignore_ascii_case(tyn, "BLOB") {
                fail(str("sql: non-STRICT SQLite column type `", tyn, "` on column `", cname, "`"), file, line);
            }
            let coff, clen = add_word(sc, cname);
            let tyoff, tylen = add_word(sc, tyn);
            sc.col_tbl.push(tid);
            sc.col_name_off.push(coff);
            sc.col_name_len.push(clen);
            sc.col_ty_off.push(tyoff);
            sc.col_ty_len.push(tylen);
            // Skip column modifiers up to ',' or ')'.
            var depth: i64 = 0;
            loop {
                let xa, xb = next_tok(schema_sql, p);
                if xa == xb { break; }
                if schema_sql[xa] == '(' { depth += 1; }
                else if schema_sql[xa] == ')' {
                    if depth == 0 { p = xa; break; }
                    depth -= 1;
                } else if schema_sql[xa] == ',' && depth == 0 { break; }
            }
        }
        // Require STRICT before ';'.
        var is_strict = false;
        loop {
            let xa, xb = next_tok(schema_sql, p);
            if xa == xb || schema_sql[xa] == ';' { break; }
            if eq_ignore_ascii_case(schema_sql[xa..xb], "STRICT") { is_strict = true; }
        }
        if !is_strict {
            fail(str("sql: table `", sc.buf[toff..toff + tlen], "` must be declared STRICT"), file, line);
        }
    }
}

fn find_table(sc: Schema&, name: const u8[:]) -> i64 {
    for i in 0..sc.tbl_off.len {
        let off = sc.tbl_off[i];
        let n = sc.tbl_len[i];
        if eq_ignore_ascii_case(sc.buf[off..off + n], name) { return i; }
    }
    return -1;
}

fn find_col(sc: Schema&, tid: i64, name: const u8[:]) -> i64 {
    for i in 0..sc.col_tbl.len {
        if sc.col_tbl[i] != tid { continue; }
        let off = sc.col_name_off[i];
        let n = sc.col_name_len[i];
        if eq_ignore_ascii_case(sc.buf[off..off + n], name) { return i; }
    }
    return -1;
}

pure fn goose_type_of(sql_ty: const u8[:]) -> const u8[:] {
    if eq_ignore_ascii_case(sql_ty, "INTEGER") || eq_ignore_ascii_case(sql_ty, "INT") { return "i64"; }
    if eq_ignore_ascii_case(sql_ty, "REAL") { return "f64"; }
    return "const u8[:]";
}

// Validates a SELECT query against `schema_sql` at compile time and emits:
//   struct <RowType> { <col>: <goose_type>, ... }
//   pure fn <query_name>_sql() -> const u8[:] { return "<query_sql>"; }
fn define_query(query_name: const u8[:], row_type: const u8[:], schema_sql: const u8[:],
                query_sql: const u8[:], file: const u8[:] = "<sql>", line: i64 = 1) {
    var sc = Schema { .. };
    parse_schema(schema_sql, sc, file, line);

    var p: i64 = 0;
    let kw_a, kw_b = next_tok(query_sql, p);
    if !eq_ignore_ascii_case(query_sql[kw_a..kw_b], "SELECT") {
        fail("sql: define_query expects a SELECT statement", file, line);
    }
    // Collect selected column names until FROM.
    var sel_a: i64[>..] = [];
    var sel_b: i64[>..] = [];
    var select_star = false;
    loop {
        let ca, cb = next_tok(query_sql, p);
        if ca == cb { fail("sql: expected FROM in SELECT", file, line); }
        let tok = query_sql[ca..cb];
        if eq_ignore_ascii_case(tok, "FROM") { break; }
        if tok == "," { continue; }
        if tok == "*" { select_star = true; continue; }
        sel_a.push(ca);
        sel_b.push(cb);
    }
    let ta, tb = next_tok(query_sql, p);
    if ta == tb { fail("sql: expected table name after FROM", file, line); }
    let tname = query_sql[ta..tb];
    let tid = find_table(sc, tname);
    if tid < 0 {
        fail(str("sql: unknown table `", tname, "`"), file, line);
    }

    // Validate WHERE / ORDER BY identifiers (skip operators, string/number literals, :params, keywords).
    loop {
        let xa, xb = next_tok(query_sql, p);
        if xa == xb { break; }
        let tok = query_sql[xa..xb];
        if tok.len > 0 && tok[0] == '\'' { continue; }
        if tok == ":" {
            let _, _ = next_tok(query_sql, p);
            continue;
        }
        if tok == "?" {
            if p < query_sql.len && query_sql[p] >= '0' && query_sql[p] <= '9' {
                let _, _ = next_tok(query_sql, p);
            }
            continue;
        }
        if eq_ignore_ascii_case(tok, "WHERE") || eq_ignore_ascii_case(tok, "AND") || eq_ignore_ascii_case(tok, "OR")
            || eq_ignore_ascii_case(tok, "ORDER") || eq_ignore_ascii_case(tok, "BY")
            || eq_ignore_ascii_case(tok, "ASC") || eq_ignore_ascii_case(tok, "DESC")
            || eq_ignore_ascii_case(tok, "LIMIT") || eq_ignore_ascii_case(tok, "OFFSET")
            || eq_ignore_ascii_case(tok, "IS") || eq_ignore_ascii_case(tok, "NOT")
            || eq_ignore_ascii_case(tok, "NULL") {
            continue;
        }
        if tok.len > 0 && is_ident_c(tok[0]) && !(tok[0] >= '0' && tok[0] <= '9') {
            if find_col(sc, tid, tok) < 0 {
                fail(str("sql: unknown column `", tok, "` in table `", tname, "`"), file, line);
            }
        }
    }

    // Emit typed row struct + SQL accessor.
    var code: u8[>..] = [];
    format(code, "struct ", row_type, " {\n");
    if select_star {
        for i in 0..sc.col_tbl.len {
            if sc.col_tbl[i] != tid { continue; }
            let cn = sc.buf[sc.col_name_off[i]..sc.col_name_off[i] + sc.col_name_len[i]];
            let ty = sc.buf[sc.col_ty_off[i]..sc.col_ty_off[i] + sc.col_ty_len[i]];
            format(code, "    ", cn, ": ", goose_type_of(ty), ",\n");
        }
    } else {
        for i in 0..sel_a.len {
            let cn = query_sql[sel_a[i]..sel_b[i]];
            let cid = find_col(sc, tid, cn);
            if cid < 0 {
                fail(str("sql: unknown selected column `", cn, "` in table `", tname, "`"), file, line);
            }
            let ty = sc.buf[sc.col_ty_off[cid]..sc.col_ty_off[cid] + sc.col_ty_len[cid]];
            format(code, "    ", cn, ": ", goose_type_of(ty), ",\n");
        }
    }
    format(code, "}\npure fn ", query_name, "_sql() -> const u8[:] { return \"");
    for i in 0..query_sql.len {
        let c = query_sql[i];
        if c == '"' || c == '\\' { code.push('\\'); code.push(c); }
        else if c == '\n' { code.append("\\n"); }
        else if c == '\r' { code.append("\\r"); }
        else if c == '\t' { code.append("\\t"); }
        else { code.push(c); }
    }
    code.append("\"; }\n");
    emit(code);
}
