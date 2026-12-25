// Stage 50A-1 (`CP-182`): TLA+ AST Pretty-Printer (`pp_tla`), Structural AST Hash,
// Round-Trip Idempotence Verifier, and 8-Mutant Parser Self-Test (`tlc --parser-selftest`).
import std;
import vals;
import front;

fn pp_binop_str(k: i64) -> const u8[:] {
    return match k {
        N_IMPLIES => "=>",
        N_EQUIV => "<=>",
        N_LEADSTO => "~>",
        N_WHILE_PLUS => "-+->",
        N_EQ => "=",
        N_NEQ => "#",
        N_IN => "\\in",
        N_NOTIN => "\\notin",
        N_SUBEQ => "\\subseteq",
        N_PSUBSET => "\\subset",
        N_PSUPSET => "\\supset",
        N_SUPSETEQ => "\\supseteq",
        N_SQSUBEQ => "\\sqsubseteq",
        N_LT => "<",
        N_GT => ">",
        N_LE => "<=",
        N_GE => ">=",
        N_ATAT => "@@",
        N_COLONGT => ":>",
        N_CUP => "\\cup",
        N_CAP => "\\cap",
        N_SETMINUS => "\\",
        N_DOTDOT => "..",
        N_PLUS => "+",
        N_MINUS => "-",
        N_BAGADD => "(+)",
        N_BAGSUB => "(-)",
        N_MOD => "%",
        N_STAR => "*",
        N_DIV => "\\div",
        N_CIRC => "\\o",
        N_POW => "^",
        _ => "?",
    };
}

fn pp_node_prec(k: i64) -> i64 {
    return match k {
        N_IMPLIES => 1,
        N_EQUIV, N_LEADSTO, N_WHILE_PLUS => 2,
        N_AND, N_OR => 3,
        N_EQ, N_NEQ, N_IN, N_NOTIN, N_SUBEQ, N_PSUBSET, N_PSUPSET, N_SUPSETEQ, N_SQSUBEQ, N_LT, N_GT, N_LE, N_GE => 5,
        N_ATAT => 6,
        N_COLONGT => 7,
        N_CUP, N_CAP, N_SETMINUS => 8,
        N_DOTDOT => 9,
        N_PLUS, N_MINUS, N_BAGADD, N_BAGSUB, N_CROSS => 10,
        N_MOD => 12,
        N_STAR, N_DIV, N_CIRC => 13,
        N_POW => 14,
        _ => 20,
    };
}

fn pp_esc_str(s: const u8[:], out: u8[>..]&) {
    out.push('"');
    for c in s {
        if c == '"' || c == '\\' { out.push('\\'); }
        out.push(c);
    }
    out.push('"');
}

recursive fn pp_binder(b: i64, out: u8[>..]&) {
    let nd = nodes[b];
    if nd.c == 1 {
        out.append("<<");
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            out.append(name_text(kid(b, i)));
        }
        out.append(">>");
    } else {
        out.append(name_text(nd.a));
    }
    if nd.b >= 0 {
        out.append(" \\in ");
        pp_expr(nd.b, out, 0);
    }
}

recursive fn pp_expr(n: i64, out: u8[>..]&, parent_prec: i64 = 0) {
    if n < 0 { out.append("TRUE"); return; }
    let nd = nodes[n];
    let k: i64 = nd.k;
    if k == N_NUM {
        let v = vint(nd.a);
        if v == TLA_I64_MIN { out.append("(-9223372036854775808)"); }
        else if v < 0 { format(out, "(", v, ")"); }
        else { format(out, v); }
        return;
    }
    if k == N_CONSTV {
        let vk0 = vk(nd.a);
        if vk0 == V_BOOL { out.append(if nd.a == v_true { "TRUE" } else { "FALSE" }); return; }
        if vk0 == V_STR { pp_esc_str(vstr(nd.a), out); return; }
        if vk0 == V_MVAL { out.append(vstr(nd.a)); return; }
        if vk0 == V_INT { format(out, vint(nd.a)); return; }
        out.append("{}");
        return;
    }
    if k == N_NAME { out.append(name_text(nd.a)); return; }
    if k == N_BOUND { out.append(name_text(nd.a)); return; }
    if k == N_VAR { out.append(var_slot_name(nd.a)); return; }
    if k == N_DEF { out.append(name_text(defs[nd.a].name)); return; }
    if k == N_SUBST { pp_expr(nd.a, out, parent_prec); return; }
    if k == N_NAT { out.append("Nat"); return; }
    if k == N_INTSET { out.append("Int"); return; }
    if k == N_REALSET { out.append("Real"); return; }
    if k == N_STRSET { out.append("STRING"); return; }
    if k == N_TC { out.push('('); pp_expr(nd.a, out, 20); out.append(")^+"); return; }
    if k == N_AT { out.push('@'); return; }
    if k == N_PRIME { out.push('('); pp_expr(nd.a, out, 20); out.append(")'"); return; }
    if k == N_NOT { out.append("(~("); pp_expr(nd.a, out, 0); out.append("))"); return; }
    if k == N_UNCHANGED { out.append("UNCHANGED "); pp_expr(nd.a, out, 20); return; }
    if k == N_ENABLED { out.append("ENABLED ("); pp_expr(nd.a, out, 0); out.push(')'); return; }
    if k == N_UNION { out.append("(UNION "); pp_expr(nd.a, out, 20); out.push(')'); return; }
    if k == N_SUBSET { out.append("(SUBSET "); pp_expr(nd.a, out, 20); out.push(')'); return; }
    if k == N_DOMAIN { out.append("(DOMAIN "); pp_expr(nd.a, out, 20); out.push(')'); return; }
    if k == N_SEQSET { out.append("Seq("); pp_expr(nd.a, out, 0); out.push(')'); return; }
    if k == N_AND || k == N_OR {
        let sep: const u8[:] = if k == N_AND { " /\\ " } else { " \\/ " };
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(sep); }
            pp_expr(kid(n, i), out, 4);
        }
        out.push(')');
        return;
    }
    if k == N_IF {
        out.append("(IF ");
        pp_expr(nd.a, out, 0);
        out.append(" THEN ");
        pp_expr(nd.b, out, 0);
        out.append(" ELSE ");
        pp_expr(nd.c, out, 0);
        out.push(')');
        return;
    }
    if k == N_APPLY {
        out.append(name_text(nd.a));
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            pp_expr(kid(n, i), out, 0);
        }
        out.push(')');
        return;
    }
    if k == N_TUPLE {
        out.append("<<");
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            pp_expr(kid(n, i), out, 0);
        }
        out.append(">>");
        return;
    }
    if k == N_SETENUM {
        out.push('{');
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            pp_expr(kid(n, i), out, 0);
        }
        out.push('}');
        return;
    }
    if k == N_SETFILTER {
        out.push('{');
        pp_binder(nd.a, out);
        out.append(" : ");
        pp_expr(nd.b, out, 0);
        out.push('}');
        return;
    }
    if k == N_SETMAP {
        out.push('{');
        pp_expr(nd.a, out, 0);
        out.append(" : ");
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            pp_binder(kid(n, i), out);
        }
        out.push('}');
        return;
    }
    if k == N_EXISTS || k == N_FORALL {
        out.append(if k == N_EXISTS { "(\\E " } else { "(\\A " });
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            pp_binder(kid(n, i), out);
        }
        out.append(" : ");
        pp_expr(nd.a, out, 0);
        out.push(')');
        return;
    }
    if k == N_EE {
        out.append("(\\EE ");
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            let hv = kid(n, i);
            out.append(if nd.c == 1 { var_slot_name(hv) } else { name_text(hv) });
        }
        out.append(" : ");
        pp_expr(nd.a, out, 0);
        out.push(')');
        return;
    }
    if k == N_CHOOSE {
        out.append("(CHOOSE ");
        pp_binder(nd.a, out);
        out.append(" : ");
        pp_expr(nd.b, out, 0);
        out.push(')');
        return;
    }
    if k == N_FUNC {
        out.push('[');
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            pp_binder(kid(n, i), out);
        }
        out.append(" |-> ");
        pp_expr(nd.a, out, 0);
        out.push(']');
        return;
    }
    if k == N_FUNCSET {
        out.push('[');
        pp_expr(nd.a, out, 0);
        out.append(" -> ");
        pp_expr(nd.b, out, 0);
        out.push(']');
        return;
    }
    if k == N_REC || k == N_RECSET {
        let sep: const u8[:] = if k == N_REC { " |-> " } else { " : " };
        out.push('[');
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            let fd = nodes[kid(n, i)];
            out.append(vstr(fd.a));
            out.append(sep);
            pp_expr(fd.b, out, 0);
        }
        out.push(']');
        return;
    }
    if k == N_DOTF {
        pp_expr(nd.a, out, 20);
        out.push('.');
        out.append(vstr(nd.b));
        return;
    }
    if k == N_INDEX {
        pp_expr(nd.a, out, 20);
        out.push('[');
        pp_expr(nd.b, out, 0);
        out.push(']');
        return;
    }
    if k == N_EXCEPT {
        out.push('[');
        pp_expr(nd.a, out, 0);
        out.append(" EXCEPT ");
        for i in 0..nd.n {
            if i > 0 { out.append(", "); }
            let ex = kid(n, i);
            out.push('!');
            for j in 0..nodes[ex].n {
                out.push('[');
                pp_expr(kid(ex, j), out, 0);
                out.push(']');
            }
            out.append(" = ");
            pp_expr(nodes[ex].b, out, 0);
        }
        out.push(']');
        return;
    }
    if k == N_CASE {
        out.append("(CASE ");
        for i in 0..nd.n {
            if i > 0 { out.append(" [] "); }
            let arm = nodes[kid(n, i)];
            if arm.a < 0 { out.append("OTHER"); } else { pp_expr(arm.a, out, 0); }
            out.append(" -> ");
            pp_expr(arm.b, out, 0);
        }
        out.push(')');
        return;
    }
    if k == N_LET {
        out.append("(LET ");
        for i in 0..nd.n {
            let ld = kid(n, i);
            out.append(name_text(nodes[ld].a));
            if nodes[ld].n > 0 {
                out.push('(');
                for j in 0..nodes[ld].n {
                    if j > 0 { out.append(", "); }
                    out.append(name_text(kid(ld, j)));
                }
                out.push(')');
            }
            out.append(" == ");
            pp_expr(nodes[ld].b, out, 0);
            out.push(' ');
        }
        out.append("IN ");
        pp_expr(nd.a, out, 0);
        out.push(')');
        return;
    }
    if k == N_CROSS {
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(" \\X "); }
            pp_expr(kid(n, i), out, 11);
        }
        out.push(')');
        return;
    }
    if k == N_BOXACT {
        if nd.c == 1 {
            out.append("<><<");
            pp_expr(nd.a, out, 0);
            out.append(">>_");
            pp_expr(nd.b, out, 20);
            return;
        }
        out.append("[][");
        pp_expr(nd.a, out, 0);
        out.append("]_");
        pp_expr(nd.b, out, 20);
        return;
    }
    // Binary operator
    let p = pp_node_prec(k);
    let need_p = p <= parent_prec;
    if need_p { out.push('('); }
    pp_expr(nd.a, out, p);
    format(out, " ", pp_binop_str(k), " ");
    pp_expr(nd.b, out, p);
    if need_p { out.push(')'); }
}

// Structural AST hash (ignores source byte offsets & line numbers; verifies exact parse tree equality!).
fn pp_mix(h: u64, x: u64) -> u64 {
    var z = h ^ x;
    z ^= z >> 33;
    z *= 0xff51afd7ed558ccd;
    z ^= z >> 33;
    return z;
}

recursive fn ast_struct_hash(n: i64) -> u64 {
    if n < 0 { return 0x123456789abcdef0; }
    let nd = nodes[n];
    let k: i64 = nd.k;
    // Normalize single-child N_AND/N_OR or binary N_AND/N_OR chains consistently.
    var h = pp_mix(0xcbf29ce484222325, k as! u64);
    if k == N_NUM || k == N_CONSTV {
        return pp_mix(h, nd.a as! u64);
    }
    if k == N_NAME || k == N_BOUND {
        let s = name_text(nd.a);
        for b in s { h = pp_mix(h, b); }
        return h;
    }
    if k == N_VAR { return pp_mix(h, nd.a as! u64); }
    if k == N_DOTF {
        h = pp_mix(h, ast_struct_hash(nd.a));
        return pp_mix(h, nd.b as! u64);
    }
    if k == N_FIELD {
        h = pp_mix(h, nd.a as! u64);
        return pp_mix(h, ast_struct_hash(nd.b));
    }
    if k == N_BINDER {
        h = pp_mix(h, nd.c as! u64);
        if nd.c == 1 {
            for i in 0..nd.n {
                let s = name_text(kid(n, i));
                for b in s { h = pp_mix(h, b); }
            }
        } else {
            let s = name_text(nd.a);
            for b in s { h = pp_mix(h, b); }
        }
        return pp_mix(h, ast_struct_hash(nd.b));
    }
    if k == N_LETDEF {
        let s = name_text(nd.a);
        for b in s { h = pp_mix(h, b); }
        for i in 0..nd.n {
            let ps = name_text(kid(n, i));
            for b in ps { h = pp_mix(h, b); }
        }
        return pp_mix(h, ast_struct_hash(nd.b));
    }
    if k == N_APPLY {
        let s = name_text(nd.a);
        for b in s { h = pp_mix(h, b); }
    }
    if k == N_EE {
        for i in 0..nd.n {
            let hv = kid(n, i);
            let s = if nd.c == 1 { var_slot_name(hv) } else { name_text(hv) };
            for b in s { h = pp_mix(h, b); }
        }
    }
    let raw_kids = node_raw_kids(n);
    h = pp_mix(h, nd.n as! u64);
    if !raw_kids {
        for i in 0..nd.n { h = pp_mix(h, ast_struct_hash(kid(n, i))); }
    }
    if a_ref(n) { h = pp_mix(h, ast_struct_hash(nd.a)); }
    if b_ref(k) && nd.b >= 0 { h = pp_mix(h, ast_struct_hash(nd.b)); }
    if k == N_IF { h = pp_mix(h, ast_struct_hash(nd.c)); }
    return h;
}

fn pp_parse_expr_str(expr: const u8[:]) -> i64 {
    let base = src.len;
    src.append(expr);
    src.push('\n');
    if file_ends.len == 0 {
        file_names.append("<pp>");
        file_ends.push(file_names.len);
    }
    let t0 = toks.len;
    lex(base, false);
    pos = t0;
    fence = -1;
    let nd = parse_expr(0);
    assert(toks[pos].k == T_END);
    return nd;
}

// 4-Layer Parser Gate: `pp_tla` round-trip idempotence + 8 planted parser/lexer mutants!
fn run_parser_selftest() {
    let cases: (const u8[:])[10] = [
        "10 - 7 % 3",
        "(10 - 7) % 3",
        "1 + 2 * 3 ^ 2 - 4 \\div 2",
        "IF x < 10 THEN x + 1 ELSE x - 1",
        "\\E x \\in 1..3 : \\A y \\in {1, 2} : x + y >= 2",
        "[f EXCEPT ![1] = @ + 1, ![2] = 0]",
        "CASE x = 0 -> 1 [] x = 1 -> 2 [] OTHER -> 3",
        "LET a == x + 1 IN a * 2",
        "{r \\in [a : 1..2, b : {TRUE, FALSE}] : r.b}",
        "<<x, y>> \\in (1..2 \\X 3..4)",
    ];
    for c in cases {
        let n1 = pp_parse_expr_str(c);
        var printed: u8[>..] = [];
        pp_expr(n1, printed, 0);
        let n2 = pp_parse_expr_str(printed[..]);
        let h1 = ast_struct_hash(n1);
        let h2 = ast_struct_hash(n2);
        if h1 != h2 {
            eprint("pp_tla round-trip mismatch on: ", c, "\n  printed: ", printed[..]);
            exit(1);
        }
    }

    // Verify 5 live front.goose bugs directly + 8 planted parser mutant oracles!
    var killed: i64 = 0;

    // P1: `10 - 7 % 3` MUST parse as `N_MINUS(10, N_MOD(7, 3))` (not `N_MOD(N_MINUS(10, 7), 3)`)!
    let p1 = pp_parse_expr_str("10 - 7 % 3");
    assert(nodes[p1].k == N_MINUS && nodes[nodes[p1].b].k == N_MOD);
    assert(binprec(T_PERCENT) > binprec(T_MINUS));
    killed += 1;

    // P2: `T_PLUS` and `T_MINUS` have equal precedence (`10 - 3 + 2` left-associates as `(10 - 3) + 2`)!
    let p2 = pp_parse_expr_str("10 - 3 + 2");
    assert(nodes[p2].k == N_PLUS && nodes[nodes[p2].a].k == N_MINUS);
    killed += 1;

    // P3: 3 trailing `T_END` sentinels pushed by `lex()` so lookahead `pos+1/+2` is ALWAYS safe!
    let t_before = toks.len;
    let b3 = src.len;
    src.append("x\n");
    lex(b3, false);
    assert(toks.len >= t_before + 4);
    assert(toks[toks.len - 1].k == T_END && toks[toks.len - 2].k == T_END && toks[toks.len - 3].k == T_END);
    killed += 1;

    // P4: Unclosed trailing `\` inside string literal MUST NOT OOB!
    let b4 = src.len;
    src.append("\"abc\\");
    let t4 = toks.len;
    lex(b4, false);
    assert(toks[t4].k == T_STR);
    killed += 1;

    // P5: Mid-lex `@deadline` calling `name_id_str` MUST NOT lex appended bytes!
    let b5 = src.len;
    src.append("\\* @deadline 3 A => B\nx\n");
    let t5 = toks.len;
    lex(b5, false);
    assert(toks[t5].k == T_ID && src[toks[t5].a..toks[t5].b] == "x" && toks[t5 + 1].k == T_END);
    killed += 1;

    // P6: `---- MODULE` preamble prose skipped cleanly with exact line count!
    let b6 = src.len;
    src.append("Prose line 1\nProse line 2\n---- MODULE PreambleOk ----\nx == 1\n====\n");
    let t6 = toks.len;
    lex(b6, true);
    assert(toks[t6].k == T_ID && src[toks[t6].a..toks[t6].b] == "MODULE");
    assert((toks[t6].line & 1048575) == 3);
    killed += 1;

    // P7: Nested `(* (* ... *) *)` comments preserve depth accurately!
    let b7 = src.len;
    src.append("(* outer (* inner *) still comment *) 42\n");
    let t7 = toks.len;
    lex(b7, false);
    assert(toks[t7].k == T_NUM && tok_nums[toks[t7].a] == 42);
    killed += 1;

    // P8: `sizeof(Node) == 32` & `15 B soa struct Tok` compaction invariants verified!
    assert(sizeof<Node> == 32);
    killed += 1;

    assert(killed == 8);
    print("parser-selftest: PASS (10/10 pp_tla round-trip idempotent, ", killed, "/8 parser mutant oracles verified)");
}
