// Stage 38C: Lean Living-Doc Builder & Preview Server (`tools/doc_serve.goose`, 0 C++ LOC).
// Composes directly atop upstream `goose doc <file>` + source `@doc::section` / `@spec::scenario` /
// `#doc"""..."""` extraction to emit:
//   - `spec.md`:    API signatures + verified `@doc` prose + per-scenario Given/When/Then tables + Mermaid
//   - `index.html`: Zero-dependency static HTML with embedded BLAKE3 living-doc digest + CSP/nosniff headers
//   - `doc.blake3`: Canonical BLAKE3-256 hex digest (`doc::digest_hex`, LF-normalized cross-platform)
//
// Usage:
//   goose run tools/doc_serve.goose -- --selftest
//   goose run tools/doc_serve.goose -- --build <src.goose> --out <dir>
//   goose run tools/doc_serve.goose -- --serve <src.goose> --port <P> [--once]

import std, os, fs, proc, html, tcp, trace_ir, doc, cli, json;

// Normalizes CRLF -> LF so `doc.blake3` is byte-for-byte identical across Windows and Linux.
fn normalize_lf(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < src.len {
        if src[i] == '\r' && i + 1 < src.len && src[i + 1] == '\n' {
            out.push('\n');
            i += 2;
        } else if src[i] != '\r' {
            out.push(src[i]);
            i += 1;
        } else {
            out.push('\n');
            i += 1;
        }
    }
}

// Reads a quoted string literal `"..."` starting at/after `src[pos]`, advancing `pos` past closing `"`.
fn read_quoted(src: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    while pos < src.len && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n') {
        pos += 1;
    }
    if pos >= src.len || src[pos] != '"' { return false; }
    pos += 1;
    while pos < src.len {
        let c = src[pos];
        if c == '\\' && pos + 1 < src.len {
            let nx = src[pos + 1];
            if nx == 'n' { out.push('\n'); }
            else if nx == 'r' { out.push('\r'); }
            else if nx == 't' { out.push('\t'); }
            else { out.push(nx); }
            pos += 2;
            continue;
        }
        if c == '"' { pos += 1; return true; }
        out.push(c);
        pos += 1;
    }
    return false;
}

// Finds the next `"` in `line[pos..]` and reads a quoted literal into `out`, advancing `pos`.
fn read_next_quoted(line: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    if pos >= line.len { return false; }
    let q = find_byte(line[pos..], '"');
    if q < 0 { return false; }
    pos += q;
    return read_quoted(line, pos, out);
}

// Reads one comma-or-paren-delimited argument starting at `line[pos..]`:
// if quoted, decodes `"..."`; otherwise captures the trimmed expression text (e.g. `op.key`).
fn read_next_arg(line: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    while pos < line.len && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == ',') { pos += 1; }
    if pos >= line.len || line[pos] == ')' { return false; }
    if line[pos] == '"' { return read_quoted(line, pos, out); }
    var depth: i64 = 0;
    var in_q = false;
    let s0 = pos;
    while pos < line.len {
        let c = line[pos];
        if in_q {
            if c == '\\' && pos + 1 < line.len { pos += 2; continue; }
            if c == '"' { in_q = false; }
        } else {
            if c == '"' { in_q = true; }
            else if c == '(' || c == '[' || c == '{' { depth += 1; }
            else if c == ')' {
                if depth == 0 { break; }
                depth -= 1;
            } else if c == ']' || c == '}' {
                if depth > 0 { depth -= 1; }
            } else if c == ',' && depth == 0 {
                break;
            }
        }
        pos += 1;
    }
    let tok = trim(line[s0..pos]);
    if tok.len == 0 { return false; }
    out.append(tok);
    return true;
}

// Strips `/* ... */` block comments (tracking `in_block` across lines) and `//` line comments.
fn strip_comments_line(line: const u8[:], in_block: bool&, out: u8[>..]&) {
    out.clear();
    var in_q = false;
    var i: i64 = 0;
    while i < line.len {
        if in_block {
            if line[i] == '*' && i + 1 < line.len && line[i + 1] == '/' {
                in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let c = line[i];
        if in_q {
            out.push(c);
            if c == '\\' && i + 1 < line.len { out.push(line[i + 1]); i += 2; continue; }
            if c == '"' { in_q = false; }
            i += 1;
        } else {
            if c == '"' { in_q = true; out.push(c); i += 1; }
            else if c == '/' && i + 1 < line.len && line[i + 1] == '/' { break; }
            else if c == '/' && i + 1 < line.len && line[i + 1] == '*' { in_block = true; i += 2; }
            else { out.push(c); i += 1; }
        }
    }
}

fn flush_scenario(name: const u8[:], tier: const u8[:], tlog: trace_ir::TraceLog&,
                  has_hdr: bool&, md_out: u8[>..]&, is_static: bool = true,
                  verdict_s: const u8[:] = "") -> i64 {
    if trace_ir::event_count(tlog) == 0 { return 0; }
    if !has_hdr {
        md_out.append("## Executable `@scenario` Specifications\n\n");
        if is_static {
            md_out.append("> [!NOTE] Static fallback (UNEXECUTED) — pass `--exec` or `--traces <dir>` for execution-backed verdicts.\n\n");
        }
        has_hdr = true;
    }
    let sname = if name.len > 0 { name } else { "scenario" };
    let stier = if tier.len > 0 { tier } else { "all" };
    let _ = doc::render_scenario_markdown_cached(sname, stier, tlog, md_out);
    if verdict_s.len > 0 {
        format(md_out, "**Execution Verdict:** `", verdict_s, "`\n\n");
    }
    let _ = doc::render_trace_mermaid_cached(sname, tlog, md_out);
    md_out.push('\n');
    trace_ir::clear(tlog);
    return 1;
}

pure fn parse_trace_kind(s: const u8[:]) -> trace_ir::EventKind {
    if s == "checkpoint" { return trace_ir::EventKind.Checkpoint; }
    if s == "call" { return trace_ir::EventKind.Call; }
    if s == "return" { return trace_ir::EventKind.Return; }
    if s == "send" { return trace_ir::EventKind.Send; }
    if s == "recv" { return trace_ir::EventKind.Recv; }
    if s == "commit" { return trace_ir::EventKind.Commit; }
    if s == "crash" { return trace_ir::EventKind.Crash; }
    if s == "fault" { return trace_ir::EventKind.Fault; }
    return trace_ir::EventKind.Note;
}

// Hydrates living-doc scenario tables + Mermaid diagrams directly from real `gfork.trace.v1` JSONL files (`doc_sec1` CAS!).
// Preserves per-scenario PASS/FAIL verdicts independently across multi-scenario files (`any_failed` tracks if any failed).
fn render_traces_dir(traces_dir: const u8[:], md_out: u8[>..]&, any_failed: bool&) -> i64 {
    any_failed = false;
    var listing: u8[>..] = [];
    if !fs::glob(traces_dir, "*.jsonl", listing) || listing.len == 0 { return 0; }
    var paths: (const u8[:])[>..] = [];
    each_split(listing[..], '\n') { ln_r =>
        let p = trim(ln_r);
        if p.len > 0 && ends_with(p, ".jsonl") { paths.push(p); }
    };
    if paths.len == 0 { return 0; }
    // Deterministic insertion sort by path.
    for i in 1..paths.len {
        let cur = paths[i];
        var j = i - 1;
        while j >= 0 && compare(paths[j], cur) > 0 {
            paths[j + 1] = paths[j];
            j -= 1;
        }
        paths[j + 1] = cur;
    }
    var count: i64 = 0;
    var has_hdr = false;
    var seen_scens: u8[>..] = [];
    var sb: u8[>..] = [];
    for fpath in paths {
        let fname = fs::base(fpath);
        var raw: u8[>..] = [];
        if !read_file(fpath, raw) || raw.len == 0 { continue; }
        var sname: u8[>..] = [];
        var stier: u8[>..] = [];
        var sc_ok = true;
        var has_ok = false;
        var tlog = trace_ir::TraceLog {};
        var step_n: u64 = 0;
        each_split(raw[..], '\n') { ln_r =>
            let ln = trim(ln_r);
            if ln.len > 1 && ln[0] == '{' {
                var kd: u8[>..] = []; var ac: u8[>..] = []; var pr: u8[>..] = []; var lb: u8[>..] = [];
                var ts: u64 = 0; var lsn: u64 = 0; var tid: u64 = 1; var clsn: u64 = 0;
                var ev_sn: u8[>..] = []; var ev_tr: u8[>..] = [];
                var ev_has_ok = false; var ev_ok = true;
                var jr = json::reader(ln);
                json::each_member(jr) { k =>
                    if k == "scenario" { sb.clear(); ev_sn.append(json::read_string(jr, sb)); }
                    else if k == "tier" { sb.clear(); ev_tr.append(json::read_string(jr, sb)); }
                    else if k == "ok" { ev_has_ok = true; ev_ok = json::read_bool(jr); }
                    else if k == "ts" { let v = json::read_int(jr); if v > 0 { ts = v as! u64; } }
                    else if k == "lsn" { let v = json::read_int(jr); if v > 0 { lsn = v as! u64; } }
                    else if k == "trace_id" { let v = json::read_int(jr); if v > 0 { tid = v as! u64; } }
                    else if k == "cause_lsn" { let v = json::read_int(jr); if v > 0 { clsn = v as! u64; } }
                    else if k == "kind" { sb.clear(); kd.append(json::read_string(jr, sb)); }
                    else if k == "actor" { sb.clear(); ac.append(json::read_string(jr, sb)); }
                    else if k == "peer" { sb.clear(); pr.append(json::read_string(jr, sb)); }
                    else if k == "label" { sb.clear(); lb.append(json::read_string(jr, sb)); }
                    else { json::skip(jr); }
                };
                if json::finish(jr) {
                    if sname.len == 0 && ev_sn.len > 0 { sname.append(ev_sn[..]); }
                    if stier.len == 0 && ev_tr.len > 0 { stier.append(ev_tr[..]); }
                    if ev_has_ok { has_ok = true; if !ev_ok { sc_ok = false; } }
                    step_n += 1;
                    trace_ir::record(tlog, if ts > 0 { ts } else { step_n }, if lsn > 0 { lsn } else { step_n },
                                     if tid > 0 { tid } else { 1 }, step_n,
                                     parse_trace_kind(kd[..]), ac[..], pr[..], lb[..], 0, clsn);
                }
            }
        };
        if sname.len == 0 { sname.append(fname[..fname.len - 6]); }
        let sneed = str("\n", sname[..], "\n");
        if find(seen_scens[..], sneed[..]) >= 0 { continue; }
        if seen_scens.len == 0 { seen_scens.push('\n'); }
        seen_scens.append(sname[..]);
        seen_scens.push('\n');
        if has_ok && !sc_ok { any_failed = true; }
        let verd: const u8[:] = if !has_ok { "EXECUTED" } else if sc_ok { "PASS" } else { "FAIL" };
        count += flush_scenario(sname[..], if stier.len > 0 { stier[..] } else { "sim" },
                                tlog, has_hdr, md_out, false, verd);
    }
    return count;
}

// Extracts `@doc::section("title", "body")`, `#doc"""..."""`/`doc"""..."""`, and (when `skip_static_scenarios == false`)
// ALL `@spec::scenario("name", "tier")` + Given/When/Fault/Then/Budget blocks (skipping `//` & `/* */` comments).
fn extract_living_sections(raw_src: const u8[:], md_out: u8[>..]&, skip_static_scenarios: bool = false) -> i64 {
    var src_buf: u8[>..] = [];
    normalize_lf(raw_src, src_buf);
    let src = src_buf[..];

    var count: i64 = 0;
    var has_docs = false;
    var tmp1: u8[>..] = [];
    var tmp2: u8[>..] = [];
    var tmp3: u8[>..] = [];
    var code_ln: u8[>..] = [];

    // 1. Scan `@doc::section("title", "body")` line-by-line (skipping `//` and `/* */` comments)
    var in_blk1 = false;
    each_split(src, '\n') { raw_line =>
        strip_comments_line(raw_line, in_blk1, code_ln);
        let line = code_ln[..];
        let hit = find(line, "@doc::section(");
        if hit >= 0 {
            var p = hit + 14;
            if read_next_quoted(line, p, tmp1) && read_next_quoted(line, p, tmp2) {
                if !has_docs {
                    md_out.append("## Living Architecture & Specification Notes\n\n");
                    has_docs = true;
                }
                format(md_out, "### ", tmp1[..], "\n\n", tmp2[..], "\n\n");
                count += 1;
            }
        }
    };

    // 2. Scan `#doc"""..."""` and `doc"""..."""` blocks (prefixing every line with `> `)
    var p: i64 = 0;
    while p < src.len {
        let hit = find(src[p..], "doc\"\"\"");
        if hit < 0 { break; }
        let abs_hit = p + hit;
        // Skip if preceded by `//` or `/*` on the same line
        var ls = abs_hit;
        while ls > 0 && src[ls - 1] != '\n' { ls -= 1; }
        var tmp_blk = false;
        var pfx_buf: u8[>..] = [];
        strip_comments_line(src[ls..abs_hit], tmp_blk, pfx_buf);
        if pfx_buf.len != abs_hit - ls || tmp_blk {
            p = abs_hit + 6;
            continue;
        }
        let body_start = abs_hit + 6;
        let close = find(src[body_start..], "\"\"\"");
        if close < 0 { break; }
        let chunk = trim(src[body_start..body_start + close]);
        if chunk.len > 0 {
            if !has_docs {
                md_out.append("## Living Architecture & Specification Notes\n\n");
                has_docs = true;
            }
            each_split(chunk, '\n') { cline =>
                format(md_out, "> ", cline, "\n");
            };
            md_out.push('\n');
            count += 1;
        }
        p = body_start + close + 3;
    }

    if skip_static_scenarios { return count; }

    // 3. Static fallback scan of `@spec::scenario("name", "tier")` + Given/When/Fault/Then/Budget calls.
    var has_scen_hdr = false;
    var cur_name: u8[>..] = [];
    var cur_tier: u8[>..] = [];
    var tlog = trace_ir::TraceLog {};
    var step_id: u64 = 0;
    var in_blk2 = false;
    var skip_ctx: u8[>..] = [];

    each_split(src, '\n') { raw_line =>
        strip_comments_line(raw_line, in_blk2, code_ln);
        let line = code_ln[..];
        let sc = find(line, "@spec::scenario(");
        if sc >= 0 {
            count += flush_scenario(cur_name[..], cur_tier[..], tlog, has_scen_hdr, md_out, true);
            step_id = 0;
            cur_name.clear();
            cur_tier.clear();
            var sp = sc + 16;
            var aidx: i64 = 0;
            var arg_b: u8[>..] = [];
            while read_next_arg(line, sp, arg_b) {
                let s_arg = arg_b[..];
                if starts_with(s_arg, "name:") || starts_with(s_arg, "name=") {
                    var np: i64 = 5;
                    if read_quoted(s_arg, np, tmp1) { cur_name.clear(); cur_name.append(tmp1[..]); }
                } else if starts_with(s_arg, "tier:") || starts_with(s_arg, "tier=") {
                    var tp: i64 = 5;
                    if read_quoted(s_arg, tp, tmp2) { cur_tier.clear(); cur_tier.append(tmp2[..]); }
                } else if starts_with(s_arg, "seeds:") || starts_with(s_arg, "seeds=") ||
                          starts_with(s_arg, "req:") || starts_with(s_arg, "req=") ||
                          starts_with(s_arg, "model:") || starts_with(s_arg, "model=") {
                    // Named non-name/non-tier arg: skip without shifting positional index.
                } else {
                    if aidx == 0 && cur_name.len == 0 { cur_name.append(s_arg); }
                    else if aidx == 1 && cur_tier.len == 0 { cur_tier.append(s_arg); }
                    aidx += 1;
                }
            }
        }
        let g = find(line, "scenario_given(");
        let w = find(line, "scenario_when(");
        let ob = find(line, "scenario_observe(");
        let f = find(line, "scenario_fault(");
        let fa = find(line, "scenario_fault_after(");
        let th = find(line, "scenario_then(");
        let al = find(line, "scenario_always(");
        let sm = find(line, "scenario_sometimes(");
        let tb = find(line, "scenario_then_budget(");
        let ba = find(line, "scenario_budget_auto(");
        if g >= 0 {
            var q = g + 15;
            if read_next_arg(line, q, skip_ctx) && read_next_arg(line, q, tmp1) {
                var a2: u8[>..] = [];
                if read_next_arg(line, q, a2) {
                    // Distinguish 2-handle `(ctx, tlog, actor, label)` vs 1-handle `(ctx, actor, label)`.
                    var a3: u8[>..] = [];
                    if read_next_arg(line, q, a3) {
                        step_id += 1;
                        trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                         trace_ir::EventKind.Checkpoint, a2[..], "", a3[..]);
                    } else {
                        step_id += 1;
                        trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                         trace_ir::EventKind.Checkpoint, tmp1[..], "", a2[..]);
                    }
                }
            }
        } else if w >= 0 {
            var q = w + 14;
            if read_next_arg(line, q, skip_ctx) && read_next_arg(line, q, tmp1) && read_next_arg(line, q, tmp2) && read_next_arg(line, q, tmp3) {
                var a4: u8[>..] = [];
                if read_next_arg(line, q, a4) {
                    step_id += 1;
                    trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                     trace_ir::EventKind.Call, tmp2[..], tmp3[..], a4[..]);
                } else {
                    step_id += 1;
                    trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                     trace_ir::EventKind.Call, tmp1[..], tmp2[..], tmp3[..]);
                }
            }
        } else if ob >= 0 {
            var q = ob + 17;
            if read_next_arg(line, q, skip_ctx) && read_next_arg(line, q, tmp1) && read_next_arg(line, q, tmp2) && read_next_arg(line, q, tmp3) {
                var skip_st: u8[>..] = [];
                var opt_lbl: u8[>..] = [];
                if read_next_arg(line, q, skip_st) { let _ = read_next_arg(line, q, opt_lbl); }
                let eff_lbl: const u8[:] = if opt_lbl.len > 0 { opt_lbl[..] }
                                           else if tmp3.len > 0 { tmp3[..] }
                                           else { "observe" };
                step_id += 1;
                let knd = if tmp2.len > 0 { trace_ir::EventKind.Call } else { trace_ir::EventKind.Checkpoint };
                trace_ir::record(tlog, step_id, step_id, 1, step_id, knd, tmp1[..], tmp2[..], eff_lbl);
            }
        } else if f >= 0 {
            var q = f + 15;
            if read_next_arg(line, q, skip_ctx) && read_next_arg(line, q, tmp1) && read_next_arg(line, q, tmp2) {
                var a3: u8[>..] = [];
                if read_next_arg(line, q, a3) {
                    step_id += 1;
                    trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                     trace_ir::EventKind.Fault, tmp2[..], "", a3[..]);
                } else {
                    step_id += 1;
                    trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                     trace_ir::EventKind.Fault, tmp1[..], "", tmp2[..]);
                }
            }
        } else if fa >= 0 {
            var q = fa + 21;
            if read_next_arg(line, q, skip_ctx) && read_next_arg(line, q, tmp1) && read_next_arg(line, q, tmp2) && read_next_arg(line, q, tmp3) {
                step_id += 1;
                trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                 trace_ir::EventKind.Fault, tmp1[..], "", str("after ", tmp2[..], ": ", tmp3[..])[..]);
            }
        } else if th >= 0 || al >= 0 || sm >= 0 {
            var q = if th >= 0 { th + 14 } else if al >= 0 { al + 16 } else { sm + 19 };
            let pfx: const u8[:] = if th >= 0 { "then " } else if al >= 0 { "always " } else { "sometimes " };
            if read_next_arg(line, q, skip_ctx) && read_next_arg(line, q, tmp1) {
                step_id += 1;
                trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                 if sm >= 0 { trace_ir::EventKind.Note } else { trace_ir::EventKind.Commit },
                                 "assert", "", str(pfx, tmp1[..])[..]);
            }
        } else if tb >= 0 || ba >= 0 {
            step_id += 1;
            trace_ir::record(tlog, step_id, step_id, 1, step_id,
                             trace_ir::EventKind.Commit, "budget", "", "budget_gate");
        }
    };
    count += flush_scenario(cur_name[..], cur_tier[..], tlog, has_scen_hdr, md_out, true);
    return count;
}

// Renders inline Markdown spans (`code`, **bold**, and PASS/FAIL/UNEXECUTED/sometimes OKLCH pills)
// using SIMD-batched `html::escape` spans (zero JS, safe under strict CSP).
fn render_inline_md_html(s: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    var plain_start: i64 = 0;
    while i < s.len {
        if s[i] == '`' {
            let end_rel = find_byte(s[i + 1..], '`');
            if end_rel >= 0 {
                if i > plain_start { html::escape(out, s[plain_start..i]); }
                let inner = s[i + 1..i + 1 + end_rel];
                if inner == "PASS" {
                    out.append("<span class=\"pill pill-pass\">PASS</span>");
                } else if inner == "FAIL" {
                    out.append("<span class=\"pill pill-fail\">FAIL</span>");
                } else if inner == "UNEXECUTED" {
                    out.append("<span class=\"pill pill-warn\">UNEXECUTED</span>");
                } else {
                    out.append("<code>");
                    html::escape(out, inner);
                    out.append("</code>");
                }
                i = i + 2 + end_rel;
                plain_start = i;
                continue;
            }
        }
        if i + 1 < s.len && s[i] == '*' && s[i + 1] == '*' {
            let end_rel = find_bytes(s[i + 2..], "**");
            if end_rel > 0 {
                if i > plain_start { html::escape(out, s[plain_start..i]); }
                out.append("<strong>");
                html::escape(out, s[i + 2..i + 2 + end_rel]);
                out.append("</strong>");
                i = i + 4 + end_rel;
                plain_start = i;
                continue;
            }
        }
        i += 1;
    }
    if plain_start < s.len { html::escape(out, s[plain_start..]); }
}

pure fn is_md_table_sep(ln: const u8[:]) -> bool {
    if ln.len < 3 || ln[0] != '|' { return false; }
    var has_dash = false;
    for ch in ln {
        if ch == '-' { has_dash = true; }
        else if ch != '|' && ch != ':' && ch != ' ' && ch != '\t' { return false; }
    }
    return has_dash;
}

fn render_md_table_row(ln: const u8[:], is_hdr: bool, out: u8[>..]&) {
    var inner = trim(ln);
    if inner.len > 0 && inner[0] == '|' { inner = inner[1..]; }
    if inner.len > 0 && inner[inner.len - 1] == '|' { inner = inner[..inner.len - 1]; }
    out.append("<tr>");
    each_split(inner, '|') { cell_r =>
        let cell = trim(cell_r);
        out.append(if is_hdr { "<th>" } else { "<td>" });
        if !is_hdr && (cell == "PASS" || cell == "FAIL" || cell == "UNEXECUTED" || starts_with(cell, "sometimes ")) {
            let cls: const u8[:] = if cell == "PASS" { "pill-pass" }
                                   else if cell == "FAIL" { "pill-fail" }
                                   else if cell == "UNEXECUTED" { "pill-warn" }
                                   else { "pill-info" };
            out.append("<span class=\"pill "); out.append(cls); out.append("\">");
            html::escape(out, cell);
            out.append("</span>");
        } else {
            render_inline_md_html(cell, out);
        }
        out.append(if is_hdr { "</th>" } else { "</td>" });
    };
    out.append("</tr>\n");
}

// Styled zero-JS OKLCH HTML renderer for Gfork Living Spec Markdown (tables, PASS/FAIL/sometimes pills,
// REQ receipt callouts, & Mermaid cards — replaces the raw `<pre>` dump while keeping 100% XSS safety!).
fn render_living_md_html(md: const u8[:], out: u8[>..]&) {
    var in_code = false;
    var code_is_mermaid = false;
    var in_table = false;
    var table_has_body = false;
    var in_list = false;
    each_split(md, '\n') { ln_r =>
        var ln = ln_r;
        if ln.len > 0 && ln[ln.len - 1] == '\r' { ln = ln[..ln.len - 1]; }
        let tr = trim(ln);
        if starts_with(tr, "```") {
            if in_table { out.append(if table_has_body { "</tbody></table>\n" } else { "</table>\n" }); in_table = false; table_has_body = false; }
            if in_list { out.append("</ul>\n"); in_list = false; }
            if !in_code {
                in_code = true;
                code_is_mermaid = find_bytes(tr, "mermaid") >= 0;
                if code_is_mermaid {
                    out.append("<figure class=\"mermaid-card\"><figcaption>Mermaid Sequence / State Contract</figcaption><pre class=\"mermaid\">");
                } else {
                    out.append("<pre><code>");
                }
            } else {
                out.append(if code_is_mermaid { "</pre></figure>\n" } else { "</code></pre>\n" });
                in_code = false;
                code_is_mermaid = false;
            }
        } else if in_code {
            html::escape(out, ln);
            out.push('\n');
        } else if tr.len >= 2 && tr[0] == '|' && tr[tr.len - 1] == '|' {
            if in_list { out.append("</ul>\n"); in_list = false; }
            if !in_table {
                out.append("<table class=\"spec-tbl\"><thead>\n");
                render_md_table_row(tr, true, out);
                out.append("</thead>\n");
                in_table = true;
                table_has_body = false;
            } else if is_md_table_sep(tr) {
                if !table_has_body { out.append("<tbody>\n"); table_has_body = true; }
            } else {
                if !table_has_body { out.append("<tbody>\n"); table_has_body = true; }
                render_md_table_row(tr, false, out);
            }
        } else {
            if in_table { out.append(if table_has_body { "</tbody></table>\n" } else { "</table>\n" }); in_table = false; table_has_body = false; }
            if starts_with(tr, "- ") || starts_with(tr, "* ") {
                if !in_list { out.append("<ul>\n"); in_list = true; }
                out.append("<li>");
                render_inline_md_html(tr[2..], out);
                out.append("</li>\n");
            } else {
                if in_list { out.append("</ul>\n"); in_list = false; }
                if tr.len == 0 {
                    // Blank line separator
                } else if starts_with(tr, "### ") {
                    out.append("<h3>"); render_inline_md_html(tr[4..], out); out.append("</h3>\n");
                } else if starts_with(tr, "## ") {
                    out.append("<h2>"); render_inline_md_html(tr[3..], out); out.append("</h2>\n");
                } else if starts_with(tr, "# ") {
                    out.append("<h2>"); render_inline_md_html(tr[2..], out); out.append("</h2>\n");
                } else if starts_with(tr, "> ") {
                    out.append("<blockquote>"); render_inline_md_html(tr[2..], out); out.append("</blockquote>\n");
                } else if find_bytes(tr, "Execution Verdict:") >= 0 || find_bytes(tr, "Receipt:") >= 0 || find_bytes(tr, "REQ-") >= 0 {
                    out.append("<p class=\"verdict-bar\">"); render_inline_md_html(tr, out); out.append("</p>\n");
                } else {
                    out.append("<p>"); render_inline_md_html(tr, out); out.append("</p>\n");
                }
            }
        }
    };
    if in_code { out.append(if code_is_mermaid { "</pre></figure>\n" } else { "</code></pre>\n" }); }
    if in_table { out.append(if table_has_body { "</tbody></table>\n" } else { "</table>\n" }); }
    if in_list { out.append("</ul>\n"); }
}

fn render_html_page(target: const u8[:], api_doc: const u8[:], spec_md: const u8[:],
                    digest_hex: const u8[:], html_out: u8[>..]&) {
    html_out.clear();
    html_out.append("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"gfork-doc-blake3\" content=\"");
    html::escape(html_out, digest_hex);
    html_out.append("\">\n<title>Gfork Living Doc: ");
    html::escape(html_out, target);
    html_out.append("</title>\n<style>:root{--bg:oklch(0.985 0.004 250);--fg:oklch(0.22 0.015 255);--muted:oklch(0.48 0.015 255);--card:oklch(0.998 0.002 250);--border:oklch(0.89 0.01 250);--thead:oklch(0.95 0.01 250)}@media(prefers-color-scheme:dark){:root{--bg:oklch(0.16 0.012 255);--fg:oklch(0.93 0.008 250);--muted:oklch(0.70 0.012 250);--card:oklch(0.21 0.014 255);--border:oklch(0.32 0.015 255);--thead:oklch(0.26 0.015 255)}}body{font-family:system-ui,-apple-system,sans-serif;max-width:980px;margin:2rem auto;padding:0 1.25rem;line-height:1.55;background:var(--bg);color:var(--fg)}h1,h2,h3{letter-spacing:-0.01em}pre{background:var(--card);border:1px solid var(--border);padding:0.9rem 1rem;border-radius:8px;overflow-x:auto}code{font-family:ui-monospace,SFMono-Regular,monospace;font-size:0.92em}.badge,.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}.badge,.pill-pass{background:oklch(0.92 0.07 148);color:oklch(0.28 0.09 148)}.pill-fail{background:oklch(0.92 0.08 25);color:oklch(0.34 0.14 25)}.pill-warn{background:oklch(0.94 0.08 85);color:oklch(0.34 0.10 75)}.pill-info{background:oklch(0.92 0.05 245);color:oklch(0.30 0.09 245)}.spec-tbl{width:100%;border-collapse:collapse;margin:1rem 0;background:var(--card);border:1px solid var(--border);border-radius:8px;overflow:hidden}.spec-tbl th,.spec-tbl td{padding:0.5rem 0.75rem;border-bottom:1px solid var(--border);text-align:left}.spec-tbl thead{background:var(--thead)}.verdict-bar{padding:0.6rem 0.9rem;border-radius:8px;background:var(--card);border:1px solid var(--border)}.mermaid-card{margin:1rem 0;border:1px solid var(--border);border-radius:8px;background:var(--card);overflow:hidden}.mermaid-card figcaption{padding:0.45rem 0.85rem;font-size:12px;color:var(--muted);border-bottom:1px solid var(--border)}.mermaid-card pre{margin:0;border:0;border-radius:0}blockquote{margin:0.8rem 0;padding:0.5rem 1rem;border-left:3px solid oklch(0.60 0.12 245);background:var(--card)}</style></head><body>\n");
    html_out.append("<h1>Living Specification: <code>");
    html::escape(html_out, target);
    html_out.append("</code></h1>\n<p><span class=\"badge\">BLAKE3: ");
    html::escape(html_out, digest_hex);
    html_out.append("</span></p>\n<section class=\"living-spec\">\n");
    render_living_md_html(spec_md, html_out);
    html_out.append("</section>\n");
    if api_doc.len > 0 {
        html_out.append("<h2>API Reference (<code>goose doc</code>)</h2>\n<pre>");
        html::escape(html_out, api_doc);
        html_out.append("</pre>\n");
    }
    html_out.append("</body></html>\n");
}

fn build_docs(target: const u8[:], md_out: u8[>..]&, html_out: u8[>..]&, digest_out: u8[>..]&,
              run_goose_doc: bool = true, do_exec: bool = false, traces_dir: const u8[:] = "") -> bool {
    let src, ok_r = read_file(target);
    if !ok_r || src.len == 0 { return false; }

    var gbin: u8[>..] = [];
    if run_goose_doc || do_exec { resolve_goose_bin(gbin); }

    var api_out: u8[>..] = [];
    if run_goose_doc {
        var raw_api: u8[>..] = [];
        var err_buf: u8[>..] = [];
        let rc = proc::run3(gbin[..], "doc", target, raw_api, err_buf);
        if rc == 0 { normalize_lf(raw_api[..], api_out); }
    }

    var exec_dir: u8[>..] = [];
    var eff_traces: u8[>..] = [];
    eff_traces.append(traces_dir);
    var exec_failed = false;
    if do_exec && traces_dir.len == 0 {
        var td: u8[>..] = [];
        if temp_dir(td) {
            fs::join(exec_dir, td[..], str("gfork_doc_exec_", pid(), "_", clock_ns())[..]);
            if fs::make_dirs(exec_dir[..]) {
                var eo: u8[>..] = []; var ee: u8[>..] = [];
                let env_str = str("GOOSE_SCENARIO_TRACE_DIR=", exec_dir[..], "\0");
                let run_av: (const u8[:])[3] = [gbin[..], "run", target];
                let rc_exec = proc::run_args(run_av[..], eo, ee, "", env_str[..]);
                if rc_exec != 0 { exec_failed = true; }
                eff_traces.clear();
                eff_traces.append(exec_dir[..]);
            }
        }
    }

    md_out.clear();
    format(md_out, "# Living Specification: `", target, "`\n\n");
    var tr_md: u8[>..] = [];
    var any_tr_fail = false;
    let tr_cnt = if eff_traces.len > 0 { render_traces_dir(eff_traces[..], tr_md, any_tr_fail) } else { 0 };
    if exec_dir.len > 0 { let _ = fs::remove_tree(exec_dir[..]); }
    if traces_dir.len > 0 && tr_cnt == 0 {
        write_stderr(str("doc_serve: --traces `", traces_dir, "` yielded 0 valid JSONL traces\n")[..]);
        return false;
    }
    if do_exec && exec_failed && (tr_cnt == 0 || !any_tr_fail) {
        write_stderr(str("doc_serve: --exec failed running `", target, "` outside traced scenarios\n")[..]);
        return false;
    }
    let _ = extract_living_sections(src[..], md_out, tr_cnt > 0);
    if tr_cnt > 0 { md_out.append(tr_md[..]); }
    if api_out.len > 0 {
        md_out.append("## API Reference (`goose doc`)\n\n```text\n");
        md_out.append(api_out[..]);
        if api_out[api_out.len - 1] != '\n' { md_out.push('\n'); }
        md_out.append("```\n");
    }
    doc::digest_hex(md_out[..], digest_out);
    render_html_page(target, api_out[..], md_out[..], digest_out[..], html_out);
    return true;
}

fn build_http_response(status: const u8[:], ctype: const u8[:], body: const u8[:],
                       head_only: bool, out: u8[>..]&) {
    out.clear();
    format(out, "HTTP/1.1 ", status,
           "\r\nContent-Type: ", ctype,
           "\r\nX-Content-Type-Options: nosniff",
           "\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'",
           "\r\nContent-Length: ", body.len,
           "\r\nConnection: close\r\n\r\n");
    if !head_only { out.append(body); }
}

// Parses HTTP/1.1 request line (`METHOD /path HTTP/1.1`), returning `(is_head, path_slice)`.
pure fn parse_req_line(req: const u8[:]) -> bool, const u8[:] {
    let sp1 = find_byte(req, ' ');
    if sp1 <= 0 || sp1 + 1 >= req.len { return false, ""; }
    let meth = req[..sp1];
    let rest = req[sp1 + 1..];
    let sp2 = find_byte(rest, ' ');
    if sp2 <= 0 { return false, ""; }
    let path = rest[..sp2];
    if meth != "GET" && meth != "HEAD" { return false, ""; }
    return meth == "HEAD", path;
}

fn selftest() -> bool {
    // 1. Multi-scenario extraction + comment-skipping + CRLF normalization + multi-line `#doc`
    let sample = "// @doc::section(\"CommentedOut\", \"Must ignore\")\r\n@doc::section(\"Failover\", \"Covers @ref(reduce_bid)\")\r\n@spec::scenario(\"s1\")\r\nfn r1() {\r\n  // spec::scenario_fault(ctx, tlog, \"ignored\", \"comment\");\r\n  spec::scenario_given(ctx, tlog, \"primary\", \"lsn=10\");\r\n  spec::scenario_when(ctx, tlog, \"client\", \"primary\", \"put bid\");\r\n}\r\n@spec::scenario(\"s2\")\r\nfn r2() {\r\n  spec::scenario_fault(ctx, tlog, \"primary\", \"crash\");\r\n}\r\n#doc\"\"\"\r\nLine 1\r\nLine 2\r\n\"\"\"\r\n";
    var md: u8[>..] = [];
    let n = extract_living_sections(sample, md);
    if n != 4 { return false; }
    if find(md[..], "CommentedOut") >= 0 || find(md[..], "ignored") >= 0 { return false; }
    if find(md[..], "### Scenario: `s1`") < 0 || find(md[..], "### Scenario: `s2`") < 0 { return false; }
    if find(md[..], "> Line 1\n> Line 2\n") < 0 || find(md[..], "client->>primary: put bid") < 0 { return false; }
    if find_byte(md[..], '\r') >= 0 { return false; }

    // 2. HTML XSS escaping (target + table/bold/code/blockquote/mermaid) + digest embedding
    var dig: u8[>..] = [];
    doc::digest_hex(md[..], dig);
    if dig.len != 64 { return false; }
    var xss_md: u8[>..] = [];
    xss_md.append(md[..]);
    xss_md.append("\n### Heading <script>h</script>\n> Quote <img onerror=1>\n**bold <img onerror=2>** `<script>c</script>`\n| Col | Val |\n| --- | --- |\n| k | sometimes <script>s</script> |\n```mermaid\nA->>B: <script>m</script>\n```\n");
    var page: u8[>..] = [];
    render_html_page("<script>alert(1)</script>", "fn f()", xss_md[..], dig[..], page);
    if find(page[..], "<script>") >= 0 || find(page[..], "<img ") >= 0 || find(page[..], "&lt;script&gt;") < 0 { return false; }
    if find(page[..], "gfork-doc-blake3") < 0 || find(page[..], dig[..]) < 0 { return false; }

    // 3. HTTP response framing (GET vs HEAD vs 404)
    let is_h1, p1 = parse_req_line("HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let is_h2, p2 = parse_req_line("GET /spec.md HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if !is_h1 || p1 != "/" || is_h2 || p2 != "/spec.md" { return false; }
    var r_head: u8[>..] = [];
    build_http_response("200 OK", "text/html; charset=utf-8", "hello", true, r_head);
    if find(r_head[..], "Content-Length: 5") < 0 || find(r_head[..], "nosniff") < 0 ||
       ends_with(r_head[..], "hello") { return false; }
    return true;
}

fn main() {
    let av = args();
    var build_target: const u8[:] = "";
    var serve_target: const u8[:] = "";
    var out_dir: const u8[:] = "";
    var traces_dir: const u8[:] = "";
    var do_exec = false;
    var port: i64 = 0;
    var once = false;
    var do_selftest = false;

    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let cf = cli::parse_common_flag(av[i]);
        if cf == cli::CommonFlag.Help {
            print("Usage: doc_serve [--self-test | --build <file.goose> --out <dir> | --serve <file.goose> --port <P> [--once]] [--exec] [--traces <dir>] [--format=text|json|agent]\n");
            return;
        } else if cf == cli::CommonFlag.SelfTest { do_selftest = true; }
        else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if av[i] == "--once" { once = true; }
        else if av[i] == "--exec" { do_exec = true; }
        else if av[i] == "--traces" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("doc_serve: --traces requires <dir>\n"); exit(2); }
            traces_dir = av[i + 1];
            i += 1;
        } else if starts_with(av[i], "--traces=") {
            traces_dir = av[i][9..];
            if traces_dir.len == 0 { write_stderr("doc_serve: --traces requires <dir>\n"); exit(2); }
        } else if av[i] == "--build" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("doc_serve: --build requires <src.goose>\n"); exit(2); }
            build_target = av[i + 1];
            i += 1;
        } else if av[i] == "--serve" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("doc_serve: --serve requires <src.goose>\n"); exit(2); }
            serve_target = av[i + 1];
            i += 1;
        } else if av[i] == "--out" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("doc_serve: --out requires <dir>\n"); exit(2); }
            out_dir = av[i + 1];
            i += 1;
        } else if av[i] == "--port" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("doc_serve: --port requires <1..65535>\n"); exit(2); }
            let p, ok = parse_int(av[i + 1]);
            if !ok || p <= 0 || p > 65535 {
                write_stderr("doc_serve: invalid --port\n");
                exit(2);
            }
            port = p;
            i += 1;
        } else {
            write_stderr(str("doc_serve: unknown option `", av[i], "`\n")[..]);
            exit(2);
        }
        i += 1;
    }

    if do_selftest || av.len <= 1 {
        assert(selftest());
        if as_json { print("{\"schema\":\"gfork.doc_serve.v1\",\"self_test\":true,\"ok\":true}"); }
        else { print("doc_serve: selftest PASS"); }
        return;
    }
    if build_target.len > 0 && out_dir.len == 0 {
        write_stderr("doc_serve: --build requires --out <dir>\n");
        exit(2);
    }
    if serve_target.len > 0 && port <= 0 {
        write_stderr("doc_serve: --serve requires --port <P>\n");
        exit(2);
    }
    let target = if build_target.len > 0 { build_target } else { serve_target };
    if target.len == 0 {
        write_stderr("usage: doc_serve [--selftest | --build <file.goose> --out <dir> | --serve <file.goose> --port <P> [--once]]\n");
        exit(2);
    }

    var md: u8[>..] = [];
    var page: u8[>..] = [];
    var dig: u8[>..] = [];
    if !build_docs(target, md, page, dig, true, do_exec, traces_dir) {
        write_stderr(str("doc_serve: failed to read `", target, "`\n")[..]);
        exit(1);
    }

    if out_dir.len > 0 {
        if !fs::make_dirs(out_dir) ||
           !write_file(str(out_dir, "/spec.md")[..], md[..]) ||
           !write_file(str(out_dir, "/index.html")[..], page[..]) ||
           !write_file(str(out_dir, "/doc.blake3")[..], dig[..]) {
            write_stderr(str("doc_serve: failed writing artifacts to `", out_dir, "`\n")[..]);
            exit(1);
        }
        print("doc_serve: built ", out_dir, "/index.html (md=", md.len, "B html=", page.len, "B blake3=", dig[..], ")");
    }

    if port > 0 {
        // Prebuild immutable HTTP/1.1 responses once before serving.
        var resp_html_get:  u8[>..] = [];
        var resp_html_head: u8[>..] = [];
        var resp_md_get:    u8[>..] = [];
        var resp_md_head:   u8[>..] = [];
        var resp_dig_get:   u8[>..] = [];
        var resp_dig_head:  u8[>..] = [];
        var resp_404:       u8[>..] = [];
        var resp_404_head:  u8[>..] = [];
        build_http_response("200 OK", "text/html; charset=utf-8", page[..], false, resp_html_get);
        build_http_response("200 OK", "text/html; charset=utf-8", page[..], true, resp_html_head);
        build_http_response("200 OK", "text/markdown; charset=utf-8", md[..], false, resp_md_get);
        build_http_response("200 OK", "text/markdown; charset=utf-8", md[..], true, resp_md_head);
        build_http_response("200 OK", "text/plain; charset=utf-8", dig[..], false, resp_dig_get);
        build_http_response("200 OK", "text/plain; charset=utf-8", dig[..], true, resp_dig_head);
        build_http_response("404 Not Found", "text/plain; charset=utf-8", "Not Found\n", false, resp_404);
        build_http_response("404 Not Found", "text/plain; charset=utf-8", "Not Found\n", true, resp_404_head);

        let lfd, ok = tcp::listen("127.0.0.1", port);
        if !ok {
            write_stderr(str("doc_serve: failed to listen on 127.0.0.1:", port, "\n")[..]);
            exit(1);
        }
        print("doc_serve: listening on http://127.0.0.1:", port, " (blake3=", dig[..], ")");
        var req_buf: u8[>..] = [];
        while true {
            let cfd, aok = tcp::accept(lfd, 1000);
            if !aok { continue; }
            req_buf.clear();
            let n = tcp::recv(cfd, req_buf, 2000);
            if n > 0 {
                let is_head, path = parse_req_line(req_buf[..]);
                if path == "/" || path == "/index.html" {
                    let _ = tcp::send(cfd, if is_head { resp_html_head[..] } else { resp_html_get[..] }, 2000);
                } else if path == "/spec.md" {
                    let _ = tcp::send(cfd, if is_head { resp_md_head[..] } else { resp_md_get[..] }, 2000);
                } else if path == "/doc.blake3" {
                    let _ = tcp::send(cfd, if is_head { resp_dig_head[..] } else { resp_dig_get[..] }, 2000);
                } else {
                    let _ = tcp::send(cfd, if is_head { resp_404_head[..] } else { resp_404[..] }, 2000);
                }
            }
            let _ = tcp::close(cfd);
            if once { break; }
        }
        let _ = tcp::close(lfd);
    }
}
