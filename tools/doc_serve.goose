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

import std, os, fs, proc, html, tcp, trace_ir, doc, cli;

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

// Returns the code portion of `line` before any unquoted `//` line comment.
pure fn strip_line_comment(line: const u8[:]) -> const u8[:] {
    var in_q = false;
    var i: i64 = 0;
    while i < line.len {
        let c = line[i];
        if in_q {
            if c == '\\' && i + 1 < line.len { i += 2; continue; }
            if c == '"' { in_q = false; }
        } else {
            if c == '"' { in_q = true; }
            else if c == '/' && i + 1 < line.len && line[i + 1] == '/' {
                return line[..i];
            }
        }
        i += 1;
    }
    return line;
}

fn flush_scenario(name: const u8[:], tlog: trace_ir::TraceLog&, has_hdr: bool&, md_out: u8[>..]&) -> i64 {
    if tlog.events.len == 0 { return 0; }
    if !has_hdr {
        md_out.append("## Executable `@scenario` Specifications\n\n");
        has_hdr = true;
    }
    let sname = if name.len > 0 { name } else { "scenario" };
    doc::render_scenario_markdown(sname, "all", tlog, md_out);
    doc::render_trace_mermaid(sname, tlog, md_out);
    md_out.push('\n');
    tlog.events.clear();
    return 1;
}

// Extracts `@doc::section("title", "body")`, `#doc"""..."""`/`doc"""..."""`, and ALL
// `@spec::scenario("name")` + Given/When/Fault blocks (skipping `//` comments & normalizing LF).
fn extract_living_sections(raw_src: const u8[:], md_out: u8[>..]&) -> i64 {
    var src_buf: u8[>..] = [];
    normalize_lf(raw_src, src_buf);
    let src = src_buf[..];

    var count: i64 = 0;
    var has_docs = false;
    var tmp1: u8[>..] = [];
    var tmp2: u8[>..] = [];
    var tmp3: u8[>..] = [];

    // 1. Scan `@doc::section("title", "body")` line-by-line (skipping `//` comments)
    each_split(src, '\n') { raw_line =>
        let line = strip_line_comment(raw_line);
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
        // Skip if preceded by `//` on the same line
        var ls = abs_hit;
        while ls > 0 && src[ls - 1] != '\n' { ls -= 1; }
        let prefix_code = strip_line_comment(src[ls..abs_hit]);
        if prefix_code.len != abs_hit - ls {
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

    // 3. Scan ALL `@spec::scenario("name")` + `scenario_given`/`scenario_when`/`scenario_fault` blocks
    var has_scen_hdr = false;
    var cur_name: u8[>..] = [];
    var tlog = trace_ir::TraceLog {};
    var step_id: u64 = 0;

    each_split(src, '\n') { raw_line =>
        let line = strip_line_comment(raw_line);
        let sc = find(line, "@spec::scenario(");
        if sc >= 0 {
            count += flush_scenario(cur_name[..], tlog, has_scen_hdr, md_out);
            step_id = 0;
            cur_name.clear();
            var sp = sc + 16;
            if read_next_quoted(line, sp, tmp1) { cur_name.append(tmp1[..]); }
        }
        let g = find(line, "scenario_given(");
        let w = find(line, "scenario_when(");
        let f = find(line, "scenario_fault(");
        if g >= 0 {
            var q = g + 15;
            if read_next_quoted(line, q, tmp1) && read_next_quoted(line, q, tmp2) {
                step_id += 1;
                trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                 trace_ir::EventKind.Checkpoint, tmp1[..], "", tmp2[..]);
            }
        } else if w >= 0 {
            var q = w + 14;
            if read_next_quoted(line, q, tmp1) && read_next_quoted(line, q, tmp2) && read_next_quoted(line, q, tmp3) {
                step_id += 1;
                trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                 trace_ir::EventKind.Call, tmp1[..], tmp2[..], tmp3[..]);
            }
        } else if f >= 0 {
            var q = f + 15;
            if read_next_quoted(line, q, tmp1) && read_next_quoted(line, q, tmp2) {
                step_id += 1;
                trace_ir::record(tlog, step_id, step_id, 1, step_id,
                                 trace_ir::EventKind.Fault, tmp1[..], "", tmp2[..]);
            }
        }
    };
    count += flush_scenario(cur_name[..], tlog, has_scen_hdr, md_out);
    return count;
}

fn render_html_page(target: const u8[:], api_doc: const u8[:], spec_md: const u8[:],
                    digest_hex: const u8[:], html_out: u8[>..]&) {
    html_out.clear();
    html_out.append("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"gfork-doc-blake3\" content=\"");
    html::escape(html_out, digest_hex);
    html_out.append("\">\n<title>Gfork Living Doc: ");
    html::escape(html_out, target);
    html_out.append("</title>\n<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;line-height:1.5}pre{background:#f5f6f8;padding:1rem;border-radius:6px;overflow-x:auto}code{font-family:ui-monospace,monospace}.badge{display:inline-block;padding:2px 8px;border-radius:4px;background:#e6f4ea;color:#137333;font-size:12px}</style></head><body>\n");
    html_out.append("<h1>Living Specification: <code>");
    html::escape(html_out, target);
    html_out.append("</code></h1>\n<p><span class=\"badge\">BLAKE3: ");
    html::escape(html_out, digest_hex);
    html_out.append("</span></p>\n<h2>Rendered Living Spec &amp; Scenarios (Markdown + Mermaid)</h2>\n<pre>");
    html::escape(html_out, spec_md);
    html_out.append("</pre>\n");
    if api_doc.len > 0 {
        html_out.append("<h2>API Reference (<code>goose doc</code>)</h2>\n<pre>");
        html::escape(html_out, api_doc);
        html_out.append("</pre>\n");
    }
    html_out.append("</body></html>\n");
}

fn build_docs(target: const u8[:], md_out: u8[>..]&, html_out: u8[>..]&, digest_out: u8[>..]&,
              run_goose_doc: bool = true) -> bool {
    let src, ok_r = read_file(target);
    if !ok_r || src.len == 0 { return false; }

    var api_out: u8[>..] = [];
    if run_goose_doc {
        var gbin: u8[>..] = [];
        resolve_goose_bin(gbin);
        var raw_api: u8[>..] = [];
        var err_buf: u8[>..] = [];
        let rc = proc::run3(gbin[..], "doc", target, raw_api, err_buf);
        if rc == 0 { normalize_lf(raw_api[..], api_out); }
    }

    md_out.clear();
    format(md_out, "# Living Specification: `", target, "`\n\n");
    let _ = extract_living_sections(src[..], md_out);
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

    // 2. HTML XSS escaping + digest embedding
    var dig: u8[>..] = [];
    doc::digest_hex(md[..], dig);
    if dig.len != 64 { return false; }
    var page: u8[>..] = [];
    render_html_page("<script>alert(1)</script>", "fn f()", md[..], dig[..], page);
    if find(page[..], "<script>") >= 0 || find(page[..], "&lt;script&gt;") < 0 { return false; }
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
    var port: i64 = 0;
    var once = false;
    var do_selftest = false;

    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let cf = cli::parse_common_flag(av[i]);
        if cf == cli::CommonFlag.Help {
            print("Usage: doc_serve [--self-test | --build <file.goose> --out <dir> | --serve <file.goose> --port <P> [--once]] [--format=text|json|agent]\n");
            return;
        } else if cf == cli::CommonFlag.SelfTest { do_selftest = true; }
        else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if av[i] == "--once" { once = true; }
        else if av[i] == "--build" {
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
    if !build_docs(target, md, page, dig, true) {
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
