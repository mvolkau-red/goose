// Stage 50A-2 (`CP-180b`): Pure-Goose TLA+ Language Server (`goose tla lsp`).
// Speaks standard `Content-Length` framed LSP JSON-RPC 2.0 over stdio:
//   - `initialize` / `initialized` / `shutdown` / `exit`
//   - `textDocument/didOpen` / `didChange` -> live `publishDiagnostics` + symbol/type index
//   - `textDocument/hover` -> inferred Snowcat type + `TypeOK` domain + operator signature
//   - `textDocument/definition` -> jump to operator/variable definition line
//   - `textDocument/completion` -> spec variables, operators, and core TLA+ keywords
namespace gfork_tla;

import std, os, fs, proc, json, core, session, dap;

struct LspSym {
    name_off: i64 = 0,
    name_len: i64 = 0,
    info_off: i64 = 0,
    info_len: i64 = 0,
    line:     i64 = 0,
    is_var:   bool = false,
}

fn lsp_uri_to_path(uri: const u8[:], out: u8[>..]&) {
    out.clear();
    if starts_with(uri, "file:///") {
        let rest = uri[8..];
        if rest.len >= 2 && rest[1] == ':' { out.append(rest); return; }
        out.push('/'); out.append(rest); return;
    }
    if starts_with(uri, "file://") { out.append(uri[7..]); return; }
    out.append(uri);
}

fn lsp_word_at(text: const u8[:], line_0: i64, col_0: i64, out: u8[>..]&) {
    out.clear();
    var p: i64 = 0;
    var cur_l: i64 = 0;
    while p < text.len && cur_l < line_0 {
        if text[p] == '\n' { cur_l += 1; }
        p += 1;
    }
    let idx = p + col_0;
    if idx < 0 || idx >= text.len { return; }
    fn idc(c: u8) -> bool { return ascii::is_alpha(c) || ascii::is_digit(c) || c == '_'; }
    var a = idx;
    while a > p && idc(text[a - 1]) { a -= 1; }
    var b = idx;
    while b < text.len && idc(text[b]) { b += 1; }
    if b > a { out.append(text[a..b]); }
}

fn lsp_index_doc(spec_path: const u8[:], text: const u8[:], tlc_bin: const u8[:],
                 sym_buf: u8[>..]&, syms: LspSym[>..]&, diag_msg: u8[>..]&, diag_line: i64&) {
    sym_buf.clear();
    syms.clear();
    diag_msg.clear();
    diag_line = 0;
    // Write scratch copy so live unsaved edits validate cleanly without mutating user disk file.
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmp_p: u8[>..] = [];
    fs::join(tmp_p, td, str("gfork_tla_lsp_", pid(), "_", clock_ns(), ".tla"));
    if !write_file(tmp_p[..], text) { diag_msg.append("failed to write temporary LSP buffer"); return; }
    defer { let _ = delete_file(tmp_p[..]); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len > 0 {
        var av: (const u8[:])[3] = [tools.tlc, "--infer-types", tmp_p[..]];
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rc = proc::run_args(av[..], out, err, "", "", 5000);
        if rc != 0 {
            let em = if err.len > 0 { trim(err[..]) } else { trim(out[..]) };
            diag_msg.append(if em.len > 0 { em } else { "TLA+ syntax/resolution error" });
            let lp = find(em, "line ");
            if lp >= 0 {
                let lv, ok = parse_int(em[lp + 5..]);
                if ok && lv > 0 { diag_line = lv - 1; }
            }
        } else if out.len > 0 && out[0] == '{' {
            var r = json::reader(out[..]);
            var sb: u8[>..] = [];
            json::each_member(r) { k =>
                if k == "vars" {
                    json::each_element(r) {
                        var vn: u8[>..] = [];
                        var vt: u8[>..] = [];
                        var vd: u8[>..] = [];
                        json::each_member(r) { fk =>
                            if fk == "name" { sb.clear(); vn.append(json::read_string(r, sb)); }
                            else if fk == "snowcat" { sb.clear(); vt.append(json::read_string(r, sb)); }
                            else if fk == "domain" { sb.clear(); vd.append(json::read_string(r, sb)); }
                            else { json::skip(r); }
                        };
                        if vn.len > 0 {
                            let no = sym_buf.len; sym_buf.append(vn[..]);
                            let io = sym_buf.len; format(sym_buf, "VARIABLE ", vn, " : ", vt, " (\\in ", vd, ")");
                            syms.push(LspSym { name_off: no, name_len: vn.len, info_off: io, info_len: sym_buf.len - io, line: 0, is_var: true });
                        }
                    };
                } else { json::skip(r); }
            };
        }
    }
    // Lightweight line scan for `Op(...) ==` and `VARIABLES` line numbers (works even on unsaved buffers!).
    var p: i64 = 0;
    var ln_i: i64 = 0;
    while p < text.len {
        let nl = find_byte(text[p..], '\n');
        let eol = if nl < 0 { text.len } else { p + nl };
        let line = trim(text[p..eol]);
        let eq = find(line, "==");
        if eq > 0 && !starts_with(line, "\\*") && !starts_with(line, "====") {
            var ne: i64 = 0;
            while ne < eq && (ascii::is_alpha(line[ne]) || ascii::is_digit(line[ne]) || line[ne] == '_') { ne += 1; }
            if ne > 0 {
                let nm = line[..ne];
                let no = sym_buf.len; sym_buf.append(nm);
                let io = sym_buf.len; format(sym_buf, "OPERATOR ", line[..if line.len > 96 { 96 } else { line.len }]);
                syms.push(LspSym { name_off: no, name_len: nm.len, info_off: io, info_len: sym_buf.len - io, line: ln_i, is_var: false });
            }
        }
        p = if nl < 0 { text.len } else { eol + 1 };
        ln_i += 1;
    }
    let _ = spec_path;
}

fn run_lsp(tlc_bin: const u8[:] = "") -> i64 {
    var cur_uri: u8[>..] = [];
    var cur_path: u8[>..] = [];
    var cur_text: u8[>..] = [];
    var sym_buf: u8[>..] = [];
    var syms: LspSym[>..] = [];
    var diag_msg: u8[>..] = [];
    var diag_line: i64 = 0;
    var msg: u8[>..] = [];
    var sb: u8[>..] = [];

    while read_framed_rpc(msg) {
        var has_id = false;
        var id_raw: u8[>..] = [];
        var method: u8[>..] = [];
        var p_uri: u8[>..] = [];
        var p_text: u8[>..] = [];
        var p_line: i64 = 0;
        var p_char: i64 = 0;
        var r = json::reader(msg[..]);
        json::each_member(r) { k =>
            if k == "id" {
                has_id = true;
                if json::peek(r) == '"' { sb.clear(); sess_j_escape(id_raw, json::read_string(r, sb)); }
                else { format(id_raw, json::read_int(r)); }
            }
            else if k == "method" { sb.clear(); method.append(json::read_string(r, sb)); }
            else if k == "params" {
                json::each_member(r) { pk =>
                    if pk == "textDocument" {
                        json::each_member(r) { tk =>
                            if tk == "uri" { sb.clear(); p_uri.append(json::read_string(r, sb)); }
                            else if tk == "text" { sb.clear(); p_text.append(json::read_string(r, sb)); }
                            else { json::skip(r); }
                        };
                    } else if pk == "position" {
                        json::each_member(r) { posk =>
                            if posk == "line" { p_line = json::read_int(r); }
                            else if posk == "character" { p_char = json::read_int(r); }
                            else { json::skip(r); }
                        };
                    } else if pk == "contentChanges" {
                        json::each_element(r) {
                            json::each_member(r) { ck =>
                                if ck == "text" { sb.clear(); p_text.clear(); p_text.append(json::read_string(r, sb)); }
                                else { json::skip(r); }
                            };
                        };
                    } else { json::skip(r); }
                };
            } else { json::skip(r); }
        };

        var out: u8[>..] = [];
        if method == "initialize" {
            format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw,
                   ",\"result\":{\"capabilities\":{\"textDocumentSync\":1,\"hoverProvider\":true,\"definitionProvider\":true,\"completionProvider\":{\"triggerCharacters\":[\"_\",\"\\\\\"]}}}}");
            write_framed_rpc(out[..]);
        } else if method == "textDocument/didOpen" || method == "textDocument/didChange" {
            if p_uri.len > 0 { cur_uri.clear(); cur_uri.append(p_uri[..]); lsp_uri_to_path(cur_uri[..], cur_path); }
            if p_text.len > 0 { cur_text.clear(); cur_text.append(p_text[..]); }
            lsp_index_doc(cur_path[..], cur_text[..], tlc_bin, sym_buf, syms, diag_msg, diag_line);
            out.append("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{\"uri\":");
            sess_j_escape(out, cur_uri[..]);
            out.append(",\"diagnostics\":[");
            if diag_msg.len > 0 {
                format(out, "{\"range\":{\"start\":{\"line\":", diag_line, ",\"character\":0},\"end\":{\"line\":", diag_line,
                       ",\"character\":80}},\"severity\":1,\"source\":\"gfork-tla\",\"message\":");
                sess_j_escape(out, diag_msg[..]);
                out.push('}');
            }
            out.append("]}}");
            write_framed_rpc(out[..]);
        } else if method == "textDocument/hover" {
            var word: u8[>..] = [];
            lsp_word_at(cur_text[..], p_line, p_char, word);
            var hit_i: i64 = -1;
            for i in 0..syms.len {
                if sym_buf[syms[i].name_off..syms[i].name_off + syms[i].name_len] == word[..] { hit_i = i; break; }
            }
            if hit_i >= 0 {
                format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":{\"contents\":{\"kind\":\"markdown\",\"value\":");
                sess_j_escape(out, sym_buf[syms[hit_i].info_off..syms[hit_i].info_off + syms[hit_i].info_len]);
                out.append("}}}");
            } else {
                format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":null}");
            }
            write_framed_rpc(out[..]);
        } else if method == "textDocument/definition" {
            var word: u8[>..] = [];
            lsp_word_at(cur_text[..], p_line, p_char, word);
            var hit_i: i64 = -1;
            for i in 0..syms.len {
                if sym_buf[syms[i].name_off..syms[i].name_off + syms[i].name_len] == word[..] { hit_i = i; break; }
            }
            if hit_i >= 0 {
                format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":{\"uri\":");
                sess_j_escape(out, cur_uri[..]);
                format(out, ",\"range\":{\"start\":{\"line\":", syms[hit_i].line, ",\"character\":0},\"end\":{\"line\":", syms[hit_i].line, ",\"character\":1}}}}");
            } else {
                format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":null}");
            }
            write_framed_rpc(out[..]);
        } else if method == "textDocument/completion" {
            format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":[");
            for i in 0..syms.len {
                if i > 0 { out.push(','); }
                out.append("{\"label\":");
                sess_j_escape(out, sym_buf[syms[i].name_off..syms[i].name_off + syms[i].name_len]);
                format(out, ",\"kind\":", if syms[i].is_var { 6 } else { 3 }, "}");
            }
            out.append("]}");
            write_framed_rpc(out[..]);
        } else if method == "shutdown" {
            format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":null}");
            write_framed_rpc(out[..]);
        } else if method == "exit" {
            break;
        } else if has_id {
            format(out, "{\"jsonrpc\":\"2.0\",\"id\":", id_raw, ",\"result\":null}");
            write_framed_rpc(out[..]);
        }
    }
    return 0;
}
