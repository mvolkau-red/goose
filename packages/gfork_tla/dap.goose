// Stage 50A-2 (`CP-180b`): In-Process Stdio Debug Adapter Protocol (`goose tla dap`).
// Speaks standard `Content-Length` framed DAP JSON-RPC backed by `TlaSession`:
//   - `<0.2 ms` `next` stepping + live `variables` inspection + `evaluate` (TLA+ expr & guard-blame)
//   - **O(1) `stepBack`** (`supportsStepBack: true`) via in-memory state history cursor!
namespace gfork_tla;

import std, os, proc, json, core, session;

// Read one `Content-Length: N\r\n\r\n<payload>` framed message from stdin.
fn read_framed_rpc(out: u8[>..]&) -> bool {
    out.clear();
    var line: u8[>..] = [];
    var content_len: i64 = -1;
    loop {
        line.clear();
        if !read_line(line) { return false; }
        let t = trim(line[..]);
        if t.len == 0 {
            if content_len >= 0 { break; }
            continue;
        }
        if starts_with(t, "Content-Length:") || starts_with(t, "content-length:") {
            let v, ok = parse_int(trim(t[15..]));
            if ok && v >= 0 { content_len = v; }
        }
    }
    if content_len <= 0 || content_len > 16777216 { return false; }
    var chunk: u8[>..] = [];
    while out.len < content_len {
        let need = content_len - out.len;
        chunk.clear();
        if !read_stdin(chunk, need) || chunk.len == 0 { return false; }
        out.append(chunk[..]);
    }
    return true;
}

fn write_framed_rpc(body: const u8[:]) {
    var hdr: u8[>..] = [];
    format(hdr, "Content-Length: ", body.len, "\r\n\r\n");
    write_stdout(hdr[..]);
    write_stdout(body);
}

fn dap_send_resp(seq: i64&, req_seq: i64, cmd: const u8[:], ok: bool, body_json: const u8[:]) {
    seq += 1;
    var out: u8[>..] = [];
    format(out, "{\"seq\":", seq, ",\"type\":\"response\",\"request_seq\":", req_seq,
           ",\"success\":", if ok { "true" } else { "false" }, ",\"command\":");
    sess_j_escape(out, cmd);
    if body_json.len > 0 { out.append(",\"body\":"); out.append(body_json); }
    out.push('}');
    write_framed_rpc(out[..]);
}

fn dap_send_event(seq: i64&, ev_name: const u8[:], body_json: const u8[:]) {
    seq += 1;
    var out: u8[>..] = [];
    format(out, "{\"seq\":", seq, ",\"type\":\"event\",\"event\":");
    sess_j_escape(out, ev_name);
    if body_json.len > 0 { out.append(",\"body\":"); out.append(body_json); }
    out.push('}');
    write_framed_rpc(out[..]);
}

// Extract `"state":{...}` raw JSON substring from a session response for DAP `variables`.
fn dap_extract_state_vars(resp: const u8[:], out_vars: u8[>..]&) {
    out_vars.clear();
    out_vars.append("{\"variables\":[");
    let st_pos = find(resp, "\"state\":{");
    if st_pos < 0 { out_vars.append("]}"); return; }
    let obj_start = st_pos + 8;
    var r = json::reader(resp[obj_start..]);
    var sb: u8[>..] = [];
    var cnt: i64 = 0;
    json::each_member(r) { k =>
        var val_s: u8[>..] = [];
        let pk = json::peek(r);
        if pk == '"' {
            sb.clear();
            val_s.append(json::read_string(r, sb));
        } else if pk == 't' || pk == 'f' {
            let bv = json::read_bool(r);
            val_s.append(if bv { "TRUE" } else { "FALSE" });
        } else if pk == '-' || (pk >= '0' && pk <= '9') {
            format(val_s, json::read_int(r));
        } else {
            let p0 = r.pos;
            json::skip(r);
            if r.pos > p0 && r.pos <= resp.len - obj_start {
                val_s.append(resp[obj_start + p0..obj_start + r.pos]);
            }
        }
        if cnt > 0 { out_vars.push(','); }
        cnt += 1;
        out_vars.append("{\"name\":"); sess_j_escape(out_vars, k);
        out_vars.append(",\"value\":"); sess_j_escape(out_vars, val_s[..]);
        out_vars.append(",\"variablesReference\":0}");
    };
    out_vars.append("]}");
}

fn run_dap(default_spec: const u8[:] = "", default_cfg: const u8[:] = "", tlc_bin: const u8[:] = "") -> i64 {
    var seq: i64 = 0;
    var cursor: i64 = 0;
    var last_resp: u8[>..] = [];
    var has_sess = false;
    let dummy_av: (const u8[:])[1] = [""];
    var ch, _ = proc::spawn(dummy_av[..]);

    if default_spec.len > 0 {
        let _ = proc::kill(ch);
        let c1, ok1, _ = sess_spawn(default_spec, default_cfg, tlc_bin);
        ch = c1;
        if ok1 {
            has_sess = true;
            let _ = sess_call(ch, "{\"cmd\":\"init\"}", last_resp);
        }
    }

    var msg: u8[>..] = [];
    var sb: u8[>..] = [];
    while read_framed_rpc(msg) {
        var req_seq: i64 = 0;
        var cmd: u8[>..] = [];
        var arg_spec: u8[>..] = [];
        var arg_cfg: u8[>..] = [];
        var arg_expr: u8[>..] = [];
        var step_idx: i64 = 0;
        var r = json::reader(msg[..]);
        json::each_member(r) { k =>
            if k == "seq" { req_seq = json::read_int(r); }
            else if k == "command" { sb.clear(); cmd.append(json::read_string(r, sb)); }
            else if k == "arguments" {
                json::each_member(r) { ak =>
                    if ak == "program" || ak == "spec" { sb.clear(); arg_spec.append(json::read_string(r, sb)); }
                    else if ak == "cfg" { sb.clear(); arg_cfg.append(json::read_string(r, sb)); }
                    else if ak == "expression" { sb.clear(); arg_expr.append(json::read_string(r, sb)); }
                    else if ak == "idx" { step_idx = json::read_int(r); }
                    else { json::skip(r); }
                };
            } else { json::skip(r); }
        };

        if cmd == "initialize" {
            dap_send_resp(seq, req_seq, cmd[..], true,
                          "{\"supportsStepBack\":true,\"supportsEvaluateForHovers\":true,\"supportsConfigurationDoneRequest\":true}");
            dap_send_event(seq, "initialized", "");
        } else if cmd == "launch" {
            let sp = if arg_spec.len > 0 { arg_spec[..] } else { default_spec };
            let cf = if arg_cfg.len > 0 { arg_cfg[..] } else { default_cfg };
            if sp.len > 0 {
                if has_sess { sess_close(ch); has_sess = false; } else { let _ = proc::kill(ch); }
                let c1, ok1, err1 = sess_spawn(sp, cf, tlc_bin);
                ch = c1;
                if ok1 {
                    has_sess = true;
                    cursor = 0;
                    let _ = sess_call(ch, "{\"cmd\":\"init\"}", last_resp);
                    dap_send_resp(seq, req_seq, cmd[..], true, "");
                    dap_send_event(seq, "stopped", "{\"reason\":\"entry\",\"threadId\":1}");
                } else {
                    var eb: u8[>..] = [];
                    eb.append("{\"error\":"); sess_j_escape(eb, err1[..]); eb.push('}');
                    dap_send_resp(seq, req_seq, cmd[..], false, eb[..]);
                }
            } else {
                dap_send_resp(seq, req_seq, cmd[..], has_sess, "");
                if has_sess { dap_send_event(seq, "stopped", "{\"reason\":\"entry\",\"threadId\":1}"); }
            }
        } else if cmd == "configurationDone" {
            dap_send_resp(seq, req_seq, cmd[..], true, "");
        } else if cmd == "threads" {
            dap_send_resp(seq, req_seq, cmd[..], true, "{\"threads\":[{\"id\":1,\"name\":\"TLA+ Trace\"}]}");
        } else if cmd == "stackTrace" {
            var body: u8[>..] = [];
            format(body, "{\"stackFrames\":[{\"id\":1,\"name\":\"State #", cursor,
                   "\",\"line\":1,\"column\":1}],\"totalFrames\":1}");
            dap_send_resp(seq, req_seq, cmd[..], true, body[..]);
        } else if cmd == "scopes" {
            dap_send_resp(seq, req_seq, cmd[..], true,
                          "{\"scopes\":[{\"name\":\"State Variables\",\"variablesReference\":1,\"expensive\":false}]}");
        } else if cmd == "variables" {
            var vbody: u8[>..] = [];
            dap_extract_state_vars(last_resp[..], vbody);
            dap_send_resp(seq, req_seq, cmd[..], true, vbody[..]);
        } else if cmd == "next" || cmd == "stepIn" {
            if has_sess {
                var req: u8[>..] = [];
                format(req, "{\"cmd\":\"step\",\"idx\":", step_idx, "}");
                if sess_call(ch, req[..], last_resp) {
                    var rr = json::reader(last_resp[..]);
                    json::each_member(rr) { k => if k == "cursor" { cursor = json::read_int(rr); } else { json::skip(rr); } };
                }
            }
            dap_send_resp(seq, req_seq, cmd[..], true, "");
            dap_send_event(seq, "stopped", "{\"reason\":\"step\",\"threadId\":1}");
        } else if cmd == "stepBack" {
            var ok_b = false;
            if has_sess {
                var tmp_r: u8[>..] = [];
                if sess_call(ch, "{\"cmd\":\"back\"}", tmp_r) {
                    var rr = json::reader(tmp_r[..]);
                    json::each_member(rr) { k =>
                        if k == "ok" { ok_b = json::read_bool(rr); }
                        else if k == "cursor" { cursor = json::read_int(rr); }
                        else { json::skip(rr); }
                    };
                    if ok_b { last_resp.clear(); last_resp.append(tmp_r[..]); }
                }
            }
            dap_send_resp(seq, req_seq, cmd[..], ok_b, "");
            if ok_b { dap_send_event(seq, "stopped", "{\"reason\":\"step\",\"threadId\":1}"); }
        } else if cmd == "evaluate" {
            var eres: u8[>..] = [];
            var ok_e = false;
            if has_sess && arg_expr.len > 0 {
                var req: u8[>..] = [];
                if starts_with(arg_expr[..], "blame ") {
                    req.append("{\"cmd\":\"blame\",\"inv\":");
                    sess_j_escape(req, trim(arg_expr[6..]));
                    req.push('}');
                } else {
                    req.append("{\"cmd\":\"eval\",\"expr\":");
                    sess_j_escape(req, arg_expr[..]);
                    req.push('}');
                }
                ok_e = sess_call(ch, req[..], eres);
            }
            var body: u8[>..] = [];
            body.append("{\"result\":");
            sess_j_escape(body, if ok_e { eres[..] } else { "error" });
            body.append(",\"variablesReference\":0}");
            dap_send_resp(seq, req_seq, cmd[..], ok_e, body[..]);
        } else if cmd == "disconnect" || cmd == "terminate" {
            dap_send_resp(seq, req_seq, cmd[..], true, "");
            break;
        } else {
            dap_send_resp(seq, req_seq, cmd[..], true, "");
        }
    }

    if has_sess { sess_close(ch); } else { let _ = proc::kill(ch); }
    return 0;
}
