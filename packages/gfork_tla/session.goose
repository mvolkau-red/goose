// Stage 50A-2 (`CP-180b`): Shared Persistent TLA+ Session & `goose tla repl` (`packages/gfork_tla/session.goose`).
// Spawns ONE persistent `tlc --session-stdio` child (<0.2 ms/step, O(1) `stepBack`) shared by
// `repl`, `dap`, `studio`, `lsp`, and `gen-tests`.
namespace gfork_tla;

import std, os, proc, json, core;

fn sess_j_escape(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    for c in s {
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else { out.push(c); }
    }
    out.push('"');
}

fn sess_spawn(spec: const u8[:], cfg: const u8[:], tlc_bin: const u8[:] = "") -> linear proc::Child, bool, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 {
        let dummy_av: (const u8[:])[1] = [""];
        let c, _ = proc::spawn(dummy_av[..]);
        return c, false, copy(t.err);
    }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 {
        let dummy_av: (const u8[:])[1] = [""];
        let c, _ = proc::spawn(dummy_av[..]);
        return c, false, "tlc binary not found";
    }
    var av: (const u8[:])[>..] = [tools.tlc, "--session-stdio", t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    let c, ok = proc::spawn(av[..]);
    if !ok { return c, false, "failed to spawn tlc --session-stdio"; }
    return c, true, "";
}

fn sess_call(c: proc::Child&, req_json: const u8[:], resp_out: u8[>..]&, timeout_ms: i64 = 15000) -> bool {
    resp_out.clear();
    var wire: u8[>..] = [];
    wire.append(req_json);
    if wire.len == 0 || wire[wire.len - 1] != '\n' { wire.push('\n'); }
    if proc::write(c, wire[..]) <= 0 { return false; }
    let r = proc::read_line_timeout(c, resp_out, timeout_ms);
    return r == 1 && resp_out.len > 0;
}

fn sess_close(c: linear proc::Child) {
    var ch: linear proc::Child = c;
    let _ = proc::write(ch, "{\"cmd\":\"quit\"}\n");
    proc::close_stdin(ch);
    let _ = proc::wait(ch);
}

// Persistent `<1 ms/step` interactive TLA+ REPL (`goose tla repl <Spec> [Cfg]`).
// Supports: `init`, `step [idx]`, `back`, `goto <k>`, `eval <expr>`, `blame <inv>`,
// `witness <pred> [skip]`, `graph [radius]`, `hist <expr>`, `cover`, `symbols`, `quit`.
fn run_repl(spec: const u8[:], cfg: const u8[:], tlc_bin: const u8[:] = "") -> i64 {
    let ch0, ok, err = sess_spawn(spec, cfg, tlc_bin);
    if !ok {
        let _ = proc::kill(ch0);
        eprint("goose tla repl: ", err);
        return 2;
    }
    var ch: linear proc::Child = ch0;
    var resp: u8[>..] = [];
    if sess_call(ch, "{\"cmd\":\"init\"}", resp) {
        write_stdout(resp[..]);
        write_stdout("\n");
    }
    var line: u8[>..] = [];
    var req: u8[>..] = [];
    loop {
        line.clear();
        if !read_line(line) { break; }
        let s = trim(line[..]);
        if s.len == 0 { continue; }
        if s == "quit" || s == "exit" || s == ":q" { break; }
        req.clear();
        if s[0] == '{' {
            req.append(s);
        } else if s == "init" || s == "back" || s == "cover" || s == "symbols" {
            format(req, "{\"cmd\":\"", s, "\"}");
        } else if s == "step" {
            req.append("{\"cmd\":\"step\"}");
        } else if starts_with(s, "step ") {
            let v, okv = parse_int(trim(s[5..]));
            if okv { format(req, "{\"cmd\":\"step\",\"idx\":", v, "}"); }
            else { req.append("{\"cmd\":\"step\"}"); }
        } else if starts_with(s, "goto ") {
            let v, okv = parse_int(trim(s[5..]));
            format(req, "{\"cmd\":\"goto\",\"cursor\":", if okv { v } else { 0 }, "}");
        } else if starts_with(s, "eval ") {
            req.append("{\"cmd\":\"eval\",\"expr\":");
            sess_j_escape(req, trim(s[5..]));
            req.push('}');
        } else if starts_with(s, "blame ") {
            req.append("{\"cmd\":\"blame\",\"inv\":");
            sess_j_escape(req, trim(s[6..]));
            req.push('}');
        } else if starts_with(s, "witness ") {
            let arg = trim(s[8..]);
            req.append("{\"cmd\":\"witness\",\"pred\":");
            sess_j_escape(req, arg);
            req.append(",\"skip\":0}");
        } else if s == "graph" || starts_with(s, "graph ") {
            let rad = if s.len > 6 { let v, okv = parse_int(trim(s[6..])); if okv { v } else { 2 } } else { 2 };
            format(req, "{\"cmd\":\"graph\",\"radius\":", rad, "}");
        } else if starts_with(s, "hist ") {
            req.append("{\"cmd\":\"hist\",\"expr\":");
            sess_j_escape(req, trim(s[5..]));
            req.push('}');
        } else {
            // Default: evaluate arbitrary TLA+ expression on current state!
            req.append("{\"cmd\":\"eval\",\"expr\":");
            sess_j_escape(req, s);
            req.push('}');
        }
        if sess_call(ch, req[..], resp) {
            write_stdout(resp[..]);
            write_stdout("\n");
        } else {
            write_stdout("{\"ok\":false,\"error\":\"session closed\"}\n");
            break;
        }
    }
    sess_close(ch);
    return 0;
}
