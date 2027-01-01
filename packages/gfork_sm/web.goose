// Phase 42 Stage 42C — Cone 3: Optional Web / SSE / `/_ops/<m>` Futamura Shell
// (`packages/gfork_sm/web.goose`, folded from `packages/gfork_sm_web/` in `53C-DAY1-DX-AND-REPO-DIET`).
// Strictly optional (NOT imported by Cone 1 `packages/gfork_sm/gfork_sm.goose`): active ONLY when
// explicitly imported (`import gfork_sm.web;`) alongside `sm_web::p()`!
//   - Emits plain callable `<M>_exec_<cmd>`, `<M>_route_<cmd>`, surgical user-route override
//     priority, `#doc`-ready Mermaid `stateDiagram-v2`, `Last-Event-ID` `sse::SharedStream` helper,
//     and opt-out `/_ops/<m>` HTML + `json::Writer` inspector (`0 B` when `ops = false`, auto-redacting `#secret` & `#pii`!).
namespace sm_web;

import comptime, app, json, html, sse, web_routes;
import gfork_sm;

// Formats one `Last-Event-ID` SSE state-change frame (`id: <lsn>\nevent: <ev>\ndata: <json>\n\n`).
// Strips CR/LF/NUL from `ev_name` to prevent SSE frame-splitting injection!
fn format_sse_state_event(lsn: u64, ev_name: const u8[:], json_payload: const u8[:], out: u8[>..]&) {
    format(out, "id: ", lsn, "\nevent: ");
    for b in ev_name {
        if b != 13 && b != 10 && b != 0 { out.push(b); }
    }
    out.append("\ndata: ");
    var i: i64 = 0;
    while i < json_payload.len {
        let b = json_payload[i];
        if b == 13 {
            out.append("\ndata: ");
            if i + 1 < json_payload.len && json_payload[i + 1] == 10 { i += 1; }
        } else if b == 10 {
            out.append("\ndata: ");
        } else {
            out.push(b);
        }
        i += 1;
    }
    out.append("\n\n");
}

// Publishes one state-change SSE frame into a shared fan-out `sse::SharedStream` ring (`Last-Event-ID` safe,
// gated by `sse::SharedViewProof` so viewer-dependent rows can never enter a shared broadcast stream!).
fn publish_state_sse(stream: sse::SharedStream&, proof: sse::SharedViewProof,
                     lsn: u64, ev_name: const u8[:], json_payload: const u8[:]) -> i64 {
    var frame: u8[>..] = [];
    format_sse_state_event(lsn, ev_name, json_payload, frame);
    return sse::shared_broadcast(stream, proof, frame[..], lsn);
}

// Losslessly writes a `u64` to JSON without wrapping `>= 2^63` into negative signed integers.
fn write_u64_json(w: json::Writer&, v: u64) {
    if v <= 9223372036854775807 {
        json::write_int(w, v as! i64);
    } else {
        let s = str(v);
        json::write_string(w, s[..]);
    }
}

// Writes `/_ops/<m>` envelope header keys (`machine`, `lsn`, `dlq_count`, `state` key) into an open `json::Writer`.
fn write_ops_envelope_head(w: json::Writer&, machine_name: const u8[:], lsn: u64, dlq_count: i64) {
    json::write_key(w, "machine");   json::write_string(w, machine_name);
    json::write_key(w, "lsn");       write_u64_json(w, lsn);
    json::write_key(w, "dlq_count"); json::write_int(w, dlq_count);
    json::write_key(w, "state");
}

// Renders a compact `/_ops/<m>` HTML inspector page (auto-escaping all dynamic values).
fn render_ops_html(machine_name: const u8[:], lsn: u64, dlq_count: i64, state_fields_json: const u8[:],
                   mermaid_src: const u8[:], out: u8[>..]&) {
    out.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>/_ops/");
    html::escape(out, machine_name);
    out.append("</title></head><body><h1>/_ops/");
    html::escape(out, machine_name);
    format(out, "</h1><p>LSN: ", lsn, " | DLQ: ", dlq_count, "</p><pre>");
    html::escape(out, state_fields_json);
    out.append("</pre><pre class=\"mermaid\">");
    html::escape(out, mermaid_src);
    out.append("</pre></body></html>");
}

fn ct_user_route_exists(rnotes: const NoteEntry<web::Route>[:], method: const u8[:], path: const u8[:]) -> bool {
    for rn in rnotes {
        if rn.val.method == method && rn.val.path == path { return true; }
    }
    return false;
}

fn ct_field_has_note(pool: const u8[:], rnotes: const DeclNote[:], owner: const u8[:],
                     fname: const u8[:], note_name: const u8[:]) -> bool {
    let fown_full = str(owner, ".", fname);
    for rn in rnotes {
        if decl_str(pool, rn.name) != note_name { continue; }
        if decl_str(pool, rn.owner) == fown_full[..] { return true; }
    }
    return false;
}

pure fn ct_trim_slashes(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && s[a] == '/' { a += 1; }
    while b > a && s[b - 1] == '/' { b -= 1; }
    return s[a..b];
}

// Stage-1.5 `assemble`: emits plain callable `<M>_exec_<cmd>`, `<M>_route_<cmd>` (honoring surgical
// user-route override priority!), truthful `#doc`-ready Mermaid `stateDiagram-v2`, and opt-out `/_ops/<m>`
// inspector (`0 B` when `ops = false`, transitively redacting `#secret` & `#pii` structs/fields/types!).
fn emit_web_shells() {
    let pool    = decl_pool();
    let sts     = decl_structs();
    let ens     = decl_enums();
    let fds     = decl_fields();
    let vars    = decl_variants();
    let aliases = decl_aliases();
    let rets    = decl_rets();
    let rnotes  = decl_notes();
    let web_routes_used = notes<web::Route>(pool);
    var ms: sm::MachineInfo[>..] = [];
    sm::ct_discover_machines(pool[..], ms);
    if ms.len == 0 { return; }

    var out: u8[>..] = [];
    for m in ms {
        let s = m.short_name;
        var snake: u8[>..] = [];
        sm::ct_to_lower_snake(s, snake);
        let pfx_raw = if m.prefix.len > 0 { ct_trim_slashes(m.prefix) } else { snake[..] };
        let pfx = if pfx_raw.len > 0 { pfx_raw } else { snake[..] };

        var cmd_vars: (const u8[:])[>..] = [];
        let cmd_scope = if m.decide_fn.len > 0 { m.decide_fn } else { m.owner };
        let _ = sm::ct_enum_variants(pool[..], cmd_scope, m.cmd_ty, cmd_vars);
        var ph_vars: (const u8[:])[>..] = [];
        let _ = sm::ct_enum_variants(pool[..], m.owner, m.phase_enum, ph_vars);

        // 1. Truthful `#doc`-ready Mermaid `stateDiagram-v2` generator (declared phases + commands; no fabricated edges!).
        format(out, "fn ", s, "_mermaid_diagram() -> u8[>..] {\n");
        out.append("    var d: u8[>..] = [];\n");
        out.append("    d.append(\"stateDiagram-v2\\n\");\n");
        if ph_vars.len > 0 {
            format(out, "    d.append(\"    [*] --> ", ph_vars[0], "\\n\");\n");
            for pv in ph_vars {
                format(out, "    d.append(\"    state ", pv, "\\n\");\n");
            }
            if cmd_vars.len > 0 {
                format(out, "    d.append(\"    note right of ", ph_vars[0], ": cmds=");
                for ci in 0..cmd_vars.len {
                    if ci > 0 { out.append(","); }
                    out.append(cmd_vars[ci]);
                }
                out.append("\\n\");\n");
            }
        } else {
            out.append("    d.append(\"    [*] --> Ready\\n\");\n");
        }
        out.append("    return d;\n}\n");

        // 2. Per-command plain callable `<M>_exec_<cmd>` (all returns!) + `<M>_route_<cmd>` path & override metadata.
        for ci in 0..cmd_vars.len {
            var csnake: u8[>..] = [];
            sm::ct_to_lower_snake(cmd_vars[ci], csnake);
            let rpath = str("/", pfx, "/", csnake);
            let user_ov = ct_user_route_exists(web_routes_used[..], "POST", rpath[..]);
            format(out, "const ", s, "_ROUTE_", cmd_vars[ci], "_OVERRIDDEN: bool = ",
                   if user_ov { "true" } else { "false" }, ";\n");
            format(out, "pure fn ", s, "_route_", csnake, "_path() -> const u8[:] = \"");
            ct_escape_quoted(rpath[..], out);
            out.append("\";\n");
            format(out, "pure fn ", s, "_route_", csnake, "() -> const u8[:] = \"");
            ct_escape_quoted(rpath[..], out);
            out.append("\";\n");
            if m.decide_fi >= 0 && m.cmd_ty.len > 0 {
                let qcmd = sm::ct_qualify_ty_checked(pool[..], sts[..], ens[..], aliases[..], m.decide_fn, m.cmd_ty, true);
                format(out, "pure fn ", s, "_exec_", csnake, "(st: const ", m.owner, "&, cmd: ", qcmd[..], ")");
                var nret: i64 = 0;
                for r in rets {
                    if r.fn_ != m.decide_fi { continue; }
                    let qr = sm::ct_qualify_ty_checked(pool[..], sts[..], ens[..], aliases[..], m.decide_fn, decl_str(pool, r.ty), true);
                    if nret == 0 { out.append(" -> "); } else { out.append(", "); }
                    out.append(qr[..]);
                    nret += 1;
                }
                if nret == 0 {
                    format(out, " {\n    ", m.decide_fn, "(st, cmd);\n}\n");
                } else {
                    format(out, " {\n    return ", m.decide_fn, "(st, cmd);\n}\n");
                }
            }
        }

        // 3. Opt-out `/_ops/<m>` HTML + `json::Writer` inspector (`0 B` when `ops = false`,
        //    transitively redacts `#secret` & `#pii` on machine struct, fields, nested types, & aliases!).
        if m.ops {
            let ops_path = str("/_ops/", pfx);
            let ops_ov = ct_user_route_exists(web_routes_used[..], "GET", ops_path[..]);
            format(out, "const ", s, "_OPS_ENABLED: bool = true;\n");
            format(out, "const ", s, "_OPS_OVERRIDDEN: bool = ", if ops_ov { "true" } else { "false" }, ";\n");
            format(out, "pure fn ", s, "_ops_path() -> const u8[:] = \"");
            ct_escape_quoted(ops_path[..], out);
            out.append("\";\n");

            // Check if the entire machine struct itself is marked `#secret` or `#pii`.
            var struct_secret_or_pii = false;
            for rn in rnotes {
                let rnm = decl_str(pool, rn.name);
                if rnm != "secret" && rnm != "pii" { continue; }
                let row = decl_str(pool, rn.owner);
                if row == m.owner { struct_secret_or_pii = true; break; }
            }

            // Auto-redacting state JSON serializer (replaces `#secret` / `#pii` fields with `"[REDACTED]"`!).
            format(out, "fn ", s, "_ops_state_json(st: const ", m.owner, "&, w: json::Writer&) {\n");
            out.append("    json::write_object(w) {\n");
            for fd in fds {
                if decl_str(pool, fd.owner) != m.owner { continue; }
                let fnm = decl_str(pool, fd.name);
                let raw_fty = decl_str(pool, fd.ty);
                let raw_t = ct_trim(raw_fty);
                let fty = sm::ct_strip_ty(raw_fty);
                let is_plain = !sm::ct_ends_with(raw_t, "?") && !sm::ct_ends_with(raw_t, "&");
                let is_redacted = struct_secret_or_pii ||
                                  ct_field_has_note(pool[..], rnotes[..], m.owner, fnm, "secret") ||
                                  ct_field_has_note(pool[..], rnotes[..], m.owner, fnm, "pii") ||
                                  sm::ct_type_has_note(pool[..], fds[..], vars[..], aliases[..], rnotes[..], m.owner, raw_fty, "secret", 0) ||
                                  sm::ct_type_has_note(pool[..], fds[..], vars[..], aliases[..], rnotes[..], m.owner, raw_fty, "pii", 0);
                format(out, "        json::write_key(w, \"");
                ct_escape_quoted(fnm, out);
                out.append("\"); ");
                if is_redacted {
                    out.append("json::write_string(w, \"[REDACTED]\");\n");
                } else if is_plain && (fty == "i64" || fty == "i32" || fty == "i16" || fty == "i8") {
                    format(out, "json::write_int(w, st.", fnm, " as i64);\n");
                } else if is_plain && fty == "u64" {
                    format(out, "sm_web::write_u64_json(w, st.", fnm, ");\n");
                } else if is_plain && (fty == "u32" || fty == "u16" || fty == "u8") {
                    format(out, "json::write_int(w, st.", fnm, " as i64);\n");
                } else if is_plain && fty == "bool" {
                    format(out, "json::write_bool(w, st.", fnm, ");\n");
                } else if is_plain && (fty == "u8[>..]" || fty == "u8[]") {
                    format(out, "json::write_string(w, st.", fnm, "[..]);\n");
                } else if is_plain && fty == "u8[:]" {
                    format(out, "json::write_string(w, st.", fnm, ");\n");
                } else {
                    out.append("json::write_string(w, \"<");
                    ct_escape_quoted(raw_t, out);
                    out.append(">\");\n");
                }
            }
            out.append("    };\n}\n");

            format(out, "fn ", s, "_ops_json(st: const ", m.owner, "&, lsn: u64, dlq_count: i64, out: u8[>..]&) {\n");
            out.append("    var w = json::Writer { out: out };\n    json::write_object(w) {\n");
            out.append("        sm_web::write_ops_envelope_head(w, \"");
            ct_escape_quoted(pfx, out);
            out.append("\", lsn, dlq_count);\n");
            format(out, "        ", s, "_ops_state_json(st, w);\n    };\n}\n");

            format(out, "fn ", s, "_ops_html(st: const ", m.owner, "&, lsn: u64, dlq_count: i64, out: u8[>..]&) {\n");
            out.append("    var sj: u8[>..] = [];\n");
            out.append("    var sw = json::Writer { out: sj };\n");
            format(out, "    ", s, "_ops_state_json(st, sw);\n");
            format(out, "    let mmd = ", s, "_mermaid_diagram();\n");
            out.append("    sm_web::render_ops_html(\"");
            ct_escape_quoted(pfx, out);
            out.append("\", lsn, dlq_count, sj[..], mmd[..], out);\n}\n");
        }
    }
    if out.len > 0 { emit(out); }
}

pure fn p(from_dir: const u8[:] = "") -> app::Plugin {
    return app::Plugin {
        name:          "sm_web",
        import_mod:    if from_dir.len > 0 { "web" } else { "gfork_sm.web" },
        import_from:   from_dir,
        assemble_call: "sm_web::emit_web_shells()",
    };
}
