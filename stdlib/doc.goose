// Stage 38C: Symbol-Checked `#doc"""..."""` Living Documentation & Diagram Helpers (0 C++ LOC).
//
// Usage:
//   import doc, spec, trace_ir;
//   #import doc;
//   #check #run doc::verify();
//
//   @doc::section("Auction Reducer", "See @ref(reduce_bid), @diagram(AuctionLot), @scenario_table(auction_failover)")
//   #doc"""Monotonic bids via ${@ref(reduce_bid)} and ${@badge(reduce_bid)}"""
//
// Guarantees:
//   - Compile-time error via `#doc"""..."""` (`doc::expand`) & `#check #run doc::verify()` on any
//     dead or malformed `@ref(...)`, `@badge(...)`, `@diagram(...)`, or `@scenario_table(...)` ref!
//   - **0 bytes emitted in `--release`**: `#doc"""..."""` emits 0 bytes of C at compile time, and
//     value-level `doc"""..."""` folds to empty slices under `#if BUILD_RELEASE`!

import std, comptime, blake3, trace_ir, cas, app;

namespace doc;

pure fn p() -> app::Plugin {
    return app::Plugin { name: "doc", import_mod: "doc", check_call: "doc::verify()" };
}

struct DocNote {
    title: const u8[:] = "",
    body:  const u8[:] = "",
}

struct DocDirective {
    prefix: const u8[:] = "@ref",
    name:   const u8[:] = "",
}

pure fn section(title: const u8[:], body: const u8[:]) -> DocNote {
    return DocNote { title: title, body: body };
}

pure fn ref(sym: const u8[:]) -> DocDirective {
    return DocDirective { prefix: "@ref", name: sym };
}

pure fn diagram(name: const u8[:]) -> DocDirective {
    return DocDirective { prefix: "@diagram", name: name };
}

pure fn badge(sym: const u8[:]) -> DocDirective {
    return DocDirective { prefix: "@badge", name: sym };
}

pure fn scenario_table(name: const u8[:]) -> DocDirective {
    return DocDirective { prefix: "@scenario_table", name: name };
}

fn append_hole(out: u8[>..]&, val: const DocDirective&) {
    format(out, val.prefix, "(", val.name, ")");
}

fn append_hole<T>(out: u8[>..]&, val: const T&) {
    format(out, val);
}

pure fn is_sym_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == ':' || c == '.' || c == '-';
}

// Directive kinds returned by `match_directive_prefix`.
const DIR_NONE:           i64 = 0;
const DIR_REF:            i64 = 1;
const DIR_BADGE:          i64 = 2;
const DIR_DIAGRAM:        i64 = 3;
const DIR_SCENARIO_TABLE: i64 = 4;

// Matches one directive prefix at `s[pos]`, returning `(kind, prefix_len)`.
pure fn match_directive_prefix(s: const u8[:], pos: i64) -> i64, i64 {
    if pos >= s.len || s[pos] != '@' { return DIR_NONE, 0; }
    if pos + 5 <= s.len && s[pos..pos + 5] == "@ref(" { return DIR_REF, 5; }
    if pos + 7 <= s.len && s[pos..pos + 7] == "@badge(" { return DIR_BADGE, 7; }
    if pos + 9 <= s.len && s[pos..pos + 9] == "@diagram(" { return DIR_DIAGRAM, 9; }
    if pos + 16 <= s.len && s[pos..pos + 16] == "@scenario_table(" { return DIR_SCENARIO_TABLE, 16; }
    return DIR_NONE, 0;
}

// Parses one directive starting at `s[pos]`, returning `(kind, sym_start, sym_end, next_pos, ok)`.
pure fn parse_directive_at(s: const u8[:], pos: i64) -> i64, i64, i64, i64, bool {
    let kind, kw_len = match_directive_prefix(s, pos);
    if kind == DIR_NONE { return DIR_NONE, pos, pos, pos + 1, true; }
    let start = pos + kw_len;
    var j = start;
    while j < s.len && s[j] != ')' {
        if !is_sym_char(s[j]) { return kind, start, j, j, false; }
        j += 1;
    }
    if j >= s.len || j == start { return kind, start, j, j, false; }
    return kind, start, j, j + 1, true;
}

// Validates that an entire `${...}` interpolation hole is ONE exact, closed directive with no trailing text.
pure fn valid_single_hole(h: const u8[:]) -> bool {
    if h.len == 0 { return false; }
    let kind, _, _, next_i, ok = parse_directive_at(h, 0);
    return ok && kind != DIR_NONE && next_i == h.len;
}

// Zero bytes emitted in `--release` (`BUILD_RELEASE == true`)!
#inline(always)
pure inline fn from_quote(s: const u8[:]) -> const u8[:] {
    #if BUILD_RELEASE {
        return "";
    } else {
        return s;
    }
}

#inline(always)
inline fn from_interpolation<H>(segs: (const u8[:])[:], holes: H) -> u8[>..] {
    #if BUILD_RELEASE {
        var empty: u8[>..] = [];
        return empty;
    } else {
        var out: u8[>..] = [];
        var idx: i64 = 0;
        const for <_, A> in fields<H> {
            if idx < segs.len { out.append(segs[idx]); }
            append_hole(out, holes.A);
            idx += 1;
        }
        if idx < segs.len { out.append(segs[idx]); }
        return out;
    }
}

// ---- Stage-1 Reflection Symbol Resolution (`doc::expand` & `doc::verify`) ----

pure fn sym_matches(declared: const u8[:], target: const u8[:]) -> bool {
    return declared == target || ct_short_name(declared) == target;
}

fn di_has_fn_any(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:], target: const u8[:]) -> bool {
    if di_find_fn_exact(di, pool, fns, target) >= 0 { return true; }
    if di.fn_short_head.len == 0 { return false; }
    var cur = di.fn_short_head[(ptrhash_fnv1a(target) & di.fn_mask) as i64];
    while cur >= 0 {
        if ct_short_name(decl_str(pool, fns[cur].name)) == target { return true; }
        cur = di.fn_short_next[cur];
    }
    return false;
}

fn di_has_struct_any(di: const DeclIndex&, pool: const u8[:], sts: const DeclStruct[:], target: const u8[:]) -> bool {
    if di_find_struct_exact(di, pool, sts, target) >= 0 { return true; }
    if di.st_short_head.len == 0 { return false; }
    var cur = di.st_short_head[(ptrhash_fnv1a(target) & di.st_mask) as i64];
    while cur >= 0 {
        if ct_short_name(decl_str(pool, sts[cur].name)) == target { return true; }
        cur = di.st_short_next[cur];
    }
    return false;
}

fn has_symbol(di: const DeclIndex&,
              pool: const u8[:],
              fns: const DeclFn[:],
              structs: const DeclStruct[:],
              enums: const DeclEnum[:],
              aliases: const DeclAlias[:],
              globals: const DeclGlobal[:],
              target: const u8[:]) -> bool {
    if di_has_fn_any(di, pool, fns, target) { return true; }
    if di_has_struct_any(di, pool, structs, target) { return true; }
    for en in enums { if sym_matches(decl_str(pool, en.name), target) { return true; } }
    for al in aliases { if sym_matches(decl_str(pool, al.name), target) { return true; } }
    for gl in globals { if sym_matches(decl_str(pool, gl.name), target) { return true; } }
    return false;
}

// Strictly matches declared `@spec::scenario(...)` annotations (by scenario name OR annotated function owner).
fn has_scenario(pool: const u8[:],
                nvals: const DeclNoteVal[:],
                nflds: const DeclNoteField[:],
                target: const u8[:]) -> bool {
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn == "spec::ScenarioNote" || tn == "ScenarioNote" {
            let nm = note_field_str(pool, nflds, nv, "name", "");
            if nm == target || sym_matches(decl_str(pool, nv.owner), target) { return true; }
        }
    }
    return false;
}

fn has_diagram_target(di: const DeclIndex&,
                      pool: const u8[:],
                      fns: const DeclFn[:],
                      structs: const DeclStruct[:],
                      enums: const DeclEnum[:],
                      nvals: const DeclNoteVal[:],
                      nflds: const DeclNoteField[:],
                      target: const u8[:]) -> bool {
    if di_has_struct_any(di, pool, structs, target) { return true; }
    for en in enums { if sym_matches(decl_str(pool, en.name), target) { return true; } }
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn == "spec::ModelNote" || tn == "ModelNote" ||
           tn == "spec::ScenarioNote" || tn == "ScenarioNote" {
            let nm = note_field_str(pool, nflds, nv, "name", "");
            if nm == target || sym_matches(decl_str(pool, nv.owner), target) { return true; }
        }
    }
    return di_has_fn_any(di, pool, fns, target);
}

// Shared directive verifier used by BOTH `doc::verify()` (`use_fail = false` -> `check_error`)
// and `doc::expand()` (`use_fail = true` -> `fail`).
fn verify_doc_body(di: const DeclIndex&,
                   pool: const u8[:],
                   fns: const DeclFn[:],
                   structs: const DeclStruct[:],
                   enums: const DeclEnum[:],
                   aliases: const DeclAlias[:],
                   globals: const DeclGlobal[:],
                   nvals: const DeclNoteVal[:],
                   nflds: const DeclNoteField[:],
                   context_label: const u8[:],
                   body: const u8[:],
                   file: const u8[:],
                   line: i64,
                   use_fail: bool) -> i64 {
    var checked: i64 = 0;
    var i: i64 = 0;
    while i < body.len {
        let kind, s0, s1, next_i, ok = parse_directive_at(body, i);
        if !ok {
            let msg = str("doc: malformed `@ref/@badge/@diagram/@scenario_table` directive in ", context_label);
            if use_fail { fail(msg[..], file, line); } else { check_error(file, line, msg[..]); }
            return checked;
        }
        if kind != DIR_NONE {
            let sym = body[s0..s1];
            checked += 1;
            var resolved = true;
            var label: const u8[:] = "@ref(";
            if kind == DIR_REF || kind == DIR_BADGE {
                label = if kind == DIR_REF { "@ref(" } else { "@badge(" };
                resolved = has_symbol(di, pool, fns, structs, enums, aliases, globals, sym);
            } else if kind == DIR_DIAGRAM {
                label = "@diagram(";
                resolved = has_diagram_target(di, pool, fns, structs, enums, nvals, nflds, sym);
            } else if kind == DIR_SCENARIO_TABLE {
                label = "@scenario_table(";
                resolved = has_scenario(pool, nvals, nflds, sym);
            }
            if !resolved {
                let msg = str("doc: dead symbol reference `", label, sym, ")` in ", context_label);
                if use_fail { fail(msg[..], file, line); } else { check_error(file, line, msg[..]); }
            }
        }
        i = next_i;
    }
    return checked;
}

// Compile-time `#doc"""... ${@ref(Sym)} ... ${@diagram(Name)} ..."""` & `#check #doc"""..."""` expander.
// Validates every interpolation hole as ONE complete directive and checks all references against live
// Stage-1 declarations, failing compilation at `file:line` on dead/malformed refs, and emits **0 bytes**!
fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    let structs = decl_structs();
    let enums = decl_enums();
    let aliases = decl_aliases();
    let globals = decl_globals();
    let nvals = decl_note_vals();
    let nflds = decl_note_fields();
    var di = DeclIndex {};
    decl_index_build(di, pool, structs, [], fns);

    // Validate each segment and each interpolation hole INDEPENDENTLY so malformed holes
    // cannot splice across segment boundaries (e.g., `${@ref(ma}in)` is rejected!).
    for seg in segs {
        let _ = verify_doc_body(di, pool, fns, structs, enums, aliases, globals, nvals, nflds,
                                "`#doc` block", seg, file, line, true);
    }
    for raw_h in holes {
        let h = trim(raw_h);
        if !valid_single_hole(h) {
            fail(str("doc::expand: invalid `#doc` interpolation `", h,
                     "` (expected single closed @ref/@badge/@diagram/@scenario_table directive)"), file, line);
        }
        let _ = verify_doc_body(di, pool, fns, structs, enums, aliases, globals, nvals, nflds,
                                "`#doc` block", h, file, line, true);
    }
    // Emit 0 bytes into generated C / release binary!
}

// Whole-program `#check #run doc::verify();` verifying every `@doc::section(...)` and `#doc(...)`/`@doc(...)`
// note in the program against live Stage-1 declarations and emitting LSP badges.
fn verify() {
    let pool = decl_pool();
    let fns = decl_fns();
    let structs = decl_structs();
    let enums = decl_enums();
    let aliases = decl_aliases();
    let globals = decl_globals();
    let notes = decl_notes();
    let nvals = decl_note_vals();
    let nflds = decl_note_fields();
    var di = DeclIndex {};
    decl_index_build(di, pool, structs, [], fns);

    for n in notes {
        if decl_str(pool, n.name) != "doc" { continue; }
        let owner = decl_str(pool, n.owner);
        let body = decl_str(pool, n.args);
        let cnt = verify_doc_body(di, pool, fns, structs, enums, aliases, globals, nvals, nflds,
                                  str("documentation on `", owner, "`")[..], body,
                                  decl_str(pool, n.file), n.line, false);
        if owner.len > 0 && cnt > 0 {
            ct_badge_sym(owner, str("doc verified (", cnt, " refs)")[..]);
        }
    }

    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn != "doc::DocNote" && tn != "DocNote" { continue; }
        let owner = decl_str(pool, nv.owner);
        let body = note_field_str(pool, nflds, nv, "body", "");
        let title = note_field_str(pool, nflds, nv, "title", "");
        var file_buf: u8[>..] = [];
        var line: i64 = 1;
        let fi = di_find_fn_exact(di, pool, fns, owner);
        if fi >= 0 {
            file_buf.append(decl_str(pool, fns[fi].file));
            line = fns[fi].line;
        } else {
            let si = di_find_struct_exact(di, pool, structs, owner);
            if si >= 0 {
                file_buf.append(decl_str(pool, structs[si].file));
                line = structs[si].line;
            }
        }
        if file_buf.len == 0 { file_buf.append("<doc>"); }
        let cnt = verify_doc_body(di, pool, fns, structs, enums, aliases, globals, nvals, nflds,
                                  str("documentation on `", owner, "`")[..], body,
                                  file_buf[..], line, false);
        if owner.len > 0 {
            let lbl = if title.len > 0 { title } else { "doc" };
            ct_badge_sym(owner, str("doc:", lbl, " (", cnt, " refs)")[..]);
        }
    }
}

// ---- Deterministic Living-Doc Digest + Scenario Markdown & Mermaid Renderers ----

// Sanitizes inline table/diagram cells (neutralizing `|`, `\r`, `\n`, `;`).
fn append_sanitized(out: u8[>..]&, s: const u8[:], escape_pipe: bool) {
    for c in s {
        if c == '\r' || c == '\n' || c == ';' { out.push(' '); }
        else if escape_pipe && c == '|' { out.append("\\|"); }
        else { out.push(c); }
    }
}

fn digest_hex(doc_text: const u8[:], out_hex: u8[>..]&) {
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "gfork.doc.v1\n");
    if doc_text.len > 0 { blake3::update(h, doc_text); }
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    out_hex.clear();
    blake3::to_hex(dig, out_hex);
}

fn render_scenario_markdown(name: const u8[:], tier: const u8[:], log: const trace_ir::TraceLog&, out: u8[>..]&) {
    out.append("### Scenario: `");
    append_sanitized(out, name, false);
    out.append("` (tier: `");
    append_sanitized(out, tier, false);
    out.append("`)\n\n");
    out.append("| Step | Phase | Actor | Peer | Action / Detail |\n");
    out.append("| ---: | :--- | :--- | :--- | :--- |\n");
    let n = trace_ir::event_count(log);
    for i in 0..n {
        let ev = trace_ir::event_at(log, i);
        let kn = trace_ir::kind_name(ev.kind);
        let phase = if kn == "checkpoint" { "Given" }
                    else if kn == "fault" || kn == "crash" { "Fault" }
                    else if kn == "commit" || kn == "return" { "Then" }
                    else if kn == "note" { "Note" }
                    else { "When" };
        let actor = trace_ir::span_str(log.pool, ev.actor_off, ev.actor_len);
        let peer = trace_ir::span_str(log.pool, ev.peer_off, ev.peer_len);
        let lbl = trace_ir::span_str(log.pool, ev.label_off, ev.label_len);
        format(out, "| ", i + 1, " | ", phase, " | `");
        append_sanitized(out, actor, true);
        out.append("` | ");
        if peer.len > 0 {
            out.push('`');
            append_sanitized(out, peer, true);
            out.push('`');
        } else {
            out.push('-');
        }
        out.append(" | ");
        append_sanitized(out, lbl, true);
        out.append(" |\n");
    }
    out.push('\n');
}

fn render_trace_mermaid(title: const u8[:], log: const trace_ir::TraceLog&, out: u8[>..]&) {
    out.append("```mermaid\nsequenceDiagram\n");
    if title.len > 0 {
        out.append("    %% ");
        append_sanitized(out, title, false);
        out.push('\n');
    }
    let n = trace_ir::event_count(log);
    for i in 0..n {
        let ev = trace_ir::event_at(log, i);
        let actor = trace_ir::span_str(log.pool, ev.actor_off, ev.actor_len);
        let peer = trace_ir::span_str(log.pool, ev.peer_off, ev.peer_len);
        let lbl = trace_ir::span_str(log.pool, ev.label_off, ev.label_len);
        let kn = trace_ir::kind_name(ev.kind);
        let a = if actor.len > 0 { actor } else { "system" };
        if kn == "fault" || kn == "crash" {
            out.append("    Note over ");
            trace_ir::append_mermaid_id(out, a);
            out.append(": FAULT ");
            trace_ir::append_mermaid_text(out, lbl);
            out.push('\n');
        } else if peer.len > 0 {
            out.append("    ");
            trace_ir::append_mermaid_id(out, a);
            out.append("->>");
            trace_ir::append_mermaid_id(out, peer);
            out.append(": ");
            trace_ir::append_mermaid_text(out, lbl);
            out.push('\n');
        } else {
            out.append("    Note over ");
            trace_ir::append_mermaid_id(out, a);
            out.append(": ");
            trace_ir::append_mermaid_text(out, lbl);
            out.push('\n');
        }
    }
    out.append("```\n");
}

// ---- Stage 42B Seam 1: `doc_sec1` CAS-Keyed Incremental Doc Section Rendering ----
// Keys rendered symbol/scenario Markdown + Mermaid blocks by BLAKE3(`"doc_sec1"`, kind,
// name, canonical_inputs) so regenerating docs only re-renders changed sections.
// Preserves append semantics on `out` (local `block` buffer avoids `cas::get` clearing `out`).

fn trace_log_fingerprint(log: const trace_ir::TraceLog&, out_hex: u8[>..]&) {
    var buf: u8[>..] = [];
    let n = trace_ir::event_count(log);
    format(buf, n, "\n");
    for i in 0..n {
        let ev = trace_ir::event_at(log, i);
        let kn = trace_ir::kind_name(ev.kind);
        let actor = trace_ir::span_str(log.pool, ev.actor_off, ev.actor_len);
        let peer = trace_ir::span_str(log.pool, ev.peer_off, ev.peer_len);
        let lbl = trace_ir::span_str(log.pool, ev.label_off, ev.label_len);
        format(buf, kn.len, ":", kn, "|", actor.len, ":", actor, "|",
               peer.len, ":", peer, "|", lbl.len, ":", lbl, "\n");
    }
    digest_hex(buf[..], out_hex);
}

fn doc_sec1_key(kind: const u8[:], name: const u8[:], payload_hex: const u8[:], out_hex: u8[>..]&) {
    cas::key_hex3("doc_sec1", kind, name, payload_hex, out_hex);
}

// Returns `true` on `doc_sec1` CAS hit, `false` on miss (rendered & stored).
fn render_scenario_markdown_cached(name: const u8[:], tier: const u8[:],
                                   log: const trace_ir::TraceLog&, out: u8[>..]&,
                                   cas_dir: const u8[:] = "") -> bool {
    var lhex: u8[>..] = [];
    trace_log_fingerprint(log, lhex);
    var pbuf: u8[>..] = [];
    format(pbuf, tier.len, ":", tier, "|", lhex);
    var key: u8[>..] = [];
    doc_sec1_key("scenario_md", name, pbuf[..], key);
    var sec: u8[>..] = [];
    if cas::get(key[..], "md", sec, cas_dir) {
        out.append(sec[..]);
        return true;
    }
    sec.clear();
    render_scenario_markdown(name, tier, log, sec);
    let _ = cas::put(key[..], "md", sec[..], cas_dir);
    out.append(sec[..]);
    return false;
}

// Returns `true` on `doc_sec1` CAS hit, `false` on miss (rendered & stored).
fn render_trace_mermaid_cached(title: const u8[:], log: const trace_ir::TraceLog&,
                               out: u8[>..]&, cas_dir: const u8[:] = "") -> bool {
    var lhex: u8[>..] = [];
    trace_log_fingerprint(log, lhex);
    var key: u8[>..] = [];
    doc_sec1_key("trace_mmd", title, lhex[..], key);
    var sec: u8[>..] = [];
    if cas::get(key[..], "md", sec, cas_dir) {
        out.append(sec[..]);
        return true;
    }
    sec.clear();
    render_trace_mermaid(title, log, sec);
    let _ = cas::put(key[..], "md", sec[..], cas_dir);
    out.append(sec[..]);
    return false;
}

// Renders a symbol doc section with `doc_sec1` CAS caching (returns `true` on CAS hit).
fn render_symbol_doc_cached(sym_name: const u8[:], title: const u8[:], body: const u8[:],
                            out: u8[>..]&, cas_dir: const u8[:] = "") -> bool {
    var pbuf: u8[>..] = [];
    format(pbuf, title.len, ":", title, "|", body.len, ":", body);
    var phex: u8[>..] = [];
    digest_hex(pbuf[..], phex);
    var key: u8[>..] = [];
    doc_sec1_key("symbol_md", sym_name, phex[..], key);
    var sec: u8[>..] = [];
    if cas::get(key[..], "md", sec, cas_dir) {
        out.append(sec[..]);
        return true;
    }
    sec.clear();
    sec.append("## `");
    append_sanitized(sec, sym_name, false);
    sec.push('`');
    if title.len > 0 {
        sec.append(" — ");
        append_sanitized(sec, title, false);
    }
    sec.append("\n\n");
    sec.append(body);
    if body.len == 0 || body[body.len - 1] != '\n' { sec.push('\n'); }
    sec.push('\n');
    let _ = cas::put(key[..], "md", sec[..], cas_dir);
    out.append(sec[..]);
    return false;
}
