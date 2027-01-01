// Pure-Goose typed route metadata, composable `web::p()`, and 2-tier SWAR/`PtrHash` router
// (`#!web::static_text`, `#web::get`, `#web::post`, `#web::sse`, zero-coupling 2-param `VerifiedViewer`).
namespace web;

import std, comptime, app, csr;

struct Route {
    method:      const u8[:] = "GET",
    path:        const u8[:] = "",
    mime:        const u8[:] = "",
    body:        const u8[:] = "",
    close:       bool        = false,
    shared_view: bool        = false,
    record:      const u8[:] = "",
}

pure fn route(method: const u8[:], path: const u8[:]) -> Route = Route { method: method, path: path }
pure fn get(path: const u8[:]) -> Route = Route { method: "GET", path: path }
pure fn post(path: const u8[:]) -> Route = Route { method: "POST", path: path }
pure fn put(path: const u8[:]) -> Route = Route { method: "PUT", path: path }
pure fn del(path: const u8[:]) -> Route = Route { method: "DELETE", path: path }
pure fn sse(path: const u8[:], shared_view: bool = false, record: const u8[:] = "") -> Route =
    Route { method: "GET", path: path, shared_view: shared_view, record: record }
pure fn static_text(path: const u8[:], body: const u8[:], close: bool = false) -> Route =
    Route { method: "GET", path: path, mime: "text/plain", body: body, close: close }
pure fn static_route(method: const u8[:], path: const u8[:], mime: const u8[:], body: const u8[:], close: bool = false) -> Route =
    Route { method: method, path: path, mime: mime, body: body, close: close }

// Typed `web::Route` URL helpers for compile-time route link safety (0 HTML parsing, 0 JS deps).
pure fn route_path(r: Route) -> const u8[:] = r.path

fn append_uri_component(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789ABCDEF";
    for b in s {
        let ok = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
                 b == '-' || b == '_' || b == '.' || b == '~';
        if ok {
            out.push(b);
        } else {
            out.push('%');
            out.push(hex[((b >> 4) & 15) as i64]);
            out.push(hex[(b & 15) as i64]);
        }
    }
}

pure fn route_path_clean(p: const u8[:]) -> bool {
    for b in p { if b == 0 || b == '\r' || b == '\n' { return false; } }
    return true;
}

// Substitutes the first segment-leading `:param` or `*` in `r.path` with percent-encoded `val`
// (encoding dot-segments `.` / `..` to prevent path traversal).
fn route_with_param(r: Route, val: const u8[:], out: u8[>..]&) {
    assert(route_path_clean(r.path));
    out.clear();
    var i: i64 = 0;
    var replaced = false;
    while i < r.path.len {
        let at_seg_start = (i == 0 || r.path[i - 1] == '/');
        if !replaced && at_seg_start && (r.path[i] == ':' || r.path[i] == '*') {
            if val == "." { out.append("%2E"); }
            else if val == ".." { out.append("%2E%2E"); }
            else { append_uri_component(out, val); }
            replaced = true;
            while i < r.path.len && r.path[i] != '/' { i += 1; }
        } else {
            out.push(r.path[i]);
            i += 1;
        }
    }
}

fn route_url_query(r: Route, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    assert(route_path_clean(r.path));
    out.clear();
    out.append(r.path);
    var has_q = false;
    for b in r.path { if b == '?' { has_q = true; break; } }
    out.push(if has_q { '&' } else { '?' });
    append_uri_component(out, key);
    out.push('=');
    append_uri_component(out, val);
}

// ============================================================================
// Stage 42B Seam 2: Shared 2-Tier `.rodata` SWAR / `PtrHash` Router & `web::p()`
//   - N <= 8 exact / :param routes: byte-for-byte identical SWAR `match` (0.0% Dragrace delta).
//   - N > 8 exact routes & (method, static_prefix) :param routes: comptime `PtrHash` (8-bit pilots).
//   - Zero-coupling 2-param `(r: linear WebRes, v: oidc::VerifiedViewer)` (NEVER imports `oidc`!).
//   - Enforces `<Record>_SHARED_VIEW_SAFE` on `web::Route.shared_view`.
// ============================================================================

// Runtime hash + PtrHash helpers (1-line inline forwards to canonical `stdlib/comptime.goose` PtrHash kit).
pure inline fn ptr_fnv1a(s: const u8[:]) -> u64 = ptrhash_fnv1a(s)
pure inline fn ptr_fnv1a2(a: const u8[:], b: const u8[:]) -> u64 = ptrhash_fnv1a2(a, b)
pure inline fn ptr_slot(h: u64, pilot: u8, mask: u64) -> i64 = ptrhash_slot(h, pilot, mask)

fn has_bad_header_byte(s: const u8[:], allow_space: bool = false) -> bool {
    for b in s {
        if b < 0x20 || b == 0x7f || (!allow_space && b == 0x20) { return true; }
    }
    return false;
}

struct WebRouteEmit {
    method:   u8[],
    path:     u8[],
    body:     u8[],
    colon:    i64,
    n_params: i64,
    rid:      i64,
}

fn append_str_lit(out: u8[>..]&, s: const u8[:]) {
    ct_escape_quoted(s, out);
}

fn append_pat_lit(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '$' { out.append("$$"); }
        else if b == '{' { out.append("{{"); }
        else if b == '}' { out.append("}}"); }
        else { out.push(b); }
    }
}

// Accepts ONLY immutable `oidc::VerifiedViewer` or `const oidc::VerifiedViewer&` (rejects mutable `&`,
// nullable `?`, slices, and forged local structs!).
pure fn ct_is_verified_viewer_ty(ty: const u8[:]) -> bool {
    let s0 = ct_trim(ty);
    if s0 == "oidc::VerifiedViewer" { return true; }
    if s0.len >= 6 && s0[..6] == "const " {
        let s1 = ct_trim(s0[6..]);
        if s1.len > 0 && s1[s1.len - 1] == '&' {
            return ct_trim(s1[..s1.len - 1]) == "oidc::VerifiedViewer";
        }
    }
    return false;
}

// Tier-2 `.rodata` PtrHash solver & emitters live canonically in `stdlib/comptime.goose` (`ptrhash_*`).

fn ct_count_slashes(s: const u8[:]) -> i64 {
    var c: i64 = 0;
    for b in s { if b == '/' { c += 1; } }
    return c;
}

// Counts `/` segments of a route path (skipping leading `/`) and returns `(seg_count, param_count, has_mid_colon, ok)`.
pure fn ct_route_seg_info(path: const u8[:]) -> i64, i64, bool, bool {
    if path.len == 0 || path[0] != '/' { return 0, 0, false, false; }
    var pos: i64 = 1;
    var n_seg: i64 = 0;
    var n_par: i64 = 0;
    var has_mid_colon = false;
    loop {
        let sl = find_byte(path[pos..], '/');
        let seg = if sl < 0 { path[pos..] } else { path[pos..pos + sl] };
        n_seg += 1;
        let c = find_byte(seg, ':');
        if c == 0 {
            if seg.len < 2 || find_byte(seg[1..], ':') >= 0 { return 0, 0, false, false; }
            n_par += 1;
        } else if c > 0 {
            // Mid-segment `:param` (e.g. `/v1/item:id`): require non-empty param name and single `:`.
            if c + 1 >= seg.len || find_byte(seg[c + 1..], ':') >= 0 { return 0, 0, false, false; }
            n_par += 1;
            has_mid_colon = true;
        }
        if sl < 0 { break; }
        pos = pos + sl + 1;
    }
    return n_seg, n_par, has_mid_colon, true;
}

// Returns the `k`-th `/` segment of `path` (0-indexed after leading `/`).
pure fn ct_route_seg_at(path: const u8[:], idx: i64) -> const u8[:] {
    if path.len == 0 || path[0] != '/' { return path[0..0]; }
    var pos: i64 = 1;
    var cur: i64 = 0;
    loop {
        let sl = find_byte(path[pos..], '/');
        let seg = if sl < 0 { path[pos..] } else { path[pos..pos + sl] };
        if cur == idx { return seg; }
        if sl < 0 { return path[0..0]; }
        pos = pos + sl + 1;
        cur += 1;
    }
}

// First-order segment unification (`53C-WEB-PE-HYGIENE-V2`): returns `true` iff two route patterns
// admit a common URL, writing the concrete witness URL into `witness` (e.g. `/a/b` for `/a/:x` vs `/:y/b`).
fn ct_unify_routes(p1: const u8[:], p2: const u8[:], witness: u8[>..]&) -> bool {
    witness.clear();
    let n1, _, _, ok1 = ct_route_seg_info(p1);
    let n2, _, _, ok2 = ct_route_seg_info(p2);
    if !ok1 || !ok2 || n1 != n2 { return false; }
    for k in 0..n1 {
        let s1 = ct_route_seg_at(p1, k);
        let s2 = ct_route_seg_at(p2, k);
        let c1 = find_byte(s1, ':');
        let c2 = find_byte(s2, ':');
        witness.push('/');
        if c1 < 0 && c2 < 0 {
            if s1 != s2 { witness.clear(); return false; }
            witness.append(s1);
        } else if c1 == 0 && c2 < 0 {
            if s2.len == 0 { witness.clear(); return false; }
            witness.append(s2);
        } else if c1 < 0 && c2 == 0 {
            if s1.len == 0 { witness.clear(); return false; }
            witness.append(s1);
        } else if c1 == 0 && c2 == 0 {
            witness.append("x");
        } else if c1 > 0 && c2 < 0 {
            // Mid-segment `px1:id` vs literal `s2`: matches iff `s2` starts with `px1` and has >=1 extra byte.
            let px1 = s1[..c1];
            if s2.len <= px1.len || s2[..px1.len] != px1 { witness.clear(); return false; }
            witness.append(s2);
        } else if c1 < 0 && c2 > 0 {
            let px2 = s2[..c2];
            if s1.len <= px2.len || s1[..px2.len] != px2 { witness.clear(); return false; }
            witness.append(s1);
        } else {
            // Both have `:param` (at least one mid-segment): shorter static prefix must match longer.
            let px1 = if c1 > 0 { s1[..c1] } else { s1[0..0] };
            let px2 = if c2 > 0 { s2[..c2] } else { s2[0..0] };
            let mlen = min(px1.len, px2.len);
            if px1[..mlen] != px2[..mlen] { witness.clear(); return false; }
            witness.append(if px1.len >= px2.len { px1 } else { px2 });
            witness.append("x");
        }
    }
    return true;
}

fn append_route_exec(out: u8[>..]&, body: const u8[:], rid: i64, enable_metrics: bool) {
    if enable_metrics {
        format(out, "ctx.last_status = 0; let __mt0 = time_ns(); defer __web_m_record(", rid, ", ctx.last_status, time_ns() - __mt0); ", body);
    } else {
        out.append(body);
    }
}

fn ct_emit_mp_leaf(out: u8[>..]&, p: const u8[:], b: const u8[:], rid: i64, sc: i64, enable_metrics: bool) {
    out.append("__web_mp_reset(); ");
    var first_p = true;
    for sd in 0..sc {
        let seg = ct_route_seg_at(p, sd);
        if seg.len > 0 && seg[0] == ':' {
            if first_p {
                format(out, "ctx.set_param0(path[__mo[", sd, "]..__me[", sd, "]]); ");
                first_p = false;
            }
            format(out, "__web_mp_push(path[__mo[", sd, "]..__me[", sd, "]]); ");
        }
    }
    append_route_exec(out, b, rid, enable_metrics);
    out.append(" return;");
}

// Recursive Maranget column-first segment-trie emitter for multi-param routes (`n_params >= 2`).
// Uses a caller-owned `idx_stk` scratch buffer (0 non-fixed-size locals across recursion -> §7.8 clean!).
recursive fn ct_emit_mp_trie(out: u8[>..]&, mp_meths: const csr::CsrBytes&, mp_paths: const csr::CsrBytes&,
                             mp_bodies: const csr::CsrBytes&, mp_rids: const i64[:],
                             idx_stk: i64[>..]&, lo: i64, hi: i64, depth: i64, sc: i64, enable_metrics: bool) {
    if lo >= hi { return; }
    if depth == sc {
        out.append("        match meth {\n");
        var has_star = false;
        var star_idx: i64 = -1;
        for ii in lo..hi {
            let k = idx_stk[ii];
            let m = csr::csr_get(mp_meths, k);
            if m == "*" { has_star = true; star_idx = k; continue; }
            out.append("            \"");
            append_pat_lit(out, m);
            out.append("\" => { ");
            ct_emit_mp_leaf(out, csr::csr_get(mp_paths, k), csr::csr_get(mp_bodies, k), mp_rids[k], sc, enable_metrics);
            out.append(" },\n");
        }
        if has_star && star_idx >= 0 {
            out.append("            _ => { ");
            ct_emit_mp_leaf(out, csr::csr_get(mp_paths, star_idx), csr::csr_get(mp_bodies, star_idx), mp_rids[star_idx], sc, enable_metrics);
            out.append(" },\n");
        } else {
            out.append("            _ => {},\n");
        }
        out.append("        };\n");
        return;
    }
    // Check whether any literal or `:param` segment exists at `depth` (literal arms always run before `:param`!).
    var has_lit = false;
    var has_par = false;
    for ii in lo..hi {
        let seg = ct_route_seg_at(csr::csr_get(mp_paths, idx_stk[ii]), depth);
        if seg.len > 0 && seg[0] == ':' { has_par = true; } else { has_lit = true; }
    }
    if has_lit {
        format(out, "        match path[__mo[", depth, "]..__me[", depth, "]] {\n");
        for ii in lo..hi {
            let lv = ct_route_seg_at(csr::csr_get(mp_paths, idx_stk[ii]), depth);
            if lv.len > 0 && lv[0] == ':' { continue; }
            var dup = false;
            for jj in lo..ii {
                let pv = ct_route_seg_at(csr::csr_get(mp_paths, idx_stk[jj]), depth);
                if !(pv.len > 0 && pv[0] == ':') && pv == lv { dup = true; break; }
            }
            if dup { continue; }
            let sub_lo = idx_stk.len;
            for jj in ii..hi {
                let k = idx_stk[jj];
                let pv = ct_route_seg_at(csr::csr_get(mp_paths, k), depth);
                if !(pv.len > 0 && pv[0] == ':') && pv == lv { idx_stk.push(k); }
            }
            let sub_hi = idx_stk.len;
            out.append("            \"");
            append_pat_lit(out, lv);
            out.append("\" => {\n");
            ct_emit_mp_trie(out, mp_meths, mp_paths, mp_bodies, mp_rids, idx_stk, sub_lo, sub_hi, depth + 1, sc, enable_metrics);
            idx_stk.resize(sub_lo, 0);
            out.append("            },\n");
        }
        out.append("            _ => {},\n        };\n");
    }
    if has_par {
        let sub_lo = idx_stk.len;
        for ii in lo..hi {
            let k = idx_stk[ii];
            let seg = ct_route_seg_at(csr::csr_get(mp_paths, k), depth);
            if seg.len > 0 && seg[0] == ':' { idx_stk.push(k); }
        }
        let sub_hi = idx_stk.len;
        format(out, "        if __me[", depth, "] > __mo[", depth, "] {\n");
        ct_emit_mp_trie(out, mp_meths, mp_paths, mp_bodies, mp_rids, idx_stk, sub_lo, sub_hi, depth + 1, sc, enable_metrics);
        idx_stk.resize(sub_lo, 0);
        out.append("        }\n");
    }
}

pure fn ct_is_web_ctx_ty(ty: const u8[:]) -> bool {
    let t = ct_trim(ty);
    return t == "web_rt::Ctx&" || t == "const web_rt::Ctx&" || t == "Ctx&" || t == "const Ctx&";
}

fn emit_router(enable_metrics: bool = false) {
    let pool = decl_pool();
    let rnotes = notes<web::Route>(pool);
    let init_notes = decl_notes_by(pool, "init_db");
    let fns = decl_fns();
    let params = decl_params();
    let all_notes = decl_notes();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], [], [], fns[..], params[..], [], all_notes[..]);

    // O(1) short-name bucket lookup for 1-arg `oidc_extract_viewer(ctx: web_rt::Ctx&)`:
    // precedence: root > `oidc::oidc_extract_viewer` > unique `ns::oidc_extract_viewer`.
    var has_extract_root = false;
    var has_extract_oidc = false;
    var extract_ns_name: const u8[:] = pool[..0];
    var extract_ns_count: i64 = 0;
    if di.fn_short_head.len > 0 {
        var cur = di.fn_short_head[(ptrhash_fnv1a("oidc_extract_viewer") & di.fn_mask) as i64];
        while cur >= 0 {
            if (fns[cur].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) == 0 {
                let fnm = decl_str(pool, fns[cur].name);
                if ct_short_name(fnm) == "oidc_extract_viewer" {
                    let p_lo, p_hi = di_fn_params(di, cur);
                    if p_hi - p_lo == 1 && ct_is_web_ctx_ty(decl_str(pool, params[di.prm_idx[p_lo]].ty)) {
                        if fnm == "oidc_extract_viewer" { has_extract_root = true; }
                        else if fnm == "oidc::oidc_extract_viewer" { has_extract_oidc = true; }
                        else { extract_ns_name = fnm; extract_ns_count += 1; }
                    }
                }
            }
            cur = di.fn_short_next[cur];
        }
    }
    if !has_extract_root && !has_extract_oidc && extract_ns_count > 1 {
        abort("web platform: multiple namespaced `oidc_extract_viewer(ctx: web_rt::Ctx&)` definitions found; define a single root `oidc_extract_viewer`");
    }
    let extract_fn: const u8[:] = if has_extract_root { "oidc_extract_viewer" }
                                  else if has_extract_oidc { "oidc::oidc_extract_viewer" }
                                  else if extract_ns_count == 1 { extract_ns_name }
                                  else { "" };
    let has_ryw_wait     = di_find_fn_exact(di, pool[..], fns[..], "web_ryw_wait_lsn") >= 0;
    let has_cur_lsn      = di_find_fn_exact(di, pool[..], fns[..], "web_current_lsn") >= 0;

    if enable_metrics {
        emit("import http, ilp, web_rt, web_routes, metrics;\n");
    } else {
        emit("import http, ilp, web_rt, web_routes;\n");
    }

    // Pre-bake comptime raw HTTP/1.1 keep-alive & close byte constants for static routes (owner == "").
    var sidx: i64 = 0;
    for rn in rnotes {
        if rn.owner.len > 0 { continue; }
        let sr = rn.val;
        if sr.method.len == 0 || sr.path.len == 0 || sr.mime.len == 0 ||
           has_bad_header_byte(sr.method) || has_bad_header_byte(sr.path) || has_bad_header_byte(sr.mime, true) {
            abort(str("web platform: malformed static web::Route ", sr.method, " ", sr.path));
        }
        var mime_esc: u8[>..] = [];
        var body_esc: u8[>..] = [];
        ct_escape_quoted(sr.mime, mime_esc);
        ct_escape_quoted(sr.body, body_esc);
        let blen = sr.body.len;
        if !sr.close {
            emit(str("const __WEB_SR_", sidx, "_KA: const u8[:] = \"HTTP/1.1 200 OK\\r\\nContent-Type: "));
            emit(mime_esc[..]);
            emit(str("\\r\\nContent-Length: ", blen, "\\r\\nConnection: keep-alive\\r\\n\\r\\n"));
            emit(body_esc[..]);
            emit("\";\n");
        }
        emit(str("const __WEB_SR_", sidx, "_CL: const u8[:] = \"HTTP/1.1 200 OK\\r\\nContent-Type: "));
        emit(mime_esc[..]);
        emit(str("\\r\\nContent-Length: ", blen, "\\r\\nConnection: close\\r\\n\\r\\n"));
        emit(body_esc[..]);
        emit("\";\n");
        sidx += 1;
    }

    // Enforce `<Record>_SHARED_VIEW_SAFE` fail-closed on any `shared_view = true` route declaring a backing record.
    let pol_notes = decl_notes_by(pool, "policy");
    var sv_idx: i64 = 0;
    for rn in rnotes {
        let rt = rn.val;
        if rt.shared_view && rt.record.len > 0 {
            let rec_short = ct_short_name(rt.record);
            var pol_matches: i64 = 0;
            var pol_ok = false;
            for pn in pol_notes {
                let pow = decl_str(pool, pn.owner);
                if pow == rt.record || ct_short_name(pow) == rec_short {
                    pol_matches += 1;
                    let rarg, has_r = ct_note_arg(decl_str(pool, pn.args), "read");
                    let is_compound = find_byte(rarg, '!') >= 0 || find_bytes(rarg, "&&") >= 0 ||
                                      find_bytes(rarg, "||") >= 0 || find_byte(rarg, '(') >= 0;
                    if has_r && (rarg == "allow" || rarg == "public" || rarg == "true" ||
                                 rarg == "deny" || rarg == "none" || rarg == "false" || is_compound) {
                        pol_ok = true;
                    }
                }
            }
            if pol_matches != 1 || !pol_ok {
                abort(str("web platform: shared_view = true on record `", rt.record,
                          "` rejected (requires unique #policy(read = \"allow\"|\"public\"|\"true\"|\"deny\") -> ",
                          rec_short, "_SHARED_VIEW_SAFE)"));
            }
            // Unconditional compile-time `#assert` (enforced even under `--no-z3`!) + Z3 proof.
            emit(str("#assert ", rec_short, "_SHARED_VIEW_SAFE, \"web platform: shared_view = true on record `", rt.record, "` rejected (viewer-dependent #policy)\";\n"));
            emit(str("pure fn __web_sv_ref_", sv_idx, "() -> bool ensures result == true { return ", rec_short, "_SHARED_VIEW_SAFE; }\n"));
            sv_idx += 1;
        }
    }

    var init_db_fn: u8[>..] = [];
    for n in init_notes {
        init_db_fn.clear();
        init_db_fn.append(decl_str(pool, n.owner));
    }

    var rspecs: WebRouteEmit[>..] = [];
    var rcount: i64               = 0;
    var cur_sr: i64               = 0;
    for rn in rnotes {
        let rt = rn.val;
        if rt.method.len == 0 || rt.path.len == 0 || has_bad_header_byte(rt.method) || has_bad_header_byte(rt.path) {
            abort(str("web platform: malformed web::Route on ", rn.owner));
        }
        if rn.owner.len > 0 && (rt.mime.len > 0 || rt.body.len > 0 || rt.close) {
            abort(str("web platform: static route note attached to ", rn.owner, "; use standalone #!web::static_text / #!web::static_route"));
        }
        if rt.shared_view && rt.method != "GET" {
            abort(str("web platform: shared_view SSE route on ", rn.owner, " must use GET"));
        }
        var bcode: u8[>..] = [];
        if rn.owner.len == 0 {
            var mime_esc: u8[>..] = [];
            var body_esc: u8[>..] = [];
            ct_escape_quoted(rt.mime, mime_esc);
            ct_escape_quoted(rt.body, body_esc);
            if rt.close { bcode.append("ctx.close_after = true; "); }
            let ka_name = if rt.close { str("__WEB_SR_", cur_sr, "_CL") } else { str("__WEB_SR_", cur_sr, "_KA") };
            let cl_name = str("__WEB_SR_", cur_sr, "_CL");
            bcode.append("web_rt::send_raw_or_h2(ctx, port, ctx.wbuf, ");
            bcode.append(ka_name[..]); bcode.append(", "); bcode.append(cl_name[..]);
            bcode.append(", 200, \""); bcode.append(mime_esc[..]); bcode.append("\", \""); bcode.append(body_esc[..]);
            bcode.append("\");");
            cur_sr += 1;
        } else {
            var nparams: i64 = -1;
            let fn_idx = di_find_fn_exact(di, pool[..], fns[..], rn.owner);
            var hfile: const u8[:] = pool[..0];
            var hline: i64 = 0;
            if fn_idx >= 0 {
                let p_lo, p_hi = di_fn_params(di, fn_idx);
                nparams = p_hi - p_lo;
                hfile = decl_str(pool, fns[fn_idx].file);
                hline = fns[fn_idx].line;
            }
            if nparams != 1 && nparams != 2 && nparams != 3 {
                abort(str("web platform: route handler ", rn.owner,
                          " must take 1 (linear WebRes), 2 (linear WebRes, oidc::VerifiedViewer), or 3 (ctx, port, w) parameters, found ", nparams));
            }
            if nparams == 2 {
                let p_lo, _ = di_fn_params(di, fn_idx);
                let p1_ty = decl_str(pool, params[di.prm_idx[p_lo + 1]].ty);
                if !ct_is_verified_viewer_ty(p1_ty) {
                    abort(str("web platform: 2-param route handler ", rn.owner,
                              " parameter 2 must be `oidc::VerifiedViewer` (or `const oidc::VerifiedViewer&`), found `", p1_ty, "`"));
                }
                if rt.shared_view {
                    abort(str("web platform: shared_view route ", rn.owner,
                              " must be viewer-independent (cannot accept `oidc::VerifiedViewer`)"));
                }
                if extract_fn.len == 0 {
                    abort(str("web platform: 2-param authenticated route ", rn.owner,
                              " requires `oidc_extract_viewer(ctx: web_rt::Ctx&) -> oidc::VerifiedViewer, bool`"));
                }
                // Fixed zero-coupling authenticated pipeline:
                // DbrRope -> Auto-CSRF Fetch-Metadata on mutating routes (opt-out `#csrf_exempt`) ->
                // oidc_extract_viewer (#cold 401 including fail-closed `viewer_sub(__v).len == 0` guard) -> RYW -> handler.
                let csrf_exempt = di_has_note(di, pool[..], all_notes[..], rn.owner, "csrf_exempt") ||
                                  di_has_note(di, pool[..], all_notes[..], rn.owner, "web::csrf_exempt");
                let is_mut_method = rt.method[..] == "POST" || rt.method[..] == "PUT" ||
                                    rt.method[..] == "PATCH" || rt.method[..] == "DELETE";
                if is_mut_method && !csrf_exempt {
                    bcode.append("if !web_rt::check_mutating_csrf(ctx) { web_rt::send_bytes(ctx, port, ctx.wbuf, 403, \"text/plain\", \"csrf rejected\"); return; } ");
                }
                bcode.append("if ctx.dbr_on && !ctx.shed_tracked { ctx.dbr_seq += 1; if !ilp::dbr_admit(ctx.dbr_rope, path, ctx.dbr_priority_hi, ctx.dbr_seq) { http::abort_response(port); web_rt::send_503_retry_after(ctx, ctx.wbuf, 1, \"overloaded\"); return; } } ");
                format(bcode, "let __v, __vok = ", extract_fn, "(ctx); if !__vok || oidc::viewer_sub(__v).len == 0 { web_rt::send_401_cold(ctx, port); return; } ");
            }
            // `53C-TEST-STORY-WEB-AUTH`: Honor `X-Gfork-LSN` RYW wait & stamp across ALL route arities (1, 2, & 3)!
            if has_ryw_wait {
                bcode.append("let __rlsn = web_rt::req_gfork_lsn(ctx); if __rlsn > 0 { web_ryw_wait_lsn(__rlsn); } ");
            }
            if has_cur_lsn {
                bcode.append("if ctx.gfork_lsn == 0 { ctx.gfork_lsn = web_current_lsn(); } ");
            }
            if hfile.len > 0 && hline > 0 {
                bcode.push('\n');
                emit_line_dir(bcode, hfile, hline);
            }
            bcode.append(rn.owner);
            if nparams == 1 {
                bcode.append("(web_rt::open_res(ctx, port));");
            } else if nparams == 2 {
                bcode.append("(web_rt::open_res(ctx, port), __v);");
            } else {
                bcode.append("(ctx, port, ctx.wbuf);");
            }
            if hfile.len > 0 && hline > 0 {
                bcode.push('\n');
                emit_line_reset(bcode);
            }
        }
        let cpos = find_byte(rt.path, ':');
        let n_seg, n_par, has_mid_colon, seg_ok = ct_route_seg_info(rt.path);
        if cpos >= 0 && !seg_ok {
            abort(str("web platform: malformed parameterized route ", rt.method, " ", rt.path));
        }
        if n_par >= 2 && has_mid_colon {
            abort(str("web platform: multi-param route does not support mid-segment :param: ", rt.path));
        }
        if n_par >= 2 && n_seg > 16 {
            abort(str("web platform: multi-param route exceeds 16 segments: ", rt.path));
        }
        if n_par > 8 {
            abort(str("web platform: multi-param route exceeds 8 parameters: ", rt.path));
        }
        rspecs.push(WebRouteEmit { method: rt.method, path: rt.path, body: bcode[..], colon: cpos, n_params: n_par, rid: rcount });
        rcount += 1;
    }

    // Group distinct exact paths and run first-order segment unification ambiguity check across ALL parameterized routes
    // (eliminates silent Tier-1 <= 24 vs Tier-2 > 24 precedence flips with a concrete witness URL!).
    var ex_paths = csr::CsrBytes {};
    var ex_seen: bool[>..] = [];
    ex_seen.resize(rspecs.len, false);
    var n_param: i64 = 0;
    var n_multi: i64 = 0;
    var witness: u8[>..] = [];
    for r, i in rspecs {
        if r.colon >= 0 {
            if r.n_params >= 2 { n_multi += 1; } else { n_param += 1; }
            for r2, j in rspecs {
                if j <= i || r2.colon < 0 { continue; }
                let m_ov = r.method[..] == r2.method[..] || r.method[..] == "*" || r2.method[..] == "*";
                if !m_ov { continue; }
                if ct_unify_routes(r.path[..], r2.path[..], witness) {
                    abort(str("web platform: duplicate/ambiguous parameterized routes ",
                              r.method[..], " ", r.path[..], " and ",
                              r2.method[..], " ", r2.path[..], " both match ", witness[..]));
                }
            }
            continue;
        }
        if ex_seen[i] { continue; }
        let p = r.path[..];
        let _ = csr::csr_push(ex_paths, p);
        var has_star = false;
        var seen_meths: u8[>..] = [];
        for r2, j in rspecs {
            if j < i || ex_seen[j] || r2.colon >= 0 || r2.path[..] != p { continue; }
            ex_seen[j] = true;
            if r2.method[..] == "*" {
                if has_star { abort(str("web platform: duplicate wildcard route for ", p)); }
                has_star = true;
                continue;
            }
            let needle = str("\n", r2.method[..], "\n");
            if find_bytes(seen_meths[..], needle[..]) >= 0 {
                abort(str("web platform: duplicate route ", r2.method[..], " ", p));
            }
            if seen_meths.len == 0 { seen_meths.push('\n'); }
            seen_meths.append(r2.method[..]);
            seen_meths.push('\n');
        }
    }

    var consts: u8[>..] = [];
    var use_ex_ptrhash = false;
    var ex_nb: i64 = 0;
    var ex_m:  i64 = 0;
    let ex_count = csr::csr_len(ex_paths);
    if ex_count > 24 {
        var ehashes: u64[>..] = [];
        for idx in 0..ex_count {
            ehashes.push(ptr_fnv1a(csr::csr_get(ex_paths, idx)));
        }
        var epilots: u8[>..] = [];
        var eslots:  i64[>..] = [];
        if ptrhash_solve(ehashes[..], ex_nb, ex_m, epilots, eslots) {
            use_ex_ptrhash = true;
            ptrhash_emit_u8_const(consts, "__WEB_EX_PILOTS", epilots[..]);
            ptrhash_emit_i16_const(consts, "__WEB_EX_SLOT", eslots[..]);
            ptrhash_emit_u8_const(consts, "__WEB_EX_KDATA", ex_paths.data[..]);
            emit_const_u32_array(consts, "__WEB_EX_KOFFS", ex_paths.offs[..]);
        }
    }

    // Group `:param` routes by `(method, static_prefix)` for `n_param > 24` PtrHash tier.
    var use_pr_ptrhash = false;
    var pr_nb: i64 = 0;
    var pr_m:  i64 = 0;
    var pr_meths = csr::CsrBytes {};
    var pr_pfxs  = csr::CsrBytes {};
    var pr_slc:   i64[>..] = [];
    var pr_depths: i64[>..] = [];
    var pr_has_star = false;
    if n_param > 24 {
        var pr_seen: bool[>..] = [];
        pr_seen.resize(rspecs.len, false);
        var phashes: u64[>..] = [];
        var depths_ok = true;
        for r, i in rspecs {
            if r.colon < 0 || r.n_params >= 2 || pr_seen[i] { continue; }
            let pfx = r.path[0..r.colon];
            let slc = ct_count_slashes(pfx);
            if slc <= 0 || slc >= 8 || pfx.len == 0 || pfx[pfx.len - 1] != '/' {
                depths_ok = false;
                break;
            }
            if r.method[..] == "*" { pr_has_star = true; }
            var ddup = false;
            for d in pr_depths { if d == slc { ddup = true; break; } }
            if !ddup { pr_depths.push(slc); }
            let _ = csr::csr_push(pr_meths, r.method[..]);
            let _ = csr::csr_push(pr_pfxs, pfx);
            pr_slc.push(slc);
            phashes.push(ptr_fnv1a2(r.method[..], pfx));
            for r2, j in rspecs {
                if j < i || pr_seen[j] || r2.colon < 0 || r2.n_params >= 2 { continue; }
                if r2.method[..] == r.method[..] && r2.path[0..r2.colon] == pfx { pr_seen[j] = true; }
            }
        }
        if depths_ok && csr::csr_len(pr_meths) > 0 {
            var ppilots: u8[>..] = [];
            var pslots:  i64[>..] = [];
            if ptrhash_solve(phashes[..], pr_nb, pr_m, ppilots, pslots) {
                use_pr_ptrhash = true;
                ptrhash_emit_u8_const(consts, "__WEB_PR_PILOTS", ppilots[..]);
                ptrhash_emit_i16_const(consts, "__WEB_PR_SLOT", pslots[..]);
            }
        }
    }

    if consts.len > 0 { emit(consts[..]); }

    // Emit per-worker multi-param capture slots ONLY when multi-param routes exist (`0` bytes when `n_multi == 0`!).
    if n_multi > 0 {
        var mp_g: u8[>..] = [];
        mp_g.append("var __web_mp_buf: u8[512] = [0; 512];\n");
        mp_g.append("var __web_mp_off: i32[8] = [0; 8];\n");
        mp_g.append("var __web_mp_len: i32[8] = [0; 8];\n");
        mp_g.append("var __web_mp_cnt: i64 = 0;\n");
        mp_g.append("fn __web_mp_reset() { __web_mp_cnt = 0; }\n");
        mp_g.append("fn __web_mp_push(s: const u8[:]) {\n");
        mp_g.append("    if __web_mp_cnt >= 8 { return; }\n");
        mp_g.append("    let base = if __web_mp_cnt == 0 { 0 } else { (__web_mp_off[__web_mp_cnt - 1] + __web_mp_len[__web_mp_cnt - 1]) as i64 };\n");
        mp_g.append("    let n = min(s.len, 512 - base);\n");
        mp_g.append("    if n > 0 { __web_mp_buf[base..base + n].copy_from(s[..n]); }\n");
        mp_g.append("    __web_mp_off[__web_mp_cnt] = base as! i32;\n");
        mp_g.append("    __web_mp_len[__web_mp_cnt] = n as! i32;\n");
        mp_g.append("    __web_mp_cnt += 1;\n}\n");
        mp_g.append("fn web_route_param_count() -> i64 { return __web_mp_cnt; }\n");
        mp_g.append("fn web_route_param(idx: i64) -> const u8[:] {\n");
        mp_g.append("    if idx < 0 || idx >= __web_mp_cnt { return __web_mp_buf[0..0]; }\n");
        mp_g.append("    let o = __web_mp_off[idx] as i64; let l = __web_mp_len[idx] as i64;\n");
        mp_g.append("    return __web_mp_buf[o..o + l];\n}\n");
        emit(mp_g[..]);
    }

    // Zero-tax comptime web auto-instrumentation (`enable_metrics == true`): fixed `.rodata` [N_ROUTES]
    // route templates + per-worker non-atomic `u64` RED counters & latency buckets (0 `lock xadd`,
    // `ConnSlot <= 64 B` untouched, cardinality bombs unrepresentable by construction!).
    if enable_metrics {
        let mslots = if rcount > 0 { rcount } else { 1 };
        var mc: u8[>..] = [];
        format(mc, "const __WEB_M_COUNT: i64 = ", rcount, ";\n");
        format(mc, "const __WEB_M_METH: (const u8[:])[", mslots, "] = [");
        if rcount == 0 {
            mc.append("\"\"");
        } else {
            var first_m = true;
            for r in rspecs {
                if !first_m { mc.append(", "); }
                first_m = false;
                mc.push('"'); append_str_lit(mc, r.method[..]); mc.push('"');
            }
        }
        mc.append("];\n");
        format(mc, "const __WEB_M_ROUTE: (const u8[:])[", mslots, "] = [");
        if rcount == 0 {
            mc.append("\"\"");
        } else {
            var first_r = true;
            for r in rspecs {
                if !first_r { mc.append(", "); }
                first_r = false;
                mc.push('"'); append_str_lit(mc, r.path[..]); mc.push('"');
            }
        }
        mc.append("];\n");
        mc.append("const __WEB_M_BOUNDS_US: i64[7] = [500, 1000, 5000, 10000, 50000, 250000, 1000000];\n");
        mc.append("const __WEB_M_BOUNDS_STR: (const u8[:])[7] = [\"0.5\", \"1\", \"5\", \"10\", \"50\", \"250\", \"1000\"];\n");
        format(mc, "var __web_m_2xx: u64[", mslots, "] = [0; ", mslots, "];\n");
        format(mc, "var __web_m_3xx: u64[", mslots, "] = [0; ", mslots, "];\n");
        format(mc, "var __web_m_4xx: u64[", mslots, "] = [0; ", mslots, "];\n");
        format(mc, "var __web_m_5xx: u64[", mslots, "] = [0; ", mslots, "];\n");
        format(mc, "var __web_m_lat_b: u64[", mslots * 8, "] = [0; ", mslots * 8, "];\n");
        format(mc, "var __web_m_lat_us: u64[", mslots, "] = [0; ", mslots, "];\n");
        mc.append("fn __web_m_record(rid: i64, status: i64, dur_ns: i64) {\n");
        mc.append("    if rid < 0 || rid >= __WEB_M_COUNT { return; }\n");
        mc.append("    if status >= 200 && status < 300 { __web_m_2xx[rid] += 1; }\n");
        mc.append("    else if status >= 300 && status < 400 { __web_m_3xx[rid] += 1; }\n");
        mc.append("    else if status >= 400 && status < 500 { __web_m_4xx[rid] += 1; }\n");
        mc.append("    else if status >= 500 { __web_m_5xx[rid] += 1; }\n");
        mc.append("    let us = if dur_ns > 0 { dur_ns / 1000 } else { 0 };\n");
        mc.append("    __web_m_lat_us[rid] += us as! u64;\n");
        mc.append("    var bi: i64 = 7;\n");
        mc.append("    for i in 0..7 { if us <= __WEB_M_BOUNDS_US[i] { bi = i; break; } }\n");
        mc.append("    __web_m_lat_b[rid * 8 + bi] += 1;\n}\n");
        mc.append("fn web_format_route_metrics_prom(out: u8[>..]&) {\n");
        mc.append("    if __WEB_M_COUNT <= 0 { return; }\n");
        mc.append("    metrics::append_prom_header(out, \"gfork_http_route_requests_total\", \"Total HTTP requests by route template and status class\", \"counter\");\n");
        mc.append("    var lbl: u8[>..] = [];\n");
        mc.append("    for rid in 0..__WEB_M_COUNT {\n");
        mc.append("        let cs: u64[4] = [__web_m_2xx[rid], __web_m_3xx[rid], __web_m_4xx[rid], __web_m_5xx[rid]];\n");
        mc.append("        let cl: (const u8[:])[4] = [\"2xx\", \"3xx\", \"4xx\", \"5xx\"];\n");
        mc.append("        for ci in 0..4 {\n");
        mc.append("            if cs[ci] == 0 { continue; }\n");
        mc.append("            lbl.clear(); var f = true;\n");
        mc.append("            metrics::append_prom_label(lbl, f, \"method\", __WEB_M_METH[rid]);\n");
        mc.append("            metrics::append_prom_label(lbl, f, \"route\", __WEB_M_ROUTE[rid]);\n");
        mc.append("            metrics::append_prom_label(lbl, f, \"status_class\", cl[ci]);\n");
        mc.append("            metrics::format_prometheus_counter_value(out, \"gfork_http_route_requests_total\", cs[ci], lbl[..]);\n");
        mc.append("        }\n    }\n");
        mc.append("    metrics::append_prom_header(out, \"gfork_http_request_duration_ms\", \"HTTP request duration in milliseconds by route template\", \"histogram\");\n");
        mc.append("    for rid in 0..__WEB_M_COUNT {\n");
        mc.append("        var tot: u64 = 0;\n");
        mc.append("        for bi in 0..8 { tot += __web_m_lat_b[rid * 8 + bi]; }\n");
        mc.append("        if tot == 0 { continue; }\n");
        mc.append("        var base_lbl: u8[>..] = []; var bf = true;\n");
        mc.append("        metrics::append_prom_label(base_lbl, bf, \"method\", __WEB_M_METH[rid]);\n");
        mc.append("        metrics::append_prom_label(base_lbl, bf, \"route\", __WEB_M_ROUTE[rid]);\n");
        mc.append("        var cum: u64 = 0;\n");
        mc.append("        for bi in 0..7 {\n");
        mc.append("            cum += __web_m_lat_b[rid * 8 + bi];\n");
        mc.append("            format(out, \"gfork_http_request_duration_ms_bucket{\", base_lbl[..], \",le=\\\"\", __WEB_M_BOUNDS_STR[bi], \"\\\"} \", cum, \"\\n\");\n");
        mc.append("        }\n");
        mc.append("        cum += __web_m_lat_b[rid * 8 + 7];\n");
        mc.append("        format(out, \"gfork_http_request_duration_ms_bucket{\", base_lbl[..], \",le=\\\"+Inf\\\"} \", cum, \"\\n\");\n");
        mc.append("        format(out, \"gfork_http_request_duration_ms_sum{\", base_lbl[..], \"} \", (__web_m_lat_us[rid] as f64) / 1000.0, \"\\n\");\n");
        mc.append("        format(out, \"gfork_http_request_duration_ms_count{\", base_lbl[..], \"} \", cum, \"\\n\");\n");
        mc.append("    }\n}\n");
        emit(mc[..]);
    }

    emit("fn __web_dispatch(ctx: web_rt::Ctx&) {\n");
    emit("    let port = http::open_response(ctx.conn_fd);\n");
    emit("    let path = web_rt::ctx_path(ctx);\n");
    emit("    let meth = web_rt::ctx_method(ctx);\n");
    let fb = if enable_metrics {
        "if path == \"/metrics\" { ctx.scratch.clear(); web_rt::format_worker_metrics_prom(ctx, ctx.scratch); web_format_route_metrics_prom(ctx.scratch); web_rt::send_bytes(ctx, port, ctx.wbuf, 200, \"text/plain; version=0.0.4; charset=utf-8\", ctx.scratch[..]); return; } web_rt::dispatch_builtin_fallback(ctx, port, path);"
    } else {
        "web_rt::dispatch_builtin_fallback(ctx, port, path);"
    };
    var dcode: u8[>..] = [];

    if ex_count > 0 {
        if use_ex_ptrhash {
            format(dcode, "    let __eh = web::ptr_fnv1a(path);\n");
            format(dcode, "    let __ep = __WEB_EX_PILOTS[(__eh & ", ex_nb - 1, ") as i64];\n");
            format(dcode, "    let __es = __WEB_EX_SLOT[web::ptr_slot(__eh, __ep, ", ex_m - 1, ")] as i64;\n");
            dcode.append("    if __es >= 0 && path == __WEB_EX_KDATA[__WEB_EX_KOFFS[__es] as i64..__WEB_EX_KOFFS[__es + 1] as i64] {\n");
            dcode.append("        match __es {\n");
            for idx in 0..ex_count {
                let p = csr::csr_get(ex_paths, idx);
                format(dcode, "            ", idx, " => {\n                match meth {\n");
                var star_body: u8[>..] = [];
                var star_rid: i64 = -1;
                var has_star = false;
                for r2 in rspecs {
                    if r2.colon >= 0 || r2.path[..] != p { continue; }
                    if r2.method[..] == "*" { has_star = true; star_body.append(r2.body[..]); star_rid = r2.rid; continue; }
                    dcode.append("                    \"");
                    append_pat_lit(dcode, r2.method[..]);
                    dcode.append("\" => { ");
                    append_route_exec(dcode, r2.body[..], r2.rid, enable_metrics);
                    dcode.append(" return; },\n");
                }
                if has_star {
                    dcode.append("                    _ => { ");
                    append_route_exec(dcode, star_body[..], star_rid, enable_metrics);
                    dcode.append(" return; },\n");
                } else { dcode.append("                    _ => {},\n"); }
                dcode.append("                };\n            },\n");
            }
            dcode.append("            _ => {},\n        };\n    }\n");
        } else {
            // Tier 1 (N <= 24): compiler SWAR `gs_pm_le64` `match path` (0.0% Dragrace delta, 0 hash tax!).
            dcode.append("    match path {\n");
            for idx in 0..ex_count {
                let p = csr::csr_get(ex_paths, idx);
                dcode.append("        \"");
                append_pat_lit(dcode, p);
                dcode.append("\" => {\n            match meth {\n");
                var star_body: u8[>..] = [];
                var star_rid: i64 = -1;
                var has_star = false;
                for r2 in rspecs {
                    if r2.colon >= 0 || r2.path[..] != p { continue; }
                    if r2.method[..] == "*" { has_star = true; star_body.append(r2.body[..]); star_rid = r2.rid; continue; }
                    dcode.append("                \"");
                    append_pat_lit(dcode, r2.method[..]);
                    dcode.append("\" => { ");
                    append_route_exec(dcode, r2.body[..], r2.rid, enable_metrics);
                    dcode.append(" return; },\n");
                }
                if has_star {
                    dcode.append("                _ => { ");
                    append_route_exec(dcode, star_body[..], star_rid, enable_metrics);
                    dcode.append(" return; },\n");
                } else { dcode.append("                _ => {},\n"); }
                dcode.append("            };\n        },\n");
            }
            dcode.append("        _ => {},\n    };\n");
        }
    }

    // Build Maranget segment-trie block when multi-param routes exist (`n_multi > 0`).
    var mp_code: u8[>..] = [];
    if n_multi > 0 {
        var mp_meths = csr::CsrBytes {};
        var mp_paths = csr::CsrBytes {};
        var mp_bodies = csr::CsrBytes {};
        var mp_rids: i64[>..] = [];
        var mp_scs: i64[>..] = [];
        var uniq_scs: i64[>..] = [];
        for r in rspecs {
            if r.n_params < 2 { continue; }
            let sc, _, _, _ = ct_route_seg_info(r.path[..]);
            let _ = csr::csr_push(mp_meths, r.method[..]);
            let _ = csr::csr_push(mp_paths, r.path[..]);
            let _ = csr::csr_push(mp_bodies, r.body[..]);
            mp_rids.push(r.rid);
            mp_scs.push(sc);
            var sdup = false;
            for u in uniq_scs { if u == sc { sdup = true; break; } }
            if !sdup { uniq_scs.push(sc); }
        }
        mp_code.append("    var __mo: i64[16] = [0; 16]; var __me: i64[16] = [0; 16]; var __mn: i64 = 0;\n");
        mp_code.append("    if path.len > 0 && path[0] == '/' {\n");
        mp_code.append("        var __mp: i64 = 1;\n");
        mp_code.append("        while __mn < 16 {\n");
        mp_code.append("            let __msl = find_byte(path[__mp..], '/');\n");
        mp_code.append("            __mo[__mn] = __mp;\n");
        mp_code.append("            if __msl < 0 { __me[__mn] = path.len; __mn += 1; break; }\n");
        mp_code.append("            __me[__mn] = __mp + __msl; __mn += 1; __mp = __mp + __msl + 1;\n");
        mp_code.append("            if __mn == 16 { __mn = 17; break; }\n");
        mp_code.append("        }\n    }\n");
        mp_code.append("    match __mn {\n");
        var idx_stk: i64[>..] = [];
        for sc in uniq_scs {
            idx_stk.clear();
            for k in 0..mp_scs.len { if mp_scs[k] == sc { idx_stk.push(k); } }
            let hi0 = idx_stk.len;
            format(mp_code, "        ", sc, " => {\n");
            ct_emit_mp_trie(mp_code, mp_meths, mp_paths, mp_bodies, mp_rids[..], idx_stk, 0, hi0, 0, sc, enable_metrics);
            mp_code.append("        },\n");
        }
        mp_code.append("        _ => {},\n    };\n");
    }

    if n_param > 0 {
        if use_pr_ptrhash {
            // Tier 2 (N > 24): O(1) `.rodata` PtrHash over `(method, static_prefix)` indexed by prefix slash depth.
            dcode.append("    var __sl: i64[8] = [-1; 8];\n    var __sn: i64 = 0;\n");
            dcode.append("    for __si in 0..path.len { if path[__si] == '/' { if __sn < 8 { __sl[__sn] = __si + 1; __sn += 1; } else { break; } } }\n");
            let max_try: i64 = if pr_has_star { 2 } else { 1 };
            for d in pr_depths {
                format(dcode, "    if __sn >= ", d, " {\n        let __pfx = path[0..__sl[", d - 1, "]];\n");
                format(dcode, "        let __rest = path[__sl[", d - 1, "]..];\n");
                dcode.append("        let __nsl = find_byte(__rest, '/');\n");
                dcode.append("        let __p0 = if __nsl >= 0 { __rest[0..__nsl] } else { __rest };\n");
                dcode.append("        let __sfx = if __nsl >= 0 { __rest[__nsl..] } else { __rest[__rest.len..] };\n");
                dcode.append("        if __p0.len > 0 {\n");
                for ti in 0..max_try {
                    let mexpr = if ti == 0 { "meth" } else { "\"*\"" };
                    format(dcode, "            { let __ph = web::ptr_fnv1a2(", mexpr, ", __pfx);\n");
                    format(dcode, "              let __pp = __WEB_PR_PILOTS[(__ph & ", pr_nb - 1, ") as i64];\n");
                    format(dcode, "              let __ps = __WEB_PR_SLOT[web::ptr_slot(__ph, __pp, ", pr_m - 1, ")];\n");
                    dcode.append("              match __ps {\n");
                    for idx in 0..csr::csr_len(pr_meths) {
                        if pr_slc[idx] != d { continue; }
                        let rmeth = csr::csr_get(pr_meths, idx);
                        let pfx   = csr::csr_get(pr_pfxs, idx);
                        if ti == 0 && rmeth == "*" { continue; }
                        if ti == 1 && rmeth != "*" { continue; }
                        format(dcode, "                  ", idx, " => { if __pfx == \"");
                        append_str_lit(dcode, pfx);
                        dcode.append("\"");
                        if ti == 0 {
                            dcode.append(" && meth == \"");
                            append_str_lit(dcode, rmeth);
                            dcode.push('"');
                        }
                        dcode.append(" {\n");
                        for r2 in rspecs {
                            if r2.colon < 0 || r2.n_params >= 2 || r2.method[..] != rmeth || r2.path[0..r2.colon] != pfx { continue; }
                            let p2 = r2.path[..];
                            var send = r2.colon + 1;
                            while send < p2.len && p2[send] != '/' { send += 1; }
                            assert(send > r2.colon + 1);
                            let sfx2 = p2[send..p2.len];
                            assert(find_byte(sfx2, ':') < 0);
                            dcode.append("                      if __sfx == \"");
                            append_str_lit(dcode, sfx2);
                            dcode.append("\" { ctx.set_param0(__p0); ");
                            append_route_exec(dcode, r2.body[..], r2.rid, enable_metrics);
                            dcode.append(" return; }\n");
                        }
                        dcode.append("                  } },\n");
                    }
                    dcode.append("                  _ => {},\n              }; }\n");
                }
                dcode.append("        }\n    }\n");
            }
            if n_multi > 0 { dcode.append(mp_code[..]); }
            format(dcode, "    ", fb, "\n");
        } else {
            dcode.append("    match path {\n");
            for r in rspecs {
                let cpos = r.colon;
                if cpos < 0 || r.n_params >= 2 { continue; }
                let p = r.path[..];
                var send = cpos + 1;
                while send < p.len && p[send] != '/' { send += 1; }
                assert(send > cpos + 1);
                let pfx = p[0..cpos];
                let sfx = p[send..p.len];
                assert(find_byte(sfx, ':') < 0);
                dcode.append("        \"");
                append_pat_lit(dcode, pfx);
                dcode.append("$${__p0}");
                append_pat_lit(dcode, sfx);
                dcode.append("\" if __p0.len > 0 && find_byte(__p0, '/') < 0");
                if r.method[..] != "*" {
                    dcode.append(" && meth == \"");
                    append_str_lit(dcode, r.method[..]);
                    dcode.push('"');
                }
                dcode.append(" => { ctx.set_param0(__p0); ");
                append_route_exec(dcode, r.body[..], r.rid, enable_metrics);
                if n_multi > 0 { dcode.append(" return; },\n"); }
                else { dcode.append(" },\n"); }
            }
            if n_multi > 0 {
                dcode.append("        _ => {},\n    };\n");
                dcode.append(mp_code[..]);
                format(dcode, "    ", fb, "\n");
            } else {
                format(dcode, "        _ => { ", fb, " },\n    };\n");
            }
        }
    } else {
        if n_multi > 0 { dcode.append(mp_code[..]); }
        format(dcode, "    ", fb, "\n");
    }
    emit(dcode[..]);
    emit("}\n");
    emit(str("export fn goose_web_route_count() -> i64 { return ", rcount, "; }\n"));
    // Stage 45B (`CP-146`): Zero-runtime-cost comptime OpenAPI 3.1 JSON descriptor for all `#web::get`/`#web::post`/`#web::sse` paths!
    // Flattens `rspecs` via iteration (variable-size structs) so multi-method routes group cleanly under one path key.
    var oa_arena: u8[>..] = [];
    var oa_po: i64[>..] = [];
    var oa_pl: i64[>..] = [];
    var oa_mb: u8[>..] = [];
    for r in rspecs {
        let po = oa_arena.len;
        oa_arena.append(r.path[..]);
        oa_po.push(po);
        oa_pl.push(r.path.len);
        let m = r.method[..];
        var mbit: u8 = 2;
        if m == "GET" || m == "*" { mbit = 1; }
        else if m == "POST" { mbit = 2; }
        else if m == "PUT" { mbit = 4; }
        else if m == "DELETE" { mbit = 8; }
        else if m == "PATCH" { mbit = 16; }
        else if m == "HEAD" { mbit = 32; }
        else if m == "OPTIONS" { mbit = 64; }
        oa_mb.push(mbit);
    }
    var oa: u8[>..] = [];
    oa.append("{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"gfork-web\",\"version\":\"1.0.0\"},\"paths\":{");
    var emitted_path: bool[>..] = [];
    emitted_path.resize(oa_po.len, false);
    let mkeys: const u8[:][7] = ["get", "post", "put", "delete", "patch", "head", "options"];
    var first_p = true;
    for i in 0..oa_po.len {
        if emitted_path[i] { continue; }
        if !first_p { oa.push(','); }
        first_p = false;
        oa.push('"');
        let raw_p = oa_arena[oa_po[i]..oa_po[i] + oa_pl[i]];
        var pi: i64 = 0;
        while pi < raw_p.len {
            if raw_p[pi] == ':' && (pi == 0 || raw_p[pi - 1] == '/') {
                oa.push('{');
                pi += 1;
                while pi < raw_p.len && raw_p[pi] != '/' {
                    let cb = raw_p[pi];
                    if cb == '"' || cb == '\\' { oa.push('\\'); }
                    oa.push(cb);
                    pi += 1;
                }
                oa.push('}');
            } else {
                let cb = raw_p[pi];
                if cb == '"' || cb == '\\' { oa.push('\\'); }
                oa.push(cb);
                pi += 1;
            }
        }
        oa.append("\":{");
        var emitted_m: u8 = 0;
        for j in i..oa_po.len {
            if emitted_path[j] || oa_arena[oa_po[j]..oa_po[j] + oa_pl[j]] != raw_p { continue; }
            emitted_path[j] = true;
            emitted_m |= oa_mb[j];
        }
        var first_m = true;
        for mi in 0..7 {
            if (emitted_m & ((1 as u8) << (mi as! u8))) == 0 { continue; }
            if !first_m { oa.push(','); }
            first_m = false;
            oa.push('"');
            oa.append(mkeys[mi]);
            oa.append("\":{\"responses\":{\"200\":{\"description\":\"ok\"}}}");
        }
        oa.push('}');
    }
    oa.append("}}");
    var oafn: u8[>..] = [];
    oafn.append("pure fn web_openapi_json() -> const u8[:] { return \"");
    append_str_lit(oafn, oa[..]);
    oafn.append("\"; }\n");
    emit(oafn[..]);
    emit("fn __web_init_db(db: i64) {\n");
    if init_db_fn.len > 0 {
        emit("    ");
        emit(init_db_fn[..]);
        emit("(db);\n");
    } else {
        emit("    let _ = db;\n");
    }
    emit("}\n");
}

// Phase-0 (`produce`) prelude for composable `web::p()` (brings in `web_rt`/`http`/`ilp` AFTER `#run`,
// avoiding `sqlite`'s native package inside comptime `#run` while keeping `#platform web` untouched!).
fn emit_prelude() {
    emit("import http, ilp, web_rt;\ntype WebRes = web_rt::Ctx&;\n");
}

pure fn p(port: i64 = 8080, workers: i64 = 1, metrics: bool = false) -> app::Plugin {
    let _ = port;
    let _ = workers;
    return app::Plugin {
        name:          "web",
        import_mod:    "web_routes",
        produce_call:  "web::emit_prelude()",
        assemble_call: if metrics { "web::emit_router(true)" } else { "web::emit_router()" },
    };
}
