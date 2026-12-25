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
    method: u8[],
    path:   u8[],
    body:   u8[],
    colon:  i64,
}

fn append_str_lit(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len {
        let b = s[i];
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '$' && i + 1 < s.len && s[i + 1] == '{' { out.append("$$"); }
        else { out.push(b); }
    }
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

fn ct_find_fn(pool: const u8[:], fns: const DeclFn[:], nm: const u8[:]) -> bool {
    for f in fns {
        if decl_str(pool, f.name) == nm { return true; }
    }
    return false;
}

fn emit_router() {
    let pool = decl_pool();
    let rnotes = notes<web::Route>(pool);
    let init_notes = decl_notes_by(pool, "init_db");
    let fns = decl_fns();
    let params = decl_params();
    var pcounts: i64[>..] = [];
    pcounts.resize(fns.len, 0);
    for pr in params { if pr.fn_ >= 0 && pr.fn_ < pcounts.len { pcounts[pr.fn_] += 1; } }

    let has_extract_root = ct_find_fn(pool[..], fns[..], "oidc_extract_viewer");
    let has_extract_ns   = ct_find_fn(pool[..], fns[..], "oidc::oidc_extract_viewer");
    let extract_fn: const u8[:] = if has_extract_root { "oidc_extract_viewer" }
                                  else if has_extract_ns { "oidc::oidc_extract_viewer" } else { "" };
    let has_ryw_wait     = ct_find_fn(pool[..], fns[..], "web_ryw_wait_lsn");
    let has_cur_lsn      = ct_find_fn(pool[..], fns[..], "web_current_lsn");

    emit("import http, ilp, web_rt, web_routes;\n");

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
                    if has_r && (rarg == "allow" || rarg == "public" || rarg == "true" ||
                                 rarg == "deny" || rarg == "none" || rarg == "false") {
                        pol_ok = true;
                    }
                }
            }
            if pol_matches != 1 || !pol_ok {
                abort(str("web platform: shared_view = true on record `", rt.record,
                          "` rejected (requires unique #policy(read = \"allow\"|\"public\"|\"true\"|\"deny\") -> ",
                          rec_short, "_SHARED_VIEW_SAFE)"));
            }
            // Z3-verified compile-time proof that `<ShortRec>_SHARED_VIEW_SAFE` exists and is `true`.
            emit(str("pure fn __web_sv_ref_", sv_idx, "() -> bool ensures result == true { return ", rec_short, "_SHARED_VIEW_SAFE; }\n"));
            sv_idx += 1;
        }
    }

    var init_db_fn: u8[>..] = [];
    for n in init_notes {
        init_db_fn.clear();
        init_db_fn.append(decl_str(pool, n.owner));
    }

    let all_notes = decl_notes();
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
            var fn_idx:  i64 = -1;
            var hfile: const u8[:] = pool[..0];
            var hline: i64 = 0;
            for fi in 0..fns.len {
                if decl_str(pool, fns[fi].name) == rn.owner {
                    fn_idx = fi;
                    nparams = pcounts[fi];
                    hfile = decl_str(pool, fns[fi].file);
                    hline = fns[fi].line;
                    break;
                }
            }
            if nparams != 1 && nparams != 2 && nparams != 3 {
                abort(str("web platform: route handler ", rn.owner,
                          " must take 1 (linear WebRes), 2 (linear WebRes, oidc::VerifiedViewer), or 3 (ctx, port, w) parameters, found ", nparams));
            }
            if nparams == 2 {
                var p1_ty: const u8[:] = pool[..0];
                var seen_p: i64 = 0;
                for pr in params {
                    if pr.fn_ == fn_idx {
                        if seen_p == 1 { p1_ty = decl_str(pool, pr.ty); break; }
                        seen_p += 1;
                    }
                }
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
                var csrf_exempt = false;
                for an in all_notes {
                    if decl_str(pool, an.owner) == rn.owner &&
                       (decl_str(pool, an.name) == "csrf_exempt" || decl_str(pool, an.name) == "web::csrf_exempt") {
                        csrf_exempt = true; break;
                    }
                }
                let is_mut_method = rt.method[..] == "POST" || rt.method[..] == "PUT" ||
                                    rt.method[..] == "PATCH" || rt.method[..] == "DELETE";
                if is_mut_method && !csrf_exempt {
                    bcode.append("if !web_rt::check_mutating_csrf(ctx) { web_rt::send_bytes(ctx, port, ctx.wbuf, 403, \"text/plain\", \"csrf rejected\"); return; } ");
                }
                bcode.append("if ctx.dbr_on && !ctx.shed_tracked { ctx.dbr_seq += 1; if !ilp::dbr_admit(ctx.dbr_rope, path, ctx.dbr_priority_hi, ctx.dbr_seq) { http::abort_response(port); web_rt::send_503_retry_after(ctx, ctx.wbuf, 1, \"overloaded\"); return; } } ");
                format(bcode, "let __v, __vok = ", extract_fn, "(ctx); if !__vok || oidc::viewer_sub(__v).len == 0 { web_rt::send_401_cold(ctx, port); return; } ");
                if has_ryw_wait {
                    bcode.append("let __rlsn = web_rt::req_gfork_lsn(ctx); if __rlsn > 0 { web_ryw_wait_lsn(__rlsn); } ");
                }
                if has_cur_lsn {
                    bcode.append("if ctx.gfork_lsn == 0 { ctx.gfork_lsn = web_current_lsn(); } ");
                }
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
        rspecs.push(WebRouteEmit { method: rt.method, path: rt.path, body: bcode[..], colon: cpos });
        rcount += 1;
    }

    // Group distinct exact paths (and check duplicate exact & `:param` `(method, pfx, sfx)` routes upfront).
    var ex_paths = csr::CsrBytes {};
    var ex_seen: bool[>..] = [];
    ex_seen.resize(rspecs.len, false);
    var n_param: i64 = 0;
    for r, i in rspecs {
        if r.colon >= 0 {
            n_param += 1;
            let p1 = r.path[..];
            var e1 = r.colon + 1;
            while e1 < p1.len && p1[e1] != '/' { e1 += 1; }
            let pfx1 = p1[0..r.colon];
            let sfx1 = p1[e1..p1.len];
            for r2, j in rspecs {
                if j <= i || r2.colon < 0 || r2.method[..] != r.method[..] { continue; }
                let p2 = r2.path[..];
                var e2 = r2.colon + 1;
                while e2 < p2.len && p2[e2] != '/' { e2 += 1; }
                if p2[0..r2.colon] == pfx1 && p2[e2..p2.len] == sfx1 {
                    abort(str("web platform: duplicate parameterized route ", r.method[..], " ", p1));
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
            if r.colon < 0 || pr_seen[i] { continue; }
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
                if j < i || pr_seen[j] || r2.colon < 0 { continue; }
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

    emit("#hot\nfn __web_dispatch(ctx: web_rt::Ctx&) {\n");
    emit("    let port = http::open_response(ctx.conn_fd);\n");
    emit("    let path = web_rt::ctx_path(ctx);\n");
    emit("    let meth = web_rt::ctx_method(ctx);\n");
    let fb = "web_rt::dispatch_builtin_fallback(ctx, port, path);";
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
                var has_star = false;
                for r2 in rspecs {
                    if r2.colon >= 0 || r2.path[..] != p { continue; }
                    if r2.method[..] == "*" { has_star = true; star_body.append(r2.body[..]); continue; }
                    dcode.append("                    \"");
                    append_pat_lit(dcode, r2.method[..]);
                    format(dcode, "\" => { ", r2.body[..], " return; },\n");
                }
                if has_star { format(dcode, "                    _ => { ", star_body[..], " return; },\n"); }
                else { dcode.append("                    _ => {},\n"); }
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
                var has_star = false;
                for r2 in rspecs {
                    if r2.colon >= 0 || r2.path[..] != p { continue; }
                    if r2.method[..] == "*" { has_star = true; star_body.append(r2.body[..]); continue; }
                    dcode.append("                \"");
                    append_pat_lit(dcode, r2.method[..]);
                    format(dcode, "\" => { ", r2.body[..], " return; },\n");
                }
                if has_star { format(dcode, "                _ => { ", star_body[..], " return; },\n"); }
                else { dcode.append("                _ => {},\n"); }
                dcode.append("            };\n        },\n");
            }
            dcode.append("        _ => {},\n    };\n");
        }
    }

    if n_param > 0 {
        if use_pr_ptrhash {
            // Tier 2 (N > 8): O(1) `.rodata` PtrHash over `(method, static_prefix)` indexed by prefix slash depth.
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
                            if r2.colon < 0 || r2.method[..] != rmeth || r2.path[0..r2.colon] != pfx { continue; }
                            let p2 = r2.path[..];
                            var send = r2.colon + 1;
                            while send < p2.len && p2[send] != '/' { send += 1; }
                            assert(send > r2.colon + 1);
                            let sfx2 = p2[send..p2.len];
                            assert(find_byte(sfx2, ':') < 0);
                            dcode.append("                      if __sfx == \"");
                            append_str_lit(dcode, sfx2);
                            format(dcode, "\" { ctx.set_param0(__p0); ", r2.body[..], " return; }\n");
                        }
                        dcode.append("                  } },\n");
                    }
                    dcode.append("                  _ => {},\n              }; }\n");
                }
                dcode.append("        }\n    }\n");
            }
            format(dcode, "    ", fb, "\n");
        } else {
            dcode.append("    match path {\n");
            for r in rspecs {
                let cpos = r.colon;
                if cpos < 0 { continue; }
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
                format(dcode, " => { ctx.set_param0(__p0); ", r.body[..], " },\n");
            }
            format(dcode, "        _ => { ", fb, " },\n    };\n");
        }
    } else {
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

pure fn p(port: i64 = 8080, workers: i64 = 1) -> app::Plugin {
    let _ = port;
    let _ = workers;
    return app::Plugin {
        name:          "web",
        import_mod:    "web_routes",
        produce_call:  "web::emit_prelude()",
        assemble_call: "web::emit_router()",
    };
}
