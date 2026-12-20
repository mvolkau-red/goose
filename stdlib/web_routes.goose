// Pure-Goose typed route metadata, composable `web::p()`, and 2-tier SWAR/`PtrHash` router
// (`#!web::static_text`, `#web::get`, `#web::post`, `#web::sse`, zero-coupling 2-param `VerifiedViewer`).
namespace web;

import std, comptime, app;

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

pure inline fn ptr_avalanche(v: u64) -> u64 {
    var x = v;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccd;
    x ^= x >> 33;
    return x;
}

pure inline fn ptr_fnv1a(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        h ^= b;
        h *= 1099511628211;
    }
    return ptr_avalanche(h);
}

pure inline fn ptr_fnv1a2(a: const u8[:], b: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for ch in a { h ^= ch; h *= 1099511628211; }
    h ^= 0x1f;
    h *= 1099511628211;
    for ch in b { h ^= ch; h *= 1099511628211; }
    return ptr_avalanche(h);
}

pure inline fn ptr_slot(h: u64, pilot: u8, mask: u64) -> i64 {
    var x = h ^ (((pilot as u64) + 1) * 0x9e3779b97f4a7c15);
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9;
    x ^= x >> 27;
    return (x & mask) as i64;
}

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

pure fn ct_next_pow2(n: i64) -> i64 {
    var p: i64 = 1;
    while p < n && p < 65536 { p <<= 1; }
    return p;
}

// Greedy descending-bucket comptime `PtrHash` solver (8-bit pilots, collision-free).
fn ct_solve_ptrhash(hashes: const u64[:], out_nb: i64&, out_m: i64&,
                    out_pilots: u8[>..]&, out_slots: i64[>..]&) -> bool {
    let k = hashes.len;
    if k == 0 { return false; }
    for i in 0..k {
        for j in i + 1..k {
            if hashes[i] == hashes[j] { return false; }
        }
    }
    let nb = ct_next_pow2(if (k + 1) / 2 > 4 { (k + 1) / 2 } else { 4 });
    let bmask = (nb - 1) as u64;
    var bcnt: i64[>..] = [];
    bcnt.resize(nb, 0);
    var max_sz: i64 = 0;
    for h in hashes {
        let bi = (h & bmask) as i64;
        bcnt[bi] += 1;
        if bcnt[bi] > max_sz { max_sz = bcnt[bi]; }
    }
    var m = ct_next_pow2(if k + k / 2 + 4 > 16 { k + k / 2 + 4 } else { 16 });
    while m <= 65536 {
        let mmask = (m - 1) as u64;
        out_pilots.clear(); out_pilots.resize(nb, 0);
        out_slots.clear();  out_slots.resize(m, -1);
        var ok_all = true;
        var sz = max_sz;
        while sz >= 1 && ok_all {
            for bi in 0..nb {
                if bcnt[bi] != sz { continue; }
                var keys: i64[>..] = [];
                for ki in 0..k {
                    if ((hashes[ki] & bmask) as i64) == bi { keys.push(ki); }
                }
                var found = false;
                for pv in 0..256 {
                    let p8 = pv as! u8;
                    var clash = false;
                    var placed: i64[>..] = [];
                    for ki in keys {
                        let sl = ptr_slot(hashes[ki], p8, mmask);
                        if out_slots[sl] >= 0 { clash = true; break; }
                        for prev in placed { if prev == sl { clash = true; break; } }
                        if clash { break; }
                        placed.push(sl);
                    }
                    if !clash {
                        out_pilots[bi] = p8;
                        for idx in 0..keys.len { out_slots[placed[idx]] = keys[idx]; }
                        found = true;
                        break;
                    }
                }
                if !found { ok_all = false; break; }
            }
            sz -= 1;
        }
        if ok_all {
            out_nb = nb;
            out_m = m;
            return true;
        }
        m <<= 1;
    }
    return false;
}

fn ct_emit_u8_const(out: u8[>..]&, cname: const u8[:], arr: const u8[:]) {
    format(out, "const ", cname, ": u8[", arr.len, "] = [");
    for i in 0..arr.len {
        if i > 0 { out.append(", "); }
        format(out, arr[i] as i64);
    }
    out.append("];\n");
}

fn ct_emit_i16_const(out: u8[>..]&, cname: const u8[:], arr: const i64[:]) {
    format(out, "const ", cname, ": i16[", arr.len, "] = [");
    for i in 0..arr.len {
        if i > 0 { out.append(", "); }
        format(out, arr[i]);
    }
    out.append("];\n");
}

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
                // DbrRope (when not already checked by `dispatch_with_shedder`) -> oidc_extract_viewer (#cold 401
                // including fail-closed `viewer_sub(__v).len == 0` guard) -> RYW -> handler.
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
    var ex_pool: u8[>..] = [];
    var ex_off:  i64[>..] = [];
    var ex_len:  i64[>..] = [];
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
        ex_off.push(ex_pool.len);
        ex_len.push(p.len);
        ex_pool.append(p);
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
    if ex_off.len > 8 {
        var ehashes: u64[>..] = [];
        for idx in 0..ex_off.len {
            ehashes.push(ptr_fnv1a(ex_pool[ex_off[idx]..ex_off[idx] + ex_len[idx]]));
        }
        var epilots: u8[>..] = [];
        var eslots:  i64[>..] = [];
        if ct_solve_ptrhash(ehashes[..], ex_nb, ex_m, epilots, eslots) {
            use_ex_ptrhash = true;
            ct_emit_u8_const(consts, "__WEB_EX_PILOTS", epilots[..]);
            ct_emit_i16_const(consts, "__WEB_EX_SLOT", eslots[..]);
        }
    }

    // Group `:param` routes by `(method, static_prefix)` for `n_param > 8` PtrHash tier.
    var use_pr_ptrhash = false;
    var pr_nb: i64 = 0;
    var pr_m:  i64 = 0;
    var pr_pool:  u8[>..] = [];
    var pr_moff:  i64[>..] = [];
    var pr_mlen:  i64[>..] = [];
    var pr_poff:  i64[>..] = [];
    var pr_plen:  i64[>..] = [];
    var pr_slc:   i64[>..] = [];
    var pr_depths: i64[>..] = [];
    var pr_has_star = false;
    if n_param > 8 {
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
            pr_moff.push(pr_pool.len); pr_mlen.push(r.method.len); pr_pool.append(r.method[..]);
            pr_poff.push(pr_pool.len); pr_plen.push(pfx.len);      pr_pool.append(pfx);
            pr_slc.push(slc);
            phashes.push(ptr_fnv1a2(r.method[..], pfx));
            for r2, j in rspecs {
                if j < i || pr_seen[j] || r2.colon < 0 { continue; }
                if r2.method[..] == r.method[..] && r2.path[0..r2.colon] == pfx { pr_seen[j] = true; }
            }
        }
        if depths_ok && pr_moff.len > 0 {
            var ppilots: u8[>..] = [];
            var pslots:  i64[>..] = [];
            if ct_solve_ptrhash(phashes[..], pr_nb, pr_m, ppilots, pslots) {
                use_pr_ptrhash = true;
                ct_emit_u8_const(consts, "__WEB_PR_PILOTS", ppilots[..]);
                ct_emit_i16_const(consts, "__WEB_PR_SLOT", pslots[..]);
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

    if ex_off.len > 0 {
        if use_ex_ptrhash {
            format(dcode, "    let __eh = web::ptr_fnv1a(path);\n");
            format(dcode, "    let __ep = __WEB_EX_PILOTS[(__eh & ", ex_nb - 1, ") as i64];\n");
            format(dcode, "    let __es = __WEB_EX_SLOT[web::ptr_slot(__eh, __ep, ", ex_m - 1, ")];\n");
            dcode.append("    match __es {\n");
            for idx in 0..ex_off.len {
                let p = ex_pool[ex_off[idx]..ex_off[idx] + ex_len[idx]];
                format(dcode, "        ", idx, " => { if path == \"");
                append_str_lit(dcode, p);
                dcode.append("\" {\n            match meth {\n");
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
                dcode.append("            };\n        } },\n");
            }
            dcode.append("        _ => {},\n    };\n");
        } else {
            // Tier 1 (N <= 8): byte-for-byte identical SWAR `gs_pm_le64` `match path` (0.0% Dragrace delta).
            dcode.append("    match path {\n");
            for idx in 0..ex_off.len {
                let p = ex_pool[ex_off[idx]..ex_off[idx] + ex_len[idx]];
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
                    for idx in 0..pr_moff.len {
                        if pr_slc[idx] != d { continue; }
                        let rmeth = pr_pool[pr_moff[idx]..pr_moff[idx] + pr_mlen[idx]];
                        let pfx   = pr_pool[pr_poff[idx]..pr_poff[idx] + pr_plen[idx]];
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
