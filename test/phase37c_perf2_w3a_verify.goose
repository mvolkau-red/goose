// Wave 3A verification:
//   1. Unified linear zero-copy `SharedPage<T>` (`SP_HUGE_ALLOC`, `SP_MMAP_RO`, `SP_STATIC_RODATA`)
//   2. Axiom A1 `__raw_slice` scoped borrows (`with_shared_slice`, `shared_view`, `with_rx_slice`, `rx_view`)
//      + compile-fail UAF proofs (non-trusted, view-after-release, holder-after-release, rx_view-after-release)
//   3. Zero-copy `io_ring::submit_send_shared` + `io_ring::with_rx_slice` + `sse::shared_broadcast_with` loopback
//   4. Compiler BCE `a[lo..lo+n]` under `#checkfree` (`n <= a.len - lo` and `lo + n <= a.len`, plus `s.len == n`)
//   5. Per-spec `SliceRestrict` (`--emit-c` verifies non-aliasing spec gets `restrict` while aliasing spec omits it)
import std, os, proc, tcp, http, sse, io_ring, test;

#checkfree
fn sum_window_diff(a: const u8[:], lo: i64, n: i64) -> i64 {
    var acc: i64 = 0;
    if lo >= 0 && lo <= a.len && n >= 0 && n <= a.len - lo {
        let s = a[lo..lo + n];
        for i in 0..n {
            acc += s[i];
        }
    }
    return acc;
}

#checkfree
fn sum_window_sum(a: const u8[:], lo: i64, n: i64) -> i64 {
    var acc: i64 = 0;
    if lo >= 0 && lo <= a.len && n >= 0 && n <= a.len && lo + n <= a.len {
        let s = a[lo..lo + n];
        for i in 0..n {
            acc += s[i];
        }
    }
    return acc;
}

#checkfree
fn sum_window_after_if_and_const(a: const u8[:], lo: i64, n: i64, flag: bool) -> i64 {
    var acc: i64 = 0;
    if lo >= 0 && lo <= a.len && n >= 0 && n <= a.len - lo {
        if flag { acc += 1; } else { acc += 2; }
        let s = a[lo..lo + n];
        for i in 0..n { acc += s[i]; }
    }
    if lo >= 0 && lo <= a.len && 4 <= a.len - lo {
        let c = a[lo..lo + 4];
        acc += c[0] + c[3];
    }
    return acc;
}

fn find_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 { return; }
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        out.append("build_win/goose.exe");
    } else {
        out.append("/home/dadhi/goose_wsl_unity/goose");
    }
}

fn get_tmp_dir(out: u8[>..]&) {
    out.clear();
    if env("TEMP", out) && out.len > 0 { return; }
    out.clear();
    if env("TMPDIR", out) && out.len > 0 { return; }
    out.clear();
    out.append("/tmp");
}

fn contains_bytes(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if needle.len > hay.len { return false; }
    let lim = hay.len - needle.len;
    for i in 0..lim + 1 {
        var ok = true;
        for j in 0..needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return true; }
    }
    return false;
}

fn check_compile_fails(goose_exe: const u8[:], tmp_path: const u8[:], src: const u8[:], needle: const u8[:]) -> bool {
    if !write_file(tmp_path, src) { return false; }
    let args: const u8[:][3] = [goose_exe, "check", tmp_path];
    let r = proc::run(args[..], "", "");
    let _ = delete_file(tmp_path);
    if r.code == 0 { return false; }
    return contains_bytes(r.err[..], needle) || contains_bytes(r.out[..], needle);
}

fn test_shared_page_kinds(s: test::Suite&) {
    // 1. SLAB_ALLOC (< 2 MiB) & HUGE_ALLOC (>= 2 MiB)
    var pb, pok = page_alloc<u8>(64);
    test::check(s, "sp_huge_alloc_ok", pok);
    let msg = "wave3a-huge-slab-payload";
    test::check(s, "sp_huge_write", page_write_bytes(pb, 0, msg));
    let sp_huge, fok = freeze_shared(pb);
    defer shared_release(sp_huge);
    test::check(s, "sp_huge_freeze_ok", fok && shared_kind(sp_huge) == SP_SLAB_ALLOC);
    var pb2, pok2 = page_alloc<u8>(2 * 1024 * 1024);
    let sp_big, fok2 = freeze_shared(pb2);
    defer shared_release(sp_big);
    test::check(s, "sp_2m_huge_alloc_ok", pok2 && fok2 && shared_kind(sp_big) == SP_HUGE_ALLOC);
    var got_huge: u8[>..] = [];
    with_shared_slice(sp_huge) { v =>
        if v.len >= msg.len { got_huge.append(v[0..msg.len]); }
    };
    test::check(s, "sp_huge_with_slice_zero_copy", got_huge[..] == msg);

    // 2. MMAP_RO (non-empty + 0-byte empty file)
    var tmp_dir: u8[>..] = [];
    get_tmp_dir(tmp_dir);
    var fpath: u8[>..] = [];
    fpath.append(tmp_dir[..]);
    fpath.append("/goose_w3a_mmap.bin");
    var epath: u8[>..] = [];
    epath.append(tmp_dir[..]);
    epath.append("/goose_w3a_empty.bin");
    let body = "mmap-zero-copy-shared-page-content-1234567890";
    test::check(s, "sp_mmap_write_fixture", write_file(fpath[..], body));
    test::check(s, "sp_mmap_write_empty", write_file(epath[..], ""));

    let sp_mm, mok = mmap_open_shared(fpath[..]);
    test::check(s, "sp_mmap_open_ok", mok && shared_kind(sp_mm) == SP_MMAP_RO && shared_bytes(sp_mm) == body.len);
    let sp_mm2 = shared_clone(sp_mm);
    test::check(s, "sp_mmap_refs_2", shared_refs(sp_mm) == 2);
    var got_mm: u8[>..] = [];
    with_shared_slice(sp_mm2) { v => got_mm.append(v); };
    test::check(s, "sp_mmap_slice_exact", got_mm[..] == body);
    shared_release(sp_mm2);
    test::check(s, "sp_mmap_refs_1", shared_refs(sp_mm) == 1);
    shared_release(sp_mm);

    let sp_emp, eok = mmap_open_shared(epath[..]);
    test::check(s, "sp_mmap_empty_ok", eok && shared_kind(sp_emp) == SP_MMAP_RO && shared_bytes(sp_emp) == 0);
    var emp_len: i64 = -1;
    with_shared_slice(sp_emp) { v => emp_len = v.len; };
    test::check(s, "sp_mmap_empty_slice_0", emp_len == 0);
    var empty_dst: u8[0] = [];
    test::check(s, "sp_mmap_empty_read_0_ok", shared_read_bytes(sp_emp, 0, empty_dst[..]));
    shared_release(sp_emp);
    let sp_bad, bok = mmap_open_shared("/nonexistent_goose_w3a_missing_file_xyz.bin");
    test::check(s, "sp_mmap_missing_fails_cleanly", !bok && shared_bytes(sp_bad) == 0);
    shared_release(sp_bad);
    let _ = delete_file(fpath[..]);
    let _ = delete_file(epath[..]);

    // 3. STATIC_RODATA + positive `replace(arr[0], ...)` without live view
    let ro = "static-rodata-zero-copy";
    let sp_st, sok = shared_from_static(ro);
    defer shared_release(sp_st);
    test::check(s, "sp_static_ok", sok && shared_kind(sp_st) == SP_STATIC_RODATA && shared_bytes(sp_st) == ro.len);
    let sv = shared_view(sp_st);
    test::check(s, "sp_static_view_exact", sv == ro);
    var sp_arr: (linear SharedPage<u8>)[>..] = [];
    let sp_a0, _ = shared_from_static("elem0");
    sp_arr.push(sp_a0);
    let old_a0 = replace(sp_arr[0], shared_empty<u8>());
    test::check(s, "sp_replace_array_elem_valid", shared_bytes(old_a0) == 5 && shared_bytes(sp_arr[0]) == 0);
    shared_release(old_a0);
    while sp_arr.len > 0 { shared_release(sp_arr.pop()); }
}

fn test_axiom_a1_negative(s: test::Suite&, goose_exe: const u8[:]) {
    var tmp_dir: u8[>..] = [];
    get_tmp_dir(tmp_dir);
    var p: u8[>..] = [];
    p.append(tmp_dir[..]);
    p.append("/goose_w3a_neg.goose");

    // 1. Calling `__raw_slice` outside `trusted fn` must fail.
    let neg_untrusted = "import std;\nfn main() { let x: i64 = 1; let _ = __raw_slice(x, 0 as u64, 0); }\n";
    test::check(s, "a1_reject_untrusted_raw_slice",
        check_compile_fails(goose_exe, p[..], neg_untrusted, "trusted"));

    // 2. Using `shared_view(page)` after `shared_release(page)` must fail.
    let neg_uaf_view = "import std, os;\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    let v = shared_view(sp);\n    shared_release(sp);\n    print(v.len);\n}\n";
    test::check(s, "a1_reject_shared_view_after_release",
        check_compile_fails(goose_exe, p[..], neg_uaf_view, "cannot consume"));

    // 3. Storing `shared_view(page)` inside a struct and reading it after `shared_release(page)` must fail.
    let neg_uaf_holder = "import std, os;\nstruct H { s: const u8[:] }\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    let h = H { s: shared_view(sp) };\n    shared_release(sp);\n    print(h.s.len);\n}\n";
    test::check(s, "a1_reject_holder_view_after_release",
        check_compile_fails(goose_exe, p[..], neg_uaf_holder, "cannot consume"));

    // 4. Using `io_ring::rx_view(lease)` after `io_ring::release(lease)` must fail.
    let neg_uaf_rx = "import std, io_ring;\nfn main() {\n    let l = io_ring::acquire_rx(0, 0, -1, 0);\n    let v = io_ring::rx_view(l);\n    io_ring::release(l);\n    print(v.len);\n}\n";
    test::check(s, "a1_reject_rx_view_after_release",
        check_compile_fails(goose_exe, p[..], neg_uaf_rx, "cannot consume"));

    // 5. Consuming owner inside loop iterating its `shared_view` (HeldOperands) must fail.
    let neg_loop_held = "import std, os;\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    for b in shared_view(sp) { shared_release(sp); print(b); break; }\n}\n";
    test::check(s, "a1_reject_loop_held_consume",
        check_compile_fails(goose_exe, p[..], neg_loop_held, "cannot consume"));

    // 6. Sibling call-arg borrow (`bad(shared_view(sp), sp)`) must fail.
    let neg_arg_held = "import std, os;\nfn bad(v: const u8[:], sp: linear SharedPage<u8>) { shared_release(sp); print(v.len); }\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    bad(shared_view(sp), sp);\n}\n";
    test::check(s, "a1_reject_sibling_arg_consume",
        check_compile_fails(goose_exe, p[..], neg_arg_held, "cannot consume"));

    // 7. Ref-to-slice (`const (const u8[:])&`) aliasing `shared_view(sp)` used after release must fail.
    let neg_ref_to_slice = "import std, os;\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    var v = shared_view(sp);\n    let r: const (const u8[:])& = v;\n    shared_release(sp);\n    print(r.len);\n}\n";
    test::check(s, "a1_reject_ref_to_slice_after_release",
        check_compile_fails(goose_exe, p[..], neg_ref_to_slice, "cannot consume"));

    // 8. `replace(sp, ...)` while `shared_view(sp)` is still live must fail.
    let neg_replace = "import std, os;\nfn main() {\n    var sp, _ = shared_from_static(\"abc\");\n    let v = shared_view(sp);\n    let old = replace(sp, shared_empty<u8>());\n    shared_release(old);\n    shared_release(sp);\n    print(v.len);\n}\n";
    test::check(s, "a1_reject_replace_while_viewed",
        check_compile_fails(goose_exe, p[..], neg_replace, "cannot replace"));

    // 9. Consuming outer `sp` inside `with_shared_slice(sp) { v => ... }` must fail.
    let neg_closure_consume = "import std, os;\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    with_shared_slice(sp) { v => shared_release(sp); print(v.len); };\n}\n";
    test::check(s, "a1_reject_with_shared_slice_inner_release",
        check_compile_fails(goose_exe, p[..], neg_closure_consume, "shrinks sp"));

    // 10. Passing a local stack slice to `shared_from_static` must fail at compile time.
    let neg_non_static = "import std, os;\nfn main() {\n    var buf: u8[4] = [1, 2, 3, 4];\n    let sp, _ = shared_from_static(buf[..]);\n    shared_release(sp);\n}\n";
    test::check(s, "a1_reject_non_static_shared_from_static",
        check_compile_fails(goose_exe, p[..], neg_non_static, "static rodata"));

    // 11. `replace` through a reference parameter (`swap_out(arr)`) while `shared_view(arr[0])` is live must fail.
    let neg_ref_param_replace = "import std, os;\nfn swap_out(arr: (linear SharedPage<u8>)[>..]&) {\n    let old = replace(arr[0], shared_empty<u8>());\n    shared_release(old);\n}\nfn main() {\n    var arr: (linear SharedPage<u8>)[>..] = [];\n    let sp0, _ = shared_from_static(\"abc\");\n    arr.push(sp0);\n    let v = shared_view(arr[0]);\n    swap_out(arr);\n    while arr.len > 0 { shared_release(arr.pop()); }\n    print(v.len);\n}\n";
    test::check(s, "a1_reject_ref_param_replace_while_viewed",
        check_compile_fails(goose_exe, p[..], neg_ref_param_replace, "shrinks arr while v is still used"));

    // 12. `replace(arr[0], ...)` while `shared_view(arr[0])` is live must fail.
    let neg_arr_replace = "import std, os;\nfn main() {\n    var arr: (linear SharedPage<u8>)[>..] = [];\n    let sp0, _ = shared_from_static(\"abc\");\n    arr.push(sp0);\n    let v = shared_view(arr[0]);\n    let old = replace(arr[0], shared_empty<u8>());\n    shared_release(old);\n    while arr.len > 0 { shared_release(arr.pop()); }\n    print(v.len);\n}\n";
    test::check(s, "a1_reject_array_elem_replace_while_viewed",
        check_compile_fails(goose_exe, p[..], neg_arr_replace, "while v is still used"));

    // 13. Closure capturing & consuming `sp` while a holder struct `H { s: shared_view(sp) }` is live must fail.
    let neg_closure_holder = "import std, os;\nstruct H { s: const u8[:] }\nfn run_cb<F>() { F(); }\nfn main() {\n    let sp, _ = shared_from_static(\"abc\");\n    let h = H { s: shared_view(sp) };\n    run_cb() { shared_release(sp); };\n    print(h.s.len);\n}\n";
    test::check(s, "a1_reject_closure_consume_with_live_holder",
        check_compile_fails(goose_exe, p[..], neg_closure_holder, "while h is still used"));

    // 14. Escaping `shared_view(sp)` ONLY inside `replace(sp, ...)`'s replacement expression must fail.
    let neg_replace_rhs_escape = "import std, os;\nfn main() {\n    var other: u8[4] = [1, 2, 3, 4];\n    var escaped: const u8[:] = other[..];\n    var sp, _ = shared_from_static(\"abc\");\n    let old = replace(sp, { escaped = shared_view(sp); shared_empty<u8>() });\n    shared_release(old);\n    shared_release(sp);\n    print(escaped.len);\n}\n";
    test::check(s, "a1_reject_replace_rhs_escape",
        check_compile_fails(goose_exe, p[..], neg_replace_rhs_escape, "cannot replace"));
}

fn test_ioring_and_sse_zero_copy(s: test::Suite&) {
    let ring = io_ring::ring_new(64, 32, 4096);
    test::check(s, "ior_ring_new", ring > 0);
    if ring <= 0 { return; }
    defer io_ring::ring_free(ring);

    let lfd = io_ring::listen(ring, "127.0.0.1", 0, false);
    let port = io_ring::local_port(ring);
    test::check(s, "ior_listen_ok", lfd >= 0 && port > 0);
    if port <= 0 { return; }

    let cfd, cok = tcp::connect("127.0.0.1", port);
    test::check(s, "ior_client_connect", cok);
    if !cok { return; }
    defer tcp::close(cfd);

    let req = "PING-W3A-ZERO-COPY";
    test::check(s, "ior_client_send", tcp::send(cfd, req));

    // Setup SSE SharedStream with 1 identity subscriber & 1 gzip subscriber to test zero-copy fan-out.
    var ss = sse::SharedStream {};
    let sub0, enc0 = sse::shared_subscribe(ss, "identity");
    let sub1, enc1 = sse::shared_subscribe(ss, "gzip");
    test::check(s, "sse_sub_tiers", sub0 >= 0 && sub1 >= 0 && enc0 == http::ENC_NONE && enc1 == http::ENC_GZIP);
    let proof = sse::prove_shared_view(true);
    let sse_payload = "data: zero-copy-wave3a-fanout\n\n";

    var kinds: i64[>..] = [];
    var slots: i64[>..] = [];
    var gens:  i64[>..] = [];
    var aux:   i64[>..] = [];
    var lens:  i64[>..] = [];
    var got_req: u8[>..] = [];
    var srv_slot: i64 = -1;
    var srv_gen: i64 = -1;
    var send_done = false;
    var fanout_sent: i64 = 0;
    var seen_gzip_bytes: i64 = 0;

    for _ in 0..80 {
        let n = io_ring::wait(ring, kinds, slots, gens, aux, lens, 50);
        for i in 0..n {
            let k = kinds[i];
            if k == io_ring::EV_ACCEPT {
                srv_slot = slots[i];
                srv_gen = gens[i];
                let _ = io_ring::submit_recv(ring, srv_slot, srv_gen);
            } else if k == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, slots[i], aux[i], lens[i]);
                io_ring::with_rx_slice(lease) { v =>
                    got_req.append(v);
                };
                io_ring::release(lease);
                if got_req[..] == req && !send_done {
                    fanout_sent = sse::shared_broadcast_with(ss, proof, sse_payload, 1) { idx, enc, page =>
                        if idx == sub0 && enc == http::ENC_NONE {
                            let _ = io_ring::submit_send_shared(ring, srv_slot, srv_gen, page, 0, shared_bytes(page));
                        } else if idx == sub1 && enc == http::ENC_GZIP {
                            seen_gzip_bytes = shared_bytes(page);
                        }
                    };
                }
            } else if k == io_ring::EV_SEND_DONE {
                send_done = true;
            }
        }
        if send_done { break; }
    }
    test::check(s, "ior_with_rx_slice_exact", got_req[..] == req);
    test::check(s, "sse_shared_broadcast_with_fanout", fanout_sent == 2 && seen_gzip_bytes > 0);
    test::check(s, "ior_submit_send_shared_done", send_done);

    // Verify client received exact SSE payload from SharedPage zero-copy send.
    var resp: u8[>..] = [];
    for _ in 0..20 {
        let r = tcp::recv(cfd, resp, 1000);
        if r <= 0 || resp.len >= sse_payload.len { break; }
    }
    test::check(s, "ior_shared_send_payload_exact", resp[..] == sse_payload);

    // Test edge cases: OOB off/len & stale gen must fail cleanly without leaking `shared_refs`.
    let sp_hold, hok = shared_from_static("XXREFCOUNT-SUBSLICE-CHECKYY");
    defer shared_release(sp_hold);
    test::check(s, "sp_hold_init_refs_1", hok && shared_refs(sp_hold) == 1);
    test::check(s, "sp_send_oob_fails_no_leak",
        !io_ring::submit_send_shared(ring, srv_slot, srv_gen, sp_hold, 99, 5) && shared_refs(sp_hold) == 1);
    test::check(s, "sp_send_stale_gen_fails_no_leak",
        !io_ring::submit_send_shared(ring, srv_slot, srv_gen + 99, sp_hold, 2, 10) && shared_refs(sp_hold) == 1);
    // Back-to-back sub-slice send + queued send (exercises `off > 0`, `tx_q` fallback, and close)
    let sub1_ok = io_ring::submit_send_shared(ring, srv_slot, srv_gen, sp_hold, 2, 10);
    let sub2_ok = io_ring::submit_send_shared_close(ring, srv_slot, srv_gen, sp_hold, 12, 13);
    test::check(s, "sp_hold_subslice_and_queued_ok", sub1_ok && sub2_ok);
    var saw_close = false;
    for _ in 0..40 {
        let n = io_ring::wait(ring, kinds, slots, gens, aux, lens, 25);
        for i in 0..n {
            if kinds[i] == io_ring::EV_CLOSE { saw_close = true; }
        }
        if saw_close && shared_refs(sp_hold) == 1 { break; }
    }
    test::check(s, "sp_hold_refs_returned_to_1", saw_close && shared_refs(sp_hold) == 1);
    var resp2: u8[>..] = [];
    for _ in 0..20 {
        let r = tcp::recv(cfd, resp2, 1000);
        if r <= 0 || resp2.len >= 23 { break; }
    }
    test::check(s, "sp_hold_subslice_queued_bytes_exact", resp2[..] == "REFCOUNT-SUBSLICE-CHECK");

    // Verify slow-client eviction + zstd tier in `sse::shared_broadcast_with`.
    var ss2 = sse::SharedStream {};
    let _, _ = sse::shared_subscribe(ss2, "zstd", 8);
    let _, _ = sse::shared_subscribe(ss2, "zstd", 65536);
    var zst_cb_hits: i64 = 0;
    let zsent = sse::shared_broadcast_with(ss2, proof, "data: 0123456789abcdef0123456789abcdef\n\n", 2) { _, enc, pg =>
        if enc == http::ENC_ZSTD && shared_bytes(pg) > 0 { zst_cb_hits += 1; }
    };
    test::check(s, "sse_broadcast_with_eviction_and_zstd", zsent == 1 && zst_cb_hits == 1 && ss2.evicted == 1);
}

fn test_bce_and_slice_restrict(s: test::Suite&, goose_exe: const u8[:]) {
    let data = "0123456789ABCDEF";
    let r1 = sum_window_diff(data, 2, 5);
    let r2 = sum_window_sum(data, 2, 5);
    // '2'+'3'+'4'+'5'+'6' = 50+51+52+53+54 = 260
    test::check(s, "bce_window_diff_checkfree", r1 == 260);
    test::check(s, "bce_window_sum_checkfree", r2 == 260);
    test::check(s, "bce_window_after_if_and_const", sum_window_after_if_and_const(data, 2, 5, true) == 260 + 1 + 50 + 53);
    test::check(s, "bce_window_oob_guard", sum_window_diff(data, 12, 10) == 0 && sum_window_sum(data, 12, 10) == 0);

    // Verify per-spec SliceRestrict via `goose -O0 -o out.c`:
    // One call passes distinct arrays (`GS_RESTRICT` emitted), one call aliases same array (no `GS_RESTRICT`).
    var tmp_dir: u8[>..] = [];
    get_tmp_dir(tmp_dir);
    var spath: u8[>..] = [];
    spath.append(tmp_dir[..]);
    spath.append("/goose_w3a_restrict.goose");
    var cpath: u8[>..] = [];
    cpath.append(tmp_dir[..]);
    cpath.append("/goose_w3a_restrict.c");
    let src = "import std;\nfn add_pair(dst: u8[:], src: const u8[:]) {\n    let n = if dst.len < src.len { dst.len } else { src.len };\n    for i in 0..n { dst[i] = dst[i] + src[i]; }\n}\nfn main() {\n    var a: u8[8] = [1,2,3,4,5,6,7,8];\n    var b: u8[8] = [8,7,6,5,4,3,2,1];\n    add_pair(a[..], b[..]);\n    add_pair(a[0..4], a[4..8]);\n    print(a[0]);\n}\n";
    test::check(s, "restrict_write_src", write_file(spath[..], src));
    let args: const u8[:][5] = [goose_exe, "-O0", "-o", cpath[..], spath[..]];
    let r = proc::run(args[..], "", "");
    var csrc: u8[>..] = [];
    let rok = r.code == 0 && read_file(cpath[..], csrc);
    let _ = delete_file(spath[..]);
    let _ = delete_file(cpath[..]);
    test::check(s, "restrict_emit_c_ok", rok);
    // Count `add_pair` function definitions with and without `GS_RESTRICT`.
    var n_with_r: i64 = 0;
    var n_no_r: i64 = 0;
    var pos: i64 = 0;
    while pos < csrc.len {
        var nl = csrc.len;
        for i in pos..csrc.len {
            if csrc[i] == '\n' { nl = i; break; }
        }
        let line = csrc[pos..nl];
        if contains_bytes(line, "add_pair_") && contains_bytes(line, "static ") && contains_bytes(line, "{") {
            if contains_bytes(line, "restrict") { n_with_r += 1; }
            else { n_no_r += 1; }
        }
        pos = nl + 1;
    }
    test::check(s, "restrict_per_spec_emitted", n_with_r >= 1 && n_no_r >= 1);
}

fn main() {
    var goose_exe: u8[>..] = [];
    find_goose_exe(goose_exe);
    var s = test::begin();
    test_shared_page_kinds(s);
    test_axiom_a1_negative(s, goose_exe[..]);
    test_ioring_and_sse_zero_copy(s);
    test_bce_and_slice_restrict(s, goose_exe[..]);
    if test::finish(s, "phase37c_perf2_w3a_verify") != 0 {
        exit(1);
    }
}
