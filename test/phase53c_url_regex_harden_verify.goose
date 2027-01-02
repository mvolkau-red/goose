// Stage 53C (`53C-URL-REGEX-HARDEN`): RFC 3986/curl URL Canonicalization Hardening
// & RE2/BurntSushi Hybrid Lazy-DFA + O(N*M) PikeVM + <=256 KiB Capped Bitset Regex.
import url, http_client, regex, law, derive, spec, test;
#import law;

@law::idempotent
fn url_remove_dot_segments_law(path: const u8[:]) -> u8[>..] = url::remove_dot_segments(path);

#insert #run law::emit_proofs();

fn test_1_rfc3986_dot_segments_dpop_and_redirect(t: test::Suite&) {
    let inputs: const u8[:][22] = [
        "/public/../admin",
        "/a/b/c/./../../g",
        "mid/content=5/../6",
        "/a/b/..",
        "/a/b/.",
        "/../../etc/passwd",
        "/..",
        "/./",
        "../a",
        "./a",
        ".",
        "..",
        "",
        "/a/b/c/..",
        "/.hidden",
        "/a/.b",
        "/a/..b",
        "/a/...",
        "///..",
        "/././",
        "/.//a",
        "a/..",
    ];
    let expects: const u8[:][22] = [
        "/admin",
        "/a/g",
        "mid/6",
        "/a/",
        "/a/b/",
        "/etc/passwd",
        "/",
        "/",
        "a",
        "a",
        "",
        "",
        "",
        "/a/b/",
        "/.hidden",
        "/a/.b",
        "/a/..b",
        "/a/...",
        "//",
        "/",
        "//a",
        "/",
    ];
    var dot_ok = true;
    for i in 0..22 {
        let got = url::remove_dot_segments(inputs[i]);
        let got2 = url::remove_dot_segments(got[..]);
        if got[..] != expects[i] || got2[..] != got[..] {
            dot_ok = false;
        }
    }
    // Verify `remove_dot_segments_into` preserves pre-existing prefix in `out`.
    var pref_buf: u8[>..] = [];
    pref_buf.append("https://host");
    url::remove_dot_segments_into("/../../etc/passwd", pref_buf);
    if pref_buf[..] != "https://host/etc/passwd" { dot_ok = false; }
    test::check(t, "1a_rfc3986_remove_dot_segments_and_idempotence", dot_ok, "dot segment removal or idempotence failed");

    // 1b. RFC 9449 §4.2 DPoP `htu` bypass closed in `url::normalize_http` (+ IPv6 & empty path).
    var n1: u8[>..] = []; var n2: u8[>..] = []; var n3: u8[>..] = [];
    var n4: u8[>..] = []; var n5: u8[>..] = []; var n6: u8[>..] = [];
    let ok1 = url::normalize_http("https://API.Example.com:443/public/../admin?x=1#frag", n1, false);
    let ok2 = url::normalize_http("https://api.example.com/admin", n2, false);
    let ok3 = url::normalize_http("http://example.com:80/a/b/../../c?k=v#h", n3, true);
    let ok4 = url::normalize_http("http://[::1]:80/a/../b", n4, false);
    let ok5 = url::normalize_http("https://[2001:DB8::1]:8443/..", n5, false);
    let ok6 = url::normalize_http("http://example.com", n6, false);
    test::check(t, "1b_normalize_http_dpop_htu_canonical",
        ok1 && ok2 && ok3 && ok4 && ok5 && ok6 &&
        n1[..] == "https://api.example.com/admin" && n1[..] == n2[..] &&
        n3[..] == "http://example.com/c?k=v" &&
        n4[..] == "http://[::1]/b" &&
        n5[..] == "https://[2001:db8::1]:8443/" &&
        n6[..] == "http://example.com/",
        "normalize_http failed dot-segment or IPv6 canonicalization");

    // 1c. `http_client::resolve_redirect_url` collapses dot segments on paths WITHOUT corrupting `?query`/`#frag`!
    var pu = http_client::ParsedUrl {};
    var err: u8[>..] = [];
    assert(http_client::parse_url_any("https://api.example.com:8443/v1/public/index.html", true, pu, err));
    var r1: u8[>..] = []; var r2: u8[>..] = []; var r3: u8[>..] = [];
    var r4: u8[>..] = []; var r5: u8[>..] = []; var r6: u8[>..] = [];
    var r7: u8[>..] = []; var r8: u8[>..] = []; var r9: u8[>..] = [];
    var r10: u8[>..] = []; var r11: u8[>..] = []; var r12: u8[>..] = [];
    http_client::resolve_redirect_url(pu, "/public/../admin?ok=1", r1);
    http_client::resolve_redirect_url(pu, "../secret#frag", r2);
    http_client::resolve_redirect_url(pu, "./next/./page", r3);
    http_client::resolve_redirect_url(pu, "//cdn.example.com/a/../b?q=2", r4);
    http_client::resolve_redirect_url(pu, "https://other.example/x/./y/../z?k=1", r5);
    http_client::resolve_redirect_url(pu, "file:///etc/passwd", r6);
    http_client::resolve_redirect_url(pu, "https://other.example?next=/a/../b", r7);
    http_client::resolve_redirect_url(pu, "https://other.example#sec/a/../b", r8);
    http_client::resolve_redirect_url(pu, "//cdn.example.com?next=/a/../b", r9);
    http_client::resolve_redirect_url(pu, "//cdn.example.com#sec/a/../b", r10);
    http_client::resolve_redirect_url(pu, "?q=1", r11);
    http_client::resolve_redirect_url(pu, "#frag", r12);
    test::check(t, "1c_http_client_resolve_redirect_dot_segments",
        r1[..] == "https://api.example.com:8443/admin?ok=1" &&
        r2[..] == "https://api.example.com:8443/v1/secret#frag" &&
        r3[..] == "https://api.example.com:8443/v1/public/next/page" &&
        r4[..] == "https://cdn.example.com/b?q=2" &&
        r5[..] == "https://other.example/x/z?k=1" &&
        r6[..] == "file:///etc/passwd" &&
        r7[..] == "https://other.example?next=/a/../b" &&
        r8[..] == "https://other.example#sec/a/../b" &&
        r9[..] == "https://cdn.example.com?next=/a/../b" &&
        r10[..] == "https://cdn.example.com#sec/a/../b" &&
        r11[..] == "https://api.example.com:8443/v1/public/index.html?q=1" &&
        r12[..] == "https://api.example.com:8443/v1/public/index.html#frag",
        "resolve_redirect_url dot-segment or query/frag preservation failed");
}

fn test_2_curl_authority_ipv4_and_ipv6_loopback(t: test::Suite&) {
    // 2a. Authority backslash rejection in `url::parse`.
    let _, ok_bs1 = url::parse("http://evil.com\\@good.com/x");
    let _, ok_bs2 = url::parse("http://evil.com\\good.com/x");
    let _, ok_bs3 = url::parse("http://evil.com\\foo");
    let _, ok_bs4 = url::parse("http://evil.com\\?a=1");
    let _, ok_bs5 = url::parse("http://evil.com\\#x");
    let _, ok_bs6 = url::parse("http://[::1\\]/x");
    let u_path_bs, ok_path_bs = url::parse("http://a.com/x\\y");
    let u_ok, ok_valid = url::parse("http://a@b@evil.com/x");
    let u_rel, ok_rel = url::parse("/redirect/http://evil.com");
    test::check(t, "2a_url_parse_rejects_authority_backslash",
        !ok_bs1 && !ok_bs2 && !ok_bs3 && !ok_bs4 && !ok_bs5 && !ok_bs6 &&
        ok_path_bs && u_path_bs.host == "a.com" && u_path_bs.path == "/x\\y" &&
        ok_valid && u_ok.userinfo == "a@b" && u_ok.host == "evil.com" &&
        ok_rel && u_rel.scheme == "" && u_rel.path == "/redirect/http://evil.com",
        "url::parse authority backslash check failed");

    // 2b. Non-canonical IPv4 shorthands, invalid DNS hyphens, & malformed/IPv4-mapped octal IPv6 MUST be rejected.
    let bad_hosts: const u8[:][25] = [
        "0177.0.0.1",
        "0177.0000.0000.0001",
        "127.0.0.01",
        "00.0.0.0",
        "01.0.0.0",
        "0x7f.0.0.1",
        "0x7f000001",
        "0X7F000001",
        "0x",
        "0x7f.1",
        "0x1.0x2.0x3.0x4",
        "127.0.0.0x1",
        "127.0177.0.1",
        "127.0.0.1.2",
        "2130706433",
        "127.1",
        "127.0.1",
        "256.0.0.1",
        "999.999.999.999",
        "127.0.0.1.",
        "a..b.com",
        ".example.com",
        "-evil.com",
        "evil-.com",
        "-",
    ];
    var ipv4_ok = true;
    var is_https = false;
    var host: u8[>..] = [];
    var port: i64 = 0;
    var path: u8[>..] = [];
    var query: u8[>..] = [];
    for i in 0..25 {
        let h = bad_hosts[i];
        if url::is_valid_host_bytes(h, false) { ipv4_ok = false; }
        let u = str("http://", h, "/");
        if url::parse_http(u[..], is_https, host, port, path, query) { ipv4_ok = false; }
        var ah: u8[>..] = [];
        var ap: i64 = 0;
        if url::parse_authority(h, false, ah, ap) { ipv4_ok = false; }
        var pu = http_client::ParsedUrl {};
        var herr: u8[>..] = [];
        if http_client::parse_url_any(u[..], true, pu, herr) { ipv4_ok = false; }
    }
    let bad_v6: const u8[:][8] = [
        "::ffff:0177.0.0.1",
        "::ffff:127.1",
        "::ffff:999.0.0.1",
        ":::",
        "::1::2",
        "1:2:3:4:5:6:7:8:9",
        "12345::1",
        "::1:",
    ];
    for i in 0..8 {
        let h = bad_v6[i];
        if url::is_valid_host_bytes(h, true) { ipv4_ok = false; }
        let u = str("http://[", h, "]/");
        if url::parse_http(u[..], is_https, host, port, path, query) { ipv4_ok = false; }
    }
    let good_hosts: const u8[:][7] = [
        "127.0.0.1",
        "0.0.0.0",
        "192.168.1.1",
        "example.com",
        "123.example.com",
        "localhost",
        "example.com.",
    ];
    for i in 0..7 {
        let h = good_hosts[i];
        if !url::is_valid_host_bytes(h, false) { ipv4_ok = false; }
        let u = str("http://", h, "/ok");
        if !url::parse_http(u[..], is_https, host, port, path, query) { ipv4_ok = false; }
    }
    let good_v6: const u8[:][4] = ["::1", "2001:db8::1", "::ffff:127.0.0.1", "fe80::1"];
    for i in 0..4 {
        let h = good_v6[i];
        if !url::is_valid_host_bytes(h, true) { ipv4_ok = false; }
        let u = str("http://[", h, "]/ok");
        if !url::parse_http(u[..], is_https, host, port, path, query) { ipv4_ok = false; }
    }
    test::check(t, "2b_reject_non_canonical_ipv4_and_bad_ipv6", ipv4_ok, "non-canonical IPv4/IPv6 accepted or valid host rejected");

    // 2c. `[::1]` loopback recognition in `url::is_loopback_http`.
    let lb_ok = url::is_loopback_http("http://[::1]:8080") &&
                url::is_loopback_http("http://[::1]:8080/cb?code=abc") &&
                url::is_loopback_http("http://[::1]:8080?x=1") &&
                url::is_loopback_http("http://127.0.0.1:3000/cb") &&
                url::is_loopback_http("http://localhost:8080/cb") &&
                !url::is_loopback_http("http://[::1]/cb") &&
                !url::is_loopback_http("http://[::1]:0/cb") &&
                !url::is_loopback_http("http://[::1]:080/cb") &&
                !url::is_loopback_http("http://[::1]:65536/cb") &&
                !url::is_loopback_http("http://[::1]:8080@evil.com/cb") &&
                !url::is_loopback_http("http://[::1]:8080\\evil.com") &&
                !url::is_loopback_http("http://[::1]:8080/a b") &&
                !url::is_loopback_http("http://[::1]:8080/a\\b") &&
                !url::is_loopback_http("http://[::1]:8080/a#frag");
    test::check(t, "2c_is_loopback_http_ipv6_and_hardening", lb_ok, "is_loopback_http [::1] check failed");
}

fn test_3_hybrid_lazy_dfa_and_pikevm_fallback(t: test::Suite&) {
    // 3a. Small patterns stay on eager DFA fast path (`!re.lazy`); large DFAs compile cleanly via Hybrid Lazy-DFA!
    let re_small = regex::compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    var err1: u8[>..] = [];
    let re_a14b = regex::compile("a.{14}b", err1);
    var err2: u8[>..] = [];
    let re_az15 = regex::compile("[a-z].{15}foo", err2);
    var err3: u8[>..] = [];
    let re_exp20 = regex::compile("[ab]*a[ab]{20}", err3);
    var err4: u8[>..] = [];
    let re_a12b = regex::compile("a.{12}b", err4);
    test::check(t, "3a_two_tier_eager_vs_lazy_compile",
        !re_small.lazy &&
        err1.len == 0 && re_a14b.lazy &&
        err2.len == 0 && re_az15.lazy &&
        err3.len == 0 && re_exp20.lazy &&
        err4.len == 0 && re_a12b.lazy,
        "two-tier eager/lazy compilation failed");

    // 3b. `a.{14}b` on 1 MiB haystack with 84 planted hits -> exact 84 matches & exact spans!
    var hay: u8[>..] = [];
    hay.resize(1048576, 'x');
    var expected_starts: i64[>..] = [];
    for k in 0..84 {
        let pos = 100 + k * 12000;
        hay[pos] = 'a';
        hay[pos + 15] = 'b';
        expected_starts.push(pos);
    }
    let cnt = regex::count(re_a14b, hay[..]);
    var got_starts: i64[>..] = [];
    var span_ok = true;
    regex::each_match(re_a14b, hay[..]) { s, e =>
        got_starts.push(s);
        if e - s != 16 { span_ok = false; }
    };
    if got_starts.len != expected_starts.len {
        span_ok = false;
    } else {
        for i in 0..expected_starts.len {
            if got_starts[i] != expected_starts[i] { span_ok = false; }
        }
    }
    test::check(t, "3b_lazy_dfa_1mib_84_hits_exact",
        cnt == 84 && span_ok && regex::is_match(re_a14b, hay[..]),
        "a.{14}b 1 MiB scan mismatch");

    // 3c. REAL forward & reverse `LAZY_THRASH (>4096 states) -> pikevm_exec` stress!
    let s2, e2 = regex::find(re_az15, "01234q123456789012345foo999");
    var exp_hay: u8[>..] = [];
    for _ in 0..40 { exp_hay.push('b'); }
    exp_hay.push('a');
    for _ in 0..20 { exp_hay.push('b'); }
    let s3, e3 = regex::find(re_exp20, exp_hay[..]);
    // 6,000-byte pseudo-random a/b haystack GUARANTEES >4096 distinct 21-bit subsets on BOTH forward & reverse!
    var thrash_hay: u8[>..] = [];
    var rng: u64 = 0x123456789ABCDEF1;
    for _ in 0..6000 {
        rng = rng * 6364136223846793005 + 1;
        thrash_hay.push(if ((rng >> 63) & 1) == 0 { 'a' } else { 'b' });
    }
    // Pin an 'a' at 6000 - 21 = 5979 so forward `[ab]*a[ab]{20}` matches [0, 6000) after thrashing!
    thrash_hay[5979] = 'a';
    let st, et = regex::find(re_exp20, thrash_hay[..]);
    // Reverse thrash: `[ab]{20}a[ab]*` (forward stays tiny; reverse `scan_back` thrashes >4096 subsets!).
    var err_rev: u8[>..] = [];
    let re_rev20 = regex::compile("[ab]{20}a[ab]*", err_rev);
    thrash_hay[20] = 'a';
    let sr, er = regex::find(re_rev20, thrash_hay[..]);
    // Non-matching string (no `a` at position >= len-21):
    var no_hit: u8[>..] = [];
    for _ in 0..40 { no_hit.push('b'); }
    no_hit.push('a');
    for _ in 0..19 { no_hit.push('b'); }
    let sn, en = regex::find(re_exp20, no_hit[..]);
    test::check(t, "3c_lazy_dfa_6000b_fwd_rev_thrash_pikevm_parity",
        s2 == 5 && e2 == 24 &&
        s3 == 0 && e3 == 61 &&
        st == 0 && et == 6000 &&
        err_rev.len == 0 && re_rev20.lazy && sr == 0 && er == 6000 &&
        sn == -1 && en == -1,
        "lazy DFA / forward+reverse PikeVM thrash fallback mismatch");

    // 3d. Assertions (`looks`), nullable lazy, Skip.Inner lazy, greedy vs lazy, & `format_replaced`!
    let re_looks = regex::compile("(?m)\\ba.{14}b$");
    let ml_text = "a01234567890123b_no\nxxa01234567890123b\n!a01234567890123b";
    let sl, el = regex::find(re_looks, ml_text);
    let re_g = regex::compile("a.{14,}b");
    let re_l = regex::compile("a.{14,}?b");
    let gl_txt = "a01234567890123b01234b";
    let sg, eg = regex::find(re_g, gl_txt);
    let slz, elz = regex::find(re_l, gl_txt);
    // Nullable lazy pattern: `(?:[ab]*a[ab]{10})?` exceeds EAGER_MAX_STATES (2^11 > 256) and advances past empty matches!
    // Matches on "xxabbbbbbbbbbyy": [0,0), [1,1), [2,13), [14,14), [15,15) -> 5 (skips empty at last_end=13).
    let re_null = regex::compile("(?:[ab]*a[ab]{10})?");
    let n_cnt = regex::count(re_null, "xxabbbbbbbbbbyy");
    // Skip.Inner lazy pattern: `[a-z][^Z]{14}Z` (disjoint rare inner byte 'Z' -> `Skip.Inner` + `re.lazy`!).
    let re_inner = regex::compile("[a-z][^Z]{14}Z");
    let si, ei = regex::find(re_inner, "0000a12345678901234Z999");
    var rep_out: u8[>..] = [];
    let re_cap = regex::compile("(a)(.{14})(b)");
    regex::format_replaced(rep_out, re_cap, "XXa01234567890123bYY") { caps =>
        str("[", regex::group(caps, 1), ":", regex::group(caps, 3), "]")
    };
    test::check(t, "3d_lazy_dfa_looks_nullable_inner_greedy_lazy",
        re_looks.lazy && sl == 40 && el == 56 &&
        sg == 0 && eg == 22 &&
        slz == 0 && elz == 16 &&
        re_null.lazy && n_cnt == 5 &&
        re_inner.lazy && re_inner.skip == regex::Skip.Inner && si == 4 && ei == 20 &&
        rep_out[..] == "XX[a:b]YY",
        str("ll=", re_looks.lazy, " nl=", re_null.lazy, " il=", re_inner.lazy,
            " looks=", sl, "..", el, " g=", sg, "..", eg, " l=", slz, "..", elz, " null=", n_cnt, " inner=", si, "..", ei, " rep=", rep_out[..]));
}

fn test_4_capped_bitset_backtrack_and_pikevm_captures(t: test::Suite&) {
    // 4a. Normal capture groups (<= 256 KiB packed u64 bitset path).
    let re_kv = regex::compile("([a-z]+)=([0-9]+)(!?)");
    var keys: u8[>..] = [];
    var vals: u8[>..] = [];
    regex::each_captures(re_kv, "foo=12 bar=345! baz=9") { caps =>
        keys.append(regex::group(caps, 1));
        keys.push(',');
        vals.append(regex::group(caps, 2));
        vals.push(if regex::group(caps, 3).len > 0 { '!' } else { ',' });
    };
    test::check(t, "4a_packed_bitset_backtrack_captures",
        keys[..] == "foo,bar,baz," && vals[..] == "12,345!9,",
        "packed bitset capture groups failed");

    // 4b. Huge match forcing `prog.len * width > 2,097,152 bits` (256 KiB cap) -> O(N*M) PikeVM capture fallback
    // WITH multiline `^`/`$` assertions!
    let re_big = regex::compile("(?m)^((?:a|b)+)x(c+)$");
    assert(!re_big.placed);
    var big: u8[>..] = [];
    big.append("skip\n");
    for _ in 0..199999 { big.push('a'); }
    big.push('b');
    big.push('x');
    big.append("cccccc\ntail");
    var g0_len: i64 = 0;
    var g1_len: i64 = 0;
    var g2_len: i64 = 0;
    var cap_cnt: i64 = 0;
    regex::each_captures(re_big, big[..]) { caps =>
        cap_cnt += 1;
        g0_len = regex::group(caps, 0).len;
        g1_len = regex::group(caps, 1).len;
        g2_len = regex::group(caps, 2).len;
    };
    // Direct anchored PikeVM exact-span check: `a+` anchored on `"aaab"` [0, 4) MUST reject (must not accept prefix [0, 3)!).
    let re_aplus = regex::compile("a+");
    var dummy_sl: i64[2] = [-1, -1];
    let pa_s, pa_e = regex::pikevm_exec(re_aplus, "aaab", 0, 4, true, false, dummy_sl[..]);
    let pb_s, pb_e = regex::pikevm_exec(re_aplus, "aaaa", 0, 4, true, false, dummy_sl[..]);
    test::check(t, "4b_capped_bitset_triggers_pikevm_with_looks_no_oom",
        cap_cnt == 1 && g0_len == 200007 && g1_len == 200000 && g2_len == 6 &&
        pa_s == -1 && pa_e == -1 && pb_s == 0 && pb_e == 4,
        "huge capture PikeVM fallback with looks or anchored exact-span check failed");
}

fn main() {
    var t = test::Suite {};
    test_1_rfc3986_dot_segments_dpop_and_redirect(t);
    test_2_curl_authority_ipv4_and_ipv6_loopback(t);
    test_3_hybrid_lazy_dfa_and_pikevm_fallback(t);
    test_4_capped_bitset_backtrack_and_pikevm_captures(t);
    let rc = test::finish(t, "phase53c_url_regex_harden_verify");
    if rc != 0 { exit(rc); }
}
