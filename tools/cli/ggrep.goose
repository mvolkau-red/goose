// Pure-Goose high-speed parallel grep (`ggrep`, Phase 32B — vs ripgrep / ugrep / bgrep).
// 0 C deps, 0 unsafe, AVX2 literal prefilter + premultiplied DFA + O(N*M) anchored PikeVM +
// in-process `.zst` / `.gz` / `.lz4` (frame incl. dependent blocks + raw) + `--json` output.
import std, os, fs, regex, zstd, gzip, lz4, json, vsimd, search, blake3, cas;

const MAX_DECOMP_BYTES: i64 = 268435456;

struct GrepOpts {
    fixed:         bool = false,
    ignore_case:   bool = false,
    word_regexp:   bool = false,
    line_numbers:  bool = false,
    with_filename: bool = false,
    no_filename:   bool = false,
    files_only:    bool = false,
    count_only:    bool = false,
    invert:        bool = false,
    search_zip:    bool = false,
    text_mode:     bool = false,
    list_files:    bool = false,
    hidden:        bool = false,
    no_ignore:     bool = false,
    json_out:      bool = false,
    matrix_mode:   bool = false, // CP-171c: 1-pass AVX2 FatTeddy multi-pattern hit matrix
    scrub_out:     bool = false, // CP-171c: 64-bit bloom + keyed-BLAKE3 PII/secret firewall
    cas_spill:     bool = false, // CP-171c + 54A: lossless `.gfork/cas` head+tail zoom handle on overflow
    tracked_only:  bool = false, // 53C-GIT-DIRC-FASTWALK: opt-in .git/index (DIRC) tracked files only
    cas_spill_at:  i64  = 16384, // default 16 KiB (4 KiB head + 12 KiB tail)
    max_depth:     i64  = -1,
    max_count:     i64  = -1,
    before:        i64  = 0,
    after:         i64  = 0,
    max_columns:   i64  = 0,
    max_total:     i64  = -1,
    max_bytes:     i64  = -1,
    threads:       i64  = 0,
    show_filename: bool = false,
    use_literal:   bool = false,
    can_match_nl:  bool = false,
}

// Worker init message (sent once per worker):
//   [4B pat_len][pat bytes]
//   [4B glob_blob_len][glob blob: (<neg u8><pat>\0)*]
//   [packed GitIgnore via `fs::pack_gitignore`]
struct GrepInitMsg {
    wid:     i64 = 0,
    opts:    GrepOpts,
    payload: u8[>..],
}

// Dynamic pull work-stealing seed message:
//   - `kind == 'f'`: single file (`<full>\0<rel>`)
//   - `kind == 'b'`: batched flat files (`<full_0>\0<full_1>\0...`) amortizing mailbox IPC on flat dirs!
//   - `kind == 'd'`: directory subtree (`<full>\0<rel>`)
struct GrepSeedMsg {
    done:    bool = false,
    kind:    u8   = 0,
    depth:   i32  = 0,
    payload: u8[>..],
}

struct GrepOutMsg {
    wid:     i64 = 0,
    matches: i64 = 0,
    out:     u8[>..],
}

root struct GlobFilter {
    text:    u8[>..],
    offs:    i32[>..],
    lens:    i32[>..],
    negs:    u8[>..],
    has_pos: bool = false,
}

fn append_escaped_regex(out: u8[>..]&, lit: const u8[:]) {
    for b in lit {
        if b == '\\' || b == '.' || b == '+' || b == '*' || b == '?' || b == '(' || b == ')'
           || b == '|' || b == '[' || b == ']' || b == '{' || b == '}' || b == '^' || b == '$' {
            out.push('\\');
        }
        out.push(b);
    }
}

fn glob_add(gf: GlobFilter&, pat_in: const u8[:]) {
    if pat_in.len == 0 { return; }
    var neg: u8 = 0;
    var pat = pat_in;
    if pat[0] == '!' {
        neg = 1;
        pat = pat[1..];
    }
    if pat.len == 0 { return; }
    let off = gf.text.len as! i32;
    for b in pat { gf.text.push(if b == '\\' { '/' } else { b }); }
    gf.offs.push(off);
    gf.lens.push(pat.len as! i32);
    gf.negs.push(neg);
    if neg == 0 { gf.has_pos = true; }
}

pure fn glob_accepts(gf: const GlobFilter&, rel: const u8[:], base: const u8[:]) -> bool {
    if gf.offs.len == 0 { return true; }
    var matched = !gf.has_pos;
    for i in 0..gf.offs.len {
        let p = gf.text[gf.offs[i]..gf.offs[i] + gf.lens[i]];
        let has_sl = find_byte(p, '/') >= 0;
        let hit = if has_sl { fs::path_glob_match(p, rel) } else { fs::seg_glob_match(p, base) };
        if hit { matched = gf.negs[i] == 0; }
    }
    return matched;
}

// Prunes directories excluded by negative `-g` globs (e.g. `!vendor/**`, `!target/`),
// resetting `pruned` if a later positive `-g` glob could re-include files inside the subdir.
pure fn glob_dir_pruned(gf: const GlobFilter&, rel: const u8[:], base: const u8[:]) -> bool {
    if gf.offs.len == 0 { return false; }
    var pruned = false;
    for i in 0..gf.offs.len {
        if gf.negs[i] == 0 {
            pruned = false;
        } else {
            let p0 = gf.text[gf.offs[i]..gf.offs[i] + gf.lens[i]];
            let is_globstar = p0.len >= 3 && p0[p0.len - 3..] == "/**";
            let p = if is_globstar { p0[..p0.len - 3] }
                    else if p0.len > 1 && p0[p0.len - 1] == '/' { p0[..p0.len - 1] }
                    else { p0 };
            let has_sl = is_globstar || find_byte(p, '/') >= 0;
            let hit = if has_sl { fs::path_glob_match(p, rel) } else { fs::seg_glob_match(p, base) };
            if hit { pruned = true; }
        }
    }
    return pruned;
}

pure fn has_ext_ci(path: const u8[:], ext: const u8[:]) -> bool {
    return path.len >= ext.len && eq_ignore_ascii_case(path[path.len - ext.len..], ext);
}

// Checks magic bytes / extension and decompresses `.lz4` into `dbuf` (`.zst`/`.gz` stream in `try_search_compressed`).
fn try_decompress(path: const u8[:], fbuf: const u8[:], dbuf: u8[>..]&) -> bool {
    if fbuf.len >= 7 && load_le32(fbuf, 0) == 0x184D2204 {
        dbuf.clear();
        return lz4::decompress_frame(fbuf, dbuf, MAX_DECOMP_BYTES);
    }
    if has_ext_ci(path, ".lz4") && fbuf.len > 0 {
        dbuf.clear();
        return lz4::decompress_block(fbuf, dbuf, MAX_DECOMP_BYTES);
    }
    return false;
}

fn count_newlines(s: const u8[:]) -> i64 {
    return vsimd::count_byte(s, '\n');
}

pure fn find_line_start(data: const u8[:], pos: i64) -> i64 {
    let r = rfind_byte(data[..pos], '\n');
    return if r < 0 { 0 } else { r + 1 };
}

fn append_bounded_line(out: u8[>..]&, line: const u8[:], max_cols: i64) {
    if max_cols > 0 && line.len > max_cols {
        out.append(line[..max_cols]);
        format(out, "...[+", line.len - max_cols, " B]");
    } else {
        out.append(line);
    }
}

fn emit_match_line(out: u8[>..]&, opts: GrepOpts, path: const u8[:], lno: i64, col: i64, line: const u8[:]) {
    if opts.json_out {
        out.append("{\"type\":\"match\",\"path\":");
        json::format_string(out, path);
        out.append(",\"line\":");
        format(out, lno);
        out.append(",\"col\":");
        format(out, col);
        out.append(",\"text\":");
        if opts.max_columns > 0 && line.len > opts.max_columns {
            var tmp: u8[>..] = [];
            append_bounded_line(tmp, line, opts.max_columns);
            json::format_string(out, tmp[..]);
        } else {
            json::format_string(out, line);
        }
        out.append("}\n");
        return;
    }
    if opts.show_filename {
        out.append(path);
        out.push(':');
    }
    if opts.line_numbers {
        format(out, lno);
        out.push(':');
    }
    append_bounded_line(out, line, opts.max_columns);
    out.push('\n');
}

fn emit_context_line(out: u8[>..]&, opts: GrepOpts, path: const u8[:], lno: i64, line: const u8[:]) {
    if opts.json_out {
        out.append("{\"type\":\"context\",\"path\":");
        json::format_string(out, path);
        out.append(",\"line\":");
        format(out, lno);
        out.append(",\"text\":");
        if opts.max_columns > 0 && line.len > opts.max_columns {
            var tmp: u8[>..] = [];
            append_bounded_line(tmp, line, opts.max_columns);
            json::format_string(out, tmp[..]);
        } else {
            json::format_string(out, line);
        }
        out.append("}\n");
        return;
    }
    if opts.show_filename {
        out.append(path);
        out.push('-');
    }
    if opts.line_numbers {
        format(out, lno);
        out.push('-');
    }
    append_bounded_line(out, line, opts.max_columns);
    out.push('\n');
}

// Context-aware search path (ONLY entered when `opts.before > 0 || opts.after > 0` so non-context
// hot paths incur 0.0% overhead!). Deduplicates overlapping context and emits `--` between hunks.
// When `opts.max_total >= 0 && !opts.json_out`, tags each emitted line with a leading 1-byte sentinel
// (`0x01` match, `0x02` context/separator) stripped by `cap_emit_chunk` so context lines never eat `--max-total`.
fn search_span_context(path: const u8[:], data: const u8[:], opts: GrepOpts,
                       re: regex::Regex&, needle: const u8[:], out: u8[>..]&,
                       base_lno: i64, max_more: i64) -> i64 {
    let bcap = opts.before;
    let tag_ctx = (opts.max_total >= 0 || opts.max_bytes >= 0 || opts.cas_spill) && !opts.json_out;
    var ring_s:       i64[>..] = [];
    var ring_e:       i64[>..] = [];
    var ring_lno:     i64[>..] = [];
    var rpos:         i64      = 0;
    var rcnt:         i64      = 0;
    var hits:         i64      = 0;
    var after_rem:    i64      = 0;
    var last_emitted: i64      = -1;
    var p:            i64      = 0;
    var lno:          i64      = base_lno - 1;

    while p < data.len {
        lno += 1;
        let nl = find_byte(data[p..], '\n');
        let le_raw = if nl >= 0 { p + nl } else { data.len };
        let le = if le_raw > p && data[le_raw - 1] == '\r' { le_raw - 1 } else { le_raw };
        let ls = p;
        let line = data[ls..le];
        p = if nl >= 0 { le_raw + 1 } else { data.len };

        var matched = false;
        var col: i64 = 1;
        if max_more < 0 || hits < max_more {
            if opts.use_literal {
                let hit = find_bytes(line, needle);
                if hit >= 0 { matched = true; col = hit + 1; }
            } else if !opts.json_out {
                matched = regex::is_match(re, line);
            } else {
                let ms, me = regex::find(re, line);
                if me >= 0 { matched = true; col = ms + 1; }
            }
            if opts.invert { matched = !matched; col = 1; }
        }

        if matched {
            hits += 1;
            let rlen = ring_s.len;
            var first_ctx_lno = lno;
            if bcap > 0 && rcnt > 0 && rlen > 0 {
                let nkeep = if rcnt < rlen { rcnt } else { rlen };
                let oldest = (rpos - nkeep + rlen) % rlen;
                for bi in 0..nkeep {
                    let idx = (oldest + bi) % rlen;
                    if ring_lno[idx] > last_emitted {
                        first_ctx_lno = ring_lno[idx];
                        break;
                    }
                }
            }
            if last_emitted >= 0 && first_ctx_lno > last_emitted + 1 && !opts.json_out {
                if tag_ctx { out.push(2); }
                out.append("--\n");
            }
            if bcap > 0 && rcnt > 0 && rlen > 0 {
                let nkeep = if rcnt < rlen { rcnt } else { rlen };
                let oldest = (rpos - nkeep + rlen) % rlen;
                for bi in 0..nkeep {
                    let idx = (oldest + bi) % rlen;
                    if ring_lno[idx] > last_emitted {
                        if tag_ctx { out.push(2); }
                        emit_context_line(out, opts, path, ring_lno[idx], data[ring_s[idx]..ring_e[idx]]);
                        last_emitted = ring_lno[idx];
                    }
                }
                rcnt = 0;
            }
            if tag_ctx { out.push(1); }
            emit_match_line(out, opts, path, lno, col, line);
            last_emitted = lno;
            after_rem = opts.after;
        } else if after_rem > 0 {
            if tag_ctx { out.push(3); }
            emit_context_line(out, opts, path, lno, line);
            last_emitted = lno;
            after_rem -= 1;
            if max_more >= 0 && hits >= max_more && after_rem == 0 { break; }
        } else {
            if max_more >= 0 && hits >= max_more { break; }
            if bcap > 0 {
                if ring_s.len < bcap {
                    ring_s.push(ls);
                    ring_e.push(le);
                    ring_lno.push(lno);
                    rpos = ring_s.len % bcap;
                } else {
                    ring_s[rpos] = ls;
                    ring_e[rpos] = le;
                    ring_lno[rpos] = lno;
                    rpos = (rpos + 1) % bcap;
                }
                if rcnt < bcap { rcnt += 1; }
            }
        }
    }
    return hits;
}

fn emit_file_only(out: u8[>..]&, opts: GrepOpts, path: const u8[:]) {
    if opts.json_out {
        out.append("{\"type\":\"file\",\"path\":");
        json::format_string(out, path);
        out.append("}\n");
        return;
    }
    out.append(path);
    out.push('\n');
}

fn emit_count_line(out: u8[>..]&, opts: GrepOpts, path: const u8[:], cnt: i64) {
    if opts.json_out {
        out.append("{\"type\":\"count\",\"path\":");
        json::format_string(out, path);
        out.append(",\"count\":");
        format(out, cnt);
        out.append("}\n");
        return;
    }
    if opts.show_filename {
        out.append(path);
        out.push(':');
    }
    format(out, cnt);
    out.push('\n');
}

// Searches `data` (complete lines or full buffer) for `re` / `needle` and appends matches to `out`.
// `base_lno` is the 1-based line number of `data[0]`; `hits_in` is prior match count for `-m`.
fn search_span(path: const u8[:], data: const u8[:], opts: GrepOpts,
               re: regex::Regex&, needle: const u8[:], out: u8[>..]&,
               base_lno: i64, hits_in: i64, emit_count: bool) -> i64 {
    if opts.max_count == 0 || data.len == 0 { return 0; }
    let need_lno = opts.line_numbers || opts.json_out;
    let max_more = if opts.max_count >= 0 { opts.max_count - hits_in } else { -1 };
    if max_more == 0 { return 0; }

    // Context path (strictly gated off hot paths when `-A`/`-B`/`-C` are unused -> 0.0% tax!).
    if (opts.before > 0 || opts.after > 0) && !opts.files_only && !opts.count_only {
        return search_span_context(path, data, opts, re, needle, out, base_lno, max_more);
    }

    // Fast Path 1: Single-line exact literal via AVX2 `find_bytes` (zero line splitting!).
    if opts.use_literal && !opts.invert {
        if opts.files_only {
            if find_bytes(data, needle) >= 0 {
                emit_file_only(out, opts, path);
                return 1;
            }
            return 0;
        }
        var hits:        i64 = 0;
        var scan:        i64 = 0;
        var last_nl_pos: i64 = 0;
        var lno:         i64 = base_lno;
        while scan < data.len {
            let rel = find_bytes(data[scan..], needle);
            if rel < 0 { break; }
            let hit = scan + rel;
            let nl = find_byte(data[hit + needle.len..], '\n');
            let le_raw = if nl >= 0 { hit + needle.len + nl } else { data.len };
            hits += 1;
            if !opts.count_only {
                let ls = find_line_start(data, hit);
                let le = if le_raw > ls && data[le_raw - 1] == '\r' { le_raw - 1 } else { le_raw };
                if need_lno {
                    lno += count_newlines(data[last_nl_pos..ls]);
                    last_nl_pos = ls;
                }
                emit_match_line(out, opts, path, lno, hit - ls + 1, data[ls..le]);
            }
            if max_more >= 0 && hits >= max_more { break; }
            if le_raw >= data.len { break; }
            scan = le_raw + 1;
        }
        if emit_count && opts.count_only && hits > 0 { emit_count_line(out, opts, path, hits); }
        return hits;
    }

    // Fast Path 2: Unanchored single-line regex over whole buffer (Pure Teddy / Skip.Prefix/Inner + DFA!).
    if !opts.invert && !re.looks && !re.nullable && !opts.can_match_nl {
        var hits:        i64 = 0;
        var scan:        i64 = 0;
        var last_nl_pos: i64 = 0;
        var lno:         i64 = base_lno;
        while scan < data.len {
            // CP-152: Skip reverse-DFA `find_start` whenever `--json` column offset is not requested!
            var ms: i64 = 0;
            var me: i64 = -1;
            if opts.json_out {
                ms, me = regex::find_from(re, data, scan);
            } else {
                me = regex::find_end(re, data, scan);
                ms = me;
            }
            if me < 0 { break; }
            let nl = find_byte(data[me..], '\n');
            let le_raw = if nl >= 0 { me + nl } else { data.len };
            let crlf_touch = le_raw > 0 && data[le_raw - 1] == '\r' && me == le_raw;
            if !crlf_touch && opts.files_only {
                emit_file_only(out, opts, path);
                return 1;
            }
            if !crlf_touch && opts.count_only {
                hits += 1;
                if max_more >= 0 && hits >= max_more { break; }
                if le_raw >= data.len { break; }
                scan = le_raw + 1;
                continue;
            }
            let ls = find_line_start(data, if ms > 0 && ms == me { me - 1 } else { ms });
            let le = if le_raw > ls && data[le_raw - 1] == '\r' { le_raw - 1 } else { le_raw };
            // On CRLF files, re-verify if the match touched the stripped trailing '\r'.
            if me > le {
                if opts.json_out {
                    let rms, rme = regex::find(re, data[ls..le]);
                    if rme < 0 {
                        if le_raw >= data.len { break; }
                        scan = le_raw + 1;
                        continue;
                    }
                    ms = ls + rms;
                } else if !regex::is_match(re, data[ls..le]) {
                    if le_raw >= data.len { break; }
                    scan = le_raw + 1;
                    continue;
                }
            }
            hits += 1;
            if opts.files_only {
                emit_file_only(out, opts, path);
                return 1;
            }
            if !opts.count_only {
                if need_lno {
                    lno += count_newlines(data[last_nl_pos..ls]);
                    last_nl_pos = ls;
                }
                let col_out = if opts.json_out { ms - ls + 1 } else { 1 };
                emit_match_line(out, opts, path, lno, col_out, data[ls..le]);
            }
            if max_more >= 0 && hits >= max_more { break; }
            if le_raw >= data.len { break; }
            scan = le_raw + 1;
        }
        if emit_count && opts.count_only && hits > 0 { emit_count_line(out, opts, path, hits); }
        return hits;
    }

    // General Path: Line-by-line (handles anchored `^`/`$`, `-v` invert, nullable/multiline patterns).
    var hits: i64 = 0;
    var p:    i64 = 0;
    var lno:  i64 = base_lno - 1;
    while p < data.len {
        lno += 1;
        let nl = find_byte(data[p..], '\n');
        let le_raw = if nl >= 0 { p + nl } else { data.len };
        let le = if le_raw > p && data[le_raw - 1] == '\r' { le_raw - 1 } else { le_raw };
        let line = data[p..le];
        p = if nl >= 0 { le_raw + 1 } else { data.len };

        var matched = false;
        var col: i64 = 1;
        if opts.use_literal {
            let hit = find_bytes(line, needle);
            if hit >= 0 { matched = true; col = hit + 1; }
        } else if !opts.json_out {
            matched = regex::is_match(re, line);
        } else {
            let ms, me = regex::find(re, line);
            if me >= 0 { matched = true; col = ms + 1; }
        }
        if opts.invert { matched = !matched; col = 1; }
        if matched {
            hits += 1;
            if opts.files_only {
                emit_file_only(out, opts, path);
                return 1;
            }
            if !opts.count_only { emit_match_line(out, opts, path, lno, col, line); }
            if max_more >= 0 && hits >= max_more { break; }
        }
    }
    if emit_count && opts.count_only && hits > 0 { emit_count_line(out, opts, path, hits); }
    return hits;
}

// Searches `data` for `re` / `needle` and appends formatted results to `out`.
fn search_buffer(path: const u8[:], data: const u8[:], opts: GrepOpts,
                 re: regex::Regex&, needle: const u8[:], out: u8[>..]&) -> i64 {
    if opts.max_count == 0 { return 0; }
    if !opts.text_mode && data.len > 0 {
        let probe = if data.len < 8192 { data.len } else { 8192 };
        if find_byte(data[..probe], 0) >= 0 { return 0; }
    }
    return search_span(path, data, opts, re, needle, out, 1, 0, true);
}

// Streaming line-aware search state for 128 KiB L2-hot compressed chunks (0 DRAM materialization!).
struct StreamSearch {
    lno:        i64  = 1,
    hits:       i64  = 0,
    seen_bytes: i64  = 0,
    is_bin:     bool = false,
    stopped:    bool = false,
    carry:      u8[>..],
}

fn stream_feed(ss: StreamSearch&, path: const u8[:], chunk: const u8[:], opts: GrepOpts,
               re: regex::Regex&, needle: const u8[:], out: u8[>..]&) -> bool {
    if ss.stopped || chunk.len == 0 { return !ss.stopped; }
    if !opts.text_mode && ss.seen_bytes < 8192 {
        let rem = 8192 - ss.seen_bytes;
        let probe = if chunk.len < rem { chunk.len } else { rem };
        if find_byte(chunk[..probe], 0) >= 0 {
            ss.is_bin = true;
            ss.stopped = true;
            return false;
        }
    }
    ss.seen_bytes += chunk.len;
    let need_lno = opts.line_numbers || opts.json_out;
    var start: i64 = 0;

    if ss.carry.len > 0 {
        let nl = find_byte(chunk, '\n');
        if nl < 0 {
            ss.carry.append(chunk);
            return true;
        }
        ss.carry.append(chunk[..nl + 1]);
        let dh = search_span(path, ss.carry[..], opts, re, needle, out, ss.lno, ss.hits, false);
        ss.hits += dh;
        ss.carry.clear();
        if need_lno { ss.lno += 1; }
        if (opts.files_only && ss.hits > 0) || (opts.max_count >= 0 && ss.hits >= opts.max_count) {
            ss.stopped = true;
            return false;
        }
        start = nl + 1;
        if start >= chunk.len { return true; }
    }

    let last_nl = rfind_byte(chunk[start..], '\n');
    if last_nl < 0 {
        ss.carry.append(chunk[start..]);
        return true;
    }
    let split = start + last_nl + 1;
    let dh = search_span(path, chunk[start..split], opts, re, needle, out, ss.lno, ss.hits, false);
    ss.hits += dh;
    if need_lno { ss.lno += count_newlines(chunk[start..split]); }
    if split < chunk.len {
        ss.carry.append(chunk[split..]);
    }
    if (opts.files_only && ss.hits > 0) || (opts.max_count >= 0 && ss.hits >= opts.max_count) {
        ss.stopped = true;
        return false;
    }
    return true;
}

fn stream_finish(ss: StreamSearch&, path: const u8[:], opts: GrepOpts,
                 re: regex::Regex&, needle: const u8[:], out: u8[>..]&) -> i64 {
    if ss.is_bin { return 0; }
    if !ss.stopped && ss.carry.len > 0 {
        ss.hits += search_span(path, ss.carry[..], opts, re, needle, out, ss.lno, ss.hits, false);
    }
    if opts.count_only && !opts.files_only && ss.hits > 0 {
        emit_count_line(out, opts, path, ss.hits);
    }
    return ss.hits;
}

// Streams `.zst` and `.gz` in L2-hot 128 KiB blocks (zero 20 MB DRAM materialization, instant `-l`/`-m` exit!).
fn try_search_compressed(path: const u8[:], fbuf: const u8[:], opts: GrepOpts,
                         re:   regex::Regex&, needle: const u8[:],
                         zdec: zstd::ZstdDec&, gdec: gzip::GzipDec&,
                         dbuf: u8[>..]&, out: u8[>..]&) -> i64, bool {
    if opts.max_count == 0 { return 0, true; }
    if fbuf.len >= 4 && zstd::is_zstd(fbuf) {
        let out_start = out.len;
        zstd::zstd_dec_init(zdec, MAX_DECOMP_BYTES);
        var ss = StreamSearch { .. };
        loop {
            let s, e, st = zstd::zstd_dec_next(zdec, fbuf);
            if st < 0 {
                out.resize(out_start, 0);
                return 0, false;
            }
            if st == 1 {
                if !stream_feed(ss, path, zdec.win[s..e], opts, re, needle, out) {
                    if ss.is_bin { out.resize(out_start, 0); return 0, true; }
                    return stream_finish(ss, path, opts, re, needle, out), true;
                }
            }
            if st == 0 {
                return stream_finish(ss, path, opts, re, needle, out), true;
            }
        }
    }
    if fbuf.len >= 18 && fbuf[0] == 0x1F && fbuf[1] == 0x8B && fbuf[2] == 8 {
        let out_start = out.len;
        if !gzip::gzip_dec_init(gdec, fbuf, MAX_DECOMP_BYTES) { return 0, false; }
        var ss = StreamSearch { .. };
        loop {
            let s, e, st = gzip::gzip_dec_next(gdec, fbuf);
            if st < 0 {
                out.resize(out_start, 0);
                return 0, false;
            }
            if st == 1 {
                if !stream_feed(ss, path, gdec.buf[s..e], opts, re, needle, out) {
                    if ss.is_bin { out.resize(out_start, 0); return 0, true; }
                    return stream_finish(ss, path, opts, re, needle, out), true;
                }
            }
            if st == 0 {
                return stream_finish(ss, path, opts, re, needle, out), true;
            }
        }
    }
    if try_decompress(path, fbuf, dbuf) {
        return search_buffer(path, dbuf[..], opts, re, needle, out), true;
    }
    return 0, false;
}

fn process_file_at<Z, G>(path: const u8[:], parent_fd: i64, name: const u8[:],
                   opts: GrepOpts, re: regex::Regex&, needle: const u8[:],
                   zdec: Z&, gdec: G&,
                   fbuf: u8[>..]&, dbuf: u8[>..]&, out: u8[>..]&,
                   allow_mmap: bool = false) -> i64 {
    if opts.list_files {
        emit_file_only(out, opts, path);
        return 1;
    }
    // CP-169a: Gate zero-copy `mmap_open_shared` strictly to explicit single CLI files (`>= 4 MiB`)
    // so multi-threaded directory scans avoid per-file `stat()`, `mmap_lock`, & TLB shootdowns.
    #if !same<Z, zstd::ZstdDec> {
        if allow_mmap && parent_fd < 0 {
            let fi, ok_st = stat(path);
            if ok_st && fi.is_file && fi.size >= 4194304 {
                let sp, ok_mm = mmap_open_shared(path);
                defer shared_release<u8>(sp);
                if ok_mm {
                    let mv = shared_view<u8>(sp);
                    if mv.len >= 4194304 {
                        return search_buffer(path, mv, opts, re, needle, out);
                    }
                }
            }
        }
    }
    fbuf.clear();
    let ok_rd = if TARGET_OS == "linux" && parent_fd >= 0 && name.len > 0 {
        read_file_at(parent_fd, name, fbuf)
    } else {
        read_file(path, fbuf)
    };
    if !ok_rd { return 0; }
    #if same<Z, zstd::ZstdDec> {
        let hits, ok = try_search_compressed(path, fbuf[..], opts, re, needle, zdec, gdec, dbuf, out);
        if ok { return hits; }
    }
    return search_buffer(path, fbuf[..], opts, re, needle, out);
}

fn process_file<Z, G>(path: const u8[:], opts: GrepOpts, re: regex::Regex&, needle: const u8[:],
                zdec: Z&, gdec: G&,
                fbuf: u8[>..]&, dbuf: u8[>..]&, out: u8[>..]&,
                allow_mmap: bool = false) -> i64 {
    return process_file_at(path, -1, "", opts, re, needle, zdec, gdec, fbuf, dbuf, out, allow_mmap);
}

// Checks only pattern instructions (excluding the 2-inst unanchored `(?s:.)*?` tail appended by regex::build).
pure fn regex_can_match_nl(re: const regex::Regex&) -> bool {
    let lim = if re.prog.len >= 2 { re.prog.len - 2 } else { re.prog.len };
    for i in 0..lim {
        match re.prog[i] {
            Byte b => { if re.sets[b.set]['\n'] { return true; } },
            _ => {},
        }
    }
    return false;
}

pure fn literal_is_single_line(s: const u8[:]) -> bool {
    return s.len > 0 && find_byte(s, '\n') < 0 && find_byte(s, '\r') < 0;
}

pure fn is_plain_regex_literal(s: const u8[:]) -> bool {
    if !literal_is_single_line(s) { return false; }
    for b in s {
        if b == '.' || b == '*' || b == '+' || b == '?' || b == '(' || b == ')' ||
           b == '[' || b == ']' || b == '{' || b == '}' || b == '|' || b == '^' ||
           b == '$' || b == '\\' {
            return false;
        }
    }
    return true;
}

fn compile_grep_pattern(pat: const u8[:], opts: GrepOpts, err: u8[>..]&) -> regex::Regex, u8[>..], bool {
    var needle: u8[>..] = [];
    if opts.list_files {
        return regex::nothing(), needle, true;
    }
    if !opts.ignore_case && !opts.word_regexp &&
       ((opts.use_literal && literal_is_single_line(pat)) ||
        (opts.fixed && literal_is_single_line(pat)) ||
        (!opts.fixed && is_plain_regex_literal(pat))) {
           needle.append(pat);
           return regex::nothing(), needle, true;
       }
    var full: u8[>..] = [];
    if opts.ignore_case { full.append("(?i)"); }
    if opts.word_regexp { full.append("\\b(?:"); }
    if opts.fixed { append_escaped_regex(full, pat); } else { full.append(pat); }
    if opts.word_regexp { full.append(")\\b"); }
    let re = regex::compile(full[..], err);
    if err.len > 0 { return re, needle, false; }
    if !re.looks && !opts.word_regexp && literal_is_single_line(re.literal) {
        needle.append(re.literal);
    }
    return re, needle, true;
}

fn walk_and_search_dir<Z, G>(root_full: const u8[:], root_rel: const u8[:], start_depth: i64,
                       base_gi: const fs::GitIgnore&, gf: const GlobFilter&, opts: GrepOpts,
                       re:      regex::Regex&, needle: const u8[:],
                       zdec:    Z&, gdec: G&,
                       fbuf: u8[>..]&, dbuf: u8[>..]&, out: u8[>..]&) -> i64 {
    let wopts = fs::WalkOpts {
        respect_gitignore: !opts.no_ignore,
        include_hidden:    opts.hidden,
        strip_dot_prefix:  true,
        max_depth:         opts.max_depth,
        ..
    };
    var total_hits: i64 = 0;
    let _ = fs::walk_subtree_with(root_full, root_rel, start_depth, base_gi, wopts) { kind, child_f, child_r, name, cur_fd, _d =>
        if kind == 'd' {
            !glob_dir_pruned(gf, child_r, name)
        } else {
            if kind == 'f' && glob_accepts(gf, child_r, name) {
                total_hits += process_file_at(child_f, cur_fd, name, opts, re, needle, zdec, gdec, fbuf, dbuf, out);
            }
            true
        }
    };
    return total_hits;
}

#if TARGET_OS != "wasi" {
    fn grep_worker_loop<Z, G>(wid: i64, reply_to: i64, opts: GrepOpts, ok_re: bool,
                              re: regex::Regex&, needle: const u8[:],
                              gi: const fs::GitIgnore&, gf: const GlobFilter&,
                              zdec: Z&, gdec: G&) {
        var fbuf: u8[>..] = [];
        var dbuf: u8[>..] = [];
        var out:  u8[>..] = [];
        loop {
            let sm = mget<GrepSeedMsg>();
            if sm.done { break; }
            out.clear();
            var hits: i64 = 0;
            if ok_re {
                let sp = sm.payload[..];
                if sm.kind == 'b' {
                    var p0: i64 = 0;
                    while p0 < sp.len {
                        let z = find_byte(sp[p0..], 0);
                        let end = if z >= 0 { p0 + z } else { sp.len };
                        if end > p0 {
                            hits += process_file(sp[p0..end], opts, re, needle, zdec, gdec, fbuf, dbuf, out);
                        }
                        p0 = if z >= 0 { end + 1 } else { sp.len };
                    }
                } else {
                    let z = find_byte(sp, 0);
                    let full = if z >= 0 { sp[..z] } else { sp };
                    let rel = if z >= 0 && z + 1 <= sp.len { sp[z + 1..] } else { "" };
                    if sm.kind == 'f' {
                        hits = process_file(full, opts, re, needle, zdec, gdec, fbuf, dbuf, out);
                    } else {
                        hits = walk_and_search_dir(full, rel, sm.depth, gi, gf, opts, re, needle,
                                                   zdec, gdec, fbuf, dbuf, out);
                    }
                }
            }
            let _ = mput(reply_to, GrepOutMsg { wid: wid, matches: hits, out: copy(out) });
        }
    }

    fn grep_worker_zip(wid: i64, reply_to: i64, opts: GrepOpts, ok_re: bool,
                       re: regex::Regex&, needle: const u8[:],
                       gi: const fs::GitIgnore&, gf: const GlobFilter&) {
        var zdec = zstd::ZstdDec { .. };
        var gdec = gzip::GzipDec { .. };
        grep_worker_loop(wid, reply_to, opts, ok_re, re, needle, gi, gf, zdec, gdec);
    }

    fn grep_worker_plain(wid: i64, reply_to: i64, opts: GrepOpts, ok_re: bool,
                         re: regex::Regex&, needle: const u8[:],
                         gi: const fs::GitIgnore&, gf: const GlobFilter&) {
        var dz: u8 = 0;
        var dg: u8 = 0;
        grep_worker_loop(wid, reply_to, opts, ok_re, re, needle, gi, gf, dz, dg);
    }

    thread_fn grep_worker(reply_to: i64) {
        let init = mget<GrepInitMsg>();
        let wid = init.wid;
        let p = init.payload[..];
        var off: i64 = 0;
        let pat_len = fs::read_i32_le(p, off) as i64;
        off += 4;
        let pat = p[off..off + pat_len];
        off += pat_len;

        var err: u8[>..] = [];
        var opts = init.opts;
        var re, needle, ok_re = compile_grep_pattern(pat, init.opts, err);
        if needle.len > 0 { opts.use_literal = true; }
        else if ok_re { opts.can_match_nl = regex_can_match_nl(re); }

        let gf_len = fs::read_i32_le(p, off) as i64;
        off += 4;
        let gf_end = off + gf_len;
        var gf = GlobFilter { .. };
        while off < gf_end {
            let neg = p[off];
            off += 1;
            let gs = off;
            while off < gf_end && p[off] != 0 { off += 1; }
            let gpat = p[gs..off];
            if off < gf_end { off += 1; }
            let toff = gf.text.len as! i32;
            gf.text.append(gpat);
            gf.offs.push(toff);
            gf.lens.push(gpat.len as! i32);
            gf.negs.push(neg);
            if neg == 0 { gf.has_pos = true; }
        }

        var gi = fs::GitIgnore { .. };
        fs::unpack_gitignore(p, off, gi);

        if opts.search_zip {
            grep_worker_zip(wid, reply_to, opts, ok_re, re, needle[..], gi, gf);
        } else {
            grep_worker_plain(wid, reply_to, opts, ok_re, re, needle[..], gi, gf);
        }
    }
}

struct SeedItem {
    kind:     u8,
    full_off: i32,
    full_len: i32,
    rel_off:  i32,
    rel_len:  i32,
    depth:    i32,
}

fn expand_dir_from_raw(dir_full: const u8[:], dir_rel: const u8[:], dir_depth: i64,
                       gi: const fs::GitIgnore&, gf: const GlobFilter&, opts: GrepOpts,
                       raw: const u8[:], seed_text: u8[>..]&, seeds: SeedItem[>..]&) {
    let wopts = fs::WalkOpts {
        respect_gitignore: !opts.no_ignore,
        include_hidden:    opts.hidden,
        max_depth:         opts.max_depth,
        ..
    };
    let next_depth = dir_depth + 1;
    var child_f: u8[>..] = [];
    var child_r: u8[>..] = [];
    var pos:     i64     = 0;
    loop {
        let kind, ns, ne = fs::next_fast_entry(raw, pos, wopts);
        if kind == 0 { break; }
        let name = raw[ns..ne];
        child_f.clear();
        if dir_full == "." { child_f.append(name); } else { fs::join(child_f, dir_full, name); }
        child_r.clear();
        if dir_rel.len == 0 { child_r.append(name); } else { fs::join(child_r, dir_rel, name); }
        let is_d = kind == 'd';
        if wopts.respect_gitignore && fs::is_ignored(gi, child_r[..], is_d) { continue; }
        if is_d {
            if glob_dir_pruned(gf, child_r[..], name) { continue; }
            if opts.max_depth < 0 || next_depth < opts.max_depth {
                let fo = seed_text.len as! i32;
                seed_text.append(child_f[..]);
                let ro = seed_text.len as! i32;
                seed_text.append(child_r[..]);
                seeds.push(SeedItem {
                    kind:    'd', full_off: fo, full_len: child_f.len as! i32,
                    rel_off: ro, rel_len: child_r.len as! i32, depth: next_depth as! i32,
                });
            }
        } else if kind == 'f' {
            if glob_accepts(gf, child_r[..], name) {
                let fo = seed_text.len as! i32;
                seed_text.append(child_f[..]);
                let ro = seed_text.len as! i32;
                seed_text.append(child_r[..]);
                seeds.push(SeedItem {
                    kind:    'f', full_off: fo, full_len: child_f.len as! i32,
                    rel_off: ro, rel_len: child_r.len as! i32, depth: next_depth as! i32,
                });
            }
        }
    }
}

fn pack_next_seed(seed_text: const u8[:], seeds: const SeedItem[:], file_batch: i64,
                  next_seed: i64&, pay: u8[>..]&) -> u8, i32 {
    let s0 = seeds[next_seed];
    pay.clear();
    if s0.kind == 'f' && file_batch > 1 {
        var cnt: i64 = 0;
        while next_seed < seeds.len && cnt < file_batch && seeds[next_seed].kind == 'f' {
            let sf = seeds[next_seed];
            pay.append(seed_text[sf.full_off..sf.full_off + sf.full_len]);
            pay.push(0);
            next_seed += 1;
            cnt += 1;
        }
        return 'b', s0.depth;
    }
    next_seed += 1;
    pay.append(seed_text[s0.full_off..s0.full_off + s0.full_len]);
    pay.push(0);
    pay.append(seed_text[s0.rel_off..s0.rel_off + s0.rel_len]);
    return s0.kind, s0.depth;
}

// ---- Stage 49A (`CP-171c`): `--scrub` PII/Secret Firewall, `--cas-spill` & `--matrix` ----
const SCRUB_KEY: u8[32] = [
    0x67, 0x66, 0x6F, 0x72, 0x6B, 0x2D, 0x73, 0x63,
    0x72, 0x75, 0x62, 0x2D, 0x76, 0x31, 0x2D, 0x6B,
    0x65, 0x79, 0x2D, 0x34, 0x39, 0x61, 0x2D, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
];

pure fn is_tok_val_char(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
           b == '_' || b == '-' || b == '.' || b == '/' || b == '+' || b == '=';
}

pure fn is_email_char(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
           b == '_' || b == '-' || b == '.' || b == '+';
}

fn append_redacted_tag(out: u8[>..]&, kind: const u8[:], raw: const u8[:]) {
    let dig = blake3::keyed_hash(SCRUB_KEY, raw);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    out.append("[REDACTED:");
    out.append(kind);
    out.push(':');
    if hx.len >= 8 { out.append(hx[..8]); }
    out.push(']');
}

pure fn ci_starts_with(s: const u8[:], pfx: const u8[:]) -> bool {
    if s.len < pfx.len { return false; }
    for i in 0..pfx.len {
        var a = s[i];
        var b = pfx[i];
        if a >= 'A' && a <= 'Z' { a += 32; }
        if b >= 'A' && b <= 'Z' { b += 32; }
        if a != b { return false; }
    }
    return true;
}

pure fn is_alnum(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

// Strict O(N) keyed-BLAKE3 PII/secret firewall before stdout (only invoked when `--scrub`).
fn scrub_chunk(src: const u8[:], dst: u8[>..]&) {
    dst.clear();
    var i: i64 = 0;
    let n = src.len;
    // Cached next `@` position for strict O(N) email detection (zero quadratic rescans!).
    var next_at: i64 = find_byte(src, '@');
    while i < n {
        let c = src[i];
        // 1. High-signal API token prefixes: `sk-`, `ghp_`, `gho_`, `AKIA`, `Bearer `
        if (c == 's' && i + 12 <= n && src[i..i + 3] == "sk-") ||
           (c == 'g' && i + 12 <= n && (src[i..i + 4] == "ghp_" || src[i..i + 4] == "gho_")) ||
           (c == 'A' && i + 16 <= n && src[i..i + 4] == "AKIA") {
            let st = i;
            i += 3;
            while i < n && is_tok_val_char(src[i]) { i += 1; }
            if i - st >= 12 {
                append_redacted_tag(dst, "SECRET", src[st..i]);
                continue;
            }
            dst.append(src[st..i]);
            continue;
        }
        if (c == 'B' || c == 'b') && i + 12 <= n && ci_starts_with(src[i..], "bearer ") {
            dst.append(src[i..i + 7]);
            let st = i + 7;
            var e = st;
            while e < n && is_tok_val_char(src[e]) { e += 1; }
            if e - st >= 8 {
                append_redacted_tag(dst, "SECRET", src[st..e]);
                i = e;
                continue;
            }
            i += 7;
            continue;
        }
        // 2. Key-value secret assignments (`password=`, `db.password=`, `auth_token=`, `x-api_key:`, JSON `"secret":"..."`)
        if c == 'p' || c == 'P' || c == 'a' || c == 'A' || c == 's' || c == 'S' || c == 't' || c == 'T' {
            var klen: i64 = 0;
            if ci_starts_with(src[i..], "password") { klen = 8; }
            else if ci_starts_with(src[i..], "api_key") { klen = 7; }
            else if ci_starts_with(src[i..], "secret") { klen = 6; }
            else if ci_starts_with(src[i..], "token") { klen = 5; }
            if klen > 0 && (i == 0 || !is_alnum(src[i - 1])) {
                var p = i + klen;
                if p < n && (src[p] == '"' || src[p] == '\'') { p += 1; }
                while p < n && (src[p] == ' ' || src[p] == '\t') { p += 1; }
                if p < n && (src[p] == '=' || src[p] == ':') {
                    p += 1;
                    while p < n && (src[p] == ' ' || src[p] == '\t') { p += 1; }
                    var q: u8 = 0;
                    if p < n && (src[p] == '"' || src[p] == '\'') { q = src[p]; p += 1; }
                    let vs = p;
                    if q != 0 {
                        while p < n && src[p] != q && src[p] != '\n' { p += 1; }
                    } else {
                        while p < n && is_tok_val_char(src[p]) { p += 1; }
                    }
                    if p > vs {
                        dst.append(src[i..vs]);
                        append_redacted_tag(dst, "SECRET", src[vs..p]);
                        if q != 0 && p < n && src[p] == q { dst.push(q); p += 1; }
                        i = p;
                        continue;
                    }
                }
            }
        }
        // 3. SSN pattern `DDD-DD-DDDD`
        if c >= '0' && c <= '9' && i + 11 <= n &&
           src[i + 3] == '-' && src[i + 6] == '-' &&
           src[i + 1] >= '0' && src[i + 1] <= '9' && src[i + 2] >= '0' && src[i + 2] <= '9' &&
           src[i + 4] >= '0' && src[i + 4] <= '9' && src[i + 5] >= '0' && src[i + 5] <= '9' &&
           src[i + 7] >= '0' && src[i + 7] <= '9' && src[i + 8] >= '0' && src[i + 8] <= '9' &&
           src[i + 9] >= '0' && src[i + 9] <= '9' && src[i + 10] >= '0' && src[i + 10] <= '9' &&
           (i == 0 || src[i - 1] < '0' || src[i - 1] > '9') &&
           (i + 11 == n || src[i + 11] < '0' || src[i + 11] > '9') {
            append_redacted_tag(dst, "PII", src[i..i + 11]);
            i += 11;
            continue;
        }
        // 4. O(N) Email address `user@domain.tld` (anchored on cached `next_at` — zero quadratic rescan!)
        if next_at >= 0 && i > next_at {
            let rel_at = find_byte(src[i..], '@');
            next_at = if rel_at >= 0 { i + rel_at } else { -1 };
        }
        if next_at > i && next_at - i <= 64 && is_email_char(c) && (i == 0 || !is_email_char(src[i - 1])) {
            var all_em = true;
            for j in i..next_at {
                if !is_email_char(src[j]) { all_em = false; break; }
            }
            if all_em && next_at + 3 < n {
                var k = next_at + 1;
                var has_dot = false;
                while k < n && is_email_char(src[k]) {
                    if src[k] == '.' { has_dot = true; }
                    k += 1;
                }
                if has_dot && k > next_at + 3 && src[k - 1] != '.' {
                    append_redacted_tag(dst, "PII", src[i..k]);
                    i = k;
                    continue;
                }
            }
        }
        dst.push(c);
        i += 1;
    }
}

fn emit_out_bytes(data: const u8[:], opts: GrepOpts) {
    if data.len == 0 { return; }
    if !opts.scrub_out {
        write_stdout(data);
        return;
    }
    var scrubbed: u8[>..] = [];
    scrub_chunk(data, scrubbed);
    if scrubbed.len > 0 { write_stdout(scrubbed[..]); }
}

struct GrepOutCap {
    max_total:     i64     = -1,
    max_bytes:     i64     = -1,
    shown_matches: i64     = 0,
    total_matches: i64     = 0,
    shown_bytes:   i64     = 0,
    total_lines:   i64     = 0,
    shown_lines:   i64     = 0,
    truncated:     bool    = false,
    spill_capped:  bool    = false,
    spill_buf:     u8[>..] = [],
}

fn strip_ctx_tags_into(chunk: const u8[:], dst: u8[>..]&) {
    var pos: i64 = 0;
    while pos < chunk.len {
        let nl = find_byte(chunk[pos..], '\n');
        let line_end = if nl >= 0 { pos + nl + 1 } else { chunk.len };
        var body_s = pos;
        let tag = chunk[pos];
        if tag == 1 || tag == 2 || tag == 3 { body_s = pos + 1; }
        dst.append(chunk[body_s..line_end]);
        pos = line_end;
    }
}

fn cap_emit_chunk(cap: GrepOutCap&, chunk: const u8[:], chunk_matches: i64, opts: GrepOpts) {
    let unit_matches = if opts.count_only || opts.files_only { count_newlines(chunk) } else { chunk_matches };
    cap.total_matches += unit_matches;
    if chunk.len == 0 { return; }
    let is_ctx = (opts.before > 0 || opts.after > 0) && !opts.files_only && !opts.count_only;
    let tagged = is_ctx && !opts.json_out;
    if opts.cas_spill {
        cap.total_lines += count_newlines(chunk);
        if !cap.spill_capped {
            var untagged: u8[>..] = [];
            let raw_s: const u8[:] = if tagged {
                strip_ctx_tags_into(chunk, untagged);
                untagged[..]
            } else {
                chunk
            };
            var sc: u8[>..] = [];
            let src_s: const u8[:] = if opts.scrub_out {
                scrub_chunk(raw_s, sc);
                sc[..]
            } else {
                raw_s
            };
            let spill_cap_max: i64 = 16777216;
            if cap.spill_buf.len + src_s.len <= spill_cap_max {
                cap.spill_buf.append(src_s);
            } else {
                let rem = spill_cap_max - cap.spill_buf.len;
                if rem > 0 {
                    var cut = cas::utf8_floor(src_s, rem);
                    var found_nl = false;
                    var k = cut - 1;
                    while k >= 0 {
                        if src_s[k] == '\n' { cut = k + 1; found_nl = true; break; }
                        k -= 1;
                    }
                    if !found_nl && (opts.json_out || cap.spill_buf.len > 0) { cut = 0; }
                    if cut > 0 { cap.spill_buf.append(src_s[..cut]); }
                }
                cap.spill_capped = true;
                cap.truncated = true;
            }
        }
    }
    if opts.cas_spill && cap.max_total < 0 && cap.max_bytes < 0 {
        cap.shown_matches += unit_matches;
        cap.shown_bytes += chunk.len;
        if cap.spill_buf.len > opts.cas_spill_at { cap.truncated = true; }
        return;
    }
    let eff_max_bytes = if cap.max_bytes >= 0 { cap.max_bytes }
                        else if opts.cas_spill { opts.cas_spill_at }
                        else { -1 };
    if cap.max_total < 0 && eff_max_bytes < 0 {
        cap.shown_matches += unit_matches;
        cap.shown_bytes += chunk.len;
        emit_out_bytes(chunk, opts);
        return;
    }
    if (cap.max_total >= 0 && cap.shown_matches >= cap.max_total) ||
       (eff_max_bytes >= 0 && cap.shown_bytes >= eff_max_bytes) {
        cap.truncated = true;
        return;
    }
    var pos:      i64     = 0;
    var take_end: i64     = 0;
    var clean:    u8[>..] = [];
    while pos < chunk.len {
        let nl = find_byte(chunk[pos..], '\n');
        let line_end = if nl >= 0 { pos + nl + 1 } else { chunk.len };
        var body_s = pos;
        var is_match = true;
        var is_after_ctx = false;
        if tagged {
            let tag = chunk[pos];
            if tag == 1 || tag == 2 || tag == 3 {
                body_s = pos + 1;
                is_match = tag == 1;
                is_after_ctx = tag == 3;
            }
        } else if is_ctx && opts.json_out {
            is_match = find_bytes(chunk[pos..line_end], "\"type\":\"context\"") < 0;
        }
        let line_len = line_end - body_s;
        if eff_max_bytes >= 0 && cap.shown_bytes + line_len > eff_max_bytes {
            cap.truncated = true;
            break;
        }
        if !is_after_ctx && cap.max_total >= 0 && cap.shown_matches >= cap.max_total {
            cap.truncated = true;
            break;
        }
        cap.shown_bytes += line_len;
        cap.shown_lines += 1;
        if is_match { cap.shown_matches += 1; }
        if tagged { clean.append(chunk[body_s..line_end]); }
        take_end = line_end;
        pos = line_end;
    }
    if tagged {
        if clean.len > 0 { emit_out_bytes(clean[..], opts); }
    } else if take_end > 0 {
        emit_out_bytes(chunk[..take_end], opts);
    }
    if take_end < chunk.len { cap.truncated = true; }
}

fn append_spill_capped_marker(out: u8[>..]&, json_out: bool) {
    if json_out {
        out.append("{\"type\":\"cas_spill_capped\",\"capped\":true,\"cap_bytes\":16777216}\n");
    } else {
        if out.len > 0 && out[out.len - 1] != '\n' { out.push('\n'); }
        out.append("[cas-spill-capped: 16MiB capture limit reached; stream truncated]\n");
    }
}

fn emit_cap_footer(cap: const GrepOutCap&, opts: GrepOpts) {
    if opts.cas_spill && cap.max_total < 0 && cap.max_bytes < 0 {
        if cap.spill_buf.len == 0 && !cap.spill_capped { return; }
        let lim = if opts.cas_spill_at < 0 { 0 } else { opts.cas_spill_at };
        let head_b = lim / 4;
        let tail_b = lim - head_b;
        var out: u8[>..] = [];
        var hex: u8[>..] = [];
        if cap.spill_buf.len > 0 {
            let _ = cas::spill_head_tail(cap.spill_buf[..], out, hex, head_b, tail_b, "", "cli_spill1",
                                         "txt", opts.json_out);
        }
        if cap.spill_capped { append_spill_capped_marker(out, opts.json_out); }
        if out.len > 0 { write_stdout(out[..]); }
        return;
    }
    if !cap.truncated { return; }
    var foot: u8[>..] = [];
    if opts.cas_spill && cap.spill_buf.len > 0 {
        var cas_dir: u8[>..] = [];
        cas::base_dir(cas_dir);
        var hex: u8[>..] = [];
        cas::key_hex("cli_spill1", cap.spill_buf[..], hex);
        if cas::put(hex[..], "txt", cap.spill_buf[..], cas_dir[..]) {
            if opts.json_out {
                format(foot, "{\"type\":\"cas_spill\",\"handle\":\"cas:", hex[..], ":L1-", cap.shown_lines,
                       "\",\"shown_lines\":", cap.shown_lines, ",\"total_lines\":", cap.total_lines,
                       ",\"total_bytes\":", cap.spill_buf.len, "}\n");
            } else {
                format(foot, "[cas-spill: cas:", hex[..], ":L1-", cap.shown_lines, "/", cap.total_lines,
                       " bytes=", cap.spill_buf.len, " | zoom: gmem zoom cas:", hex[..], "]\n");
            }
            if cap.spill_capped { append_spill_capped_marker(foot, opts.json_out); }
            write_stdout(foot[..]);
            return;
        }
    }
    if opts.json_out {
        format(foot, "{\"type\":\"summary\",\"truncated\":true,\"shown\":", cap.shown_matches,
               ",\"total\":", cap.total_matches, ",\"bytes\":", cap.shown_bytes, "}\n");
    } else {
        let next_t = if cap.max_total >= 0 { max(cap.max_total * 2, cap.max_total + 20) } else { 100 };
        format(foot, "[shown=", cap.shown_matches, "/", cap.total_matches,
               " bytes=", cap.shown_bytes, " | next: -l | --max-total ", next_t, " | -g <glob>]\n");
    }
    write_stdout(foot[..]);
}

// 1-pass AVX2 `search::Teddy`/`FatTeddy` multi-pattern hit matrix (`--matrix`, up to 64 literals).
fn scan_matrix_buf(path: const u8[:], data: const u8[:], td: const search::Teddy&,
                   pats: const (const u8[:])[:], opts: GrepOpts, out: u8[>..]&) -> i64 {
    if !opts.text_mode && find_byte(data[..min(data.len, 8192)], 0) >= 0 { return 0; }
    var counts: i64[64] = [0; 64];
    let np = min(pats.len, 64);
    var total: i64 = 0;
    var at:    i64 = 0;
    while at < data.len {
        var pos: i64 = -1;
        var pid: i64 = -1;
        if np == 1 {
            let r = find_bytes(data[at..], pats[0]);
            if r >= 0 { pos = at + r; pid = 0; }
        } else {
            pos, pid = search::teddy_find(td, data, at);
        }
        if pos < 0 || pid < 0 || pid >= np { break; }
        counts[pid] += 1;
        total += 1;
        at = pos + 1;
    }
    if total == 0 { return 0; }
    if opts.json_out {
        out.append("{\"path\":");
        json::format_string(out, path);
        out.append(",\"total\":");
        format(out, total);
        out.append(",\"hits\":{");
        var first = true;
        for k in 0..np {
            if counts[k] > 0 {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, pats[k]);
                out.push(':');
                format(out, counts[k]);
            }
        }
        out.append("}}\n");
    } else {
        out.append(path);
        out.push(':');
        for k in 0..np {
            if counts[k] > 0 {
                out.push(' ');
                out.append(pats[k]);
                out.push('=');
                format(out, counts[k]);
            }
        }
        out.push('\n');
    }
    return total;
}

pure fn glob_path_accepts(gf: const GlobFilter&, rel: const u8[:], name: const u8[:]) -> bool {
    if gf.offs.len == 0 { return true; }
    var seg_s: i64 = 0;
    for i in 0..rel.len {
        if rel[i] == '/' || rel[i] == '\\' {
            if i > seg_s && glob_dir_pruned(gf, rel[..i], rel[seg_s..i]) { return false; }
            seg_s = i + 1;
        }
    }
    return glob_accepts(gf, rel, name);
}

// Streams tracked regular files from `.git/index` under `root`, enforcing `max_depth` and `gf`
// (including ancestor directory pruning for negative `-g '!dir/'` / `-g '!dir'` globs).
fn each_tracked_file<Cb>(root: const u8[:], opts: GrepOpts, gf: const GlobFilter&) -> bool {
    var idx_nul: u8[>..] = [];
    if !fs::read_git_index(root, idx_nul, true) { return false; }
    if opts.max_depth == 0 { return true; }
    var full: u8[>..] = [];
    var pos:  i64     = 0;
    while pos < idx_nul.len {
        let z = find_byte(idx_nul[pos..], 0);
        let end = if z < 0 { idx_nul.len } else { pos + z };
        let rec = idx_nul[pos..end];
        pos = if z < 0 { idx_nul.len } else { end + 1 };
        if rec.len < 2 || rec[0] != 'f' { continue; }
        let rel = rec[1..];
        let d = fs::rel_depth(rel);
        if opts.max_depth >= 0 && d > opts.max_depth { continue; }
        let name = fs::base(rel);
        if !glob_path_accepts(gf, rel, name) { continue; }
        full.clear();
        if root == "." { full.append(rel); } else { fs::join(full, root, rel); }
        if !Cb(full[..], rel, d) { break; }
    }
    return true;
}

fn run_matrix_mode(paths: const (const u8[:])[:], pats: const (const u8[:])[:],
                   opts: GrepOpts, gf: const GlobFilter&, cap: GrepOutCap&) -> i64, bool {
    if pats.len == 0 || pats.len > 64 {
        write_stderr("ggrep: --matrix requires 1..64 non-empty literal patterns\n");
        return 0, true;
    }
    let td = if pats.len == 1 { search::teddy_empty() } else { search::teddy_build(pats) };
    if (pats.len == 1 && pats[0].len == 0) || (pats.len > 1 && td.n_pats <= 0) {
        write_stderr("ggrep: --matrix failed to build Teddy automaton\n");
        return 0, true;
    }
    let wopts = fs::WalkOpts {
        respect_gitignore: !opts.no_ignore,
        include_hidden:    opts.hidden,
        strip_dot_prefix:  true,
        max_depth:         opts.max_depth,
        ..
    };
    var total: i64 = 0;
    var had_err = false;
    var fbuf: u8[>..] = [];
    var out:  u8[>..] = [];
    for p in paths {
        if cap.truncated && (!opts.cas_spill || cap.spill_capped) { break; }
        if p == "-" {
            fbuf.clear(); read_stdin(fbuf); out.clear();
            let h = scan_matrix_buf("<stdin>", fbuf[..], td, pats, opts, out);
            total += h;
            if out.len > 0 { cap_emit_chunk(cap, out[..], 1, opts); }
        } else if is_dir(p) {
            if opts.tracked_only {
                let ok_idx = each_tracked_file(p, opts, gf) { full, _rel, _d =>
                    if cap.truncated && (!opts.cas_spill || cap.spill_capped) {
                        false
                    } else {
                        fbuf.clear();
                        if read_file(full, fbuf) {
                            out.clear();
                            let h = scan_matrix_buf(full, fbuf[..], td, pats, opts, out);
                            total += h;
                            if out.len > 0 { cap_emit_chunk(cap, out[..], 1, opts); }
                        }
                        true
                    }
                };
                if !ok_idx {
                    write_stderr(str("ggrep: ", p, ": not a git repository (or unsupported/missing .git/index)\n")[..]);
                    had_err = true;
                }
                continue;
            }
            var base_gi = fs::GitIgnore { .. };
            if !opts.no_ignore {
                var anc_sc: u8[>..] = [];
                fs::ignore_load_ancestors(base_gi, p, anc_sc);
            }
            let _ = fs::walk_subtree_with(p, "", 0, base_gi, wopts) { kind, full, rel, name, cur_fd, _d =>
                if kind == 'd' {
                    !glob_dir_pruned(gf, rel, name)
                } else {
                    if kind == 'f' && glob_accepts(gf, rel, name) {
                        fbuf.clear();
                        let ok = if TARGET_OS == "linux" && cur_fd >= 0 && name.len > 0 {
                            read_file_at(cur_fd, name, fbuf)
                        } else {
                            read_file(full, fbuf)
                        };
                        if ok {
                            out.clear();
                            let h = scan_matrix_buf(full, fbuf[..], td, pats, opts, out);
                            total += h;
                            if out.len > 0 { cap_emit_chunk(cap, out[..], 1, opts); }
                        }
                    }
                    !(cap.truncated && (!opts.cas_spill || cap.spill_capped))
                }
            };
        } else if file_exists(p) {
            fbuf.clear();
            if read_file(p, fbuf) {
                out.clear();
                let h = scan_matrix_buf(p, fbuf[..], td, pats, opts, out);
                total += h;
                if out.len > 0 { cap_emit_chunk(cap, out[..], 1, opts); }
            }
        } else {
            write_stderr(str("ggrep: ", p, ": No such file or directory\n")[..]);
            had_err = true;
        }
    }
    return total, had_err;
}

fn search_dir_parallel(root: const u8[:], pat: const u8[:], opts: GrepOpts,
                       gf: const GlobFilter&, re: regex::Regex&, needle: const u8[:],
                       cap: GrepOutCap&) -> i64, bool {
    var root_gi = fs::GitIgnore { .. };
    var seed_text: u8[>..]       = [];
    var seeds:     SeedItem[>..] = [];
    let hw = if opts.threads > 0 { opts.threads } else { min(hardware_threads(), 8) };
    var nw = if hw > 1 { hw } else { 1 };

    if opts.tracked_only {
        let ok_idx = each_tracked_file(root, opts, gf) { full, rel, d =>
            let fo = seed_text.len as! i32;
            seed_text.append(full);
            let ro = seed_text.len as! i32;
            seed_text.append(rel);
            seeds.push(SeedItem {
                kind:    'f', full_off: fo, full_len: full.len as! i32,
                rel_off: ro, rel_len: rel.len as! i32, depth: d as! i32,
            });
            true
        };
        if !ok_idx { return 0, false; }
        if seeds.len == 0 { return 0, true; }
        if opts.list_files { nw = 1; }
    } else {
        if opts.max_depth == 0 { return 0, true; }
        var raw: u8[>..] = [];
        if !read_dir_fast(root, raw) { return 0, true; }
        var scratch: u8[>..] = [];
        if !opts.no_ignore {
            fs::ignore_load_ancestors(root_gi, root, scratch);
            fs::ignore_load_from_raw(root_gi, "", root, raw[..], scratch);
        }

        expand_dir_from_raw(root, "", 0, root_gi, gf, opts, raw[..], seed_text, seeds);
        if seeds.len == 0 { return 0, true; }

        // Expand one level only when top-level dir has fewer seeds than `nw * 2` (preserves `parent_fd` `openat`).
        if nw > 1 && seeds.len < nw * 2 && (opts.max_depth < 0 || opts.max_depth > 2) {
            var expanded: SeedItem[>..] = [];
            var sub_raw:  u8[>..]       = [];
            for i in 0..seeds.len {
                let s = seeds[i];
                if s.kind == 'd' {
                    let d_full = seed_text[s.full_off..s.full_off + s.full_len];
                    let d_rel = seed_text[s.rel_off..s.rel_off + s.rel_len];
                    sub_raw.clear();
                    if !read_dir_fast(d_full, sub_raw) { continue; }
                    var sub_gi = fs::GitIgnore { .. };
                    if !opts.no_ignore { fs::ignore_load_from_raw(sub_gi, d_rel, d_full, sub_raw[..], scratch); }
                    if sub_gi.rules.len == 0 {
                        expand_dir_from_raw(d_full, d_rel, s.depth, root_gi, gf, opts,
                                            sub_raw[..], seed_text, expanded);
                    } else {
                        expanded.push(s);
                    }
                } else {
                    expanded.push(s);
                }
            }
            seeds = copy(expanded);
            if seeds.len == 0 { return 0, true; }
        }
    }

    if nw > seeds.len { nw = seeds.len; }

    #if TARGET_OS != "wasi" {
        if nw > 1 {
            var hdr: u8[>..] = [];
            fs::push_i32_le(hdr, pat.len as! i32);
            hdr.append(pat);

            var gf_blob: u8[>..] = [];
            for i in 0..gf.offs.len {
                gf_blob.push(gf.negs[i]);
                gf_blob.append(gf.text[gf.offs[i]..gf.offs[i] + gf.lens[i]]);
                gf_blob.push(0);
            }
            fs::push_i32_le(hdr, gf_blob.len as! i32);
            hdr.append(gf_blob[..]);
            fs::pack_gitignore(hdr, root_gi);

            // Pack next seed (batching up to `file_batch` consecutive flat `'f'` seeds into one `'b'`
            // message to eliminate per-file mailbox ping-pong on wide flat directories without starving small dirs).
            let file_batch = max(1, min(32, seeds.len / (nw * 2)));
            var next_seed: i64 = 0;

            // Spawn `nw` pull work-stealing workers; main streams stdout & dispatches next unclaimed seed/batch!
            let reply_to = worker_id();
            var wids:     i64[>..] = [];
            var pay:      u8[>..]  = [];
            var inflight: i64      = 0;
            for w in 0..nw {
                if next_seed >= seeds.len { break; }
                let tid = thread_spawn(grep_worker, reply_to);
                wids.push(tid);
                let _ = mput(tid, GrepInitMsg { wid: w, opts: opts, payload: copy(hdr) });
                let sk, sd = pack_next_seed(seed_text[..], seeds[..], file_batch, next_seed, pay);
                let _ = mput(tid, GrepSeedMsg { done: false, kind: sk, depth: sd, payload: copy(pay) });
                inflight += 1;
            }
            var total: i64 = 0;
            while inflight > 0 {
                let res = mget<GrepOutMsg>();
                cap_emit_chunk(cap, res.out[..], res.matches, opts);
                total += res.matches;
                let tid = wids[res.wid];
                if !(cap.truncated && (!opts.cas_spill || cap.spill_capped)) && next_seed < seeds.len {
                    let sk, sd = pack_next_seed(seed_text[..], seeds[..], file_batch, next_seed, pay);
                    let _ = mput(tid, GrepSeedMsg { done: false, kind: sk, depth: sd, payload: copy(pay) });
                } else {
                    let _ = mput(tid, GrepSeedMsg { done: true, kind: 0, depth: 0, payload: [] });
                    inflight -= 1;
                }
            }
            for tid in wids { thread_wait(tid); }
            return total, true;
        }
    }

    var fbuf:     u8[>..] = [];
    var dbuf:     u8[>..] = [];
    var out:      u8[>..] = [];
    var total:    i64     = 0;
    var out_hits: i64     = 0;
    let flush_thresh: i64 = 4096;
    if opts.search_zip {
        var zdec = zstd::ZstdDec { .. };
        var gdec = gzip::GzipDec { .. };
        for i in 0..seeds.len {
            if cap.truncated && (!opts.cas_spill || cap.spill_capped) { break; }
            let s = seeds[i];
            let full = seed_text[s.full_off..s.full_off + s.full_len];
            let rel = seed_text[s.rel_off..s.rel_off + s.rel_len];
            let dh = if s.kind == 'f' {
                process_file(full, opts, re, needle, zdec, gdec, fbuf, dbuf, out)
            } else {
                walk_and_search_dir(full, rel, s.depth, root_gi, gf, opts, re, needle,
                                    zdec, gdec, fbuf, dbuf, out)
            };
            total += dh;
            out_hits += dh;
            if out.len >= flush_thresh || (cap.max_total >= 0 && total >= cap.max_total) {
                cap_emit_chunk(cap, out[..], out_hits, opts);
                out.clear();
                out_hits = 0;
            }
        }
    } else {
        var dz: u8 = 0;
        var dg: u8 = 0;
        for i in 0..seeds.len {
            if cap.truncated && (!opts.cas_spill || cap.spill_capped) { break; }
            let s = seeds[i];
            let full = seed_text[s.full_off..s.full_off + s.full_len];
            let rel = seed_text[s.rel_off..s.rel_off + s.rel_len];
            let dh = if s.kind == 'f' {
                process_file(full, opts, re, needle, dz, dg, fbuf, dbuf, out)
            } else {
                walk_and_search_dir(full, rel, s.depth, root_gi, gf, opts, re, needle,
                                    dz, dg, fbuf, dbuf, out)
            };
            total += dh;
            out_hits += dh;
            if out.len >= flush_thresh || (cap.max_total >= 0 && total >= cap.max_total) {
                cap_emit_chunk(cap, out[..], out_hits, opts);
                out.clear();
                out_hits = 0;
            }
        }
    }
    if out.len > 0 || out_hits > 0 { cap_emit_chunk(cap, out[..], out_hits, opts); }
    return total, true;
}

fn print_help() {
    write_stdout("ggrep — pure-Goose parallel search (AVX2 literal + DFA + O(N*M) PikeVM + in-proc .zst/.gz/.lz4)\nUsage: ggrep [OPTIONS] PATTERN [PATH...]\nOptions:\n  -F, --fixed-strings       Treat pattern as a literal string\n  -E, --extended-regexp     Interpret pattern as extended regex (default)\n  -r, -R                    Recursive search (default for directories; grep-compat)\n  -i, --ignore-case         Case-insensitive search\n  -w, --word-regexp         Match whole words only\n  -n, --line-number         Show 1-based line numbers\n  -H, --with-filename       Always print file path\n  -h, --no-filename         Never print file path\n  -l, --files-with-matches  Print only paths of matching files\n  -c, --count               Print count of matching lines per file\n  -v, --invert-match        Select non-matching lines\n  -m, --max-count N         Stop after N matches per file (supports --flag=N)\n  -A, --after-context N     Show N lines after each match\n  -B, --before-context N    Show N lines before each match\n  -C, --context N           Show N lines before and after each match\n      --max-columns N       Truncate emitted lines longer than N bytes\n      --max-total N         Stop globally after N matching lines\n      --max-bytes N         Stop globally after N output bytes\n  -z, --search-zip          Decompress .zst/.gz/.lz4 in-process\n  -a, --text                Search binary files\n  -g, --glob GLOB           Include/exclude (!GLOB) file glob\n  -d, --max-depth N         Maximum directory recursion depth\n  -j, --threads N           Number of worker threads\n  -e, --regexp PATTERN      Specify pattern explicitly (repeatable)\n      --files               Print each file that would be searched\n      --tracked             Only search git-tracked files directly from .git/index (DIRC v2/v3/v4)\n  -., --hidden              Search hidden files and directories\n  -u, --no-ignore           Do not respect .gitignore files\n      --json                Emit structured NDJSON agent output\n      --matrix              1-pass AVX2 FatTeddy multi-pattern hit matrix (1..64 -e patterns)\n      --cas-spill[=N]       Spill full output to .gfork/cas with head+tail view (default 16384 B: 4 KiB+12 KiB)\n      --scrub               Redact PII/secrets with keyed-BLAKE3 tags before stdout\n");
}

// Matches `--flag VALUE` or `--flag=VALUE` (advancing `i` only when consuming the next argv token).
fn take_long_opt(av: const (const u8[:])[:], i: i64&, a: const u8[:], flag: const u8[:], out: u8[>..]&) -> bool {
    if a == flag {
        if i >= av.len {
            write_stderr(str("ggrep: ", flag, " requires a value\n")[..]);
            exit(2);
        }
        out.clear();
        out.append(av[i]);
        i += 1;
        return true;
    }
    if a.len >= flag.len + 1 && a[..flag.len] == flag && a[flag.len] == '=' {
        if a.len == flag.len + 1 {
            write_stderr(str("ggrep: ", flag, " requires a value\n")[..]);
            exit(2);
        }
        out.clear();
        out.append(a[flag.len + 1..]);
        return true;
    }
    return false;
}

fn run_cli_paths<Z, G>(paths: const (const u8[:])[:], pat: const u8[:], opts: GrepOpts,
                       gf: const GlobFilter&, re: regex::Regex&, needle: const u8[:],
                       zdec: Z&, gdec: G&, cap: GrepOutCap&) -> i64, bool {
    var total:   i64     = 0;
    var had_err: bool    = false;
    var fbuf:    u8[>..] = [];
    var dbuf:    u8[>..] = [];
    var out:     u8[>..] = [];
    for p in paths {
        if cap.truncated && (!opts.cas_spill || cap.spill_capped) { break; }
        if p == "-" {
            fbuf.clear();
            read_stdin(fbuf);
            out.clear();
            var mcnt: i64 = 0;
            #if same<Z, zstd::ZstdDec> {
                let hits, ok = try_search_compressed("<stdin>", fbuf[..], opts, re, needle, zdec, gdec, dbuf, out);
                mcnt = if ok { hits } else { search_buffer("<stdin>", fbuf[..], opts, re, needle, out) };
            } else {
                mcnt = search_buffer("<stdin>", fbuf[..], opts, re, needle, out);
            }
            total += mcnt;
            cap_emit_chunk(cap, out[..], mcnt, opts);
        } else if is_dir(p) {
            let dh, ok = search_dir_parallel(p, pat, opts, gf, re, needle, cap);
            total += dh;
            if !ok {
                write_stderr(str("ggrep: ", p, ": not a git repository (or unsupported/missing .git/index)\n")[..]);
                had_err = true;
            }
        } else if file_exists(p) {
            out.clear();
            let mcnt = process_file(p, opts, re, needle, zdec, gdec, fbuf, dbuf, out, true);
            total += mcnt;
            cap_emit_chunk(cap, out[..], mcnt, opts);
        } else {
            write_stderr(str("ggrep: ", p, ": No such file or directory\n")[..]);
            had_err = true;
        }
    }
    return total, had_err;
}

fn main() {
    let av_raw = args();
    var av_buf: (const u8[:])[>..] = [];
    for s in av_raw { av_buf.push(s); }
    let av = av_buf[..];
    var opts = GrepOpts { .. };
    var gf = GlobFilter { .. };
    var pats:  (const u8[:])[>..] = [];
    var paths: (const u8[:])[>..] = [];
    var end_flags = false;
    if av.len == 2 && av[1] == "-h" { print_help(); exit(0); }
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        i += 1;
        if !end_flags && a == "--" { end_flags = true; continue; }
        if !end_flags && a.len >= 2 && a[0] == '-' && a[1] == '-' {
            if a == "--help" { print_help(); exit(0); }
            else if a == "--fixed-strings" { opts.fixed = true; }
            else if a == "--extended-regexp" { opts.fixed = false; }
            else if a == "--ignore-case" { opts.ignore_case = true; }
            else if a == "--word-regexp" { opts.word_regexp = true; }
            else if a == "--line-number" { opts.line_numbers = true; }
            else if a == "--no-line-number" { opts.line_numbers = false; }
            else if a == "--with-filename" { opts.with_filename = true; opts.no_filename = false; }
            else if a == "--no-filename" { opts.no_filename = true; opts.with_filename = false; }
            else if a == "--files-with-matches" { opts.files_only = true; }
            else if a == "--count" { opts.count_only = true; }
            else if a == "--invert-match" { opts.invert = true; }
            else if a == "--search-zip" { opts.search_zip = true; }
            else if a == "--text" { opts.text_mode = true; }
            else if a == "--files" { opts.list_files = true; }
            else if a == "--tracked" { opts.tracked_only = true; }
            else if a == "--hidden" { opts.hidden = true; }
            else if a == "--no-ignore" { opts.no_ignore = true; }
            else if a == "--json" || a == "--format=json" { opts.json_out = true; }
            else if a == "--format=text" { opts.json_out = false; }
            else if a == "--matrix" { opts.matrix_mode = true; }
            else if a == "--scrub" { opts.scrub_out = true; }
            else if a == "--cas-spill" { opts.cas_spill = true; }
            else if a.len > 12 && a[..12] == "--cas-spill=" {
                let v, ok = fs::parse_nonneg_i64(a[12..]);
                if !ok { write_stderr("ggrep: invalid --cas-spill=N\n"); exit(2); }
                opts.cas_spill = true;
                opts.cas_spill_at = v;
            } else {
                var ov: u8[>..] = [];
                if take_long_opt(av, i, a, "--glob", ov) { glob_add(gf, ov[..]); }
                else if a == "--regexp" {
                    if i >= av.len { write_stderr("ggrep: --regexp requires a value\n"); exit(2); }
                    pats.push(av[i]); i += 1;
                } else if a.len >= 9 && a[..9] == "--regexp=" {
                    pats.push(a[9..]);
                } else if take_long_opt(av, i, a, "--max-depth", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --max-depth\n"); exit(2); }
                    opts.max_depth = v;
                } else if take_long_opt(av, i, a, "--max-count", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --max-count\n"); exit(2); }
                    opts.max_count = v;
                } else if take_long_opt(av, i, a, "--after-context", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --after-context\n"); exit(2); }
                    opts.after = v;
                } else if take_long_opt(av, i, a, "--before-context", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --before-context\n"); exit(2); }
                    opts.before = v;
                } else if take_long_opt(av, i, a, "--context", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --context\n"); exit(2); }
                    opts.before = v; opts.after = v;
                } else if take_long_opt(av, i, a, "--max-columns", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --max-columns\n"); exit(2); }
                    opts.max_columns = v;
                } else if take_long_opt(av, i, a, "--max-total", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --max-total\n"); exit(2); }
                    opts.max_total = v;
                } else if take_long_opt(av, i, a, "--max-bytes", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --max-bytes\n"); exit(2); }
                    opts.max_bytes = v;
                } else if take_long_opt(av, i, a, "--threads", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("ggrep: invalid --threads\n"); exit(2); }
                    opts.threads = v;
                } else {
                    write_stderr(str("ggrep: unknown option: ", a, "\n")[..]);
                    exit(2);
                }
            }
            continue;
        }
        if !end_flags && a.len >= 2 && a[0] == '-' {
            var k: i64 = 1;
            while k < a.len {
                let c = a[k];
                k += 1;
                if c == 'F' { opts.fixed = true; }
                else if c == 'E' { opts.fixed = false; }
                else if c == 'r' || c == 'R' { /* recursive is already default for directories */ }
                else if c == 'i' { opts.ignore_case = true; }
                else if c == 'w' { opts.word_regexp = true; }
                else if c == 'n' { opts.line_numbers = true; }
                else if c == 'N' { opts.line_numbers = false; }
                else if c == 'H' { opts.with_filename = true; opts.no_filename = false; }
                else if c == 'h' { opts.no_filename = true; opts.with_filename = false; }
                else if c == 'l' { opts.files_only = true; }
                else if c == 'c' { opts.count_only = true; }
                else if c == 'v' { opts.invert = true; }
                else if c == 'z' { opts.search_zip = true; }
                else if c == 'a' { opts.text_mode = true; }
                else if c == '.' { opts.hidden = true; }
                else if c == 'u' { opts.no_ignore = true; }
                else if c == 'g' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    if val.len == 0 { write_stderr("ggrep: -g requires a glob\n"); exit(2); }
                    glob_add(gf, val);
                    break;
                } else if c == 'e' {
                    if k < a.len {
                        pats.push(a[k..]);
                    } else if i < av.len {
                        pats.push(av[i]);
                        i += 1;
                    } else {
                        write_stderr("ggrep: -e requires a pattern\n");
                        exit(2);
                    }
                    break;
                } else if c == 'd' || c == 'm' || c == 'j' || c == 'A' || c == 'B' || c == 'C' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    let v, ok = fs::parse_nonneg_i64(val);
                    if !ok { write_stderr("ggrep: invalid numeric option\n"); exit(2); }
                    if c == 'd' { opts.max_depth = v; }
                    else if c == 'm' { opts.max_count = v; }
                    else if c == 'A' { opts.after = v; }
                    else if c == 'B' { opts.before = v; }
                    else if c == 'C' { opts.before = v; opts.after = v; }
                    else { opts.threads = v; }
                    break;
                } else {
                    write_stderr(str("ggrep: unknown flag -", a[k - 1..k], "\n")[..]);
                    exit(2);
                }
            }
            continue;
        }
        if pats.len == 0 && !opts.list_files {
            pats.push(a);
        } else {
            paths.push(a);
        }
    }

    if pats.len == 0 && !opts.list_files {
        print_help();
        exit(2);
    }

    if paths.len == 0 {
        if !opts.list_files && !opts.tracked_only && !is_tty(0) {
            paths.push("-");
        } else {
            paths.push(".");
        }
    }

    // `53C-CLI-HONEST-PERF` (`dmax_superopt #12`): Win32 wildcard path-glob expansion (`ggrep pat dir/*.goose`).
    var glob_pool: u8[>..]  = [];
    var glob_offs: i64[>..] = [];
    var glob_lens: i64[>..] = [];
    #if TARGET_OS == "windows" {
        var expanded_any = false;
        for p in paths {
            if p != "-" && (find_byte(p, '*') >= 0 || find_byte(p, '?') >= 0) && !file_exists(p) && !is_dir(p) {
                var sl: i64 = -1;
                for si in 0..p.len { if p[si] == '/' || p[si] == '\\' { sl = si; } }
                let dir_p: const u8[:] = if sl < 0 { "." }
                                         else if sl == 0 { p[..1] }
                                         else if sl == 2 && p[1] == ':' { p[..3] }
                                         else { p[..sl] };
                let pat_p: const u8[:] = if sl >= 0 { p[sl + 1..] } else { p };
                var raw_d:        u8[>..] = [];
                var matched_here: i64     = 0;
                if is_dir(dir_p) && read_dir_fast(dir_p, raw_d) {
                    var dp:     i64     = 0;
                    var joined: u8[>..] = [];
                    while dp < raw_d.len {
                        let k = raw_d[dp]; dp += 1;
                        let ns = dp;
                        let z = find_byte(raw_d[ns..], 0);
                        let ne = if z >= 0 { ns + z } else { raw_d.len };
                        dp = if z >= 0 { ne + 1 } else { raw_d.len };
                        let nm = raw_d[ns..ne];
                        if nm.len > 0 && k != 'd' && fs::seg_glob_match(pat_p, nm) {
                            joined.clear();
                            if sl >= 0 { fs::join(joined, dir_p, nm); } else { joined.append(nm); }
                            glob_offs.push(glob_pool.len);
                            glob_lens.push(joined.len);
                            glob_pool.append(joined[..]);
                            matched_here += 1;
                        }
                    }
                }
                if matched_here > 0 {
                    expanded_any = true;
                } else {
                    glob_offs.push(glob_pool.len);
                    glob_lens.push(p.len);
                    glob_pool.append(p);
                }
            } else {
                glob_offs.push(glob_pool.len);
                glob_lens.push(p.len);
                glob_pool.append(p);
            }
        }
        if expanded_any {
            paths.clear();
            for gi in 0..glob_offs.len {
                paths.push(glob_pool[glob_offs[gi]..glob_offs[gi] + glob_lens[gi]]);
            }
        }
    }

    var any_dir = false;
    for p in paths { if p != "-" && is_dir(p) { any_dir = true; } }
    opts.show_filename = opts.with_filename || (!opts.no_filename && (paths.len > 1 || any_dir));

    var total:   i64  = 0;
    var had_err: bool = false;
    var cap = GrepOutCap { max_total: opts.max_total, max_bytes: opts.max_bytes, .. };
    if opts.matrix_mode {
        total, had_err = run_matrix_mode(paths[..], pats[..], opts, gf, cap);
    } else {
        var pat: u8[>..] = [];
        if pats.len == 1 {
            pat.append(pats[0]);
        } else if pats.len > 1 {
            for pi in 0..pats.len {
                if pi > 0 { pat.push('|'); }
                pat.append("(?:");
                if opts.fixed { append_escaped_regex(pat, pats[pi]); } else { pat.append(pats[pi]); }
                pat.push(')');
            }
            opts.fixed = false;
        }

        var err: u8[>..] = [];
        var re, needle, ok_re = compile_grep_pattern(pat[..], opts, err);
        if !ok_re {
            write_stderr(str("ggrep: ", err[..], "\n")[..]);
            exit(2);
        }
        if needle.len > 0 { opts.use_literal = true; }
        else { opts.can_match_nl = regex_can_match_nl(re); }

        if opts.search_zip {
            var zdec = zstd::ZstdDec { .. };
            var gdec = gzip::GzipDec { .. };
            total, had_err = run_cli_paths(paths[..], pat[..], opts, gf, re, needle[..], zdec, gdec, cap);
        } else {
            var dz: u8 = 0;
            var dg: u8 = 0;
            total, had_err = run_cli_paths(paths[..], pat[..], opts, gf, re, needle[..], dz, dg, cap);
        }
    }
    emit_cap_footer(cap, opts);
    if had_err { exit(2); }
    exit(if total > 0 || opts.list_files { 0 } else { 1 });
}
