// Stage 45B (`CP-146` + 0-Avro Lakehouse & Stateless Edge Relays):
//   1. Hive-partitioned S3 Parquet (`~25` LOC) + Opt Delta Lake NDJSON `_delta_log/` (`~110` LOC, 0 Avro!)
//   2. Stateless NATS Core wire relay (`PING`/`PUB`/`SUB`/`UNSUB`) over `gfork_stream` + `_relay_cursor/nats/*`
//   3. Stateless MQTT 3.1.1 binary relay (`CONNECT`/`PUBLISH`/`SUBSCRIBE`/`PINGREQ`/`DISCONNECT`) over `_relay_cursor/mqtt/*`
//   4. Stateless HTTP Pandaproxy REST relay (`produce`/`consume`) over `_relay_cursor/http/*`
//   5. Turbopuffer `/v1/namespaces/:ns` vector+lexical ACL over `gfork_search`
//   6. Yjs/Loro opaque-update room relay over `gfork_stream` + S3 snapshot compaction
namespace gfork_relays;

import std, sim, binary, csr, parquet, gfork_columns, gfork_core, gfork_stream, gfork_search;

// ============================================================================
// 1. Zero-Avro Open Lakehouse: Hive-Partitioned S3 Parquet + Delta NDJSON `_delta_log/`
// ============================================================================

pure fn is_safe_path_seg(s: const u8[:]) -> bool {
    if s.len == 0 || s == "." || s == ".." { return false; }
    for b in s {
        if b == '/' || b == '\\' || b == '=' || b < 32 { return false; }
    }
    return true;
}

pure fn is_safe_rel_path(s: const u8[:]) -> bool {
    if s.len == 0 || s[0] == '/' || s[s.len - 1] == '/' { return false; }
    var seg_start: i64 = 0;
    for i in 0..s.len {
        let b = s[i];
        if b == '\\' || b < 32 { return false; }
        if b == '/' {
            let seg = s[seg_start..i];
            if seg.len == 0 || seg == "." || seg == ".." { return false; }
            seg_start = i + 1;
        }
    }
    let last = s[seg_start..];
    return last.len > 0 && last != "." && last != "..";
}

pure fn is_safe_opt_prefix(p: const u8[:]) -> bool {
    if p.len == 0 { return true; }
    if p[0] == '/' { return false; }
    var n = p.len;
    while n > 0 && p[n - 1] == '/' { n -= 1; }
    return n > 0 && is_safe_rel_path(p[..n]);
}

pure fn is_valid_nats_subj(s: const u8[:], allow_wild: bool) -> bool {
    if s.len == 0 || s.len > 256 { return false; }
    for b in s {
        if b <= 32 || b >= 127 { return false; }
        if !allow_wild && (b == '*' || b == '>') { return false; }
    }
    return true;
}

// Writes `tbl` as Zstd Parquet to `<prefix>/<part_col>=<part_val>/<file_name>.parquet` on any `ObjectStore` (`SimS3`/`S3Client`).
fn write_hive_parquet<C>(store: C&, prefix: const u8[:], part_col: const u8[:], part_val: const u8[:],
                         file_name: const u8[:], tbl: const gfork_columns::Table&,
                         key_out: u8[>..]&, size_out: i64&, use_zstd: bool = true) -> bool {
    key_out.clear();
    size_out = 0;
    if !is_safe_opt_prefix(prefix) || !is_safe_path_seg(part_col) || !is_safe_path_seg(part_val) || !is_safe_path_seg(file_name) { return false; }
    var pfx = prefix;
    while pfx.len > 0 && pfx[pfx.len - 1] == '/' { pfx = pfx[..pfx.len - 1]; }
    if pfx.len > 0 { format(key_out, pfx, "/"); }
    format(key_out, part_col, "=", part_val, "/", file_name, ".parquet");
    let pq = parquet::write_table(tbl, use_zstd);
    if pq.len == 0 { return false; }
    var etag: u8[>..] = [];
    if !::obj_put(store, key_out[..], pq[..], etag) { return false; }
    size_out = pq.len;
    return true;
}

fn delta_log_key(table_prefix: const u8[:], version: i64, out: u8[>..]&) {
    out.clear();
    var pfx = table_prefix;
    while pfx.len > 0 && pfx[pfx.len - 1] == '/' { pfx = pfx[..pfx.len - 1]; }
    if pfx.len > 0 { format(out, pfx, "/"); }
    out.append("_delta_log/");
    var digs: u8[20] = ['0'; 20];
    var v = if version >= 0 { version } else { 0 };
    var idx: i64 = 19;
    while v > 0 && idx >= 0 {
        digs[idx] = '0' + ((v % 10) as! u8);
        v /= 10;
        idx -= 1;
    }
    out.append(digs[..]);
    out.append(".json");
}

fn append_json_escaped(out: u8[>..]&, s: const u8[:]) {
    let h = "0123456789abcdef";
    for c in s {
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c < 32 { out.append("\\u00"); out.push(h[c >> 4]); out.push(h[c & 15]); }
        else { out.push(c); }
    }
}

pure fn hex_nib(b: u8) -> i64 {
    if b >= '0' && b <= '9' { return b - '0'; }
    if b >= 'a' && b <= 'f' { return 10 + (b - 'a'); }
    if b >= 'A' && b <= 'F' { return 10 + (b - 'A'); }
    return -1;
}

pure fn is_json_ws(b: u8) -> bool = b == ' ' || b == '\t' || b == '\r' || b == '\n'

fn skip_json_ws(s: const u8[:], pos: i64&) {
    while pos < s.len && is_json_ws(s[pos]) { pos += 1; }
}

// Decodes a JSON string starting at `pos` (opening `"`) into `out`, tolerating `\uXXXX`
// (UTF-8 encoded BMP + surrogate pairs) and standard escapes for Spark/DuckDB/Polars/delta-rs interop.
fn decode_json_string(s: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    if pos >= s.len || s[pos] != '"' { return false; }
    var i = pos + 1;
    while i < s.len {
        let c = s[i];
        if c == '"' { pos = i + 1; return true; }
        if c == '\\' {
            if i + 1 >= s.len { return false; }
            let n = s[i + 1];
            if n == '"' || n == '\\' || n == '/' { out.push(n); i += 2; continue; }
            if n == 'n' { out.push('\n'); i += 2; continue; }
            if n == 'r' { out.push('\r'); i += 2; continue; }
            if n == 't' { out.push('\t'); i += 2; continue; }
            if n == 'b' { out.push(8); i += 2; continue; }
            if n == 'f' { out.push(12); i += 2; continue; }
            if n == 'u' {
                if i + 6 > s.len { return false; }
                let h0 = hex_nib(s[i + 2]); let h1 = hex_nib(s[i + 3]);
                let h2 = hex_nib(s[i + 4]); let h3 = hex_nib(s[i + 5]);
                if h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0 { return false; }
                var cp: u32 = ((h0 << 12) | (h1 << 8) | (h2 << 4) | h3) as! u32;
                i += 6;
                if cp >= 0xD800 && cp <= 0xDBFF {
                    if i + 6 > s.len || s[i] != '\\' || s[i + 1] != 'u' { return false; }
                    let l0 = hex_nib(s[i + 2]); let l1 = hex_nib(s[i + 3]);
                    let l2 = hex_nib(s[i + 4]); let l3 = hex_nib(s[i + 5]);
                    if l0 < 0 || l1 < 0 || l2 < 0 || l3 < 0 { return false; }
                    let lo: u32 = ((l0 << 12) | (l1 << 8) | (l2 << 4) | l3) as! u32;
                    if lo < 0xDC00 || lo > 0xDFFF { return false; }
                    cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    i += 6;
                } else if cp >= 0xDC00 && cp <= 0xDFFF {
                    return false;
                }
                if cp < 0x80 {
                    out.push(cp as! u8);
                } else if cp < 0x800 {
                    out.push((0xC0 | (cp >> 6)) as! u8);
                    out.push((0x80 | (cp & 0x3F)) as! u8);
                } else if cp < 0x10000 {
                    out.push((0xE0 | (cp >> 12)) as! u8);
                    out.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
                    out.push((0x80 | (cp & 0x3F)) as! u8);
                } else {
                    out.push((0xF0 | (cp >> 18)) as! u8);
                    out.push((0x80 | ((cp >> 12) & 0x3F)) as! u8);
                    out.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
                    out.push((0x80 | (cp & 0x3F)) as! u8);
                }
                continue;
            }
            return false;
        }
        if c < 32 { return false; }
        out.push(c);
        i += 1;
    }
    return false;
}

// Parses whitespace-tolerant Delta NDJSON action header: `{ "add" : { ...` or `{ "remove" : { ...`.
// Returns `1` for `add`, `2` for `remove`, `0` otherwise, advancing `body_pos` past the action `{`.
fn delta_line_action(line: const u8[:], body_pos: i64&) -> i64 {
    var p: i64 = 0;
    skip_json_ws(line, p);
    if p >= line.len || line[p] != '{' { return 0; }
    p += 1;
    skip_json_ws(line, p);
    var key: u8[>..] = [];
    if !decode_json_string(line, p, key) { return 0; }
    let kind: i64 = if key[..] == "add" { 1 } else if key[..] == "remove" { 2 } else { 0 };
    if kind == 0 { return 0; }
    skip_json_ws(line, p);
    if p >= line.len || line[p] != ':' { return 0; }
    p += 1;
    skip_json_ws(line, p);
    if p >= line.len || line[p] != '{' { return 0; }
    body_pos = p;
    return kind;
}

// Extracts top-level `"path" : "..."` string from a Delta action object starting at `start_pos`
// (tolerating arbitrary JSON whitespace and `\uXXXX` escapes).
fn extract_json_path_field(line: const u8[:], out: u8[>..]&, start_pos: i64 = 0) -> bool {
    out.clear();
    let target_depth: i64 = if start_pos < line.len && line[start_pos] == '{' { 1 } else { 0 };
    var i = start_pos;
    var depth: i64 = 0;
    var kbuf: u8[>..] = [];
    while i < line.len {
        let c = line[i];
        if c == '{' { depth += 1; i += 1; continue; }
        if c == '}' {
            depth -= 1;
            i += 1;
            if depth < target_depth { break; }
            continue;
        }
        if c == '"' {
            if !decode_json_string(line, i, kbuf) { return false; }
            var j = i;
            skip_json_ws(line, j);
            if j < line.len && line[j] == ':' {
                j += 1;
                skip_json_ws(line, j);
                if kbuf[..] == "path" && depth == target_depth {
                    return decode_json_string(line, j, out) && out.len > 0;
                }
            }
            continue;
        }
        i += 1;
    }
    return false;
}

// Optional Delta `_delta_log/_last_checkpoint` JSON reader (`{"version": N, ...}`).
// Matches strictly top-level `"version"` (`depth == 1`) with JSON delimiter check after digits.
fn delta_read_last_checkpoint<C>(store: C&, table_prefix: const u8[:]) -> i64, bool {
    if !is_safe_opt_prefix(table_prefix) { return 0, false; }
    var pfx = table_prefix;
    while pfx.len > 0 && pfx[pfx.len - 1] == '/' { pfx = pfx[..pfx.len - 1]; }
    var ck_key: u8[>..] = [];
    if pfx.len > 0 { format(ck_key, pfx, "/"); }
    ck_key.append("_delta_log/_last_checkpoint");
    var raw: u8[>..] = [];
    var etag_ig: u8[>..] = [];
    if !::obj_get(store, ck_key[..], raw, etag_ig) || raw.len == 0 { return 0, false; }
    var i: i64 = 0;
    var depth: i64 = 0;
    var kbuf: u8[>..] = [];
    while i < raw.len {
        let c = raw[i];
        if c == '{' { depth += 1; i += 1; continue; }
        if c == '}' { depth -= 1; i += 1; continue; }
        if c == '"' {
            if !decode_json_string(raw[..], i, kbuf) { return 0, false; }
            skip_json_ws(raw[..], i);
            if i < raw.len && raw[i] == ':' {
                i += 1;
                skip_json_ws(raw[..], i);
                if kbuf[..] == "version" && depth == 1 {
                    let st = i;
                    while i < raw.len && raw[i] >= '0' && raw[i] <= '9' { i += 1; }
                    if i == st { return 0, false; }
                    if i < raw.len && !is_json_ws(raw[i]) && raw[i] != ',' && raw[i] != '}' { return 0, false; }
                    let v, ok = parse_int(raw[st..i]);
                    return if ok && v >= 0 { v } else { 0 }, ok && v >= 0;
                }
            }
            continue;
        }
        i += 1;
    }
    return 0, false;
}

// Atomic 0-Avro Delta Lake NDJSON commit (`If-None-Match: *` on `_delta_log/%020d.json`!).
// Version 0 automatically emits `protocol` + `metaData` + `add`; versions >= 1 emit `add` (or `remove`).
fn delta_commit_add<C>(store: C&, table_prefix: const u8[:], version: i64, rel_path: const u8[:],
                       size_bytes: i64, num_rows: i64, now_ms: i64, schema_json: const u8[:] = "{}") -> bool {
    if version < 0 || !is_safe_opt_prefix(table_prefix) || !is_safe_rel_path(rel_path) || size_bytes < 0 || num_rows < 0 { return false; }
    var lkey: u8[>..] = [];
    delta_log_key(table_prefix, version, lkey);
    var ndjson: u8[>..] = [];
    if version == 0 {
        ndjson.append("{\"protocol\":{\"minReaderVersion\":1,\"minWriterVersion\":2}}\n");
        ndjson.append("{\"metaData\":{\"id\":\"gfork-delta-v1\",\"format\":{\"provider\":\"parquet\",\"options\":{}},\"schemaString\":\"");
        append_json_escaped(ndjson, schema_json);
        format(ndjson, "\",\"partitionColumns\":[],\"createdTime\":", now_ms, "}}\n");
    }
    ndjson.append("{\"add\":{\"path\":\"");
    append_json_escaped(ndjson, rel_path);
    format(ndjson, "\",\"size\":", size_bytes,
           ",\"modificationTime\":", now_ms, ",\"dataChange\":true,\"stats\":\"{\\\"numRecords\\\":",
           num_rows, "}\"}}\n");
    var etag: u8[>..] = [];
    return ::obj_put_if_absent(store, lkey[..], ndjson[..], etag) == 0;
}

fn delta_commit_remove<C>(store: C&, table_prefix: const u8[:], version: i64, rel_path: const u8[:],
                          now_ms: i64) -> bool {
    if version <= 0 || !is_safe_opt_prefix(table_prefix) || !is_safe_rel_path(rel_path) { return false; }
    var lkey: u8[>..] = [];
    delta_log_key(table_prefix, version, lkey);
    var ndjson: u8[>..] = [];
    ndjson.append("{\"remove\":{\"path\":\"");
    append_json_escaped(ndjson, rel_path);
    format(ndjson, "\",\"deletionTimestamp\":", now_ms, ",\"dataChange\":true}}\n");
    var etag: u8[>..] = [];
    return ::obj_put_if_absent(store, lkey[..], ndjson[..], etag) == 0;
}

// Replays `_delta_log/00000000000000000000.json ..` (also probing optional `_last_checkpoint`
// when version 0 was pruned) until first missing version and returns active Parquet paths in `out: csr::CsrBytes&`!
fn delta_list_active_files<C>(store: C&, table_prefix: const u8[:], out: csr::CsrBytes&) -> i64 {
    csr::csr_clear(out);
    if !is_safe_opt_prefix(table_prefix) { return 0; }
    var active = csr::CsrBytes {};
    var active_live: bool[>..] = [];
    var lkey: u8[>..] = [];
    var raw: u8[>..] = [];
    var dec_path: u8[>..] = [];
    var ver: i64 = 0;
    // Probe `_last_checkpoint` if version 0 JSON log was pruned by an external writer (Spark/DuckDB/delta-rs).
    delta_log_key(table_prefix, 0, lkey);
    var etag0: u8[>..] = [];
    let have_v0 = ::obj_get(store, lkey[..], raw, etag0);
    if !have_v0 {
        let ck_ver, has_ck = delta_read_last_checkpoint(store, table_prefix);
        if has_ck && ck_ver > 0 { ver = ck_ver; }
    }
    var read_any = false;
    let ver_end = ver + 4096;
    while ver < ver_end {
        if !(ver == 0 && have_v0) {
            delta_log_key(table_prefix, ver, lkey);
            raw.clear();
            var etag_ig: u8[>..] = [];
            if !::obj_get(store, lkey[..], raw, etag_ig) { break; }
        }
        read_any = true;
        var p: i64 = 0;
        while p < raw.len {
            let nl = find_byte(raw[p..], '\n');
            let e = if nl < 0 { raw.len } else { p + nl };
            let line = raw[p..e];
            p = if nl < 0 { raw.len } else { e + 1 };
            var body_pos: i64 = 0;
            let act = delta_line_action(line, body_pos);
            if act == 0 { continue; }
            if !extract_json_path_field(line, dec_path, body_pos) || !is_safe_rel_path(dec_path[..]) { continue; }
            let fpath = dec_path[..];
            let found_idx = csr::csr_find(active, fpath);
            if act == 1 {
                if found_idx >= 0 {
                    active_live[found_idx] = true;
                } else {
                    let _ = csr::csr_push(active, fpath);
                    active_live.push(true);
                }
            } else if found_idx >= 0 {
                active_live[found_idx] = false;
            }
        }
        ver += 1;
    }
    if !read_any { return 0; }
    for i in 0..csr::csr_len(active) {
        if !active_live[i] { continue; }
        let _ = csr::csr_push(out, csr::csr_get(active, i));
    }
    return ver;
}

// ============================================================================
// 2. Shared `_relay_cursor/*` Persistence Helper over `gfork_stream` WAL
// ============================================================================

pure fn is_safe_cursor_tok(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 128 { return false; }
    for b in s {
        if b == '/' || b == '\\' || b < 32 { return false; }
    }
    return true;
}

fn relay_cursor_commit<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          proto: const u8[:], group: const u8[:], part: const u8[:],
                          acked_off: u64, now_ms: u64 = 0) -> u64, bool {
    if !is_safe_cursor_tok(proto) || !is_safe_cursor_tok(group) || !is_safe_cursor_tok(part) { return 0, false; }
    var rgrp: u8[>..] = [];
    format(rgrp, "_relay_cursor/", proto, "/", group);
    return gfork_stream::commit_group_cursor(core, dev, s, rgrp[..], part, acked_off, now_ms);
}

fn relay_cursor_load<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        proto: const u8[:], group: const u8[:], part: const u8[:]) -> u64, bool {
    if !is_safe_cursor_tok(proto) || !is_safe_cursor_tok(group) || !is_safe_cursor_tok(part) { return 0, false; }
    var rgrp: u8[>..] = [];
    format(rgrp, "_relay_cursor/", proto, "/", group);
    return gfork_stream::load_group_cursor_wal(core, dev, s, rgrp[..], part);
}

// ============================================================================
// 3. Stateless NATS Core Wire Relay (`PING`/`PUB`/`SUB`/`UNSUB`)
// ============================================================================

const NATS_MAX_SUBS: i64 = 1024;

root struct NatsRelay {
    sub_sids:     i64[>..]  = [],
    sub_pat_offs: i64[>..]  = [],
    sub_pat_lens: i64[>..]  = [],
    sub_alive:    bool[>..] = [],
    sub_arena:    u8[>..]   = [],
    pub_count:    i64       = 0,
    sub_count:    i64       = 0,
}

pure fn parse_strict_pos_i64(s: const u8[:], max_v: i64) -> i64, bool {
    if s.len == 0 || s.len > 18 { return 0, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
        if v > max_v { return 0, false; }
    }
    return v, v > 0;
}

// Processes one or more pipelined NATS Core commands (`PING`, `PUB <subj> [reply] <len>\r\n<pay>\r\n`,
// `SUB <subj> [queue] <sid>\r\n`, `UNSUB <sid>\r\n`), persisting every `PUB` durably into `part` (`producer_id = 0`)!
fn nats_handle_bytes<D>(nr: NatsRelay&, part: gfork_stream::StreamPartition&,
                        core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        rx: const u8[:], tx_out: u8[>..]&) -> i64 {
    var pos: i64 = 0;
    while pos < rx.len {
        let cr = find(rx[pos..], "\r\n");
        if cr < 0 { break; }
        let line = rx[pos..pos + cr];
        let next_pos = pos + cr + 2;
        if line == "PING" || line == "ping" {
            tx_out.append("PONG\r\n");
            pos = next_pos;
        } else if line.len >= 4 && eq_ignore_ascii_case(line[..4], "PUB ") {
            // `PUB <subject> [reply-to] <#bytes>` (strictly 2 or 3 tokens, no wildcards in PUB subject!)
            var toks_o: i64[4] = [0; 4];
            var toks_l: i64[4] = [0; 4];
            var nt: i64 = 0;
            var p: i64 = 4;
            while p < line.len && nt < 4 {
                while p < line.len && line[p] == ' ' { p += 1; }
                if p >= line.len { break; }
                let t0 = p;
                while p < line.len && line[p] != ' ' { p += 1; }
                toks_o[nt] = t0; toks_l[nt] = p - t0; nt += 1;
            }
            if nt != 2 && nt != 3 { tx_out.append("-ERR 'bad PUB'\r\n"); return -1; }
            let subj = line[toks_o[0]..toks_o[0] + toks_l[0]];
            if !is_valid_nats_subj(subj, false) {
                tx_out.append("-ERR 'bad PUB subject'\r\n"); return -1;
            }
            let len_s = line[toks_o[nt - 1]..toks_o[nt - 1] + toks_l[nt - 1]];
            var plen: i64 = 0;
            var ok_len = len_s.len > 0 && len_s.len <= 8;
            for b in len_s {
                if b < '0' || b > '9' { ok_len = false; break; }
                plen = plen * 10 + (b - '0');
                if plen > 1048576 { ok_len = false; break; }
            }
            if !ok_len { tx_out.append("-ERR 'bad PUB len'\r\n"); return -1; }
            if next_pos + plen + 2 > rx.len { break; }
            if rx[next_pos + plen] != '\r' || rx[next_pos + plen + 1] != '\n' {
                tx_out.append("-ERR 'bad PUB framing'\r\n");
                return -1;
            }
            let pay = rx[next_pos..next_pos + plen];
            pos = next_pos + plen + 2;
            var env: u8[>..] = [];
            binary::write_u32le(env, subj.len as! u32);
            env.append(subj);
            env.append(pay);
            // Stateless relay uses `producer_id = 0` so restarts/WAL errors never wedge sequence numbers!
            let off, ok_p, _ = gfork_stream::produce_wal(part, core, dev, s, 0, 0, env[..]);
            if ok_p {
                nr.pub_count += 1;
                let _, _ = relay_cursor_commit(core, dev, s, "nats", "pub", part.name[..], off);
                for si in 0..nr.sub_sids.len {
                    if !nr.sub_alive[si] { continue; }
                    let pat = nr.sub_arena[nr.sub_pat_offs[si]..nr.sub_pat_offs[si] + nr.sub_pat_lens[si]];
                    if gfork_stream::subject_match(pat, subj) {
                        format(tx_out, "MSG ", subj, " ", nr.sub_sids[si], " ", pay.len, "\r\n");
                        tx_out.append(pay);
                        tx_out.append("\r\n");
                    }
                }
                tx_out.append("+OK\r\n");
            } else {
                tx_out.append("-ERR 'produce failed'\r\n");
            }
        } else if line.len >= 4 && eq_ignore_ascii_case(line[..4], "SUB ") {
            // `SUB <subject> [queue-group] <sid>`
            var toks_o: i64[4] = [0; 4];
            var toks_l: i64[4] = [0; 4];
            var nt: i64 = 0;
            var p: i64 = 4;
            while p < line.len && nt < 4 {
                while p < line.len && line[p] == ' ' { p += 1; }
                if p >= line.len { break; }
                let t0 = p;
                while p < line.len && line[p] != ' ' { p += 1; }
                toks_o[nt] = t0; toks_l[nt] = p - t0; nt += 1;
            }
            if (nt != 2 && nt != 3) || nr.sub_count >= NATS_MAX_SUBS {
                tx_out.append("-ERR 'bad SUB'\r\n"); pos = next_pos; continue;
            }
            let subj = line[toks_o[0]..toks_o[0] + toks_l[0]];
            let sid, ok_sid = parse_strict_pos_i64(line[toks_o[nt - 1]..toks_o[nt - 1] + toks_l[nt - 1]], 1000000000);
            if is_valid_nats_subj(subj, true) && ok_sid {
                // Compact dead `sub_arena` bytes when churning SUB/UNSUB while live subs remain!
                if nr.sub_arena.len > 65536 {
                    var na: u8[>..] = [];
                    for si in 0..nr.sub_sids.len {
                        if nr.sub_alive[si] {
                            let no = na.len;
                            na.append(nr.sub_arena[nr.sub_pat_offs[si]..nr.sub_pat_offs[si] + nr.sub_pat_lens[si]]);
                            nr.sub_pat_offs[si] = no;
                        }
                    }
                    nr.sub_arena.clear();
                    nr.sub_arena.append(na[..]);
                }
                // Reclaim a dead slot if available (bounds memory under SUB/UNSUB churn!).
                var slot: i64 = -1;
                for si in 0..nr.sub_sids.len {
                    if !nr.sub_alive[si] { slot = si; break; }
                }
                let po = nr.sub_arena.len;
                nr.sub_arena.append(subj);
                if slot >= 0 {
                    nr.sub_sids[slot] = sid;
                    nr.sub_pat_offs[slot] = po;
                    nr.sub_pat_lens[slot] = subj.len;
                    nr.sub_alive[slot] = true;
                } else {
                    nr.sub_sids.push(sid);
                    nr.sub_pat_offs.push(po);
                    nr.sub_pat_lens.push(subj.len);
                    nr.sub_alive.push(true);
                }
                nr.sub_count += 1;
                tx_out.append("+OK\r\n");
            } else {
                tx_out.append("-ERR 'bad SUB'\r\n");
            }
            pos = next_pos;
        } else if line.len >= 6 && eq_ignore_ascii_case(line[..6], "UNSUB ") {
            var p: i64 = 6;
            while p < line.len && line[p] == ' ' { p += 1; }
            let t0 = p;
            while p < line.len && line[p] != ' ' { p += 1; }
            let sid, ok_sid = parse_strict_pos_i64(line[t0..p], 1000000000);
            if !ok_sid {
                tx_out.append("-ERR 'bad UNSUB'\r\n"); pos = next_pos; continue;
            }
            for si in 0..nr.sub_sids.len {
                if nr.sub_alive[si] && nr.sub_sids[si] == sid {
                    nr.sub_alive[si] = false;
                    if nr.sub_count > 0 { nr.sub_count -= 1; }
                }
            }
            if nr.sub_count == 0 && nr.sub_arena.len > 4096 {
                nr.sub_sids.clear(); nr.sub_pat_offs.clear(); nr.sub_pat_lens.clear();
                nr.sub_alive.clear(); nr.sub_arena.clear();
            }
            tx_out.append("+OK\r\n");
            pos = next_pos;
        } else {
            tx_out.append("-ERR 'unknown command'\r\n");
            pos = next_pos;
        }
    }
    return pos;
}

// ============================================================================
// 4. Stateless MQTT 3.1.1 Binary Relay (`CONNECT`/`PUBLISH`/`SUBSCRIBE`/`PINGREQ`)
// ============================================================================

const MQTT_CONNECT:     u8 = 1;
const MQTT_CONNACK:     u8 = 2;
const MQTT_PUBLISH:     u8 = 3;
const MQTT_PUBACK:      u8 = 4;
const MQTT_SUBSCRIBE:   u8 = 8;
const MQTT_SUBACK:      u8 = 9;
const MQTT_PINGREQ:     u8 = 12;
const MQTT_PINGRESP:    u8 = 13;
const MQTT_DISCONNECT:  u8 = 14;
const MQTT_MAX_PKT:     i64 = 1048576;

root struct MqttRelay {
    connected: bool = false,
    pub_count: i64  = 0,
}

// Tri-state MQTT remaining-length varint decoder: `1 = ok`, `0 = need more bytes`, `-1 = malformed`!
fn mqtt_decode_rem_len(buf: const u8[:], pos: i64&, rem_out: i64&) -> i64 {
    var mult: i64 = 1;
    var val: i64 = 0;
    for _ in 0..4 {
        if pos >= buf.len { return 0; }
        let b = buf[pos];
        pos += 1;
        val += (b & 0x7F) * mult;
        if (b & 0x80) == 0 { rem_out = val; return 1; }
        mult *= 128;
    }
    return -1;
}

fn mqtt_encode_publish(topic: const u8[:], payload: const u8[:], qos: u8, pkt_id: u16, out: u8[>..]&) {
    if topic.len == 0 || topic.len > 65535 || qos > 1 { return; }
    let rem = 2 + topic.len + (if qos > 0 { 2 } else { 0 }) + payload.len;
    if rem > 268435455 { return; }
    out.push((MQTT_PUBLISH << 4) | ((qos & 3) << 1));
    var x = rem;
    loop {
        var enc = (x % 128) as! u8;
        x /= 128;
        if x > 0 { enc |= 0x80; }
        out.push(enc);
        if x == 0 { break; }
    }
    out.push(((topic.len >> 8) & 0xFF) as! u8);
    out.push((topic.len & 0xFF) as! u8);
    out.append(topic);
    if qos > 0 {
        out.push(((pkt_id >> 8) & 0xFF) as! u8);
        out.push((pkt_id & 0xFF) as! u8);
    }
    out.append(payload);
}

// Processes one MQTT 3.1.1 packet, persisting QoS 0/1 `PUBLISH` frames into `gfork_stream` (`producer_id = 0`) + `_relay_cursor/mqtt/*`!
fn mqtt_handle_packet<D>(mr: MqttRelay&, part: gfork_stream::StreamPartition&,
                         core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         rx: const u8[:], tx_out: u8[>..]&) -> i64, bool {
    if rx.len < 2 { return 0, false; }
    let hdr0 = rx[0];
    let ptype = (hdr0 >> 4) & 0x0F;
    let flags = hdr0 & 0x0F;
    var pos: i64 = 1;
    var rem: i64 = 0;
    let rst = mqtt_decode_rem_len(rx, pos, rem);
    if rst < 0 { return 0, true; }
    if rst == 0 { return 0, false; }
    if rem < 0 || rem > MQTT_MAX_PKT { return 0, true; }
    if pos + rem > rx.len { return 0, false; }
    let body = rx[pos..pos + rem];
    let consumed = pos + rem;

    if ptype == MQTT_CONNECT {
        if mr.connected || body.len < 6 { return consumed, true; }
        mr.connected = true;
        tx_out.push((MQTT_CONNACK << 4) as! u8); tx_out.push(2); tx_out.push(0); tx_out.push(0);
        return consumed, false;
    } else if ptype == MQTT_PINGREQ {
        tx_out.push((MQTT_PINGRESP << 4) as! u8); tx_out.push(0);
        return consumed, false;
    } else if ptype == MQTT_DISCONNECT {
        mr.connected = false;
        return consumed, true;
    } else if ptype == MQTT_PUBLISH {
        if body.len < 2 { return consumed, true; }
        let tlen = ((body[0] as i64) << 8) | (body[1] as i64);
        let qos = (flags >> 1) & 3;
        if qos >= 2 || tlen == 0 { return consumed, true; } // MQTT 3.1.1 §3.3.1.2 (QoS 3 malformed, QoS 2 unsupported, empty topic invalid)
        var off: i64 = 2 + tlen;
        if off > body.len { return consumed, true; }
        let topic = body[2..2 + tlen];
        if find_byte(topic, '+') >= 0 || find_byte(topic, '#') >= 0 { return consumed, true; }
        var pkt_id: u16 = 0;
        if qos > 0 {
            if off + 2 > body.len { return consumed, true; }
            pkt_id = (((body[off] as u16) << 8) | (body[off + 1] as u16)) as! u16;
            off += 2;
        }
        let pay = body[off..];
        var env: u8[>..] = [];
        binary::write_u32le(env, topic.len as! u32); env.append(topic); env.append(pay);
        let soff, ok_p, _ = gfork_stream::produce_wal(part, core, dev, s, 0, 0, env[..]);
        if ok_p {
            mr.pub_count += 1;
            let _, _ = relay_cursor_commit(core, dev, s, "mqtt", "pub", part.name[..], soff);
            if qos == 1 {
                tx_out.push((MQTT_PUBACK << 4) as! u8); tx_out.push(2);
                tx_out.push(((pkt_id >> 8) & 0xFF) as! u8); tx_out.push((pkt_id & 0xFF) as! u8);
            }
        }
        return consumed, false;
    } else if ptype == MQTT_SUBSCRIBE {
        if flags != 2 || body.len < 5 { return consumed, true; }
        let pid_hi = body[0]; let pid_lo = body[1];
        var p_sub: i64 = 2;
        var grants: u8[>..] = [];
        while p_sub < body.len {
            if p_sub + 2 > body.len { return consumed, true; }
            let flen = ((body[p_sub] as i64) << 8) | (body[p_sub + 1] as i64);
            p_sub += 2;
            if flen <= 0 || p_sub + flen + 1 > body.len { return consumed, true; }
            let req_qos = body[p_sub + flen];
            if req_qos > 2 { return consumed, true; }
            grants.push(if req_qos == 0 { 0 } else { 1 });
            p_sub += flen + 1;
        }
        if grants.len == 0 || grants.len > 125 { return consumed, true; }
        tx_out.push((MQTT_SUBACK << 4) as! u8);
        tx_out.push((2 + grants.len) as! u8);
        tx_out.push(pid_hi); tx_out.push(pid_lo);
        tx_out.append(grants[..]);
        return consumed, false;
    }
    return consumed, true;
}

// ============================================================================
// 5. Stateless HTTP Pandaproxy REST Relay (`produce` / `consume`)
// ============================================================================

fn pandaproxy_produce<D>(part: gfork_stream::StreamPartition&, core: gfork_core::GforkCore&,
                         dev: D&, s: sim::Sim&, producer_id: u64, seq: u64,
                         payload: const u8[:], resp_json_out: u8[>..]&) -> bool {
    resp_json_out.clear();
    let off, ok, _ = gfork_stream::produce_wal(part, core, dev, s, producer_id, seq, payload);
    if !ok {
        resp_json_out.append("{\"error\":\"produce_failed\"}");
        return false;
    }
    let _, _ = relay_cursor_commit(core, dev, s, "http", "prod", part.name[..], off);
    format(resp_json_out, "{\"offsets\":[{\"partition\":0,\"offset\":", off, "}]}");
    return true;
}

fn pandaproxy_consume<D>(part: gfork_stream::StreamPartition&, core: gfork_core::GforkCore&,
                         dev: D&, s: sim::Sim&, group: const u8[:], max_items: i64,
                         resp_json_out: u8[>..]&) -> i64 {
    resp_json_out.clear();
    if !is_safe_cursor_tok(group) || max_items <= 0 {
        resp_json_out.append("{\"error\":\"invalid_consume_args\"}");
        return -1;
    }
    let cur_off, ok_l = relay_cursor_load(core, dev, s, "http", group, part.name[..]);
    if !ok_l {
        resp_json_out.append("{\"error\":\"cursor_load_failed\"}");
        return -1;
    }
    if cur_off == 0xFFFFFFFFFFFFFFFF { resp_json_out.append("[]"); return 0; }
    let start_off = if cur_off > 0 { cur_off + 1 } else { 1 };
    var offs: u64[>..] = [];
    var pays: u8[][>..] = [];
    if !gfork_stream::watch_from_wal(part, core, dev, s, start_off, max_items, offs, pays) {
        resp_json_out.append("{\"error\":\"watch_failed\"}");
        return -1;
    }
    resp_json_out.push('[');
    var last_off = cur_off;
    var pi: i64 = 0;
    for pay in pays {
        if pi >= offs.len { break; }
        if pi > 0 { resp_json_out.push(','); }
        format(resp_json_out, "{\"offset\":", offs[pi], ",\"value\":\"");
        append_json_escaped(resp_json_out, pay[..]);
        resp_json_out.append("\"}");
        if offs[pi] > last_off { last_off = offs[pi]; }
        pi += 1;
    }
    resp_json_out.push(']');
    if offs.len > 0 {
        let _, ok_c = relay_cursor_commit(core, dev, s, "http", group, part.name[..], last_off);
        if !ok_c {
            resp_json_out.clear();
            resp_json_out.append("{\"error\":\"cursor_commit_failed\"}");
            return -1;
        }
    }
    return offs.len;
}

// ============================================================================
// 6. Turbopuffer `/v1/namespaces/:ns` Vector+Lexical ACL over `gfork_search`
// ============================================================================

pure fn turbopuffer_parse_ns(path: const u8[:]) -> const u8[:], bool {
    let pfx = "/v1/namespaces/";
    if path.len <= pfx.len || path[..pfx.len] != pfx { return "", false; }
    let rest = path[pfx.len..];
    let sl = find_byte(rest, '/');
    let ns = if sl < 0 { rest } else { rest[..sl] };
    if ns.len == 0 || ns.len > 128 || ns == "." || ns == ".." { return "", false; }
    for b in ns {
        let ok_b = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
                   (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.';
        if !ok_b { return "", false; }
    }
    return ns, true;
}

// shortcut: maps namespace strings to `u32` tenant IDs via FNV-1a (callers with >10k tenants should use an explicit registry).
pure fn turbopuffer_ns_tenant_id(ns: const u8[:]) -> u32 {
    var h: u32 = 2166136261;
    for b in ns { h = (h ^ b) * 16777619; }
    return if h == 0 { 1 } else { h };
}

fn turbopuffer_query_json(idx: const gfork_search::SearchIndex&, ns: const u8[:],
                          qvec: const f32[:], top_k: i64, out_json: u8[>..]&) -> bool {
    out_json.clear();
    if ns.len == 0 || top_k <= 0 { return false; }
    let tid = turbopuffer_ns_tenant_id(ns);
    var hits: gfork_search::SearchHit[>..] = [];
    if !gfork_search::search_dense_simple(idx, qvec, hits, top_k, tid) { return false; }
    out_json.append("{\"namespace\":\"");
    append_json_escaped(out_json, ns);
    out_json.append("\",\"rows\":[");
    for i in 0..hits.len {
        if i > 0 { out_json.push(','); }
        let sc = if hits[i].score == hits[i].score { hits[i].score } else { 0.0 };
        format(out_json, "{\"id\":", hits[i].doc_id, ",\"dist\":", sc, "}");
    }
    out_json.append("]}");
    return true;
}

// ============================================================================
// 7. Yjs / Loro Opaque-Update Room Relay over `gfork_stream` + S3 Compaction
// ============================================================================

// Appends an opaque Yjs/Loro binary update into room stream `part` (0 CRDT parsing needed!).
fn yjs_room_append<D>(part: gfork_stream::StreamPartition&, core: gfork_core::GforkCore&,
                      dev: D&, s: sim::Sim&, client_id: u64, seq: u64, update_bytes: const u8[:]) -> u64, bool {
    if update_bytes.len == 0 { return 0, false; }
    let off, ok, _ = gfork_stream::produce_wal(part, core, dev, s, client_id, seq, update_bytes);
    return off, ok;
}

// Streams all opaque updates strictly after `since_off` so reconnecting Yjs/Loro clients catch up in 1 RTT!
fn yjs_room_sync_since<D>(part: gfork_stream::StreamPartition&, core: gfork_core::GforkCore&,
                          dev: D&, s: sim::Sim&, since_off: u64, max_updates: i64,
                          offs_out: u64[>..]&, updates_out: u8[][>..]&) -> bool {
    if since_off == 0xFFFFFFFFFFFFFFFF || max_updates <= 0 {
        offs_out.clear(); updates_out.clear();
        return since_off == 0xFFFFFFFFFFFFFFFF && max_updates > 0;
    }
    return gfork_stream::watch_from_wal(part, core, dev, s, since_off + 1, max_updates, offs_out, updates_out);
}

// Compacts all opaque room updates `[1..up_to_off]` into one length-prefixed S3 room snapshot object!
fn yjs_room_compact_s3<D, C>(part: gfork_stream::StreamPartition&, core: gfork_core::GforkCore&,
                             dev: D&, s: sim::Sim&, store: C&, room_key: const u8[:],
                             max_updates: i64 = 4096) -> u64, bool {
    if !is_safe_rel_path(room_key) || max_updates <= 0 { return 0, false; }
    var offs: u64[>..] = [];
    var updates: u8[][>..] = [];
    if !gfork_stream::watch_from_wal(part, core, dev, s, 1, max_updates, offs, updates) || offs.len == 0 {
        return 0, false;
    }
    var snap: u8[>..] = [];
    binary::write_u32le(snap, offs.len as! u32);
    var max_off: u64 = 0;
    var ui: i64 = 0;
    for upd in updates {
        if ui >= offs.len { break; }
        binary::write_u64le(snap, offs[ui]);
        binary::write_u32le(snap, upd.len as! u32);
        snap.append(upd[..]);
        if offs[ui] > max_off { max_off = offs[ui]; }
        ui += 1;
    }
    var etag: u8[>..] = [];
    if !::obj_put(store, room_key, snap[..], etag) { return 0, false; }
    let _, ok_c = relay_cursor_commit(core, dev, s, "yjs", "snap", part.name[..], max_off);
    return max_off, ok_c;
}
