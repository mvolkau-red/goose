// Stage 45B (`CP-146` + 0-Avro Lakehouse & Stateless Edge Relays):
//   1. Hive-partitioned S3 Parquet (`~25` LOC) + Opt Delta Lake NDJSON `_delta_log/` (`~110` LOC, 0 Avro!)
//   2. Stateless NATS Core wire relay (`PING`/`PUB`/`SUB`/`UNSUB`) over `gfork_stream` + `_relay_cursor/nats/*`
//   3. Stateless MQTT 3.1.1 binary relay (`CONNECT`/`PUBLISH`/`SUBSCRIBE`/`PINGREQ`/`DISCONNECT`) over `_relay_cursor/mqtt/*`
//   4. Stateless HTTP Pandaproxy REST relay (`produce`/`consume`) over `_relay_cursor/http/*`
//   5. Turbopuffer `/v1/namespaces/:ns` vector+lexical ACL over `gfork_search`
//   6. Yjs/Loro opaque-update room relay over `gfork_stream` + S3 snapshot compaction
namespace gfork_relays;

import std, sim, binary, json, string_dictionary, csr, parquet, gfork_columns, gfork_core, gfork_stream, gfork_search;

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

fn delta_version_key(table_prefix: const u8[:], version: i64, suffix: const u8[:], out: u8[>..]&) {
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
    out.append(suffix);
}

fn delta_log_key(table_prefix: const u8[:], version: i64, out: u8[>..]&) {
    delta_version_key(table_prefix, version, ".json", out);
}

fn delta_checkpoint_key(table_prefix: const u8[:], version: i64, out: u8[>..]&) {
    delta_version_key(table_prefix, version, ".checkpoint.parquet", out);
}

pure fn has_wtf8_surrogate(s: const u8[:]) -> bool {
    var i: i64 = 0;
    while i + 2 < s.len {
        if s[i] == 0xED && (s[i + 1] & 0xE0) == 0xA0 { return true; }
        i += 1;
    }
    return false;
}

// Extracts top-level `"path" : "..."` from a Delta action JSON object starting at `start_pos` via `stdlib/json.goose`!
fn extract_json_path_field(line: const u8[:], out: u8[>..]&, start_pos: i64 = 0) -> bool {
    out.clear();
    if start_pos < 0 || start_pos >= line.len { return false; }
    var r = json::reader(line[start_pos..]);
    if json::peek(r) != '{' { return false; }
    var found = false;
    var bad = false;
    var tmp: u8[>..] = [];
    json::each_member_decoded(r) { k =>
        if k == "path" {
            tmp.clear();
            let s = json::read_string(r, tmp);
            if r.error.len > 0 || s.len == 0 || has_wtf8_surrogate(s) {
                bad = true;
            } else if !found {
                out.append(s);
                found = true;
            }
        } else {
            json::skip(r);
        }
    };
    if bad || r.error.len > 0 || !found { out.clear(); return false; }
    return true;
}

// Parses one Delta NDJSON action line (`{"add":{"path":"..."}}` -> 1, `{"remove":{"path":"..."}}` -> 2, else 0).
fn delta_parse_action_path(line: const u8[:], out: u8[>..]&) -> i64 {
    out.clear();
    var r = json::reader(line);
    if json::peek(r) != '{' { return 0; }
    var act: i64 = 0;
    var bad = false;
    var tmp: u8[>..] = [];
    json::each_member_decoded(r) { k =>
        if (k == "add" || k == "remove") && act == 0 && json::peek(r) == '{' {
            let want_act: i64 = if k == "add" { 1 } else { 2 };
            json::each_member_decoded(r) { ak =>
                if ak == "path" {
                    tmp.clear();
                    let s = json::read_string(r, tmp);
                    if r.error.len > 0 || s.len == 0 || has_wtf8_surrogate(s) {
                        bad = true;
                    } else if out.len == 0 {
                        out.append(s);
                        act = want_act;
                    }
                } else {
                    json::skip(r);
                }
            };
        } else {
            json::skip(r);
        }
    };
    if bad || !json::finish(r) || out.len == 0 { out.clear(); return 0; }
    return act;
}

// Optional Delta `_delta_log/_last_checkpoint` JSON reader (`{"version": N, ...}`) via `stdlib/json.goose`!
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
    var r = json::reader(raw[..]);
    var ver: i64 = -1;
    var saw_ver = false;
    json::each_member_decoded(r) { k =>
        if k == "version" {
            ver = json::read_int(r);
            saw_ver = true;
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || !saw_ver || ver < 0 { return 0, false; }
    return ver, true;
}

// Writes a Delta Lake Parquet checkpoint (`_delta_log/%020d.checkpoint.parquet`) + `_last_checkpoint` JSON!
fn delta_write_checkpoint<C>(store: C&, table_prefix: const u8[:], version: i64,
                             active_paths: const csr::CsrBytes&, use_zstd: bool = true) -> bool {
    if version < 0 || !is_safe_opt_prefix(table_prefix) { return false; }
    let n = csr::csr_len(active_paths);
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "path", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(tbl, n);
    var vals: (const u8[:])[>..] = [];
    for i in 0..n {
        let p = csr::csr_get(active_paths, i);
        if !is_safe_rel_path(p) { return false; }
        vals.push(p);
    }
    gfork_columns::append_str_chunk(tbl, vals[..], [], false);
    let pq = parquet::write_table(tbl, use_zstd);
    if pq.len == 0 { return false; }
    var ck_pq: u8[>..] = [];
    delta_checkpoint_key(table_prefix, version, ck_pq);
    var etag: u8[>..] = [];
    if !::obj_put(store, ck_pq[..], pq[..], etag) { return false; }
    var pfx = table_prefix;
    while pfx.len > 0 && pfx[pfx.len - 1] == '/' { pfx = pfx[..pfx.len - 1]; }
    var lc_key: u8[>..] = [];
    if pfx.len > 0 { format(lc_key, pfx, "/"); }
    lc_key.append("_delta_log/_last_checkpoint");
    var lc_json: u8[>..] = [];
    format(lc_json, "{\"version\":", version, ",\"size\":", n, "}\n");
    return ::obj_put(store, lc_key[..], lc_json[..], etag);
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
        json::format_escaped(ndjson, schema_json);
        format(ndjson, "\",\"partitionColumns\":[],\"createdTime\":", now_ms, "}}\n");
    }
    ndjson.append("{\"add\":{\"path\":\"");
    json::format_escaped(ndjson, rel_path);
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
    json::format_escaped(ndjson, rel_path);
    format(ndjson, "\",\"deletionTimestamp\":", now_ms, ",\"dataChange\":true}}\n");
    var etag: u8[>..] = [];
    return ::obj_put_if_absent(store, lkey[..], ndjson[..], etag) == 0;
}

// Replays `_delta_log/00000000000000000000.json ..` (loading `<ck_ver>.checkpoint.parquet` when v0 was pruned
// to prevent pre-checkpoint data loss!) with O(1) hash-set dedup, returning active Parquet paths in `out: csr::CsrBytes&`!
fn delta_list_active_files<C>(store: C&, table_prefix: const u8[:], out: csr::CsrBytes&) -> i64 {
    csr::csr_clear(out);
    if !is_safe_opt_prefix(table_prefix) { return 0; }
    var active = csr::CsrBytes {};
    var active_live: bool[>..] = [];
    var active_idx = string_dictionary<i64> {};
    var lkey: u8[>..] = [];
    var raw: u8[>..] = [];
    var dec_path: u8[>..] = [];
    var ver: i64 = 0;
    var read_any = false;
    // Probe `_last_checkpoint` if version 0 JSON log was pruned by an external writer (Spark/DuckDB/delta-rs).
    delta_log_key(table_prefix, 0, lkey);
    var etag0: u8[>..] = [];
    let have_v0 = ::obj_get(store, lkey[..], raw, etag0);
    if !have_v0 {
        let ck_ver, has_ck = delta_read_last_checkpoint(store, table_prefix);
        if has_ck && ck_ver >= 0 {
            var ck_pq_key: u8[>..] = [];
            delta_checkpoint_key(table_prefix, ck_ver, ck_pq_key);
            var ck_raw: u8[>..] = [];
            var ck_etag: u8[>..] = [];
            if ::obj_get(store, ck_pq_key[..], ck_raw, ck_etag) && ck_raw.len > 0 {
                var ck_tbl = gfork_columns::Table {};
                if !parquet::read_table(ck_raw[..], ck_tbl) { return 0; } // Fail closed on corrupt checkpoint!
                var path_ci: i64 = -1;
                for ci in 0..ck_tbl.schema.len {
                    if ck_tbl.schema[ci].col_type != gfork_columns::ColType.Str { continue; }
                    let cn = gfork_columns::col_name(ck_tbl, ci);
                    if cn == "path" || cn == "add.path" {
                        path_ci = ci;
                        break;
                    }
                }
                if path_ci < 0 { return 0; } // Fail closed if checkpoint lacks `path` / `add.path` column!
                for rgi in 0..ck_tbl.rg_rows.len {
                    let nr = ck_tbl.rg_rows[rgi];
                    let ch = gfork_columns::chunk_at(ck_tbl, rgi, path_ci);
                    for r in 0..nr {
                        if !gfork_columns::chunk_is_valid(ck_tbl, ch, r) { continue; }
                        let p = gfork_columns::str_get(ck_tbl, ch, r);
                        if !is_safe_rel_path(p) { continue; }
                        let ex = ::get(active_idx, p);
                        if ex != null {
                            active_live[ex] = true;
                        } else {
                            let ni = active_live.len;
                            let _ = csr::csr_push(active, p);
                            active_live.push(true);
                            let _ = insert(active_idx, p, ni);
                        }
                    }
                }
                read_any = true;
                ver = ck_ver + 1;
            } else {
                ver = ck_ver;
            }
        }
    }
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
            let act = delta_parse_action_path(line, dec_path);
            if act == 0 || !is_safe_rel_path(dec_path[..]) { continue; }
            let fpath = dec_path[..];
            let found_opt = ::get(active_idx, fpath);
            if act == 1 {
                if found_opt != null {
                    active_live[found_opt] = true;
                } else {
                    let ni = active_live.len;
                    let _ = csr::csr_push(active, fpath);
                    active_live.push(true);
                    let _ = insert(active_idx, fpath, ni);
                }
            } else if found_opt != null {
                active_live[found_opt] = false;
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
        json::format_escaped(resp_json_out, pay[..]);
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
    json::format_escaped(out_json, ns);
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
