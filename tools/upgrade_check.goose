// Phase 46 / Stage 46B: Full Mixed-Version Rolling-Upgrade & Rollback Proofs (`V_n <-> V_{n+1}`).
// (`tools/upgrade_check.goose` — 0 C++, 0 C, 100% pure Goose).
//
// Pipeline:
//   1. Exact `V_n` extraction via `git archive --format=tar` + pure-Goose POSIX ustar/PAX/GNU-longname reader.
//   2. Comment/string-aware, file-qualified static contract diff (`#record` + `invariant`, `#sm::machine`,
//      `#migrate`, wire protocol constants, real `propose_version_fence(` + `fence_require_all = true` checks).
//   3. Exact BFS (`sm::verify_mixed_version_bfs`) over 3-node & 5-node mixed clusters.
//   4. Live heterogeneous 3-node & 5-node `gfork_vsr` + `gfork_wire` (`VSR2`) + `gfork_records` (`[2][ver:u16le]`)
//      VOPR with active packet drops, `durable_prepare`/`vsr_recover` crash-recovery, and strict 100%-quorum fences.
//   5. Optional Stage-42D Z3 `#migrate` proof check (`--verify-z3` -> `goose check --verdict=claims --format=json`).

import std, os, fs, proc, sim, time, binary, csr, dictionary, cas, json, trace_ir, storage_sim, gfork_core, gfork_records, merkle_log, gfork_vsr, gfork_wire, gfork_sm, gfork_pack.tar_util, cli, elle, linearize, gfork_cluster.dual_vopr;

// ---- Strict Input Validation & Pure-Goose POSIX ustar / PAX / GNU-Longname Tar Reader ----

pure fn is_ident_ch(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}

pure fn valid_git_ref(r: const u8[:]) -> bool {
    if r.len == 0 || r.len > 128 || r[0] == '-' { return false; }
    for i in 0..r.len {
        let b = r[i];
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
                 b == '.' || b == '_' || b == '/' || b == '@' || b == '^' || b == '~' || b == '-';
        if !ok { return false; }
        if b == '.' && i + 1 < r.len && r[i + 1] == '.' { return false; }
    }
    return true;
}

pure fn valid_cli_path(p: const u8[:]) -> bool {
    if p.len == 0 || p.len > 512 || p[0] == '-' { return false; }
    for b in p {
        if b < 32 || b == 127 { return false; }
    }
    return true;
}

// Fail-closed tar entry path check (forbids `..`, absolute `/`/`\`, control chars; allows PAX paths up to 1024 B).
pure fn valid_tar_path(p: const u8[:]) -> bool {
    if p.len == 0 || p.len > 1024 || p[0] == '/' || p[0] == '\\' { return false; }
    for i in 0..p.len {
        let b = p[i];
        if b < 32 || b == 127 || b == '\\' { return false; }
        if b == '.' && i + 1 < p.len && p[i + 1] == '.' {
            let prev_ok = i == 0 || p[i - 1] == '/';
            let next_ok = i + 2 == p.len || p[i + 2] == '/';
            if prev_ok && next_ok { return false; }
        }
    }
    return true;
}

pure fn valid_rel_path(p: const u8[:]) -> bool {
    if p.len == 0 || p.len > 256 || p[0] == '-' || !valid_tar_path(p) { return false; }
    for b in p { if b == ':' { return false; } }
    return true;
}

// Extracts all `.goose` files from an in-memory POSIX ustar/PAX/GNU-longname archive (`git archive --format=tar`)
// via shared fail-closed `gfork_pack::tar_util` (0 duplicated tar parser!).
fn extract_tar_goose_files(tar_bytes: const u8[:], paths: csr::CsrBytes&, srcs: csr::CsrBytes&) -> bool {
    csr::csr_clear(paths);
    csr::csr_clear(srcs);
    var ents: tar_util::TarEntry[>..] = [];
    var names = csr::CsrBytes {};
    var dec: u8[>..] = [];
    let cap = max(tar_util::TAR_DEFAULT_MAX_BYTES, tar_bytes.len);
    if !tar_util::tar_list_entries_auto(tar_bytes, ents, names, dec, cap) { return false; }
    let src = if dec.len > 0 { dec[..] } else { tar_bytes };
    for i in 0..ents.len {
        let e = ents[i];
        if e.typeflag != '0' { continue; }
        let nm = csr::csr_get(names, i);
        if !valid_tar_path(nm) { csr::csr_clear(paths); csr::csr_clear(srcs); return false; }
        if ends_with(nm, ".goose") {
            let _ = csr::csr_push(paths, nm);
            let _ = csr::csr_push(srcs, src[e.data_off..e.data_off + e.data_len]);
        }
    }
    return true;
}

fn load_git_archive_goose_files(repo: const u8[:], git_ref: const u8[:], rel_path: const u8[:],
                                paths: csr::CsrBytes&, srcs: csr::CsrBytes&) -> bool {
    if !valid_git_ref(git_ref) { return false; }
    if repo.len > 0 && !valid_cli_path(repo) { return false; }
    if rel_path.len > 0 && !valid_rel_path(rel_path) { return false; }
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    if !ok_td { return false; }
    let tar_path = str(td[..], "/gfork_upg_", pid(), "_", clock_ns(), ".tar");
    defer { let _ = delete_file(tar_path[..]); }

    var av: (const u8[:])[>..] = [];
    av.push("git");
    if repo.len > 0 { av.push("-C"); av.push(repo); }
    av.push("archive");
    av.push("--format=tar");
    av.push("-o");
    av.push(tar_path[..]);
    av.push(git_ref);
    if rel_path.len > 0 { av.push("--"); av.push(rel_path); }
    let res = proc::run(av[..]);
    if res.code != 0 { return false; }
    csr::csr_clear(paths);
    csr::csr_clear(srcs);
    var ents: tar_util::TarEntry[>..] = [];
    var names = csr::CsrBytes {};
    if !tar_util::tar_scan_fd(tar_path[..], ents, names) { return false; }
    var entry_buf: u8[>..] = [];
    for i in 0..ents.len {
        let e = ents[i];
        if e.typeflag != '0' { continue; }
        let nm = csr::csr_get(names, i);
        if !valid_tar_path(nm) { csr::csr_clear(paths); csr::csr_clear(srcs); return false; }
        if ends_with(nm, ".goose") {
            let cap = max(tar_util::TAR_DEFAULT_MAX_BYTES, e.data_len);
            if !tar_util::tar_read_entry_fd(tar_path[..], e, entry_buf, cap) {
                csr::csr_clear(paths); csr::csr_clear(srcs);
                return false;
            }
            let _ = csr::csr_push(paths, nm);
            let _ = csr::csr_push(srcs, entry_buf[..]);
        }
    }
    return true;
}

// ---- Comment/String-Aware, File-Qualified Static Schema & Wire Contract Analyzer ----

pure fn trim_ascii(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

pure fn strip_quotes(s: const u8[:]) -> const u8[:] {
    let t = trim_ascii(s);
    if t.len >= 2 && t[0] == '"' && t[t.len - 1] == '"' { return t[1..t.len - 1]; }
    return t;
}

pure fn skip_lit(src: const u8[:], start: i64) -> i64 {
    if start >= src.len { return start; }
    let q = src[start];
    if q == '"' && start + 2 < src.len && src[start + 1] == '"' && src[start + 2] == '"' {
        var i = start + 3;
        while i + 2 < src.len {
            if src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"' { return i + 3; }
            i += 1;
        }
        return src.len;
    }
    var i = start + 1;
    while i < src.len {
        if src[i] == '\\' && i + 1 < src.len { i += 2; continue; }
        if src[i] == q { return i + 1; }
        i += 1;
    }
    return src.len;
}

pure fn skip_ws_comments(src: const u8[:], start: i64) -> i64 {
    var i = start;
    while i < src.len {
        let b = src[i];
        if b == ' ' || b == '\t' || b == '\r' || b == '\n' { i += 1; continue; }
        if b == '/' && i + 1 < src.len && src[i + 1] == '/' {
            i += 2;
            while i < src.len && src[i] != '\n' { i += 1; }
            continue;
        }
        if b == '/' && i + 1 < src.len && src[i + 1] == '*' {
            i += 2;
            var depth: i64 = 1;
            while i + 1 < src.len && depth > 0 {
                if src[i] == '/' && src[i + 1] == '*' { depth += 1; i += 2; continue; }
                if src[i] == '*' && src[i + 1] == '/' { depth -= 1; i += 2; continue; }
                i += 1;
            }
            if depth > 0 { return src.len; }
            continue;
        }
        break;
    }
    return i;
}

pure fn skip_paren_group(src: const u8[:], open_p: i64) -> i64 {
    if open_p >= src.len || src[open_p] != '(' { return open_p; }
    var p = open_p + 1;
    var pd: i64 = 1;
    while p < src.len && pd > 0 {
        p = skip_ws_comments(src, p);
        if p >= src.len { break; }
        if src[p] == '"' || src[p] == '\'' { p = skip_lit(src, p); continue; }
        if src[p] == '(' { pd += 1; } else if src[p] == ')' { pd -= 1; }
        p += 1;
    }
    return p;
}

pure fn is_wire_const_name(nm: const u8[:]) -> bool {
    return nm == "WIRE_MAGIC" || nm == "REQ_HDR_BYTES" || nm == "RESP_HDR_BYTES" ||
           nm == "EXT_HDR_BYTES" || nm == "VSR_OP_HDR" || nm == "VSR_META_BYTES" ||
           nm == "VSR_META_MAGIC" || nm == "VSR_WIRE_MAGIC" || nm == "VSR_WIRE_HDR" ||
           nm == "WAL_REC_MIGRATED" || starts_with(nm, "OP_") ||
           starts_with(nm, "WIRE_FLAG_") || starts_with(nm, "ST_");
}

pure fn is_fence_call_ident(tok: const u8[:]) -> bool {
    return tok == "propose_version_fence" || tok == "propose_version_fence_durable" ||
           tok == "apply_version_fence";
}

pure fn is_vsr_or_records_def_file(fk: const u8[:]) -> bool {
    return ends_with(fk, "gfork_vsr.goose") || ends_with(fk, "gfork_records.goose");
}

fn append_compact_sig(src: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < src.len {
        i = skip_ws_comments(src, i);
        if i >= src.len { break; }
        if src[i] == '"' || src[i] == '\'' {
            let e = skip_lit(src, i);
            out.append(src[i..e]);
            i = e;
            continue;
        }
        out.push(src[i]);
        i += 1;
    }
}

const CI_WIRE:      u8 = 1;
const CI_REC:       u8 = 2;
const CI_SM:        u8 = 3;
const CI_MIG:       u8 = 4;
const CI_STRUCT:    u8 = 5;
const CI_ENUM:      u8 = 6;
const CI_CONST_INT: u8 = 7;

struct ContractItem {
    kind:     u8  = 0,
    name_off: i64 = 0,
    name_len: i64 = 0,
    val_off:  i64 = 0,
    val_len:  i64 = 0,
    ver:      u32 = 0,
}

root struct ContractSnapshot {
    items:                 ContractItem[>..]     = [],
    arena:                 u8[>..]               = [],
    // Stage 47B (`CP-166`): O(1) hash index `(kind, qname) -> first item index` (`5-50x` faster `snap_find`).
    name_index:            dictionary<u64, i64>  = dictionary<u64, i64> {},
    has_version_fence:     bool                  = false,
    has_fence_require_all: bool                  = false,
    saw_fence_disable:     bool                  = false,
    fence_ver_dynamic:     bool                  = false,
    fence_ver_idents:      u8[>..]               = [],
    max_fence_ver:         u32                   = 0,
    bad_migrate_ver:       bool                  = false,
    dup_symbol:            bool                  = false,
}

pure fn snap_key_hash(kind: u8, qname: const u8[:]) -> u64 {
    let h0 = (0xcbf29ce484222325 ^ (kind as u64)) * 0x100000001b3;
    return fnv1a_64(qname, h0) ^ ((qname.len as! u64) << 48);
}

fn snap_find(s: const ContractSnapshot&, kind: u8, qname: const u8[:]) -> i64 {
    let h = snap_key_hash(kind, qname);
    let found = s.name_index.get(h);
    if !found { return -1; }
    let idx = found;
    if idx >= 0 && idx < s.items.len {
        let it = s.items[idx];
        if it.kind == kind && s.arena[it.name_off..it.name_off + it.name_len] == qname { return idx; }
    }
    // Hash collision fallback: linear scan only on rare 64-bit collision.
    for i in 0..s.items.len {
        let it = s.items[i];
        if it.kind == kind && s.arena[it.name_off..it.name_off + it.name_len] == qname { return i; }
    }
    return -1;
}

fn snap_push(s: ContractSnapshot&, kind: u8, qname: const u8[:], val: const u8[:], ver: u32 = 0) {
    if snap_find(s, kind, qname) >= 0 { s.dup_symbol = true; }
    let no = s.arena.len;
    s.arena.append(qname);
    let vo = s.arena.len;
    s.arena.append(val);
    let idx = s.items.len;
    s.items.push(ContractItem {
        kind: kind, name_off: no, name_len: qname.len,
        val_off: vo, val_len: val.len, ver: ver,
    });
    let h = snap_key_hash(kind, qname);
    if !s.name_index.contains(h) { let _ = s.name_index.insert(h, idx); }
}

fn parse_struct_fields_sig(src: const u8[:], open_brace: i64, sig_out: u8[>..]&) -> i64 {
    sig_out.clear();
    var p = open_brace + 1;
    var bd: i64 = 1;
    var nfields: i64 = 0;
    while p < src.len && bd > 0 {
        p = skip_ws_comments(src, p);
        if p >= src.len { break; }
        if src[p] == '"' || src[p] == '\'' { p = skip_lit(src, p); continue; }
        if src[p] == '{' { bd += 1; p += 1; continue; }
        if src[p] == '}' { bd -= 1; p += 1; continue; }
        if bd == 1 && (src[p] == '#' || src[p] == '@') {
            p += 1;
            while p < src.len && (is_ident_ch(src[p]) || src[p] == ':') { p += 1; }
            let q = skip_ws_comments(src, p);
            if q < src.len && src[q] == '(' { p = skip_paren_group(src, q); }
            continue;
        }
        if bd == 1 && is_ident_ch(src[p]) {
            let fs = p;
            while p < src.len && is_ident_ch(src[p]) { p += 1; }
            let fname = src[fs..p];
            p = skip_ws_comments(src, p);
            if p < src.len && src[p] == ':' && (p + 1 >= src.len || src[p + 1] != ':') {
                p += 1;
                let ts = p;
                var pd: i64 = 0;
                var br: i64 = 0;
                var ag: i64 = 0;
                while p < src.len {
                    p = skip_ws_comments(src, p);
                    if p >= src.len { break; }
                    let ch = src[p];
                    if ch == '"' || ch == '\'' { p = skip_lit(src, p); continue; }
                    if ch == '(' { pd += 1; } else if ch == ')' && pd > 0 { pd -= 1; }
                    else if ch == '[' { br += 1; } else if ch == ']' && br > 0 { br -= 1; }
                    else if br == 0 && pd == 0 && ch == '<' { ag += 1; }
                    else if br == 0 && pd == 0 && ch == '>' && ag > 0 { ag -= 1; }
                    else if pd == 0 && br == 0 && ag == 0 && (ch == '=' || ch == ',' || ch == '}') { break; }
                    p += 1;
                }
                if nfields > 0 { sig_out.push(';'); }
                sig_out.append(fname);
                sig_out.push(':');
                append_compact_sig(src[ts..p], sig_out);
                nfields += 1;
                // Skip optional default initializer (comment/string/bracket-aware!).
                var ipd: i64 = 0;
                var ibr: i64 = 0;
                while p < src.len {
                    p = skip_ws_comments(src, p);
                    if p >= src.len { break; }
                    let ch = src[p];
                    if ch == '"' || ch == '\'' { p = skip_lit(src, p); continue; }
                    if ch == '(' { ipd += 1; p += 1; continue; }
                    if ch == ')' && ipd > 0 { ipd -= 1; p += 1; continue; }
                    if ch == '[' { ibr += 1; p += 1; continue; }
                    if ch == ']' && ibr > 0 { ibr -= 1; p += 1; continue; }
                    if ch == '{' { bd += 1; p += 1; continue; }
                    if ch == '}' {
                        if bd == 1 && ipd == 0 && ibr == 0 { break; }
                        if bd > 1 { bd -= 1; }
                        p += 1; continue;
                    }
                    if bd == 1 && ipd == 0 && ibr == 0 && ch == ',' { p += 1; break; }
                    p += 1;
                }
                continue;
            }
        }
        p += 1;
    }
    return p;
}

// Parses ordered variants + payload signatures inside `enum Name { ... }` (comment/string/bracket-aware).
fn parse_enum_variants_sig(src: const u8[:], open_brace: i64, sig_out: u8[>..]&) -> i64 {
    sig_out.clear();
    var p = open_brace + 1;
    var bd: i64 = 1;
    var nvars: i64 = 0;
    while p < src.len && bd > 0 {
        p = skip_ws_comments(src, p);
        if p >= src.len { break; }
        if src[p] == '"' || src[p] == '\'' { p = skip_lit(src, p); continue; }
        if src[p] == '}' { bd -= 1; p += 1; continue; }
        if bd == 1 && is_ident_ch(src[p]) {
            let vs = p;
            var pd: i64 = 0;
            var br: i64 = 0;
            while p < src.len {
                p = skip_ws_comments(src, p);
                if p >= src.len { break; }
                let ch = src[p];
                if ch == '"' || ch == '\'' { p = skip_lit(src, p); continue; }
                if ch == '(' { pd += 1; p += 1; continue; }
                if ch == ')' && pd > 0 { pd -= 1; p += 1; continue; }
                if ch == '[' { br += 1; p += 1; continue; }
                if ch == ']' && br > 0 { br -= 1; p += 1; continue; }
                if ch == '{' { bd += 1; p += 1; continue; }
                if ch == '}' {
                    if bd == 1 && pd == 0 && br == 0 { break; }
                    if bd > 1 { bd -= 1; }
                    p += 1; continue;
                }
                if bd == 1 && pd == 0 && br == 0 && ch == ',' { break; }
                p += 1;
            }
            if nvars > 0 { sig_out.push(';'); }
            append_compact_sig(src[vs..p], sig_out);
            nvars += 1;
            if p < src.len && src[p] == ',' { p += 1; }
            continue;
        }
        p += 1;
    }
    return p;
}

// Extracts target schema version integer from `propose_version_fence(..., <ver>, ...)` or `apply_version_fence(..., <ver>)`.
// Returns false on wrong arity, missing version arg, or invalid literal (`< 2` or `> 65535`).
fn record_fence_call_ver(file_key: const u8[:], tok: const u8[:], args: const u8[:], snap: ContractSnapshot&) -> bool {
    // `propose_version_fence(r, net, s, ver, ...)` -> arg idx 3
    // `propose_version_fence_durable(r, core, dev, net, s, ver, ...)` -> arg idx 5
    // `apply_version_fence(core, dev, s, ver)` -> arg idx 3
    let want_idx: i64 = if tok == "propose_version_fence_durable" { 5 } else { 3 };
    var idx: i64 = 0;
    var seg_s: i64 = 0;
    var pd: i64 = 0;
    var br: i64 = 0;
    var i: i64 = 0;
    while i <= args.len {
        let at_end = i == args.len;
        var split = at_end;
        if !at_end {
            let ch = args[i];
            if ch == '"' || ch == '\'' { i = skip_lit(args, i); continue; }
            if ch == '(' { pd += 1; } else if ch == ')' && pd > 0 { pd -= 1; }
            else if ch == '[' { br += 1; } else if ch == ']' && br > 0 { br -= 1; }
            else if ch == ',' && pd == 0 && br == 0 { split = true; }
        }
        if split {
            if idx == want_idx {
                let av = trim_ascii(args[seg_s..i]);
                if av.len == 0 { return false; }
                let vn, ok = parse_int(av);
                if ok {
                    if vn < 2 || vn > 65535 { return false; }
                    let vu = vn as! u32;
                    if vu > snap.max_fence_ver { snap.max_fence_ver = vu; }
                    return true;
                }
                snap.fence_ver_dynamic = true;
                var all_id = true;
                for ch in av { if !is_ident_ch(ch) && ch != ':' { all_id = false; break; } }
                if all_id {
                    snap.fence_ver_idents.append(file_key);
                    snap.fence_ver_idents.push('\t');
                    snap.fence_ver_idents.append(av);
                    snap.fence_ver_idents.push('\n');
                }
                return true;
            }
            idx += 1;
            seg_s = i + 1;
        }
        i += 1;
    }
    return false;
}

fn scan_contract_src(file_key: const u8[:], src: const u8[:], snap: ContractSnapshot&) {
    let ignore_fence = is_vsr_or_records_def_file(file_key);
    var i: i64 = 0;
    var tmp_sig: u8[>..] = [];
    var qname:   u8[>..] = [];
    var prev_was_fn = false;
    var bd: i64 = 0;
    while i < src.len {
        i = skip_ws_comments(src, i);
        if i >= src.len { break; }
        let b = src[i];
        if b == '"' || b == '\'' { i = skip_lit(src, i); prev_was_fn = false; continue; }
        if b == '{' { bd += 1; prev_was_fn = false; i += 1; continue; }
        if b == '}' { if bd > 0 { bd -= 1; } prev_was_fn = false; i += 1; continue; }

        if b == '#' {
            prev_was_fn = false;
            let ns = i + 1;
            var np = ns;
            while np < src.len && (is_ident_ch(src[np]) || src[np] == ':') { np += 1; }
            let nname = src[ns..np];
            var p = skip_ws_comments(src, np);
            var arg_s: i64 = 0;
            var arg_e: i64 = 0;
            if p < src.len && src[p] == '(' {
                arg_s = p + 1;
                p = skip_paren_group(src, p);
                arg_e = if p > arg_s { p - 1 } else { arg_s };
            }
            if nname == "migrate" && arg_e > arg_s {
                let args = src[arg_s..arg_e];
                var mfrom: const u8[:] = args[0..0];
                var mto:   const u8[:] = args[0..0];
                var mver:  u32 = 2;
                var saw_ver = false;
                var ai: i64 = 0;
                while ai < args.len {
                    var sep = ai;
                    while sep < args.len && args[sep] != ',' { sep += 1; }
                    let seg = trim_ascii(args[ai..sep]);
                    let eq = find_byte(seg, '=');
                    if eq > 0 {
                        let k = trim_ascii(seg[..eq]);
                        let v = strip_quotes(seg[eq + 1..]);
                        if k == "from" { mfrom = v; }
                        else if k == "to" { mto = v; }
                        else if k == "ver" {
                            saw_ver = true;
                            let vn, ok_v = parse_int(v);
                            if !ok_v || vn < 2 || vn > 65535 { snap.bad_migrate_ver = true; }
                            else { mver = vn as! u32; }
                        }
                    }
                    ai = sep + 1;
                }
                if mfrom.len > 0 && mto.len > 0 {
                    qname.clear();
                    qname.append(file_key); qname.append("::"); qname.append(mfrom);
                    tmp_sig.clear();
                    tmp_sig.append(file_key); tmp_sig.append("::"); tmp_sig.append(mto);
                    snap_push(snap, CI_MIG, qname[..], tmp_sig[..], if saw_ver { mver } else { 2 as u32 });
                }
            } else if nname == "record" || nname == "sm::machine" {
                var scan = p;
                var found_st = false;
                for _ in 0..8 {
                    scan = skip_ws_comments(src, scan);
                    if scan < src.len && (src[scan] == '#' || src[scan] == '@') {
                        scan += 1;
                        while scan < src.len && (is_ident_ch(src[scan]) || src[scan] == ':') { scan += 1; }
                        let q = skip_ws_comments(src, scan);
                        if q < src.len && src[q] == '(' { scan = skip_paren_group(src, q); }
                        continue;
                    }
                    let ws = scan;
                    while scan < src.len && is_ident_ch(src[scan]) { scan += 1; }
                    let tok = src[ws..scan];
                    if tok == "root" || tok == "sealed" || tok == "soa" { continue; }
                    if tok == "struct" { found_st = true; }
                    break;
                }
                if found_st {
                    scan = skip_ws_comments(src, scan);
                    let st_s = scan;
                    while scan < src.len && is_ident_ch(src[scan]) { scan += 1; }
                    let st_name = src[st_s..scan];
                    // Capture optional `invariant <expr>` clause before `{`!
                    let hdr_s = scan;
                    while scan < src.len && src[scan] != '{' {
                        scan = skip_ws_comments(src, scan);
                        if scan >= src.len || src[scan] == '{' { break; }
                        if src[scan] == '"' || src[scan] == '\'' { scan = skip_lit(src, scan); continue; }
                        scan += 1;
                    }
                    if st_name.len > 0 && scan < src.len && src[scan] == '{' {
                        let end_p = parse_struct_fields_sig(src, scan, tmp_sig);
                        let hdr_tail = trim_ascii(src[hdr_s..scan]);
                        let inv_pos = find(hdr_tail, "invariant");
                        if inv_pos >= 0 {
                            tmp_sig.append("|inv:");
                            append_compact_sig(hdr_tail[inv_pos..], tmp_sig);
                        }
                        qname.clear();
                        qname.append(file_key); qname.append("::"); qname.append(st_name);
                        if nname == "record" { snap_push(snap, CI_REC, qname[..], tmp_sig[..]); }
                        else { snap_push(snap, CI_SM, qname[..], tmp_sig[..]); }
                        i = end_p;
                        continue;
                    }
                }
            }
            i = np;
            continue;
        }

        if is_ident_ch(b) {
            let ts = i;
            while i < src.len && is_ident_ch(src[i]) { i += 1; }
            let tok = src[ts..i];
            if !ignore_fence {
                if !prev_was_fn && is_fence_call_ident(tok) {
                    let q = skip_ws_comments(src, i);
                    if q < src.len && src[q] == '(' {
                        let pe = skip_paren_group(src, q);
                        if pe > q + 1 && record_fence_call_ver(file_key, tok, src[q + 1..pe - 1], snap) {
                            snap.has_version_fence = true;
                            if tok == "apply_version_fence" { snap.has_fence_require_all = true; }
                        }
                    }
                } else if tok == "fence_require_all" {
                    // Require explicit `fence_require_all = true` assignment (never `false`, `==`, or field decl)
                    // AND fail-closed if any explicit `fence_require_all = false` disables quorum enforcement!
                    let q = skip_ws_comments(src, i);
                    if q < src.len && src[q] == '=' && (q + 1 >= src.len || src[q + 1] != '=') {
                        var vp = skip_ws_comments(src, q + 1);
                        let vs = vp;
                        while vp < src.len && is_ident_ch(src[vp]) { vp += 1; }
                        let vtok = src[vs..vp];
                        if vtok == "true" { snap.has_fence_require_all = true; }
                        else if vtok == "false" { snap.saw_fence_disable = true; snap.has_fence_require_all = false; }
                    }
                }
            }
            if bd == 0 && (tok == "struct" || tok == "enum") {
                let is_enum_decl = tok == "enum";
                var scan = skip_ws_comments(src, i);
                let nm_s = scan;
                while scan < src.len && is_ident_ch(src[scan]) { scan += 1; }
                let tname = src[nm_s..scan];
                while scan < src.len && src[scan] != '{' && src[scan] != ';' {
                    scan = skip_ws_comments(src, scan);
                    if scan >= src.len || src[scan] == '{' || src[scan] == ';' { break; }
                    if src[scan] == '"' || src[scan] == '\'' { scan = skip_lit(src, scan); continue; }
                    scan += 1;
                }
                if tname.len > 0 && scan < src.len && src[scan] == '{' {
                    qname.clear();
                    qname.append(file_key); qname.append("::"); qname.append(tname);
                    if is_enum_decl {
                        let end_p = parse_enum_variants_sig(src, scan, tmp_sig);
                        snap_push(snap, CI_ENUM, qname[..], tmp_sig[..]);
                        i = end_p;
                        prev_was_fn = false;
                        continue;
                    } else if snap_find(snap, CI_REC, qname[..]) < 0 && snap_find(snap, CI_SM, qname[..]) < 0 {
                        let end_p = parse_struct_fields_sig(src, scan, tmp_sig);
                        snap_push(snap, CI_STRUCT, qname[..], tmp_sig[..]);
                        i = end_p;
                        prev_was_fn = false;
                        continue;
                    }
                }
            } else if bd == 0 && tok == "const" {
                var p = skip_ws_comments(src, i);
                let ns = p;
                while p < src.len && is_ident_ch(src[p]) { p += 1; }
                let cname = src[ns..p];
                // Stop before `{`, `}`, `)`, `,` so `fn(x: const u8[:])` / `const if` never scan into bodies!
                while p < src.len && src[p] != '=' && src[p] != ';' &&
                      src[p] != '{' && src[p] != '}' && src[p] != ')' && src[p] != ',' {
                    p = skip_ws_comments(src, p);
                    if p >= src.len || src[p] == '=' || src[p] == ';' ||
                       src[p] == '{' || src[p] == '}' || src[p] == ')' || src[p] == ',' { break; }
                    if src[p] == '"' || src[p] == '\'' { p = skip_lit(src, p); continue; }
                    p += 1;
                }
                if cname.len > 0 && cname != "if" && cname != "for" && p < src.len && src[p] == '=' {
                    p += 1;
                    let vs = p;
                    while p < src.len && src[p] != ';' && src[p] != '{' && src[p] != '}' {
                        p = skip_ws_comments(src, p);
                        if p >= src.len || src[p] == ';' || src[p] == '{' || src[p] == '}' { break; }
                        if src[p] == '"' || src[p] == '\'' { p = skip_lit(src, p); continue; }
                        p += 1;
                    }
                    if p < src.len && src[p] == ';' {
                        tmp_sig.clear();
                        append_compact_sig(src[vs..p], tmp_sig);
                        let iv, ok_iv = parse_int(tmp_sig[..]);
                        if ok_iv && iv >= 2 && iv <= 65535 {
                            qname.clear();
                            qname.append(file_key); qname.append("::"); qname.append(cname);
                            if snap_find(snap, CI_CONST_INT, qname[..]) < 0 {
                                snap_push(snap, CI_CONST_INT, qname[..], tmp_sig[..], iv as! u32);
                            }
                        }
                        if is_wire_const_name(cname) {
                            qname.clear();
                            qname.append(file_key); qname.append("::"); qname.append(cname);
                            snap_push(snap, CI_WIRE, qname[..], tmp_sig[..]);
                        }
                    }
                }
            }
            prev_was_fn = tok == "fn";
            continue;
        }
        prev_was_fn = false;
        i += 1;
    }
}

struct StaticDiffResult {
    has_breaking_wire:     bool = false,
    has_irreversible_v2:   bool = false,
    has_version_fence:     bool = false,
    has_fence_require_all: bool = false,
    wire_checked:          i64  = 0,
    records_checked:       i64  = 0,
    machines_checked:      i64  = 0,
    migrations_found:      i64  = 0,
}

pure fn file_matches_mod(cfile: const u8[:], mod_name: const u8[:]) -> bool {
    if mod_name.len == 0 { return true; }
    if cfile == mod_name { return true; }
    let suf = str(mod_name, ".goose");
    if cfile == suf[..] { return true; }
    let slash_suf = str("/", suf[..]);
    if ends_with(cfile, slash_suf[..]) { return true; }
    let dir_seg = str("/", mod_name, "/");
    return find(cfile, dir_seg[..]) >= 0;
}

fn diff_contracts(old_c: const ContractSnapshot&, new_c: const ContractSnapshot&, reason_out: u8[>..]&) -> StaticDiffResult {
    reason_out.clear();
    var r = StaticDiffResult {};
    r.has_fence_require_all = new_c.has_fence_require_all && !new_c.saw_fence_disable;
    if new_c.bad_migrate_ver {
        r.has_breaking_wire = true;
        reason_out.append("invalid_migrate_ver");
    }
    if new_c.dup_symbol {
        r.has_breaking_wire = true;
        if reason_out.len == 0 { reason_out.append("duplicate_contract_symbol"); }
    }

    var max_old_mig_ver: u32 = 0;
    var max_new_mig_ver: u32 = 0;

    // Pass 1: Verify every `old_c` wire const, `#record`, `#migrate`, and `#sm::machine` against `new_c`.
    for it in old_c.items {
        let qn = old_c.arena[it.name_off..it.name_off + it.name_len];
        let ov = old_c.arena[it.val_off..it.val_off + it.val_len];
        let idx = snap_find(new_c, it.kind, qn);
        if it.kind == CI_WIRE {
            r.wire_checked += 1;
            if idx < 0 {
                r.has_breaking_wire = true;
                if reason_out.len == 0 { format(reason_out, "removed_wire_const:", qn); }
            } else {
                let nit = new_c.items[idx];
                if new_c.arena[nit.val_off..nit.val_off + nit.val_len] != ov {
                    r.has_breaking_wire = true;
                    if reason_out.len == 0 { format(reason_out, "mutated_wire_const:", qn); }
                }
            }
        } else if it.kind == CI_REC {
            r.records_checked += 1;
            if idx < 0 {
                let midx = snap_find(new_c, CI_MIG, qn);
                if midx < 0 {
                    r.has_breaking_wire = true;
                    if reason_out.len == 0 { format(reason_out, "removed_record_without_migrate:", qn); }
                } else {
                    let mit = new_c.items[midx];
                    let mto = new_c.arena[mit.val_off..mit.val_off + mit.val_len];
                    if snap_find(new_c, CI_REC, mto) < 0 {
                        r.has_breaking_wire = true;
                        if reason_out.len == 0 { format(reason_out, "migrate_target_record_missing:", mto); }
                    } else {
                        r.has_irreversible_v2 = true;
                    }
                }
            } else {
                let nit = new_c.items[idx];
                if new_c.arena[nit.val_off..nit.val_off + nit.val_len] != ov {
                    r.has_breaking_wire = true;
                    if reason_out.len == 0 { format(reason_out, "mutated_record_in_place:", qn); }
                }
            }
        } else if it.kind == CI_MIG {
            if it.ver > max_old_mig_ver { max_old_mig_ver = it.ver; }
            if idx < 0 {
                r.has_breaking_wire = true;
                if reason_out.len == 0 { format(reason_out, "removed_migrate:", qn); }
            } else {
                let nit = new_c.items[idx];
                if new_c.arena[nit.val_off..nit.val_off + nit.val_len] != ov || nit.ver < it.ver {
                    r.has_breaking_wire = true;
                    if reason_out.len == 0 { format(reason_out, "mutated_or_downgraded_migrate:", qn); }
                }
            }
        } else if it.kind == CI_SM {
            r.machines_checked += 1;
            if idx < 0 {
                r.has_breaking_wire = true;
                if reason_out.len == 0 { format(reason_out, "removed_sm_machine:", qn); }
            } else {
                let nit = new_c.items[idx];
                let nsig = new_c.arena[nit.val_off..nit.val_off + nit.val_len];
                if nsig != ov {
                    // `53B-SEC-SUPPLY-HARDEN`: split `fields|inv:...` before additive prefix check so adding
                    // fields to an invariant-bearing `#sm::machine` works AND invariant mutations fail closed!
                    let oi = find(ov, "|inv:");
                    let ni = find(nsig, "|inv:");
                    let oflds = if oi >= 0 { ov[..oi] } else { ov };
                    let oinv  = if oi >= 0 { ov[oi..] } else { ov[0..0] };
                    let nflds = if ni >= 0 { nsig[..ni] } else { nsig };
                    let ninv  = if ni >= 0 { nsig[ni..] } else { nsig[0..0] };
                    let flds_add = (nflds == oflds) || (oflds.len == 0 && nflds.len > 0) ||
                                   (nflds.len > oflds.len && nflds[..oflds.len] == oflds && nflds[oflds.len] == ';');
                    if flds_add && oinv == ninv { r.has_irreversible_v2 = true; }
                    else {
                        r.has_breaking_wire = true;
                        if reason_out.len == 0 { format(reason_out, "mutated_sm_machine_state:", qn); }
                    }
                }
            }
        }
    }

    // Pass 1b (`53B-SEC-SUPPLY-HARDEN`): Transitive cycle-safe check of non-`#record` nested structs
    // and enums referenced by `#record` or `#sm::machine` fields (catches field mutations & enum reorders!).
    var ref_seen: u8[>..] = [];
    ref_seen.resize(old_c.items.len, 0);
    var ref_q: i64[>..] = [];
    for ii in 0..old_c.items.len {
        let k = old_c.items[ii].kind;
        if k == CI_REC || k == CI_SM {
            ref_seen[ii] = 1;
            ref_q.push(ii);
        }
    }
    var rqh: i64 = 0;
    while rqh < ref_q.len {
        let ui = ref_q[rqh];
        rqh += 1;
        let uit = old_c.items[ui];
        let uqn = old_c.arena[uit.name_off..uit.name_off + uit.name_len];
        let uval = old_c.arena[uit.val_off..uit.val_off + uit.val_len];
        let sep_u = find(uqn, "::");
        let ufile = if sep_u >= 0 { uqn[..sep_u] } else { uqn[0..0] };
        let inv_cut = find(uval, "|inv:");
        let fpart = if inv_cut >= 0 { uval[..inv_cut] } else { uval };
        // Scan ONLY type expressions (between `:` and `;` in `field:Type;...`), supporting both
        // same-file types and cross-file `mod::Type` or unique short-name references!
        var fp: i64 = 0;
        while fp < fpart.len {
            let semi_rel = find_byte(fpart[fp..], ';');
            let seg = if semi_rel >= 0 { fpart[fp..fp + semi_rel] } else { fpart[fp..] };
            fp = if semi_rel >= 0 { fp + semi_rel + 1 } else { fpart.len };
            let col = find_byte(seg, ':');
            let texpr = if col >= 0 && col + 1 < seg.len { seg[col + 1..] } else { seg };
            var tp: i64 = 0;
            while tp < texpr.len {
                if is_ident_ch(texpr[tp]) {
                    let ts = tp;
                    while tp < texpr.len && (is_ident_ch(texpr[tp]) || texpr[tp] == ':') { tp += 1; }
                    let raw_t = texpr[ts..tp];
                    let sep_q = find(raw_t, "::");
                    let tmod = if sep_q >= 0 { raw_t[..sep_q] } else { raw_t[0..0] };
                    let idt  = if sep_q >= 0 { raw_t[sep_q + 2..] } else { raw_t };
                    if idt.len == 0 { continue; }
                    // First try same-file match; if qualified (`mod::Type`) or not in same file, match cross-file!
                    var matched_same = false;
                    for ci in 0..old_c.items.len {
                        let ck = old_c.items[ci].kind;
                        if ck != CI_STRUCT && ck != CI_ENUM { continue; }
                        let cqn = old_c.arena[old_c.items[ci].name_off..old_c.items[ci].name_off + old_c.items[ci].name_len];
                        let sep_c = find(cqn, "::");
                        let cfile = if sep_c >= 0 { cqn[..sep_c] } else { cqn[0..0] };
                        let cname = if sep_c >= 0 { cqn[sep_c + 2..] } else { cqn };
                        if cname != idt { continue; }
                        if tmod.len == 0 && cfile == ufile {
                            matched_same = true;
                            if ref_seen[ci] == 0 { ref_seen[ci] = 1; ref_q.push(ci); }
                        }
                    }
                    if !matched_same {
                        for ci in 0..old_c.items.len {
                            if ref_seen[ci] != 0 { continue; }
                            let ck = old_c.items[ci].kind;
                            if ck != CI_STRUCT && ck != CI_ENUM { continue; }
                            let cqn = old_c.arena[old_c.items[ci].name_off..old_c.items[ci].name_off + old_c.items[ci].name_len];
                            let sep_c = find(cqn, "::");
                            let cfile = if sep_c >= 0 { cqn[..sep_c] } else { cqn[0..0] };
                            let cname = if sep_c >= 0 { cqn[sep_c + 2..] } else { cqn };
                            if cname != idt { continue; }
                            if tmod.len == 0 || file_matches_mod(cfile, tmod) {
                                ref_seen[ci] = 1;
                                ref_q.push(ci);
                            }
                        }
                    }
                } else {
                    tp += 1;
                }
            }
        }
    }
    for ci in 0..old_c.items.len {
        if ref_seen[ci] == 0 { continue; }
        let it = old_c.items[ci];
        if it.kind != CI_STRUCT && it.kind != CI_ENUM { continue; }
        let qn = old_c.arena[it.name_off..it.name_off + it.name_len];
        let ov = old_c.arena[it.val_off..it.val_off + it.val_len];
        let idx = snap_find(new_c, it.kind, qn);
        if it.kind == CI_STRUCT {
            if idx < 0 {
                r.has_breaking_wire = true;
                if reason_out.len == 0 { format(reason_out, "removed_nested_struct:", qn); }
            } else {
                let nit = new_c.items[idx];
                if new_c.arena[nit.val_off..nit.val_off + nit.val_len] != ov {
                    r.has_breaking_wire = true;
                    if reason_out.len == 0 { format(reason_out, "mutated_nested_struct:", qn); }
                }
            }
        } else {
            if idx < 0 {
                r.has_breaking_wire = true;
                if reason_out.len == 0 { format(reason_out, "removed_nested_enum:", qn); }
            } else {
                let nit = new_c.items[idx];
                let nsig = new_c.arena[nit.val_off..nit.val_off + nit.val_len];
                if nsig != ov {
                    let appended = (ov.len == 0 && nsig.len > 0) ||
                                   (nsig.len > ov.len && nsig[..ov.len] == ov && nsig[ov.len] == ';');
                    if appended { r.has_irreversible_v2 = true; }
                    else {
                        r.has_breaking_wire = true;
                        if reason_out.len == 0 { format(reason_out, "reordered_or_mutated_enum:", qn); }
                    }
                }
            }
        }
    }

    // Pass 2: Inspect newly added wire `OP_*` constants & `#migrate` declarations in `new_c`.
    for it in new_c.items {
        let qn = new_c.arena[it.name_off..it.name_off + it.name_len];
        if it.kind == CI_WIRE {
            let sep = find(qn, "::");
            let short = if sep >= 0 { qn[sep + 2..] } else { qn };
            if starts_with(short, "OP_") && snap_find(old_c, CI_WIRE, qn) < 0 {
                r.has_irreversible_v2 = true;
            }
        } else if it.kind == CI_MIG {
            r.migrations_found += 1;
            if it.ver > max_new_mig_ver { max_new_mig_ver = it.ver; }
            let mto = new_c.arena[it.val_off..it.val_off + it.val_len];
            if snap_find(new_c, CI_REC, mto) < 0 {
                r.has_breaking_wire = true;
                if reason_out.len == 0 { format(reason_out, "migrate_target_record_missing:", mto); }
            }
            let oidx = snap_find(old_c, CI_MIG, qn);
            if oidx < 0 || old_c.items[oidx].ver < it.ver {
                r.has_irreversible_v2 = true;
            }
        }
    }

    // Verify `version_fence` target version covers any newly bumped `#migrate(..., ver = N)`
    // (`53B-SEC-SUPPLY-HARDEN`: closes global `fence_ver_dynamic` bypass! Resolves ONLY top-level
    // `CI_CONST_INT` in the exact calling file or unambiguous qualified module; fails closed on conflict!).
    var eff_max_fence_ver: u32 = new_c.max_fence_ver;
    if new_c.fence_ver_idents.len > 0 {
        var fp: i64 = 0;
        while fp < new_c.fence_ver_idents.len {
            let nl = find_byte(new_c.fence_ver_idents[fp..], '\n');
            let row = if nl >= 0 { new_c.fence_ver_idents[fp..fp + nl] } else { new_c.fence_ver_idents[fp..] };
            fp = if nl >= 0 { fp + nl + 1 } else { new_c.fence_ver_idents.len };
            let tab = find_byte(row, '\t');
            if tab < 0 || tab + 1 >= row.len { continue; }
            let call_file = row[..tab];
            let fid = trim_ascii(row[tab + 1..]);
            if fid.len == 0 { continue; }
            let sep_f = find(fid, "::");
            let mod_f = if sep_f >= 0 { fid[..sep_f] } else { fid[0..0] };
            let short_f = if sep_f >= 0 { fid[sep_f + 2..] } else { fid };
            var matched_cnt: i64 = 0;
            var matched_ver: u32 = 0;
            var conflict = false;
            for cit in new_c.items {
                if cit.kind != CI_CONST_INT { continue; }
                let cqn = new_c.arena[cit.name_off..cit.name_off + cit.name_len];
                let sep_c = find(cqn, "::");
                let cfile = if sep_c >= 0 { cqn[..sep_c] } else { cqn[0..0] };
                let short_c = if sep_c >= 0 { cqn[sep_c + 2..] } else { cqn };
                if short_c != short_f { continue; }
                let file_ok = if mod_f.len == 0 { cfile == call_file } else { file_matches_mod(cfile, mod_f) };
                if !file_ok { continue; }
                if matched_cnt > 0 && cit.ver != matched_ver { conflict = true; }
                matched_cnt += 1;
                matched_ver = cit.ver;
            }
            if matched_cnt == 1 && !conflict && matched_ver > eff_max_fence_ver {
                eff_max_fence_ver = matched_ver;
            }
        }
    }
    let fence_ver_ok = (max_new_mig_ver <= max_old_mig_ver) ||
                       (eff_max_fence_ver >= max_new_mig_ver);
    if !fence_ver_ok && new_c.fence_ver_dynamic && reason_out.len == 0 {
        reason_out.append("unverified_dynamic_fence_version");
    }
    r.has_version_fence = new_c.has_version_fence && fence_ver_ok;
    return r;
}

// ---- Live Heterogeneous 3-Node & 5-Node `gfork_vsr` + `VSR2` + `[2][ver:u16le]` VOPR ----

struct VoprUpgradeStats {
    ok:                 bool = true,
    seeds_passed:       i64  = 0,
    mixed_failovers:    i64  = 0,
    rollbacks_verified: i64  = 0,
    fences_verified:    i64  = 0,
    wire_frames_ok:     i64  = 0,
    drops_exercised:    i64  = 0,
}

fn pump_mixed_net_3(net: gfork_vsr::VsrNet&, s: sim::Sim&, clk: const time::SimClock&, tr: trace_ir::TraceLog&,
                    r0: gfork_vsr::VsrReplica&, c0: gfork_core::GforkCore&, d0: storage_sim::SimBlockDev&, m0: merkle_log::MerkleLog&,
                    r1: gfork_vsr::VsrReplica&, c1: gfork_core::GforkCore&, d1: storage_sim::SimBlockDev&, m1: merkle_log::MerkleLog&,
                    r2: gfork_vsr::VsrReplica&, c2: gfork_core::GforkCore&, d2: storage_sim::SimBlockDev&, m2: merkle_log::MerkleLog&,
                    wire_ok_cnt: i64&) -> bool {
    var msg = gfork_vsr::VsrMsg {};
    var mk: u8[>..] = [];
    var mv: u8[>..] = [];
    var req_seq: u32 = 1;
    for _ in 0..400 {
        if net.queue.len == 0 { break; }
        let idx = sim::next_range(s, 0, net.queue.len);
        msg = net.queue[idx];
        let last = net.queue.len - 1;
        if idx != last { net.queue[idx] = net.queue[last]; }
        let _ = net.queue.pop();
        mk.clear();
        mv.clear();
        if msg.k_len > 0 { mk.append(net.arena[msg.k_off..msg.k_off + msg.k_len]); }
        if msg.v_len > 0 { mv.append(net.arena[msg.v_off..msg.v_off + msg.v_len]); }
        if !gfork_wire::verify_mixed_vsr2_wire_roundtrip(msg, mk[..], mv[..], req_seq) { return false; }
        wire_ok_cnt += 1;
        req_seq += 1;

        let now_m = time::clock_mono(clk);
        if msg.to_id == 0 {
            let need = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 1 { gfork_vsr::finish_sync_from_peer(r0, r1, c0, d0, m0, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r0, r2, c0, d0, m0, net, s, tr, now_m); }
        } else if msg.to_id == 1 {
            let need = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r1, r0, c1, d1, m1, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r1, r2, c1, d1, m1, net, s, tr, now_m); }
        } else if msg.to_id == 2 {
            let need = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, now_m); }
            else if need == 1 { gfork_vsr::finish_sync_from_peer(r2, r1, c2, d2, m2, net, s, tr, now_m); }
        }
    }
    return true;
}

fn pump_mixed_net_5(net: gfork_vsr::VsrNet&, s: sim::Sim&, clk: const time::SimClock&, tr: trace_ir::TraceLog&,
                    r0: gfork_vsr::VsrReplica&, c0: gfork_core::GforkCore&, d0: storage_sim::SimBlockDev&, m0: merkle_log::MerkleLog&,
                    r1: gfork_vsr::VsrReplica&, c1: gfork_core::GforkCore&, d1: storage_sim::SimBlockDev&, m1: merkle_log::MerkleLog&,
                    r2: gfork_vsr::VsrReplica&, c2: gfork_core::GforkCore&, d2: storage_sim::SimBlockDev&, m2: merkle_log::MerkleLog&,
                    r3: gfork_vsr::VsrReplica&, c3: gfork_core::GforkCore&, d3: storage_sim::SimBlockDev&, m3: merkle_log::MerkleLog&,
                    r4: gfork_vsr::VsrReplica&, c4: gfork_core::GforkCore&, d4: storage_sim::SimBlockDev&, m4: merkle_log::MerkleLog&,
                    wire_ok_cnt: i64&) -> bool {
    var msg = gfork_vsr::VsrMsg {};
    var mk: u8[>..] = [];
    var mv: u8[>..] = [];
    var req_seq: u32 = 1;
    for _ in 0..800 {
        if net.queue.len == 0 { break; }
        let idx = sim::next_range(s, 0, net.queue.len);
        msg = net.queue[idx];
        let last = net.queue.len - 1;
        if idx != last { net.queue[idx] = net.queue[last]; }
        let _ = net.queue.pop();
        mk.clear();
        mv.clear();
        if msg.k_len > 0 { mk.append(net.arena[msg.k_off..msg.k_off + msg.k_len]); }
        if msg.v_len > 0 { mv.append(net.arena[msg.v_off..msg.v_off + msg.v_len]); }
        if !gfork_wire::verify_mixed_vsr2_wire_roundtrip(msg, mk[..], mv[..], req_seq) { return false; }
        wire_ok_cnt += 1;
        req_seq += 1;

        let now_m = time::clock_mono(clk);
        if msg.to_id == 0 {
            let need = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 1 { gfork_vsr::finish_sync_from_peer(r0, r1, c0, d0, m0, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r0, r2, c0, d0, m0, net, s, tr, now_m); }
            else if need == 3 { gfork_vsr::finish_sync_from_peer(r0, r3, c0, d0, m0, net, s, tr, now_m); }
            else if need == 4 { gfork_vsr::finish_sync_from_peer(r0, r4, c0, d0, m0, net, s, tr, now_m); }
        } else if msg.to_id == 1 {
            let need = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r1, r0, c1, d1, m1, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r1, r2, c1, d1, m1, net, s, tr, now_m); }
            else if need == 3 { gfork_vsr::finish_sync_from_peer(r1, r3, c1, d1, m1, net, s, tr, now_m); }
            else if need == 4 { gfork_vsr::finish_sync_from_peer(r1, r4, c1, d1, m1, net, s, tr, now_m); }
        } else if msg.to_id == 2 {
            let need = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, now_m); }
            else if need == 1 { gfork_vsr::finish_sync_from_peer(r2, r1, c2, d2, m2, net, s, tr, now_m); }
            else if need == 3 { gfork_vsr::finish_sync_from_peer(r2, r3, c2, d2, m2, net, s, tr, now_m); }
            else if need == 4 { gfork_vsr::finish_sync_from_peer(r2, r4, c2, d2, m2, net, s, tr, now_m); }
        } else if msg.to_id == 3 {
            let need = gfork_vsr::handle_msg(r3, c3, d3, m3, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r3, r0, c3, d3, m3, net, s, tr, now_m); }
            else if need == 1 { gfork_vsr::finish_sync_from_peer(r3, r1, c3, d3, m3, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r3, r2, c3, d3, m3, net, s, tr, now_m); }
            else if need == 4 { gfork_vsr::finish_sync_from_peer(r3, r4, c3, d3, m3, net, s, tr, now_m); }
        } else if msg.to_id == 4 {
            let need = gfork_vsr::handle_msg(r4, c4, d4, m4, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r4, r0, c4, d4, m4, net, s, tr, now_m); }
            else if need == 1 { gfork_vsr::finish_sync_from_peer(r4, r1, c4, d4, m4, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r4, r2, c4, d4, m4, net, s, tr, now_m); }
            else if need == 3 { gfork_vsr::finish_sync_from_peer(r4, r3, c4, d4, m4, net, s, tr, now_m); }
        }
    }
    return true;
}

fn encode_record_env(ver: u16, payload: const u8[:], out: u8[>..]&) {
    out.clear();
    out.resize(3 + payload.len, 0);
    out[0] = gfork_records::WAL_REC_MIGRATED;
    binary::put_u16le(out[..], 1, ver);
    if payload.len > 0 { out[3..3 + payload.len].copy_from(payload); }
}

fn verify_record_env_in_core(c: gfork_core::GforkCore&, d: storage_sim::SimBlockDev&, s: sim::Sim&,
                             k: const u8[:], expect_ver: u16, expect_payload: const u8[:]) -> bool {
    var raw: u8[>..] = [];
    if !gfork_core::get(c, d, s, 0, k, raw) { return false; }
    if raw.len < 3 || raw[0] != gfork_records::WAL_REC_MIGRATED { return false; }
    let v = binary::u16le(raw[..], 1);
    return v == expect_ver && raw[3..] == expect_payload;
}

fn send_prepare_for_op(primary: const gfork_vsr::VsrReplica&, to_id: i64, op_no: u64,
                       net: gfork_vsr::VsrNet&, s: sim::Sim&) {
    if op_no < primary.log_base_op + 1 { return; }
    let idx = (op_no - primary.log_base_op - 1) as i64;
    if idx < 0 || idx >= primary.ops.len { return; }
    let op = primary.ops[idx];
    let k = primary.op_arena[op.k_off..op.k_off + op.k_len];
    let v = primary.op_arena[op.v_off..op.v_off + op.v_len];
    gfork_vsr::net_send(net, s, gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare,
        from_id: primary.id, to_id: to_id, view: primary.state.view,
        op_no: op.op_no, commit_no: primary.state.commit_no, commit_ts: op.commit_ts,
        schema_ver: op.schema_ver, is_fence: op.is_fence, target_ver: op.target_ver,
        op_kind: op.op_kind, table_id: op.table_id, ..
    }, k, v);
}

fn run_mixed_version_vopr_3(seeds: i64) -> VoprUpgradeStats {
    var st = VoprUpgradeStats {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288, .. };
    var env_buf: u8[>..] = [];
    for sd in 0..seeds {
        var s = sim::Sim {};
        sim::init_seed(s, (460000 + sd) as u64, 50000);
        var clk = time::sim_clock_init(1000000, 1700000000);
        var tr = trace_ir::TraceLog {};
        var net = gfork_vsr::VsrNet {};
        gfork_vsr::net_init(net, 3);
        let use_durable = (sd & 1) == 1;

        var d0 = storage_sim::SimBlockDev {}; var d1 = storage_sim::SimBlockDev {}; var d2 = storage_sim::SimBlockDev {};
        var c0 = gfork_core::GforkCore {}; var c1 = gfork_core::GforkCore {}; var c2 = gfork_core::GforkCore {};
        if !gfork_core::open_sim(c0, d0, s, cfg) || !gfork_core::open_sim(c1, d1, s, cfg) || !gfork_core::open_sim(c2, d2, s, cfg) {
            st.ok = false; return st;
        }
        var m0 = merkle_log::MerkleLog {}; var m1 = merkle_log::MerkleLog {}; var m2 = merkle_log::MerkleLog {};
        merkle_log::init_log(m0); merkle_log::init_log(m1); merkle_log::init_log(m2);

        let t0 = time::clock_mono(clk);
        var r0 = gfork_vsr::VsrReplica {}; var r1 = gfork_vsr::VsrReplica {}; var r2 = gfork_vsr::VsrReplica {};
        if use_durable {
            gfork_vsr::replica_init_durable(r0, 0, 3, 1, false, false, 0, t0);
            gfork_vsr::replica_init_durable(r1, 1, 3, 1, false, false, 0, t0);
            gfork_vsr::replica_init_durable(r2, 2, 3, 1, false, false, 0, t0);
        } else {
            gfork_vsr::replica_init_mem(r0, 0, 3, 1, false, t0);
            gfork_vsr::replica_init_mem(r1, 1, 3, 1, false, t0);
            gfork_vsr::replica_init_mem(r2, 2, 3, 1, false, t0);
        }
        r0.fence_require_all = true; r1.fence_require_all = true; r2.fence_require_all = true;

        // Phase A: Active packet drops (`drop_ppm = 40000`) + retry ticks in `V_1` baseline!
        net.drop_ppm = 40000;
        encode_record_env(1, "acct:100:v1", env_buf);
        let op1 = if use_durable {
            gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 0, "rec:1", env_buf[..], tr, t0)
        } else {
            gfork_vsr::propose_put(r0, net, s, 0, "rec:1", env_buf[..], tr, t0)
        };
        if op1 == 0 { st.ok = false; return st; }
        for _ in 0..8 {
            if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
                st.ok = false; return st;
            }
            if r0.state.commit_no == 1 && r1.state.commit_no == 1 && r2.state.commit_no == 1 { break; }
            send_prepare_for_op(r0, 1, 1, net, s);
            send_prepare_for_op(r0, 2, 1, net, s);
            gfork_vsr::broadcast_primary_heartbeat(r0, net, s, time::clock_mono(clk));
        }
        if r0.state.commit_no != 1 || r1.state.commit_no != 1 || r2.state.commit_no != 1 { st.ok = false; return st; }

        // Phase B: Rolling upgrade `r1 -> V_2` + failover `V_1 (r0) -> V_2 (r1)` under active drops!
        if !gfork_vsr::upgrade_replica_binary(r1, 2) { st.ok = false; return st; }
        time::sim_clock_advance_ms(clk, 600);
        let t1 = time::clock_mono(clk);
        if use_durable {
            gfork_vsr::start_view_change_durable(r1, c1, d1, net, s, 1, tr, t1);
            gfork_vsr::start_view_change_durable(r2, c2, d2, net, s, 1, tr, t1);
        } else {
            gfork_vsr::start_view_change(r1, net, s, 1, tr, t1);
            gfork_vsr::start_view_change(r2, net, s, 1, tr, t1);
        }
        for _ in 0..8 {
            if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
                st.ok = false; return st;
            }
            if gfork_vsr::is_primary(r1) && r1.state.view == 1 { break; }
            gfork_vsr::broadcast_start_view_change(r1, net, s);
            gfork_vsr::broadcast_start_view_change(r2, net, s);
        }
        if !gfork_vsr::is_primary(r1) || r1.state.view != 1 { st.ok = false; return st; }
        st.mixed_failovers += 1;

        encode_record_env(1, "acct:250:v1", env_buf);
        let op2 = if use_durable {
            gfork_vsr::propose_put_durable(r1, c1, d1, net, s, 0, "rec:2", env_buf[..], tr, t1)
        } else {
            gfork_vsr::propose_put(r1, net, s, 0, "rec:2", env_buf[..], tr, t1)
        };
        if op2 == 0 { st.ok = false; return st; }
        for _ in 0..8 {
            if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
                st.ok = false; return st;
            }
            if r0.state.commit_no == 2 && r1.state.commit_no == 2 && r2.state.commit_no == 2 { break; }
            send_prepare_for_op(r1, 0, 2, net, s);
            send_prepare_for_op(r1, 2, 2, net, s);
            gfork_vsr::broadcast_primary_heartbeat(r1, net, s, time::clock_mono(clk));
        }
        if r0.state.commit_no != 2 || r1.state.commit_no != 2 || r2.state.commit_no != 2 { st.ok = false; return st; }

        // Phase C: Emergency rollback (`r1`: `V_2 -> V_1`) + failover back to `V_1` primary (`r2`, view 2)!
        net.drop_ppm = 0;
        if !gfork_vsr::upgrade_replica_binary(r1, 1) { st.ok = false; return st; }
        time::sim_clock_advance_ms(clk, 600);
        let t2 = time::clock_mono(clk);
        if use_durable {
            gfork_vsr::start_view_change_durable(r2, c2, d2, net, s, 2, tr, t2);
            gfork_vsr::start_view_change_durable(r0, c0, d0, net, s, 2, tr, t2);
        } else {
            gfork_vsr::start_view_change(r2, net, s, 2, tr, t2);
            gfork_vsr::start_view_change(r0, net, s, 2, tr, t2);
        }
        if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if !gfork_vsr::is_primary(r2) || r2.state.view != 2 { st.ok = false; return st; }
        if !verify_record_env_in_core(c0, d0, s, "rec:2", 1, "acct:250:v1") ||
           !verify_record_env_in_core(c1, d1, s, "rec:2", 1, "acct:250:v1") ||
           !verify_record_env_in_core(c2, d2, s, "rec:2", 1, "acct:250:v1") {
            st.ok = false; return st;
        }
        st.rollbacks_verified += 1;

        // Phase D: Upgrade 2/3 (`r0=V2`, `r2=V2`, `r1=V1`) -> strict `version_fence(2)` MUST stay uncommitted
        // AND pipelining normal ops behind the uncommitted fence MUST be blocked (P0-1 regression check!).
        if !gfork_vsr::upgrade_replica_binary(r0, 2) || !gfork_vsr::upgrade_replica_binary(r2, 2) {
            st.ok = false; return st;
        }
        let vers_2of3: u32[3] = [r0.max_supported_ver, r1.max_supported_ver, r2.max_supported_ver];
        if gfork_vsr::all_replicas_support_ver(vers_2of3[..], 2) { st.ok = false; return st; }
        let fop = if use_durable {
            gfork_vsr::propose_version_fence_durable(r2, c2, d2, net, s, 2, tr, t2)
        } else {
            gfork_vsr::propose_version_fence(r2, net, s, 2, tr, t2)
        };
        if fop != 3 { st.ok = false; return st; }
        // Pipelining a PUT behind uncommitted strict `version_fence` MUST be refused fail-closed!
        let pip_op = if use_durable {
            gfork_vsr::propose_put_durable(r2, c2, d2, net, s, 0, "blocked", "x", tr, t2)
        } else {
            gfork_vsr::propose_put(r2, net, s, 0, "blocked", "x", tr, t2)
        };
        if pip_op != 0 { st.ok = false; return st; }
        if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if r2.state.commit_no != 2 || r2.state.schema_ver != 1 || r1.state.halted { st.ok = false; return st; }

        // Complete rolling upgrade (`r1 -> V_2`, 3/3 = 100%) -> re-deliver `Prepare(op=3, fence=2)` cleanly via VSR!
        if !gfork_vsr::upgrade_replica_binary(r1, 2) { st.ok = false; return st; }
        send_prepare_for_op(r2, 1, 3, net, s);
        if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if r0.state.schema_ver != 2 || r1.state.schema_ver != 2 || r2.state.schema_ver != 2 { st.ok = false; return st; }

        // Post-fence: commit `[2][ver=2]` migrated record, verify rollback rejected, AND test durable `vsr_recover`!
        encode_record_env(2, "acct:250:v2_migrated", env_buf);
        let op4 = if use_durable {
            gfork_vsr::propose_put_durable(r2, c2, d2, net, s, 0, "rec:2", env_buf[..], tr, t2)
        } else {
            gfork_vsr::propose_put(r2, net, s, 0, "rec:2", env_buf[..], tr, t2)
        };
        if op4 != 4 { st.ok = false; return st; }
        if !pump_mixed_net_3(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if !verify_record_env_in_core(c0, d0, s, "rec:2", 2, "acct:250:v2_migrated") ||
           !verify_record_env_in_core(c1, d1, s, "rec:2", 2, "acct:250:v2_migrated") ||
           !verify_record_env_in_core(c2, d2, s, "rec:2", 2, "acct:250:v2_migrated") {
            st.ok = false; return st;
        }
        if gfork_vsr::upgrade_replica_binary(r0, 1) ||
           gfork_vsr::upgrade_replica_binary(r1, 1) ||
           gfork_vsr::upgrade_replica_binary(r2, 1) {
            st.ok = false; return st;
        }
        if use_durable {
            // Durable crash-recovery MUST reject booting a rolled-back V1 binary on `schema_ver=2` AND preserve `fence_require_all`!
            var rec_v1 = gfork_vsr::VsrReplica {};
            if gfork_vsr::vsr_recover(rec_v1, c2, d2, s, 2, 3, 1, false, false, 0, t2) { st.ok = false; return st; }
            var rec_v2 = gfork_vsr::VsrReplica {};
            if !gfork_vsr::vsr_recover(rec_v2, c2, d2, s, 2, 3, 2, false, false, 0, t2) { st.ok = false; return st; }
            if rec_v2.state.schema_ver != 2 || !rec_v2.fence_require_all { st.ok = false; return st; }
        }
        st.fences_verified += 1;
        st.drops_exercised += net.dropped_cnt as i64;
        st.seeds_passed += 1;
    }
    return st;
}

// 5-node heterogeneous VSR VOPR: tests mixed failover, emergency rollback, and 100%-quorum fence blocked at 3/5 & 4/5!
fn run_mixed_version_vopr_5(seeds: i64) -> VoprUpgradeStats {
    var st = VoprUpgradeStats {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288, .. };
    var env_buf: u8[>..] = [];
    for sd in 0..seeds {
        var s = sim::Sim {};
        sim::init_seed(s, (465000 + sd) as u64, 50000);
        var clk = time::sim_clock_init(1000000, 1700000000);
        var tr = trace_ir::TraceLog {};
        var net = gfork_vsr::VsrNet {};
        gfork_vsr::net_init(net, 5);

        var d0 = storage_sim::SimBlockDev {}; var d1 = storage_sim::SimBlockDev {}; var d2 = storage_sim::SimBlockDev {};
        var d3 = storage_sim::SimBlockDev {}; var d4 = storage_sim::SimBlockDev {};
        var c0 = gfork_core::GforkCore {}; var c1 = gfork_core::GforkCore {}; var c2 = gfork_core::GforkCore {};
        var c3 = gfork_core::GforkCore {}; var c4 = gfork_core::GforkCore {};
        if !gfork_core::open_sim(c0, d0, s, cfg) || !gfork_core::open_sim(c1, d1, s, cfg) ||
           !gfork_core::open_sim(c2, d2, s, cfg) || !gfork_core::open_sim(c3, d3, s, cfg) ||
           !gfork_core::open_sim(c4, d4, s, cfg) {
            st.ok = false; return st;
        }
        var m0 = merkle_log::MerkleLog {}; var m1 = merkle_log::MerkleLog {}; var m2 = merkle_log::MerkleLog {};
        var m3 = merkle_log::MerkleLog {}; var m4 = merkle_log::MerkleLog {};
        merkle_log::init_log(m0); merkle_log::init_log(m1); merkle_log::init_log(m2);
        merkle_log::init_log(m3); merkle_log::init_log(m4);

        let t0 = time::clock_mono(clk);
        var r0 = gfork_vsr::VsrReplica {}; var r1 = gfork_vsr::VsrReplica {}; var r2 = gfork_vsr::VsrReplica {};
        var r3 = gfork_vsr::VsrReplica {}; var r4 = gfork_vsr::VsrReplica {};
        gfork_vsr::replica_init_mem(r0, 0, 5, 1, false, t0); r0.fence_require_all = true;
        gfork_vsr::replica_init_mem(r1, 1, 5, 1, false, t0); r1.fence_require_all = true;
        gfork_vsr::replica_init_mem(r2, 2, 5, 1, false, t0); r2.fence_require_all = true;
        gfork_vsr::replica_init_mem(r3, 3, 5, 1, false, t0); r3.fence_require_all = true;
        gfork_vsr::replica_init_mem(r4, 4, 5, 1, false, t0); r4.fence_require_all = true;

        // Upgrade 2/5 -> failover V1 (r0) -> V2 (r1) -> write V1 record -> emergency rollback r1 -> V1!
        if !gfork_vsr::upgrade_replica_binary(r1, 2) || !gfork_vsr::upgrade_replica_binary(r2, 2) {
            st.ok = false; return st;
        }
        time::sim_clock_advance_ms(clk, 600);
        let t1 = time::clock_mono(clk);
        gfork_vsr::start_view_change(r1, net, s, 1, tr, t1);
        gfork_vsr::start_view_change(r2, net, s, 1, tr, t1);
        gfork_vsr::start_view_change(r3, net, s, 1, tr, t1);
        if !pump_mixed_net_5(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, r3, c3, d3, m3, r4, c4, d4, m4, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if !gfork_vsr::is_primary(r1) || r1.state.view != 1 { st.ok = false; return st; }
        st.mixed_failovers += 1;

        encode_record_env(1, "acct5:v1", env_buf);
        if gfork_vsr::propose_put(r1, net, s, 0, "rec5:1", env_buf[..], tr, t1) != 1 { st.ok = false; return st; }
        if !pump_mixed_net_5(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, r3, c3, d3, m3, r4, c4, d4, m4, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if !gfork_vsr::upgrade_replica_binary(r1, 1) { st.ok = false; return st; }
        st.rollbacks_verified += 1;

        // Upgrade to 3/5 (`r0, r1, r2` = V2, `r3, r4` = V1) -> fence MUST stay blocked!
        if !gfork_vsr::upgrade_replica_binary(r0, 2) || !gfork_vsr::upgrade_replica_binary(r1, 2) {
            st.ok = false; return st;
        }
        if gfork_vsr::propose_version_fence(r1, net, s, 2, tr, t1) != 2 { st.ok = false; return st; }
        if !pump_mixed_net_5(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, r3, c3, d3, m3, r4, c4, d4, m4, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if r1.state.commit_no != 1 || r1.state.schema_ver != 1 || r3.state.halted || r4.state.halted {
            st.ok = false; return st;
        }

        // Upgrade to 4/5 (`r3` = V2, `r4` still V1) -> fence MUST STILL stay blocked!
        if !gfork_vsr::upgrade_replica_binary(r3, 2) { st.ok = false; return st; }
        send_prepare_for_op(r1, 3, 2, net, s);
        if !pump_mixed_net_5(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, r3, c3, d3, m3, r4, c4, d4, m4, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if r1.state.commit_no != 1 || r1.state.schema_ver != 1 || r4.state.halted { st.ok = false; return st; }

        // Upgrade 5/5 (`r4` = V2, 100% quorum!) -> fence commits on ALL 5 replicas & blocks rollback on ALL 5!
        if !gfork_vsr::upgrade_replica_binary(r4, 2) { st.ok = false; return st; }
        send_prepare_for_op(r1, 4, 2, net, s);
        if !pump_mixed_net_5(net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, r3, c3, d3, m3, r4, c4, d4, m4, st.wire_frames_ok) {
            st.ok = false; return st;
        }
        if r0.state.schema_ver != 2 || r1.state.schema_ver != 2 || r2.state.schema_ver != 2 ||
           r3.state.schema_ver != 2 || r4.state.schema_ver != 2 {
            st.ok = false; return st;
        }
        if gfork_vsr::upgrade_replica_binary(r0, 1) || gfork_vsr::upgrade_replica_binary(r1, 1) ||
           gfork_vsr::upgrade_replica_binary(r2, 1) || gfork_vsr::upgrade_replica_binary(r3, 1) ||
           gfork_vsr::upgrade_replica_binary(r4, 1) {
            st.ok = false; return st;
        }
        st.fences_verified += 1;
        st.seeds_passed += 1;
    }
    return st;
}

// ---- Stage 54B (`54B-PROGRESS-LOCKDEP-ROLLUP`): Live Mixed-Version Rolling Upgrade (`1->2->3`)
//      over Real Loopback TCP (`dual_vopr::RealOsEnv`) + Mid-Upgrade `SIGKILL` + Downgrade Rollback,
//      Verified by `linearize::sweep_line_reg` Pre-Filter & `elle::check` DSG Oracle! ----

struct LiveRollupStats {
    ok:                 bool = true,
    seeds_passed:       i64  = 0,
    tcp_frames_ok:      i64  = 0,
    sigkills_executed:  i64  = 0,
    rollbacks_verified: i64  = 0,
    fences_verified:    i64  = 0,
    linearize_atomic:   bool = false,
    elle_ok:            bool = false,
    elle_txs:           i64  = 0,
    elle_anomalies:     u32  = 0,
}

// Pumps VSR network messages by transmitting every `VSR2` wire frame across real kernel loopback TCP
// via `dual_vopr::RealOsEnv` (`env_send` / `env_recv`) and verifying mixed-version roundtrip framing!
fn pump_live_tcp_net_3(os_env: dual_vopr::RealOsEnv&, tcp_seq: u64&,
                       net: gfork_vsr::VsrNet&, s: sim::Sim&, clk: const time::SimClock&, tr: trace_ir::TraceLog&,
                       r0: gfork_vsr::VsrReplica&, c0: gfork_core::GforkCore&, d0: storage_sim::SimBlockDev&, m0: merkle_log::MerkleLog&,
                       r1: gfork_vsr::VsrReplica&, c1: gfork_core::GforkCore&, d1: storage_sim::SimBlockDev&, m1: merkle_log::MerkleLog&,
                       r2: gfork_vsr::VsrReplica&, c2: gfork_core::GforkCore&, d2: storage_sim::SimBlockDev&, m2: merkle_log::MerkleLog&,
                       tcp_ok_cnt: i64&) -> bool {
    var msg = gfork_vsr::VsrMsg {};
    var mk: u8[>..] = [];
    var mv: u8[>..] = [];
    var frame: u8[>..] = [];
    var rx_pay: u8[>..] = [];
    var req_seq: u32 = 1;
    for _ in 0..400 {
        if net.queue.len == 0 { break; }
        let idx = sim::next_range(s, 0, net.queue.len);
        msg = net.queue[idx];
        let last = net.queue.len - 1;
        if idx != last { net.queue[idx] = net.queue[last]; }
        let _ = net.queue.pop();
        mk.clear();
        mv.clear();
        if msg.k_len > 0 { mk.append(net.arena[msg.k_off..msg.k_off + msg.k_len]); }
        if msg.v_len > 0 { mv.append(net.arena[msg.v_off..msg.v_off + msg.v_len]); }
        if !gfork_wire::verify_mixed_vsr2_wire_roundtrip(msg, mk[..], mv[..], req_seq) { return false; }

        // Transmit real VSR envelope bytes over loopback TCP (`RealOsEnv`) and verify byte-exact delivery!
        frame.clear();
        format(frame, msg.from_id, ":", msg.to_id, ":", msg.view, ":", msg.op_no, ":", msg.schema_ver, ":");
        if mk.len > 0 { frame.append(mk[..]); }
        frame.push('|');
        if mv.len > 0 { frame.append(mv[..]); }
        tcp_seq += 1;
        if !dual_vopr::env_send(os_env, msg.from_id, msg.to_id, tcp_seq, frame[..]) { return false; }
        var rx_from: i64 = -1;
        var rx_to: i64 = -1;
        var rx_seq: u64 = 0;
        if !dual_vopr::env_recv(os_env, rx_from, rx_to, rx_seq, rx_pay) { return false; }
        if rx_from != msg.from_id || rx_to != msg.to_id || rx_seq != tcp_seq || rx_pay[..] != frame[..] {
            return false;
        }
        tcp_ok_cnt += 1;
        req_seq += 1;

        let now_m = time::clock_mono(clk);
        if msg.to_id == 0 {
            let need = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 1 { gfork_vsr::finish_sync_from_peer(r0, r1, c0, d0, m0, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r0, r2, c0, d0, m0, net, s, tr, now_m); }
        } else if msg.to_id == 1 {
            let need = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r1, r0, c1, d1, m1, net, s, tr, now_m); }
            else if need == 2 { gfork_vsr::finish_sync_from_peer(r1, r2, c1, d1, m1, net, s, tr, now_m); }
        } else if msg.to_id == 2 {
            let need = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, mk[..], mv[..], tr, now_m);
            if need == 0 { gfork_vsr::finish_sync_from_peer(r2, r0, c2, d2, m2, net, s, tr, now_m); }
            else if need == 1 { gfork_vsr::finish_sync_from_peer(r2, r1, c2, d2, m2, net, s, tr, now_m); }
        }
    }
    return true;
}

fn read_acct_val_from_core(c: gfork_core::GforkCore&, d: storage_sim::SimBlockDev&, s: sim::Sim&,
                           k: const u8[:], expect_ver: u16) -> i64, bool {
    var raw: u8[>..] = [];
    if !gfork_core::get(c, d, s, 0, k, raw) { return 0, false; }
    if raw.len < 4 || raw[0] != gfork_records::WAL_REC_MIGRATED { return 0, false; }
    if binary::u16le(raw[..], 1) != expect_ver { return 0, false; }
    let v, ok = parse_int(raw[3..]);
    return v, ok;
}

fn verify_live_rollup_history(reg_ops: const linearize::RegOp[:], eh: const elle::ElleHistory&,
                              st: LiveRollupStats&) -> bool {
    let lrep = linearize::sweep_line_reg(reg_ops, 0);
    if !lrep.valid_input || !lrep.atomic { return false; }
    var erep = elle::ElleReport {};
    elle::check(eh, erep);
    st.elle_txs += erep.n_txs;
    st.elle_anomalies |= erep.anomalies;
    return erep.ok && erep.anomalies == elle::ANOM_NONE;
}

fn run_live_rolling_upgrade_vopr(seeds: i64, kill_exe: const u8[:] = "", kill_arg1: const u8[:] = "") -> LiveRollupStats {
    var st = LiveRollupStats { ok: false };
    if seeds <= 0 { return st; }
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288, .. };
    var env_buf: u8[>..] = [];
    var os_env = dual_vopr::RealOsEnv {};
    if !dual_vopr::real_env_open(os_env, dual_vopr::ChaosConfig { seed: 5401, drop_ppm: 0, restart_ppm: 0, .. }) {
        return st;
    }
    defer dual_vopr::real_env_close(os_env);
    if kill_exe.len > 0 {
        if !dual_vopr::real_env_set_child(os_env, kill_exe, kill_arg1) { return st; }
    } else {
        var gbin: u8[>..] = [];
        resolve_goose_bin(gbin);
        if gbin.len == 0 || !dual_vopr::real_env_set_child(os_env, gbin[..], "--version") { return st; }
    }
    var tcp_seq: u64 = 0;

    for sd in 0..seeds {
        var s = sim::Sim {};
        sim::init_seed(s, (540000 + sd) as u64, 50000);
        var clk = time::sim_clock_init(1000000, 1700000000);
        var tr = trace_ir::TraceLog {};
        var net = gfork_vsr::VsrNet {};
        gfork_vsr::net_init(net, 3);

        var d0 = storage_sim::SimBlockDev {}; var d1 = storage_sim::SimBlockDev {}; var d2 = storage_sim::SimBlockDev {};
        var c0 = gfork_core::GforkCore {}; var c1 = gfork_core::GforkCore {}; var c2 = gfork_core::GforkCore {};
        if !gfork_core::open_sim(c0, d0, s, cfg) || !gfork_core::open_sim(c1, d1, s, cfg) || !gfork_core::open_sim(c2, d2, s, cfg) {
            st.ok = false; return st;
        }
        var m0 = merkle_log::MerkleLog {}; var m1 = merkle_log::MerkleLog {}; var m2 = merkle_log::MerkleLog {};
        merkle_log::init_log(m0); merkle_log::init_log(m1); merkle_log::init_log(m2);

        let t0 = time::clock_mono(clk);
        var r0 = gfork_vsr::VsrReplica {}; var r1 = gfork_vsr::VsrReplica {}; var r2 = gfork_vsr::VsrReplica {};
        gfork_vsr::replica_init_durable(r0, 0, 3, 1, false, false, 0, t0); r0.fence_require_all = true;
        gfork_vsr::replica_init_durable(r1, 1, 3, 1, false, false, 0, t0); r1.fence_require_all = true;
        gfork_vsr::replica_init_durable(r2, 2, 3, 1, false, false, 0, t0); r2.fence_require_all = true;

        var eh = elle::ElleHistory {};
        var reg_ops: linearize::RegOp[>..] = [];
        var logical_t: i64 = 1;
        let k_id: i64 = 1;
        var ver_ord: i64[>..] = [];

        // Stage 0 (3/3 V_1): commit durable V_1 write `val = 10` over RealOsEnv TCP!
        let v1_val: i64 = (sd + 1) * 100 + 1;
        encode_record_env(1, str(v1_val)[..], env_buf);
        if gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 0, "acct", env_buf[..], tr, t0) != 1 {
            st.ok = false; return st;
        }
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        let rd0, ok0 = read_acct_val_from_core(c1, d1, s, "acct", 1);
        if !ok0 || rd0 != v1_val { st.ok = false; return st; }
        let tx0 = elle::tx_begin(eh, 0, logical_t, logical_t + 1);
        elle::tx_write_reg(eh, tx0, k_id, v1_val);
        reg_ops.push(linearize::RegOp { client: 0, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_WRITE, val: v1_val });
        ver_ord.push(v1_val);
        logical_t += 2;
        let tx0r = elle::tx_begin(eh, 1, logical_t, logical_t + 1);
        elle::tx_read_reg(eh, tx0r, k_id, rd0);
        reg_ops.push(linearize::RegOp { client: 1, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_READ, val: rd0 });
        logical_t += 2;

        // Stage 1 (1/3 V_2: r1 -> V_2) + mixed failover V_1 (r0) -> V_2 (r1) + write `v2_val`!
        if !gfork_vsr::upgrade_replica_binary(r1, 2) { st.ok = false; return st; }
        time::sim_clock_advance_ms(clk, 600);
        let t1 = time::clock_mono(clk);
        gfork_vsr::start_view_change_durable(r1, c1, d1, net, s, 1, tr, t1);
        gfork_vsr::start_view_change_durable(r2, c2, d2, net, s, 1, tr, t1);
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        if !gfork_vsr::is_primary(r1) || r1.state.view != 1 { st.ok = false; return st; }
        let v2_val: i64 = (sd + 1) * 100 + 2;
        encode_record_env(1, str(v2_val)[..], env_buf);
        if gfork_vsr::propose_put_durable(r1, c1, d1, net, s, 0, "acct", env_buf[..], tr, t1) != 2 {
            st.ok = false; return st;
        }
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        let tx1 = elle::tx_begin(eh, 0, logical_t, logical_t + 1);
        elle::tx_write_reg(eh, tx1, k_id, v2_val);
        reg_ops.push(linearize::RegOp { client: 0, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_WRITE, val: v2_val });
        ver_ord.push(v2_val);
        logical_t += 2;

        // Stage 1b: Mid-Upgrade REAL OS `SIGKILL` + TCP reset/reconnect + durable crash recovery of `r1`!
        let kills_before = os_env.real_kills;
        if !dual_vopr::real_env_kill_and_reconnect(os_env, true) || os_env.real_kills <= kills_before {
            st.ok = false; return st;
        }
        st.sigkills_executed = os_env.real_kills;
        elle::record_crash(eh, logical_t);
        logical_t += 1;
        if !gfork_vsr::vsr_recover(r1, c1, d1, s, 1, 3, 2, false, false, 0, t1) { st.ok = false; return st; }
        let rd1, ok1 = read_acct_val_from_core(c1, d1, s, "acct", 1);
        if !ok1 || rd1 != v2_val { st.ok = false; return st; }
        let tx1r = elle::tx_begin(eh, 2, logical_t, logical_t + 1);
        elle::tx_read_reg(eh, tx1r, k_id, rd1);
        reg_ops.push(linearize::RegOp { client: 2, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_READ, val: rd1 });
        logical_t += 2;

        // Stage 1c: Downgrade rollback (`r1`: V_2 -> V_1) + failover back to V_1 primary (`r2`, view 2) + write `v3_val`!
        if !gfork_vsr::upgrade_replica_binary(r1, 1) { st.ok = false; return st; }
        time::sim_clock_advance_ms(clk, 600);
        let t2 = time::clock_mono(clk);
        gfork_vsr::start_view_change_durable(r2, c2, d2, net, s, 2, tr, t2);
        gfork_vsr::start_view_change_durable(r0, c0, d0, net, s, 2, tr, t2);
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        if !gfork_vsr::is_primary(r2) || r2.state.view != 2 { st.ok = false; return st; }
        st.rollbacks_verified += 1;
        let v3_val: i64 = (sd + 1) * 100 + 3;
        encode_record_env(1, str(v3_val)[..], env_buf);
        if gfork_vsr::propose_put_durable(r2, c2, d2, net, s, 0, "acct", env_buf[..], tr, t2) != 3 {
            st.ok = false; return st;
        }
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        let rd2, ok2 = read_acct_val_from_core(c0, d0, s, "acct", 1);
        if !ok2 || rd2 != v3_val { st.ok = false; return st; }
        let tx2 = elle::tx_begin(eh, 0, logical_t, logical_t + 1);
        elle::tx_write_reg(eh, tx2, k_id, v3_val);
        reg_ops.push(linearize::RegOp { client: 0, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_WRITE, val: v3_val });
        ver_ord.push(v3_val);
        logical_t += 2;
        let tx2r = elle::tx_begin(eh, 1, logical_t, logical_t + 1);
        elle::tx_read_reg(eh, tx2r, k_id, rd2);
        reg_ops.push(linearize::RegOp { client: 1, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_READ, val: rd2 });
        logical_t += 2;

        // Stage 2 (2/3 V_2: r0, r2 -> V_2; r1 still V_1): strict version_fence(2) MUST wait for 3/3!
        if !gfork_vsr::upgrade_replica_binary(r0, 2) || !gfork_vsr::upgrade_replica_binary(r2, 2) {
            st.ok = false; return st;
        }
        if gfork_vsr::propose_version_fence_durable(r2, c2, d2, net, s, 2, tr, t2) != 4 {
            st.ok = false; return st;
        }
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        if r2.state.commit_no != 3 || r2.state.schema_ver != 1 || r1.state.halted {
            st.ok = false; return st;
        }

        // Stage 3 (3/3 V_2: r1 -> V_2): complete rolling upgrade -> fence commits -> V_2 migrated record!
        if !gfork_vsr::upgrade_replica_binary(r1, 2) { st.ok = false; return st; }
        send_prepare_for_op(r2, 1, 4, net, s);
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        if r0.state.schema_ver != 2 || r1.state.schema_ver != 2 || r2.state.schema_ver != 2 {
            st.ok = false; return st;
        }
        st.fences_verified += 1;

        let v4_val: i64 = (sd + 1) * 100 + 4;
        encode_record_env(2, str(v4_val)[..], env_buf);
        if gfork_vsr::propose_put_durable(r2, c2, d2, net, s, 0, "acct", env_buf[..], tr, t2) != 5 {
            st.ok = false; return st;
        }
        if !pump_live_tcp_net_3(os_env, tcp_seq, net, s, clk, tr, r0, c0, d0, m0, r1, c1, d1, m1, r2, c2, d2, m2, st.tcp_frames_ok) {
            st.ok = false; return st;
        }
        let rd3, ok3 = read_acct_val_from_core(c1, d1, s, "acct", 2);
        if !ok3 || rd3 != v4_val { st.ok = false; return st; }
        // Post-fence downgrade rollback to V_1 MUST fail closed on all 3 replicas & durable recovery!
        if gfork_vsr::upgrade_replica_binary(r0, 1) ||
           gfork_vsr::upgrade_replica_binary(r1, 1) ||
           gfork_vsr::upgrade_replica_binary(r2, 1) {
            st.ok = false; return st;
        }
        var rec_bad = gfork_vsr::VsrReplica {};
        if gfork_vsr::vsr_recover(rec_bad, c2, d2, s, 2, 3, 1, false, false, 0, t2) { st.ok = false; return st; }

        let tx3 = elle::tx_begin(eh, 0, logical_t, logical_t + 1);
        elle::tx_write_reg(eh, tx3, k_id, v4_val);
        reg_ops.push(linearize::RegOp { client: 0, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_WRITE, val: v4_val });
        ver_ord.push(v4_val);
        logical_t += 2;
        let tx3r = elle::tx_begin(eh, 2, logical_t, logical_t + 1);
        elle::tx_read_reg(eh, tx3r, k_id, rd3);
        reg_ops.push(linearize::RegOp { client: 2, call_t: logical_t, ret_t: logical_t + 1, kind: linearize::REG_READ, val: rd3 });

        // Fast Lamport SWMR pre-filter (`linearize::sweep_line_reg`) + full Adya DSG oracle (`elle::check`)!
        elle::record_version_order(eh, k_id, ver_ord[..]);
        elle::record_durable_value(eh, k_id, rd3);
        if !verify_live_rollup_history(reg_ops[..], eh, st) { return st; }
        st.seeds_passed += 1;
    }
    st.ok = true;
    st.linearize_atomic = true;
    st.elle_ok = true;
    return st;
}

// ---- Mermaid Diagram Emission & Z3 `#migrate` Proof Runner ----

fn emit_upgrade_mermaid(bfs: const sm::MixedVerBfsResult&, replicas: i64, out: u8[>..]&) {
    var tlog = trace_ir::TraceLog {};
    if !bfs.safe && bfs.cex_len > 0 {
        for i in 0..bfs.cex_len {
            trace_ir::record(tlog, (i + 1) as u64, (i + 1) as u64, 1, (i + 1) as u64,
                             trace_ir::EventKind.Call, "operator", "cluster", sm::mv_step_name(bfs.cex_steps[i]));
        }
        trace_ir::record(tlog, (bfs.cex_len + 1) as u64, (bfs.cex_len + 1) as u64, 1, (bfs.cex_len + 1) as u64,
                         trace_ir::EventKind.Fault, "cluster", "verifier", sm::mv_violation_name(bfs.violation_code));
    } else {
        let lbl = str("verified_", replicas, "node_bfs_", bfs.states_visited, "_states");
        trace_ir::record(tlog, 1, 1, 1, 1, trace_ir::EventKind.Call, "operator", "cluster", "rolling_upgrade_v1_to_v2");
        trace_ir::record(tlog, 2, 2, 1, 2, trace_ir::EventKind.Call, "cluster", "cluster", "mixed_leader_failover_v1_v2");
        trace_ir::record(tlog, 3, 3, 1, 3, trace_ir::EventKind.Call, "operator", "cluster", "emergency_rollback_v2_to_v1_ok");
        trace_ir::record(tlog, 4, 4, 1, 4, trace_ir::EventKind.Commit, "cluster", "verifier", lbl[..]);
    }
    trace_ir::emit_mermaid_seq(tlog, out);
}

// Conservative check: returns false if `fpath` may depend on external local modules or `#import_file` assets
// not captured by hashing `fpath` alone (fail-closed soundness for `upg_mig2` CAS!).
fn is_self_contained_z3_file(fpath: const u8[:]) -> bool {
    var src: u8[>..] = [];
    if !read_file(fpath, src) { return false; }
    if find(src[..], "from \"") >= 0 || find(src[..], "#import_file") >= 0 || find(src[..], "#import ") >= 0 {
        return false;
    }
    let dir = fs::dir(fpath);
    var pos: i64 = 0;
    while pos < src.len {
        var eol = pos;
        while eol < src.len && src[eol] != '\n' { eol += 1; }
        let line = trim(src[pos..eol]);
        pos = eol + 1;
        if line.len > 7 && line[..7] == "import " {
            let rest = line[7..];
            var cur: i64 = 0;
            while cur < rest.len && rest[cur] != ';' {
                while cur < rest.len && (rest[cur] == ' ' || rest[cur] == '\t' || rest[cur] == ',') { cur += 1; }
                let s = cur;
                while cur < rest.len && is_ident_ch(rest[cur]) { cur += 1; }
                if cur > s && dir.len > 0 {
                    var sib: u8[>..] = [];
                    fs::join(sib, dir, str(rest[s..cur], ".goose"));
                    if file_exists(sib[..]) { return false; }
                }
                while cur < rest.len && rest[cur] != ',' && rest[cur] != ';' { cur += 1; }
            }
        }
    }
    return true;
}

// Strictly parses `goose check --verdict=claims --format=json` output (rejecting duplicate keys,
// any non-zero failed/vacuous/unknown/overbudget/folded_false/admitted_by_assert counter, and any
// non-note item except the exact benign generated `__z3_migrate_*` `(return)` wrapper invariant).
fn parse_z3_claims_verdict(raw: const u8[:], exit_code: i64) -> bool {
    var obj_off = find(raw, "{\"verdict\":");
    if obj_off < 0 { obj_off = find_byte(raw, '{'); }
    if obj_off < 0 { return false; }
    var r = json::reader(raw[obj_off..]);
    var scratch: u8[>..] = [];
    var seen_top: u32 = 0;
    var verdict_pass = false;
    var proved: i64 = 0;
    var total: i64 = 0;
    var vacuous: i64 = 0;
    var kept: i64 = 0;
    var unknown: i64 = 0;
    var overbudget: i64 = 0;
    var folded_false: i64 = 0;
    var laws_failed: i64 = 0;
    var gpu_failed: i64 = 0;
    var sa_admitted: i64 = 0;
    var sa_folded: i64 = 0;
    var sa_unbroken: i64 = 0;
    var failures_cnt: i64 = 0;
    var benign_gen_ret: i64 = 0;
    var bad_items: i64 = 0;
    var has_req_proved = false;
    var has_ens_proved = false;
    var bad_json = false;
    json::each_member_decoded(r) { key =>
        if key == "verdict" {
            if (seen_top & (1 << 0)) != 0 { bad_json = true; } seen_top |= (1 << 0);
            scratch.clear();
            let v = json::read_string(r, scratch);
            if r.error.len > 0 || (v != "PASS" && v != "FAIL") { bad_json = true; }
            verdict_pass = (v == "PASS");
        } else if key == "contracts" {
            if (seen_top & (1 << 1)) != 0 { bad_json = true; } seen_top |= (1 << 1);
            json::each_member_decoded(r) { ck =>
                if ck == "proved" { proved = json::read_int(r); }
                else if ck == "total" { total = json::read_int(r); }
                else if ck == "vacuous" { vacuous = json::read_int(r); }
                else if ck == "kept" { kept = json::read_int(r); }
                else if ck == "unknown" { unknown = json::read_int(r); }
                else if ck == "overbudget" { overbudget = json::read_int(r); }
                else if ck == "folded_false" { folded_false = json::read_int(r); }
                else { json::skip(r); }
            };
        } else if key == "laws" {
            if (seen_top & (1 << 2)) != 0 { bad_json = true; } seen_top |= (1 << 2);
            json::each_member_decoded(r) { lk =>
                if lk == "failed" { laws_failed = json::read_int(r); }
                else { json::skip(r); }
            };
        } else if key == "gpu_kernels" {
            if (seen_top & (1 << 3)) != 0 { bad_json = true; } seen_top |= (1 << 3);
            json::each_member_decoded(r) { gk =>
                if gk == "failed" { gpu_failed = json::read_int(r); }
                else { json::skip(r); }
            };
        } else if key == "spec_audit" {
            if (seen_top & (1 << 4)) != 0 { bad_json = true; } seen_top |= (1 << 4);
            json::each_member_decoded(r) { sk =>
                if sk == "admitted_by_assert" { sa_admitted = json::read_int(r); }
                else if sk == "folded_false" { sa_folded = json::read_int(r); }
                else if sk == "unbroken" { sa_unbroken = json::read_int(r); }
                else { json::skip(r); }
            };
        } else if key == "failures" {
            if (seen_top & (1 << 5)) != 0 { bad_json = true; } seen_top |= (1 << 5);
            json::each_element(r) {
                failures_cnt += 1;
                json::skip(r);
            };
        } else if key == "items" {
            if (seen_top & (1 << 6)) != 0 { bad_json = true; } seen_top |= (1 << 6);
            json::each_element(r) {
                var rule_b: u8[>..] = [];
                var lvl_b: u8[>..] = [];
                var msg_b: u8[>..] = [];
                var gen_f = false;
                var seen_i: u32 = 0;
                json::each_member_decoded(r) { ik =>
                    if ik == "rule" {
                        if (seen_i & 1) != 0 { bad_json = true; } seen_i |= 1;
                        scratch.clear(); rule_b.append(json::read_string(r, scratch));
                    } else if ik == "level" {
                        if (seen_i & 2) != 0 { bad_json = true; } seen_i |= 2;
                        scratch.clear(); lvl_b.append(json::read_string(r, scratch));
                    } else if ik == "message" {
                        if (seen_i & 4) != 0 { bad_json = true; } seen_i |= 4;
                        scratch.clear(); msg_b.append(json::read_string(r, scratch));
                    } else if ik == "generated" {
                        if (seen_i & 8) != 0 { bad_json = true; } seen_i |= 8;
                        gen_f = json::read_bool(r);
                    } else { json::skip(r); }
                };
                if rule_b[..] == "goose/contract/proved" && starts_with(msg_b[..], "requires proved") {
                    has_req_proved = true;
                } else if rule_b[..] == "goose/contract/proved" && starts_with(msg_b[..], "ensures proved") {
                    has_ens_proved = true;
                } else if rule_b[..] == "goose/invariant/kept" && gen_f && find(msg_b[..], "(return)") >= 0 {
                    benign_gen_ret += 1;
                } else if lvl_b[..] != "note" {
                    bad_items += 1;
                }
            };
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || bad_json || (seen_top & 3) != 3 || failures_cnt > 0 || bad_items > 0 {
        return false;
    }
    if vacuous != 0 || unknown != 0 || overbudget != 0 || folded_false != 0 ||
       laws_failed != 0 || gpu_failed != 0 || sa_admitted != 0 || sa_folded != 0 || sa_unbroken != 0 {
        return false;
    }
    if proved <= 0 || kept != benign_gen_ret || proved + benign_gen_ret != total { return false; }
    if !has_req_proved || !has_ens_proved { return false; }
    return (verdict_pass && exit_code == 0) || (benign_gen_ret > 0 && exit_code == 1);
}

fn check_one_z3_file(gbin: const u8[:], fpath: const u8[:], memo: cas::StatMemo&, cas_dir: const u8[:]) -> bool {
    // Stage 47B (`CP-166`) + `53C-VERIF-HONESTY-P0`: CAS `upg_mig2` receipt keyed by pure content
    // BLAKE3(goose_bin) + BLAKE3(fpath), strictly verified via `cas::verify_receipt` before trusting cache!
    var bin_hex: u8[>..] = [];
    var file_hex: u8[>..] = [];
    var ckey: u8[>..] = [];
    let have_key = is_self_contained_z3_file(fpath) &&
                   cas::hash_file_memo(memo, gbin, bin_hex, cas_dir) &&
                   cas::hash_file_memo(memo, fpath, file_hex, cas_dir);
    if have_key {
        cas::key_hex2("upg_mig2", bin_hex[..], file_hex[..], ckey);
        var rec: u8[>..] = [];
        if cas::get_receipt(ckey[..], rec, cas_dir) && cas::verify_receipt(rec[..], true, ckey[..]) {
            return true;
        }
    }
    let av: (const u8[:])[] = [gbin, "check", "--verdict=claims", "--format=json", fpath];
    let r = proc::run(av[..]);
    if r.code < 0 { return false; } // Transient spawn failure: never cache!
    var comb: u8[>..] = [];
    comb.append(r.out[..]);
    if comb.len == 0 { comb.append(r.err[..]); }
    let ok_res = parse_z3_claims_verdict(comb[..], r.code);
    if have_key {
        let _ = cas::put_receipt(ckey[..], "upgrade_check.z3", ok_res, "{}", cas_dir);
    }
    return ok_res;
}

pure fn file_has_parsed_migrate(snap: const ContractSnapshot&, file_key: const u8[:]) -> bool {
    for it in snap.items {
        if it.kind != CI_MIG { continue; }
        let qn = snap.arena[it.name_off..it.name_off + it.name_len];
        if qn.len > file_key.len + 2 && qn[..file_key.len] == file_key &&
           qn[file_key.len] == ':' && qn[file_key.len + 1] == ':' {
            return true;
        }
    }
    return false;
}

fn verify_z3_migrate_files(to_file: const u8[:], new_paths: const csr::CsrBytes&,
                           new_srcs: const csr::CsrBytes&, new_c: const ContractSnapshot&) -> bool {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var cas_dir: u8[>..] = [];
    cas::discover_base_dir(to_file, cas_dir);
    var memo = cas::StatMemo {};
    defer cas::stat_memo_flush(memo);
    if to_file.len > 0 {
        return check_one_z3_file(gbin[..], to_file, memo, cas_dir[..]);
    }
    // Git-archive mode: materialize only files that actually contain parsed `#migrate` decls (ignores comments!).
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    if !ok_td { return false; }
    let work = str(td[..], "/gfork_z3mig_", pid(), "_", clock_ns());
    if !fs::make_dirs(work[..]) { return false; }
    defer { let _ = fs::remove_tree(work[..]); }
    let n = csr::csr_len(new_srcs);
    var checked: i64 = 0;
    for i in 0..n {
        if !file_has_parsed_migrate(new_c, csr::csr_get(new_paths, i)) { continue; }
        let out_f = str(work[..], "/mig_", i, ".goose");
        if !write_file(out_f[..], csr::csr_get(new_srcs, i)) { return false; }
        if !check_one_z3_file(gbin[..], out_f[..], memo, cas_dir[..]) { return false; }
        checked += 1;
    }
    // Fail closed: `--verify-z3` must verify at least 1 `#migrate` file (never silently report `z3_ok: true` on 0 checks!).
    return checked > 0;
}

// ---- Synthetic Tar Builder for Self-Test (PAX / GNU-Longname / Truncated / Tar-Slip) ----

fn write_tar_octal(dst: u8[:], val: i64) {
    var v = val;
    var i = dst.len - 2;
    dst[dst.len - 1] = 0;
    while i >= 0 {
        dst[i] = ('0' + (v & 7)) as! u8;
        v = v >> 3;
        i -= 1;
    }
}

fn append_tar_entry(out: u8[>..]&, name: const u8[:], tflag: u8, payload: const u8[:]) {
    let base = out.len;
    out.resize(base + 512, 0);
    let nlen = min(name.len, 100);
    for i in 0..nlen { out[base + i] = name[i]; }
    write_tar_octal(out[base + 124..base + 136], payload.len);
    out[base + 156] = tflag;
    out[base + 257..base + 263].copy_from("ustar\0");
    out[base + 263] = '0'; out[base + 264] = '0';
    for i in 148..156 { out[base + i] = ' '; }
    var sum: i64 = 0;
    for i in 0..512 { sum += out[base + i]; }
    write_tar_octal(out[base + 148..base + 155], sum);
    out[base + 155] = ' ';
    if payload.len > 0 {
        out.append(payload);
        let rem = payload.len % 512;
        if rem > 0 { out.resize(out.len + (512 - rem), 0); }
    }
}

fn run_selftest() -> bool {
    // 1. Compatible V1 -> V2: PASS!
    let v1_src = """
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
#record
struct AcctV1 { id: i64, arr: i64[2] = [1, 2] /* } */, bal: i64 }
""";
    let v2_ok_src = """
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
#record
struct AcctV1 { id: i64, arr: i64[2] = [1, 2], bal: i64 }
""";
    var c_old = ContractSnapshot {};
    var c_new = ContractSnapshot {};
    scan_contract_src("<file>", v1_src, c_old);
    scan_contract_src("<file>", v2_ok_src, c_new);
    var reason: u8[>..] = [];
    let d_ok = diff_contracts(c_old, c_new, reason);
    assert(!d_ok.has_breaking_wire && !d_ok.has_irreversible_v2);
    let b_ok = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3,
        has_breaking_wire: d_ok.has_breaking_wire,
        has_irreversible_v2: d_ok.has_irreversible_v2,
        has_version_fence: d_ok.has_version_fence,
        ..
    });
    assert(b_ok.safe && b_ok.mixed_failover_states > 0 && b_ok.rollback_states > 0);

    // 2. Quoted `#migrate(from = "AcctV1", to = "AcctV2", ver = 2)` WITHOUT real call (spoofed!) -> FAIL CLOSED!
    let v2_spoof = """
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
// propose_version_fence(r, net, s, 2)
#record
struct AcctV1 { id: i64, arr: i64[2] = [1, 2], bal: i64 }
#record
struct AcctV2 { id: i64, arr: i64[2] = [1, 2], bal: i64, tier: u8 }
#migrate(from = "AcctV1", to = "AcctV2", ver = 2)
pure fn mig_acct(a: AcctV1) -> AcctV2 { return AcctV2 { id: a.id, arr: a.arr, bal: a.bal, tier: 1 }; }
fn fake() { let _ = version_fence; r.fence_require_all = false; }
""";
    var c_sp = ContractSnapshot {};
    scan_contract_src("<file>", v2_spoof, c_sp);
    let d_sp = diff_contracts(c_old, c_sp, reason);
    assert(!d_sp.has_breaking_wire && d_sp.has_irreversible_v2 && !d_sp.has_version_fence && !d_sp.has_fence_require_all);

    // 3. Real `propose_version_fence(r, net, s, 2, tr, now)` + `r.fence_require_all = true` -> PASS!
    let v2_fenced = """
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
#record
struct AcctV1 { id: i64, arr: i64[2] = [1, 2], bal: i64 }
#record
struct AcctV2 { id: i64, arr: i64[2] = [1, 2], bal: i64, tier: u8 }
#migrate(from = "AcctV1", to = "AcctV2", ver = 2)
pure fn mig_acct(a: AcctV1) -> AcctV2 { return AcctV2 { id: a.id, arr: a.arr, bal: a.bal, tier: 1 }; }
fn activate() {
    r.fence_require_all = true;
    let _ = gfork_vsr::propose_version_fence(r, net, s, 2, tr, now);
}
""";
    var c_fn = ContractSnapshot {};
    scan_contract_src("<file>", v2_fenced, c_fn);
    let d_fn = diff_contracts(c_old, c_fn, reason);
    assert(!d_fn.has_breaking_wire && d_fn.has_irreversible_v2 && d_fn.has_version_fence && d_fn.has_fence_require_all);

    // 4. Stale v2 fence on `V_2 -> V_3` (`ver = 3`) -> FAIL CLOSED!
    let v3_stale_fence = """
const WIRE_MAGIC: u16 = 0x474B;
const OP_GET: u8 = 2;
#record
struct AcctV1 { id: i64, arr: i64[2] = [1, 2], bal: i64 }
#record
struct AcctV2 { id: i64, arr: i64[2] = [1, 2], bal: i64, tier: u8 }
#record
struct AcctV3 { id: i64, arr: i64[2] = [1, 2], bal: i64, tier: u8, flags: u32 }
#migrate(from = "AcctV1", to = "AcctV2", ver = 2)
pure fn mig_acct(a: AcctV1) -> AcctV2 { return AcctV2 { id: a.id, arr: a.arr, bal: a.bal, tier: 1 }; }
#migrate(from = "AcctV2", to = "AcctV3", ver = 3)
pure fn mig_acct3(a: AcctV2) -> AcctV3 { return AcctV3 { id: a.id, arr: a.arr, bal: a.bal, tier: a.tier, flags: 0 }; }
fn activate() {
    r.fence_require_all = true;
    let _ = gfork_vsr::propose_version_fence(r, net, s, 2, tr, now);
}
""";
    var c_v3 = ContractSnapshot {};
    scan_contract_src("<file>", v3_stale_fence, c_v3);
    let d_v3 = diff_contracts(c_fn, c_v3, reason);
    assert(d_v3.has_irreversible_v2 && !d_v3.has_version_fence);

    // 4b. Invalid fence literal (`ver = 1`) and wrong-arity call (`propose_version_fence(x)`) MUST NOT set fence!
    var c_badf = ContractSnapshot {};
    scan_contract_src("<file>", "fn f() { let _ = propose_version_fence(r, net, s, 1, tr, now); let _ = propose_version_fence(x); }", c_badf);
    assert(!c_badf.has_version_fence && !c_badf.fence_ver_dynamic);

    // 5. Tar/PAX/GNU-Longname & negative security tests (PAX path, GNU 'L', truncated tar, tar-slip, bad checksum)!
    var t_ok: u8[>..] = [];
    let pax_rec = "28 path=deep/long_pax.goose\n";
    append_tar_entry(t_ok, "PaxHeader/x", 'x', pax_rec);
    append_tar_entry(t_ok, "truncated_hdr", '0', "const OP_X: u8 = 1;");
    append_tar_entry(t_ok, "././@LongLink", 'L', "gnu/long_name.goose\0");
    append_tar_entry(t_ok, "trunc_gnu", '0', "const OP_Y: u8 = 2;");
    t_ok.resize(t_ok.len + 1024, 0);
    var tp = csr::CsrBytes {};
    var ts = csr::CsrBytes {};
    assert(extract_tar_goose_files(t_ok[..], tp, ts));
    assert(csr::csr_len(tp) == 2 && csr::csr_get(tp, 0) == "deep/long_pax.goose" && csr::csr_get(tp, 1) == "gnu/long_name.goose");
    // Truncated tar (missing zero EOF block) MUST fail closed!
    assert(!extract_tar_goose_files(t_ok[..t_ok.len - 1024], tp, ts));
    // Tar-slip (`../evil.goose`) MUST fail closed!
    var t_slip: u8[>..] = [];
    append_tar_entry(t_slip, "../evil.goose", '0', "x");
    t_slip.resize(t_slip.len + 1024, 0);
    assert(!extract_tar_goose_files(t_slip[..], tp, ts));
    // Corrupt checksum MUST fail closed!
    t_ok[10] ^= 0xFF;
    assert(!extract_tar_goose_files(t_ok[..], tp, ts));

    // 6. Live 3-node (with active drops + durable recovery) & 5-node heterogeneous VSR VOPR!
    let v3 = run_mixed_version_vopr_3(8);
    assert(v3.ok && v3.seeds_passed == 8 && v3.mixed_failovers == 8 &&
           v3.rollbacks_verified == 8 && v3.fences_verified == 8 && v3.drops_exercised > 0);
    let v5 = run_mixed_version_vopr_5(4);
    assert(v5.ok && v5.seeds_passed == 4 && v5.fences_verified == 4 && v5.wire_frames_ok > 0);

    // 7. Live RealOsEnv TCP mixed-version rolling-upgrade (`1->2->3`) + SIGKILL + rollback + Elle/linearize!
    let lr = run_live_rolling_upgrade_vopr(2);
    assert(lr.ok && lr.seeds_passed == 2 && lr.tcp_frames_ok > 0 && lr.sigkills_executed == 2 &&
           lr.rollbacks_verified == 2 && lr.fences_verified == 2 && lr.linearize_atomic &&
           lr.elle_ok && lr.elle_anomalies == elle::ANOM_NONE);
    // 7b. Anti-vacuity negative checks for `verify_live_rollup_history` & fail-closed SIGKILL spawn:
    //     (a) stale-read non-linearizable `RegOp` history MUST be rejected by `linearize::sweep_line_reg`;
    //     (b) G1a aborted-read `ElleHistory` MUST be rejected by `elle::check`;
    //     (c) nonexistent `kill_exe` MUST fail closed with `ok == false && !linearize_atomic && !elle_ok`!
    let bad_reg: linearize::RegOp[3] = [
        linearize::RegOp { client: 0, call_t: 1, ret_t: 2, kind: linearize::REG_WRITE, val: 10 },
        linearize::RegOp { client: 0, call_t: 3, ret_t: 4, kind: linearize::REG_WRITE, val: 20 },
        linearize::RegOp { client: 1, call_t: 5, ret_t: 6, kind: linearize::REG_READ,  val: 10 },
    ];
    let ok_eh = elle::ElleHistory {};
    var neg_st1 = LiveRollupStats {};
    assert(!verify_live_rollup_history(bad_reg[..], ok_eh, neg_st1));

    let ok_reg: linearize::RegOp[2] = [
        linearize::RegOp { client: 0, call_t: 1, ret_t: 2, kind: linearize::REG_WRITE, val: 10 },
        linearize::RegOp { client: 1, call_t: 3, ret_t: 4, kind: linearize::REG_READ,  val: 10 },
    ];
    var bad_eh = elle::ElleHistory {};
    let ab_tx = elle::tx_begin(bad_eh, 0, 1, 2, elle::TxStatus.Aborted);
    elle::tx_write_reg(bad_eh, ab_tx, 1, 99);
    let cm_tx = elle::tx_begin(bad_eh, 1, 3, 4, elle::TxStatus.Committed);
    elle::tx_read_reg(bad_eh, cm_tx, 1, 99);
    var neg_st2 = LiveRollupStats {};
    assert(!verify_live_rollup_history(ok_reg[..], bad_eh, neg_st2) && neg_st2.elle_anomalies != elle::ANOM_NONE);

    let lr_bad = run_live_rolling_upgrade_vopr(1, "/nonexistent_gfork_kill_bin_54b");
    assert(!lr_bad.ok && !lr_bad.linearize_atomic && !lr_bad.elle_ok);

    print("UPGRADE_CHECK_SELFTEST: PASS (v3_seeds=", v3.seeds_passed,
          " v5_seeds=", v5.seeds_passed, " live_rollup_seeds=", lr.seeds_passed,
          " tcp_frames=", lr.tcp_frames_ok, " drops=", v3.drops_exercised,
          " wire_frames=", v3.wire_frames_ok + v5.wire_frames_ok, ")\n");
    return true;
}

fn print_usage() {
    print("""
Usage: goose run tools/upgrade_check.goose -- [options]
  --from <git_sha>        Production V_n git commit/tag (extracted via `git archive`)
  --to <git_sha>          Target V_{n+1} git commit/tag (default: HEAD)
  --repo <dir>            Git repository path (default: current directory)
  --path <rel_path>       Restrict git archive to a relative file or directory
  --from-file <v1.goose>  Direct V_n source file (instead of git archive)
  --to-file <v2.goose>    Direct V_{n+1} source file (instead of git archive)
  --replicas <3|5>        Cluster size for VOPR & Mermaid (default: 3; BFS always checks 3 & 5)
  --seeds <N>             Deterministic VOPR seeds (default: 16, range 1..200)
  --verify-z3             Run `goose check --verdict=claims --format=json` on target `#migrate` file(s)
  --live-rollup           Run live loopback-TCP (`RealOsEnv`) 1->2->3 rolling-upgrade + SIGKILL + Elle/linearize gate
  --static-only           Skip VOPR simulation (run static contract diff + exact 3/5-node BFS in <50 ms)
  --out-mermaid <file>    Emit Mermaid sequenceDiagram (upgrade timeline or BFS counterexample)
  --format=json|text      Output format (default: text)
  --selftest              Run built-in Stage 46B self-test
""");
}

struct CliCfg {
    replicas:    i64  = 3,
    seeds:       i64  = 16,
    format_json: bool = false,
    verify_z3:   bool = false,
    live_rollup: bool = false,
    static_only: bool = false,
    selftest:    bool = false,
}

fn main() {
    let av = args();
    var cfg = CliCfg {};
    var from_ref:  u8[>..] = [];
    var to_ref:    u8[>..] = []; to_ref.append("HEAD");
    var repo_dir:  u8[>..] = [];
    var rel_path:  u8[>..] = [];
    var from_file: u8[>..] = [];
    var to_file:   u8[>..] = [];
    var out_mmd:   u8[>..] = [];

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help { print_usage(); return; }
        if cf == cli::CommonFlag.SelfTest { cfg.selftest = true; i += 1; continue; }
        if a == "--verify-z3" { cfg.verify_z3 = true; i += 1; continue; }
        if a == "--live-rollup" { cfg.live_rollup = true; i += 1; continue; }
        if a == "--static-only" { cfg.static_only = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { cfg.format_json = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { cfg.format_json = false; i += 1; continue; }
        if i + 1 >= av.len {
            eprint("goose upgrade-check: unknown or incomplete flag: ", a);
            exit(2);
        }
        let v = av[i + 1];
        if a == "--format" {
            if v == "json" || v == "agent" { cfg.format_json = true; }
            else if v == "text" { cfg.format_json = false; }
            else { eprint("goose upgrade-check: invalid --format: ", v); exit(2); }
            i += 2; continue;
        }
        if a == "--from" { from_ref.clear(); from_ref.append(v); i += 2; continue; }
        if a == "--to" { to_ref.clear(); to_ref.append(v); i += 2; continue; }
        if a == "--repo" { repo_dir.clear(); repo_dir.append(v); i += 2; continue; }
        if a == "--path" { rel_path.clear(); rel_path.append(v); i += 2; continue; }
        if a == "--from-file" { from_file.clear(); from_file.append(v); i += 2; continue; }
        if a == "--to-file" { to_file.clear(); to_file.append(v); i += 2; continue; }
        if a == "--out-mermaid" { out_mmd.clear(); out_mmd.append(v); i += 2; continue; }
        if a == "--replicas" {
            let n, ok = parse_int(v);
            if !ok || (n != 3 && n != 5) { eprint("goose upgrade-check: --replicas must be 3 or 5"); exit(2); }
            cfg.replicas = n; i += 2; continue;
        }
        if a == "--seeds" {
            let n, ok = parse_int(v);
            if !ok || n < 1 || n > 200 { eprint("goose upgrade-check: --seeds must be 1..200"); exit(2); }
            cfg.seeds = n; i += 2; continue;
        }
        eprint("goose upgrade-check: unknown flag: ", a);
        exit(2);
    }

    if cfg.selftest {
        if !run_selftest() { exit(1); }
        return;
    }

    if cfg.live_rollup && from_ref.len == 0 && from_file.len == 0 && to_file.len == 0 {
        let lr = run_live_rolling_upgrade_vopr(min(cfg.seeds, 8));
        if cfg.format_json {
            var jout: u8[>..] = [];
            var jw = json::Writer { out: jout, indent: 0 };
            json::write_object(jw) {
                json::write_key(jw, "safe");               json::write_bool(jw, lr.ok);
                json::write_key(jw, "seeds_passed");       json::write_int(jw, lr.seeds_passed);
                json::write_key(jw, "tcp_frames_ok");      json::write_int(jw, lr.tcp_frames_ok);
                json::write_key(jw, "sigkills_executed");  json::write_int(jw, lr.sigkills_executed);
                json::write_key(jw, "rollbacks_verified"); json::write_int(jw, lr.rollbacks_verified);
                json::write_key(jw, "fences_verified");    json::write_int(jw, lr.fences_verified);
                json::write_key(jw, "linearize_atomic");   json::write_bool(jw, lr.linearize_atomic);
                json::write_key(jw, "elle_ok");            json::write_bool(jw, lr.elle_ok);
                json::write_key(jw, "elle_txs");           json::write_int(jw, lr.elle_txs);
                json::write_key(jw, "elle_anomalies");     json::write_int(jw, lr.elle_anomalies as i64);
            };
            jout.push('\n');
            print(jout[..]);
        } else {
            print("goose upgrade-check --live-rollup: safe=", if lr.ok { 1 } else { 0 },
                  " seeds=", lr.seeds_passed, " tcp_frames=", lr.tcp_frames_ok,
                  " sigkills=", lr.sigkills_executed, " rollbacks=", lr.rollbacks_verified,
                  " fences=", lr.fences_verified, " elle_txs=", lr.elle_txs, "\n");
        }
        if !lr.ok { exit(1); }
        return;
    }

    if repo_dir.len > 0 && !valid_cli_path(repo_dir[..]) { print("goose upgrade-check: invalid --repo\n"); exit(2); }
    if out_mmd.len > 0 && !valid_cli_path(out_mmd[..]) { print("goose upgrade-check: invalid --out-mermaid\n"); exit(2); }

    var old_paths = csr::CsrBytes {};
    var old_srcs  = csr::CsrBytes {};
    var new_paths = csr::CsrBytes {};
    var new_srcs  = csr::CsrBytes {};

    if from_file.len > 0 || to_file.len > 0 {
        if !valid_cli_path(from_file[..]) || !valid_cli_path(to_file[..]) {
            print("goose upgrade-check: invalid --from-file or --to-file\n");
            exit(2);
        }
        var f1: u8[>..] = [];
        var f2: u8[>..] = [];
        if !read_file(from_file[..], f1) || !read_file(to_file[..], f2) {
            print("goose upgrade-check: failed to read --from-file / --to-file\n");
            exit(2);
        }
        let _ = csr::csr_push(old_paths, "<file>");
        let _ = csr::csr_push(old_srcs, f1[..]);
        let _ = csr::csr_push(new_paths, "<file>");
        let _ = csr::csr_push(new_srcs, f2[..]);
    } else {
        if from_ref.len == 0 {
            print("goose upgrade-check: specify --from <git_sha> or (--from-file + --to-file)\n");
            exit(2);
        }
        if !load_git_archive_goose_files(repo_dir[..], from_ref[..], rel_path[..], old_paths, old_srcs) {
            print("goose upgrade-check: failed to extract V_n via `git archive` for --from\n");
            exit(2);
        }
        if !load_git_archive_goose_files(repo_dir[..], to_ref[..], rel_path[..], new_paths, new_srcs) {
            print("goose upgrade-check: failed to extract V_{n+1} via `git archive` for --to\n");
            exit(2);
        }
        if csr::csr_len(old_srcs) == 0 || csr::csr_len(new_srcs) == 0 {
            print("goose upgrade-check: no .goose files extracted in --from or --to archive\n");
            exit(2);
        }
    }

    var old_c = ContractSnapshot {};
    var new_c = ContractSnapshot {};
    for oi in 0..csr::csr_len(old_srcs) { scan_contract_src(csr::csr_get(old_paths, oi), csr::csr_get(old_srcs, oi), old_c); }
    for ni in 0..csr::csr_len(new_srcs) { scan_contract_src(csr::csr_get(new_paths, ni), csr::csr_get(new_srcs, ni), new_c); }

    var reason: u8[>..] = [];
    let diff = diff_contracts(old_c, new_c, reason);

    // Exact BFS across BOTH 3-node and 5-node mixed clusters (enforcing `diff.has_fence_require_all`!).
    let bfs3 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 3,
        has_breaking_wire: diff.has_breaking_wire,
        has_irreversible_v2: diff.has_irreversible_v2,
        has_version_fence: diff.has_version_fence,
        fence_require_all: diff.has_fence_require_all,
        fence_blocks_rollback: true,
    });
    let bfs5 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
        n_replicas: 5,
        has_breaking_wire: diff.has_breaking_wire,
        has_irreversible_v2: diff.has_irreversible_v2,
        has_version_fence: diff.has_version_fence,
        fence_require_all: diff.has_fence_require_all,
        fence_blocks_rollback: true,
    });
    let bfs_main = if !bfs3.safe { bfs3 } else if !bfs5.safe { bfs5 } else if cfg.replicas == 5 { bfs5 } else { bfs3 };
    let bfs_safe = bfs3.safe && bfs5.safe;

    // Live heterogeneous VSR + VSR2 + `[2][ver:u16le]` VOPR (skipped when `--static-only` <50 ms mode is set!).
    var vopr = VoprUpgradeStats { ok: false };
    if bfs_safe && !cfg.static_only {
        vopr = if cfg.replicas == 5 { run_mixed_version_vopr_5(cfg.seeds) } else { run_mixed_version_vopr_3(cfg.seeds) };
    }

    // Optional Stage 54B live loopback-TCP rolling-upgrade + SIGKILL + Elle/linearize gate!
    var live_rep = LiveRollupStats { ok: true };
    if bfs_safe && cfg.live_rollup {
        live_rep = run_live_rolling_upgrade_vopr(min(cfg.seeds, 8));
        if !live_rep.ok && reason.len == 0 { reason.append("live_rolling_upgrade_failed"); }
    }

    // Optional Stage-42D Z3 `#migrate` proof verification via `goose check --verdict=claims --format=json`!
    var z3_ok = true;
    if cfg.verify_z3 {
        if !verify_z3_migrate_files(to_file[..], new_paths, new_srcs, new_c) {
            z3_ok = false;
            if reason.len == 0 { reason.append("z3_migrate_proof_failed"); }
        }
    }

    let live_ok = !cfg.live_rollup || (bfs_safe && live_rep.ok);
    let safe = !diff.has_breaking_wire && bfs_safe && (cfg.static_only || vopr.ok) && live_ok && z3_ok;
    var viol: u8[>..] = [];
    if !safe {
        if reason.len > 0 { viol.append(reason[..]); }
        else if !bfs_safe { viol.append(sm::mv_violation_name(bfs_main.violation_code)); }
        else if !vopr.ok { viol.append("vopr_mixed_version_failed"); }
        else if !live_ok { viol.append("live_rolling_upgrade_failed"); }
        else { viol.append("unknown_violation"); }
    } else {
        viol.append("none");
    }

    if out_mmd.len > 0 {
        var mmd: u8[>..] = [];
        emit_upgrade_mermaid(bfs_main, cfg.replicas, mmd);
        if !write_file(out_mmd[..], mmd[..]) {
            print("goose upgrade-check: failed to write --out-mermaid\n");
            exit(2);
        }
    }

    if cfg.format_json {
        var jout: u8[>..] = [];
        var jw = json::Writer { out: jout, indent: 0 };
        json::write_object(jw) {
            json::write_key(jw, "safe");                  json::write_bool(jw, safe);
            json::write_key(jw, "static_only");           json::write_bool(jw, cfg.static_only);
            json::write_key(jw, "bfs_safe");              json::write_bool(jw, bfs_safe);
            json::write_key(jw, "vopr_safe");             json::write_bool(jw, vopr.ok);
            json::write_key(jw, "live_rollup_safe");      json::write_bool(jw, live_ok);
            json::write_key(jw, "z3_ok");                 json::write_bool(jw, z3_ok);
            json::write_key(jw, "has_breaking_wire");     json::write_bool(jw, diff.has_breaking_wire);
            json::write_key(jw, "has_irreversible_v2");   json::write_bool(jw, diff.has_irreversible_v2);
            json::write_key(jw, "has_version_fence");     json::write_bool(jw, diff.has_version_fence);
            json::write_key(jw, "has_fence_require_all"); json::write_bool(jw, diff.has_fence_require_all);
            json::write_key(jw, "bfs_states");            json::write_int(jw, bfs3.states_visited + bfs5.states_visited);
            json::write_key(jw, "vopr_seeds");            json::write_int(jw, vopr.seeds_passed);
            json::write_key(jw, "vopr_failovers");        json::write_int(jw, vopr.mixed_failovers);
            json::write_key(jw, "vopr_rollbacks");        json::write_int(jw, vopr.rollbacks_verified);
            json::write_key(jw, "vopr_fences");           json::write_int(jw, vopr.fences_verified);
            json::write_key(jw, "vopr_drops");            json::write_int(jw, vopr.drops_exercised);
            json::write_key(jw, "live_sigkills");         json::write_int(jw, live_rep.sigkills_executed);
            json::write_key(jw, "wire_frames_ok");        json::write_int(jw, vopr.wire_frames_ok);
            json::write_key(jw, "violation");             json::write_string(jw, viol[..]);
        };
        jout.push('\n');
        print(jout[..]);
    } else {
        print("goose upgrade-check: safe=", if safe { 1 } else { 0 },
              " bfs_states=", bfs3.states_visited + bfs5.states_visited,
              " vopr_seeds=", vopr.seeds_passed,
              " live_sigkills=", live_rep.sigkills_executed,
              " drops=", vopr.drops_exercised,
              " wire_frames=", vopr.wire_frames_ok,
              " violation=", viol[..], "\n");
    }
    if !safe { exit(1); }
}
