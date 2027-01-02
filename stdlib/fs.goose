// Filesystem & path helpers for Goose scripts and tools (built on `os`).
import std;
import os;

namespace fs;

pure fn is_sep(b: u8) -> bool { return b == '/' || b == '\\'; }

// Appends `a` and `b` joined with `/`, normalizing duplicate separators.
fn join(out: u8[>..]&, a: const u8[:], b: const u8[:]) {
    if a.len == 0 { out.append(b); return; }
    if b.len == 0 { out.append(a); return; }
    var aend = a.len;
    while aend > 1 && is_sep(a[aend - 1]) { aend -= 1; }
    var bstart: i64 = 0;
    while bstart < b.len && is_sep(b[bstart]) { bstart += 1; }
    out.append(a[..aend]);
    if aend > 0 && !is_sep(a[aend - 1]) { out.push('/'); }
    out.append(b[bstart..]);
}

// Returning overload (NRVO): returns `a` and `b` joined with `/`.
fn join(a: const u8[:], b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    join(out, a, b);
    return out;
}

// Slices the final path component (file or dir name).
pure fn base(path: const u8[:]) -> const u8[:] {
    var end = path.len;
    while end > 0 && is_sep(path[end - 1]) { end -= 1; }
    var i = end;
    while i > 0 && !is_sep(path[i - 1]) { i -= 1; }
    return path[i..end];
}

// Slices the parent directory, or "" if none.
pure fn dir(path: const u8[:]) -> const u8[:] {
    var end = path.len;
    while end > 0 && is_sep(path[end - 1]) { end -= 1; }
    var i = end;
    while i > 0 && !is_sep(path[i - 1]) { i -= 1; }
    while i > 1 && is_sep(path[i - 1]) { i -= 1; }
    return path[..i];
}

// Slices the extension including leading '.', or "" if none.
pure fn ext(path: const u8[:]) -> const u8[:] {
    let b = base(path);
    var i = b.len;
    while i > 0 {
        i -= 1;
        if b[i] == '.' {
            if i == 0 { return ""; }
            return b[i..];
        }
    }
    return "";
}

// Slices the filename without its extension.
pure fn stem(path: const u8[:]) -> const u8[:] {
    let b = base(path);
    var i = b.len;
    while i > 0 {
        i -= 1;
        if b[i] == '.' { return if i == 0 { b } else { b[..i] }; }
    }
    return b;
}

pure fn is_abs_path(p: const u8[:]) -> bool {
    return (p.len >= 1 && is_sep(p[0])) ||
           (p.len >= 3 && p[1] == ':' && is_sep(p[2]));
}

pure fn rel_depth(rel: const u8[:]) -> i64 {
    var d: i64 = 1;
    for b in rel { if is_sep(b) { d += 1; } }
    return d;
}

// Appends an absolute path (using `os::cwd` when `path` is relative).
fn abs(out: u8[>..]&, path: const u8[:]) -> bool {
    if is_abs_path(path) {
        out.append(path);
        return true;
    }
    var cur: u8[>..] = [];
    if !cwd(cur) { return false; }
    join(out, cur, path);
    return true;
}

fn abs(path: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = abs(out, path);
    return out, ok;
}

// Creates a directory and any missing parent directories.
fn make_dirs(path: const u8[:]) -> bool {
    if path.len == 0 { return false; }
    if is_dir(path) { return true; }
    var cur: u8[>..] = [];
    var i:   i64     = 0;
    while i < path.len {
        let ch = path[i];
        cur.push(ch);
        let at_sep = is_sep(ch);
        let at_end = i + 1 == path.len;
        if (at_sep || at_end) && cur.len > 1 {
            let skip_drive = cur.len == 2 && cur[1] == ':' || (cur.len == 3 && cur[1] == ':' && is_sep(cur[2]));
            if !skip_drive {
                if !is_dir(cur) {
                    if !make_dir(cur) && !is_dir(cur) { return false; }
                }
            }
        }
        i += 1;
    }
    return is_dir(path);
}

// Creates a unique temporary directory with `prefix` under the OS temp dir.
fn make_temp_dir(prefix: const u8[:], out: u8[>..]&) -> bool {
    var base_tmp: u8[>..] = [];
    if !temp_dir(base_tmp) { return false; }
    var cand: u8[>..] = [];
    for _ in 0..32 {
        let tag = random_seed();
        cand.clear();
        join(cand, base_tmp, prefix);
        format(cand, "_", tag);
        if !is_dir(cand) && !file_exists(cand) && make_dir(cand) {
            out.append(cand);
            return true;
        }
    }
    return false;
}

fn make_temp_dir(prefix: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = make_temp_dir(prefix, out);
    return out, ok;
}

// Creates a unique temporary directory with `prefix`, invokes `F(dir_path)`, and
// guarantees recursive cleanup via `defer` even on early return or error.
// Fails closed (`false`) if `prefix` is empty, `.`/`..`, contains path separators/`:`/NUL, or mkdir fails.
fn with_temp_dir<F>(prefix: const u8[:]) -> bool {
    if prefix.len == 0 || prefix == "." || prefix == ".." { return false; }
    for b in prefix {
        if is_sep(b) || b == ':' || b == 0 { return false; }
    }
    var dir_path: u8[>..] = [];
    if !make_temp_dir(prefix, dir_path) { return false; }
    defer { let _ = remove_tree(dir_path[..]); };
    F(dir_path[..]);
    return true;
}

fn copy_file(src: const u8[:], dst: const u8[:]) -> bool {
    var data: u8[>..] = [];
    if !read_file(src, data) { return false; }
    return write_file(dst, data);
}

// Recursively deletes a file or directory tree (iterative post-order, no recursion limit).
fn remove_tree(path: const u8[:]) -> bool {
    if file_exists(path) { return delete_file(path); }
    if !is_dir(path) { return true; }
    var text: u8[>..]  = [];
    var offs: i64[>..] = [];
    var lens: i64[>..] = [];
    var done: u8[>..]  = [];
    offs.push(0);
    lens.push(path.len);
    done.push(0);
    text.append(path);
    var cur_copy: u8[>..] = [];
    var listing:  u8[>..] = [];
    var child:    u8[>..] = [];
    while offs.len > 0 {
        let idx = offs.len - 1;
        let off = offs[idx];
        let n = lens[idx];
        let visited = done[idx];
        if visited != 0 {
            let cur = text[off..off + n];
            if !delete_dir(cur) { return false; }
            offs.pop();
            lens.pop();
            done.pop();
            continue;
        }
        done[idx] = 1;
        cur_copy.clear();
        cur_copy.append(text[off..off + n]);
        listing.clear();
        if !list_dir_kinds(cur_copy, listing) { return false; }
        var rm_ok = true;
        each_split(listing, '\n') { line =>
            if rm_ok && line.len >= 3 {
                child.clear();
                join(child, cur_copy, line[2..]);
                if line[0] == 'd' {
                    offs.push(text.len);
                    lens.push(child.len);
                    done.push(0);
                    text.append(child);
                } else if !delete_file(child) {
                    rm_ok = false;
                }
            }
        };
        if !rm_ok { return false; }
    }
    return true;
}

// Appends all file paths recursively under `root`, one per line (`'\n'`).
fn walk_dir(root: const u8[:], out: u8[>..]&) -> bool {
    var text: u8[>..]  = [];
    var offs: i64[>..] = [];
    var lens: i64[>..] = [];
    offs.push(0);
    lens.push(root.len);
    text.append(root);
    var cur:      u8[>..]  = [];
    var listing:  u8[>..]  = [];
    var child:    u8[>..]  = [];
    var sub_offs: i64[>..] = [];
    var sub_lens: i64[>..] = [];
    while offs.len > 0 {
        let off = offs.pop();
        let n = lens.pop();
        cur.clear();
        cur.append(text[off..off + n]);
        listing.clear();
        if !list_dir_kinds(cur, listing) { return false; }
        sub_offs.clear();
        sub_lens.clear();
        each_split(listing, '\n') { line =>
            if line.len >= 3 {
                child.clear();
                join(child, cur, line[2..]);
                if line[0] == 'd' {
                    sub_offs.push(text.len);
                    sub_lens.push(child.len);
                    text.append(child);
                } else {
                    out.append(child);
                    out.push('\n');
                }
            }
        };
        // Push subdirs in reverse so pop order visits lexicographically.
        var k = sub_offs.len;
        while k > 0 {
            k -= 1;
            offs.push(sub_offs[k]);
            lens.push(sub_lens[k]);
        }
    }
    return true;
}

fn walk_dir(root: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = walk_dir(root, out);
    return out, ok;
}

// Simple wildcard matcher supporting `*` and `?` on bytes.
pure fn glob_match(pat: const u8[:], text: const u8[:]) -> bool {
    var pi:     i64 = 0;
    var ti:     i64 = 0;
    var star_p: i64 = -1;
    var star_t: i64 = 0;
    while ti < text.len {
        if pi < pat.len && (pat[pi] == '?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len && pat[pi] == '*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if star_p >= 0 {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len && pat[pi] == '*' { pi += 1; }
    return pi == pat.len;
}

// Appends all files under `root` whose basename matches `pattern` (one per line).
fn glob(root: const u8[:], pattern: const u8[:], out: u8[>..]&) -> bool {
    var all: u8[>..] = [];
    if !walk_dir(root, all) { return false; }
    each_split(all, '\n') { line =>
        if line.len > 0 && glob_match(pattern, base(line)) {
            out.append(line);
            out.push('\n');
        }
    };
    return true;
}

fn glob(root: const u8[:], pattern: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = glob(root, pattern, out);
    return out, ok;
}

// Yields every file path under `root` whose basename matches `pattern`.
fn each_file<F>(root: const u8[:], pattern: const u8[:] = "*") -> bool {
    var matched: u8[>..] = [];
    if !glob(root, pattern, matched) { return false; }
    each_line(matched) { p =>
        if p.len > 0 { F(p); }
    };
    return true;
}

// ---- `.gitignore` Hierarchical Matcher & Parallel `d_type`-Aware Directory Walker ----

// Matches a single path segment (no '/') against a glob supporting `*`, `?`, `[abc]`, `[!a-z]`.
pure fn seg_glob_match(pat: const u8[:], text: const u8[:]) -> bool {
    var pi:     i64 = 0;
    var ti:     i64 = 0;
    var star_p: i64 = -1;
    var star_t: i64 = 0;
    while ti < text.len {
        if pi < pat.len && pat[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < pat.len && pat[pi] == '*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if pi < pat.len && pat[pi] == '[' {
            // Character class `[...]` / `[!...]`.
            var q = pi + 1;
            var neg = false;
            if q < pat.len && (pat[q] == '!' || pat[q] == '^') {
                neg = true;
                q += 1;
            }
            var matched = false;
            let ch = text[ti];
            var first = true;
            var closed = false;
            while q < pat.len {
                if pat[q] == ']' && !first {
                    q += 1;
                    closed = true;
                    break;
                }
                first = false;
                let lo = pat[q];
                if q + 2 < pat.len && pat[q + 1] == '-' && pat[q + 2] != ']' {
                    let hi = pat[q + 2];
                    if ch >= lo && ch <= hi { matched = true; }
                    q += 3;
                } else {
                    if ch == lo { matched = true; }
                    q += 1;
                }
            }
            if !closed {
                // Malformed `[`: treat literally.
                if ch == '[' {
                    pi += 1;
                    ti += 1;
                } else if star_p >= 0 {
                    pi = star_p + 1;
                    star_t += 1;
                    ti = star_t;
                } else {
                    return false;
                }
            } else {
                let ok = if neg { !matched } else { matched };
                if ok {
                    pi = q;
                    ti += 1;
                } else if star_p >= 0 {
                    pi = star_p + 1;
                    star_t += 1;
                    ti = star_t;
                } else {
                    return false;
                }
            }
        } else if pi < pat.len && pat[pi] == '\\' && pi + 1 < pat.len {
            if pat[pi + 1] == text[ti] {
                pi += 2;
                ti += 1;
            } else if star_p >= 0 {
                pi = star_p + 1;
                star_t += 1;
                ti = star_t;
            } else {
                return false;
            }
        } else if pi < pat.len && pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if star_p >= 0 {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len && pat[pi] == '*' { pi += 1; }
    return pi == pat.len;
}

// Path-aware glob matcher supporting `**/` (zero or more segments), `/**`, `*` (within segment),
// `?`, and `[...]` classes.
pure recursive fn path_glob_match(pat: const u8[:], path: const u8[:]) -> bool {
    var pi: i64 = 0;
    var ti: i64 = 0;
    while pi < pat.len && ti < path.len {
        // Check for a whole `**` path segment (`**` at end or `**/`).
        if pat[pi] == '*' && pi + 1 < pat.len && pat[pi + 1] == '*' &&
           (pi + 2 == pat.len || pat[pi + 2] == '/') {
            var pnext = pi + 2;
            while pnext < pat.len && pat[pnext] == '/' {
                pnext += 1;
                // Collapse consecutive `**/` segments to prevent exponential backtracking.
                if pnext + 1 < pat.len && pat[pnext] == '*' && pat[pnext + 1] == '*' &&
                   (pnext + 2 == pat.len || pat[pnext + 2] == '/') {
                    pnext += 2;
                } else {
                    break;
                }
            }
            if pnext >= pat.len { return true; }
            // Try matching remainder at current position or after any `/` in `path`.
            if path_glob_match(pat[pnext..], path[ti..]) { return true; }
            var k = ti;
            while k < path.len {
                if path[k] == '/' {
                    if path_glob_match(pat[pnext..], path[k + 1..]) { return true; }
                }
                k += 1;
            }
            return false;
        }
        // Extract one segment of `pat` and one segment of `path` (SIMD `find_byte`, CP-133).
        let psl = find_byte(pat[pi..], '/');
        let pe = if psl >= 0 { pi + psl } else { pat.len };
        let tsl = find_byte(path[ti..], '/');
        let te = if tsl >= 0 { ti + tsl } else { path.len };
        if !seg_glob_match(pat[pi..pe], path[ti..te]) { return false; }
        pi = if pe < pat.len { pe + 1 } else { pe };
        ti = if te < path.len { te + 1 } else { te };
        if (pe < pat.len) != (te < path.len) { return false; }
    }
    while pi < pat.len && pat[pi] == '*' && pi + 1 < pat.len && pat[pi + 1] == '*' &&
          (pi + 2 == pat.len || pat[pi + 2] == '/') {
        pi += 2;
        if pi < pat.len && pat[pi] == '/' { pi += 1; }
    }
    return pi == pat.len && ti == path.len;
}

struct IgnoreRule {
    pat_off:   i32  = 0,
    pat_len:   i32  = 0,
    dir_off:   i32  = 0,
    dir_len:   i32  = 0,
    neg:       bool = false,
    dir_only:  bool = false,
    has_slash: bool = false,
}

root struct GitIgnore {
    text:  u8[>..],
    rules: IgnoreRule[>..],
}

// Parses `.gitignore` / `.ignore` content scoped to `base_dir` (normalized with `/`, no trailing `/`).
// Strips leading UTF-8 BOM (`EF BB BF`) so rule #1 (e.g. `build/`) is never silently corrupted!
fn ignore_add_content(gi: GitIgnore&, base_dir: const u8[:], content: const u8[:]) {
    var norm_dir_off: i32 = 0;
    var norm_dir_len: i32 = 0;
    var s = base_dir;
    while s.len > 0 && is_sep(s[s.len - 1]) { s = s[..s.len - 1]; }
    if s.len >= 2 && s[0] == '.' && is_sep(s[1]) { s = s[2..]; }
    if s.len > 0 && s != "." {
        norm_dir_off = gi.text.len as! i32;
        for b in s { gi.text.push(if b == '\\' { '/' } else { b }); }
        norm_dir_len = (gi.text.len as! i32) - norm_dir_off;
    }

    let body = strip_utf8_bom(content);
    var lp: i64 = 0;
    while lp < body.len {
        let nl = find_byte(body[lp..], '\n');
        let le = if nl >= 0 { lp + nl } else { body.len };
        var line = body[lp..le];
        lp = if le < body.len { le + 1 } else { le };
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[..line.len - 1]; }
        // Trim unescaped trailing spaces.
        while line.len > 0 && (line[line.len - 1] == ' ' || line[line.len - 1] == '\t') {
            if line.len >= 2 && line[line.len - 2] == '\\' { break; }
            line = line[..line.len - 1];
        }
        if line.len == 0 || line[0] == '#' { continue; }

        var neg = false;
        if line[0] == '!' {
            neg = true;
            line = line[1..];
        } else if line.len >= 2 && line[0] == '\\' && (line[1] == '#' || line[1] == '!') {
            line = line[1..];
        }
        if line.len == 0 { continue; }

        var dir_only = false;
        if line[line.len - 1] == '/' {
            dir_only = true;
            line = line[..line.len - 1];
        }
        if line.len == 0 { continue; }

        var has_slash = false;
        if line[0] == '/' {
            has_slash = true;
            line = line[1..];
        }
        if line.len == 0 { continue; }
        if !has_slash && find_byte(line, '/') >= 0 { has_slash = true; }

        let pat_off = gi.text.len as! i32;
        gi.text.append(line);
        gi.rules.push(IgnoreRule {
            pat_off:   pat_off,
            pat_len:   line.len as! i32,
            dir_off:   norm_dir_off,
            dir_len:   norm_dir_len,
            neg:       neg,
            dir_only:  dir_only,
            has_slash: has_slash,
        });
    }
}

fn ignore_load_dir(gi: GitIgnore&, rel_dir: const u8[:], full_dir: const u8[:],
                   scratch: u8[>..]&) {
    var p: u8[>..] = [];
    join(p, full_dir, ".gitignore");
    scratch.clear();
    if read_file(p[..], scratch) { ignore_add_content(gi, rel_dir, scratch[..]); }
    p.clear();
    join(p, full_dir, ".ignore");
    scratch.clear();
    if read_file(p[..], scratch) { ignore_add_content(gi, rel_dir, scratch[..]); }
}

// Loads `.gitignore` / `.ignore` only when present in `read_dir_fast` output `raw`
// (avoids 2 failed open() syscalls per directory across large trees).
fn ignore_load_from_raw(gi: GitIgnore&, rel_dir: const u8[:], full_dir: const u8[:],
                        raw: const u8[:], scratch: u8[>..]&) {
    var has_gi = false;
    var has_ig = false;
    var pos: i64 = 0;
    while pos < raw.len {
        let kind = raw[pos];
        pos += 1;
        let ns = pos;
        let z = find_byte(raw[ns..], 0);
        let ne = if z >= 0 { ns + z } else { raw.len };
        let name = raw[ns..ne];
        pos = if z >= 0 { ne + 1 } else { raw.len };
        if kind == 'f' || kind == 'l' {
            if name == ".gitignore" { has_gi = true; }
            else if name == ".ignore" { has_ig = true; }
        }
    }
    if !has_gi && !has_ig { return; }
    var p: u8[>..] = [];
    if has_gi {
        join(p, full_dir, ".gitignore");
        scratch.clear();
        if read_file(p[..], scratch) { ignore_add_content(gi, rel_dir, scratch[..]); }
    }
    if has_ig {
        p.clear();
        join(p, full_dir, ".ignore");
        scratch.clear();
        if read_file(p[..], scratch) { ignore_add_content(gi, rel_dir, scratch[..]); }
    }
}

// Rebase an ancestor `.gitignore`/`.ignore` file (from `anc_dir`, where `sub_rel` is the `/`-separated
// relative path from `anc_dir` down to the search root) into `gi` scoped to the search root (`base_dir=""`).
fn ignore_add_ancestor_content(gi: GitIgnore&, sub_rel: const u8[:], content: const u8[:]) {
    var tmp = GitIgnore { .. };
    ignore_add_content(tmp, "", content);
    for i in 0..tmp.rules.len {
        let r = tmp.rules[i];
        let pat = tmp.text[r.pat_off..r.pat_off + r.pat_len];
        var emit_pat: const u8[:] = "";
        var emit_slash = false;
        if !r.has_slash {
            emit_pat = pat;
            emit_slash = false;
        } else if pat.len >= 3 && pat[0] == '*' && pat[1] == '*' && pat[2] == '/' {
            emit_pat = pat;
            emit_slash = true;
        } else if sub_rel.len > 0 && pat.len > sub_rel.len + 1
                  && pat[..sub_rel.len] == sub_rel && pat[sub_rel.len] == '/' {
            // Preserve anchoring (`has_slash: true`) even on 1-segment tails so `/packages/mod_a/gen/`
            // stays anchored at `mod_a/gen/` and NEVER falsely matches `mod_a/nested/gen/`!
            emit_pat = pat[sub_rel.len + 1..];
            emit_slash = true;
        }
        if emit_pat.len > 0 {
            let po = gi.text.len as! i32;
            gi.text.append(emit_pat);
            gi.rules.push(IgnoreRule {
                pat_off: po, pat_len: emit_pat.len as! i32,
                dir_off: 0, dir_len: 0,
                neg:     r.neg, dir_only: r.dir_only, has_slash: emit_slash,
            });
        }
    }
}

// Walks ancestor directories above `root_dir` (outermost -> innermost, stopping inclusively at
// the first `.git` repo root or filesystem root, bounded to 64 levels) so subdirectory runs
// (`ggrep pat src/`, `gfd . packages/`) honor parent `.gitignore` / `.ignore` rules cleanly.
fn ignore_load_ancestors(gi: GitIgnore&, root_dir: const u8[:], scratch: u8[>..]&) {
    var abs_root: u8[>..] = [];
    if !norm_abs_path(abs_root, root_dir) { return; }
    // If `abs_root` itself is already a git repo root, do not walk above it!
    var gp: u8[>..] = [];
    join(gp, abs_root[..], ".git");
    if file_exists(gp[..]) || is_dir(gp[..]) { return; }
    // Collect ancestor `(dir_path, sub_rel_to_root)` pairs bottom-up, then apply top-down!
    var anc_buf: u8[>..]  = [];
    var anc_off: i64[>..] = [];
    var anc_len: i64[>..] = [];
    var sub_buf: u8[>..]  = [];
    var sub_off: i64[>..] = [];
    var sub_len: i64[>..] = [];
    var cur_end = abs_root.len;
    var depth: i64 = 0;
    while depth < 64 {
        let sl = rfind_byte(abs_root[..cur_end], '/');
        if sl < 0 { break; }
        let par_end = if sl == 0 { 1 }
                      else if sl == 2 && abs_root[1] == ':' { 3 }
                      else { sl };
        if par_end >= cur_end { break; }
        let par = abs_root[..par_end];
        let sub = if sl + 1 < abs_root.len { abs_root[sl + 1..] } else { "" };
        anc_off.push(anc_buf.len);
        anc_len.push(par.len);
        anc_buf.append(par);
        sub_off.push(sub_buf.len);
        sub_len.push(sub.len);
        sub_buf.append(sub);
        gp.clear();
        join(gp, par, ".git");
        let hit_git = file_exists(gp[..]) || is_dir(gp[..]);
        let at_fs_root = par_end <= 1 || (par_end == 3 && abs_root[1] == ':' && abs_root[2] == '/');
        if hit_git || at_fs_root { break; }
        cur_end = par_end;
        depth += 1;
    }
    var fp: u8[>..] = [];
    var idx = anc_off.len - 1;
    while idx >= 0 {
        let par = anc_buf[anc_off[idx]..anc_off[idx] + anc_len[idx]];
        let sub = sub_buf[sub_off[idx]..sub_off[idx] + sub_len[idx]];
        fp.clear();
        join(fp, par, ".gitignore");
        scratch.clear();
        if read_file(fp[..], scratch) { ignore_add_ancestor_content(gi, sub, scratch[..]); }
        fp.clear();
        join(fp, par, ".ignore");
        scratch.clear();
        if read_file(fp[..], scratch) { ignore_add_ancestor_content(gi, sub, scratch[..]); }
        idx -= 1;
    }
}

fn push_i32_le(out: u8[>..]&, v: i32) {
    let u = v as! u32;
    out.push((u & 255) as! u8);
    out.push(((u >> 8) & 255) as! u8);
    out.push(((u >> 16) & 255) as! u8);
    out.push(((u >> 24) & 255) as! u8);
}

pure fn read_i32_le(b: const u8[:], at: i64) -> i32 {
    return (load_le32(b, at) as! u32) as! i32;
}

pure fn parse_nonneg_i64(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        let d = (b - '0') as i64;
        if v > 922337203685477580 || (v == 922337203685477580 && d > 7) { return 0, false; }
        v = v * 10 + d;
    }
    return v, true;
}

// Serializes `gi` into `[4B text_len][4B n_rules][text][n_rules * 17B]` for worker `mput` payloads.
fn pack_gitignore(out: u8[>..]&, gi: const GitIgnore&) {
    push_i32_le(out, gi.text.len as! i32);
    push_i32_le(out, gi.rules.len as! i32);
    out.append(gi.text[..]);
    for i in 0..gi.rules.len {
        let r = gi.rules[i];
        push_i32_le(out, r.pat_off);
        push_i32_le(out, r.pat_len);
        push_i32_le(out, r.dir_off);
        push_i32_le(out, r.dir_len);
        var fl: u8 = 0;
        if r.neg { fl |= 1; }
        if r.dir_only { fl |= 2; }
        if r.has_slash { fl |= 4; }
        out.push(fl);
    }
}

fn unpack_gitignore(p: const u8[:], off: i64&, gi: GitIgnore&) {
    let tlen = read_i32_le(p, off) as i64;
    let nr = read_i32_le(p, off + 4) as i64;
    off += 8;
    if tlen > 0 {
        gi.text.append(p[off..off + tlen]);
        off += tlen;
    }
    for _ in 0..nr {
        let po = read_i32_le(p, off);
        let pl = read_i32_le(p, off + 4);
        let doff = read_i32_le(p, off + 8);
        let dl = read_i32_le(p, off + 12);
        let flags = p[off + 16];
        off += 17;
        gi.rules.push(IgnoreRule {
            pat_off:   po,
            pat_len:   pl,
            dir_off:   doff,
            dir_len:   dl,
            neg:       (flags & 1) != 0,
            dir_only:  (flags & 2) != 0,
            has_slash: (flags & 4) != 0,
        });
    }
}

pure fn is_ignored_norm(gi: const GitIgnore&, rel_path: const u8[:], is_dir: bool) -> bool {
    let rel = if rel_path.len >= 2 && rel_path[0] == '.' && rel_path[1] == '/' { rel_path[2..] } else { rel_path };
    let bn = base(rel);
    var ignored = false;
    for i in 0..gi.rules.len {
        let r = gi.rules[i];
        if r.dir_only && !is_dir { continue; }
        let d = gi.text[r.dir_off..r.dir_off + r.dir_len];
        if r.dir_len > 0 && (rel.len <= d.len || rel[..d.len] != d || rel[d.len] != '/') { continue; }
        let sub = if r.dir_len > 0 { rel[d.len + 1..] } else { rel };
        let pat = gi.text[r.pat_off..r.pat_off + r.pat_len];
        let hit = if r.has_slash { path_glob_match(pat, sub) } else { seg_glob_match(pat, bn) };
        if hit { ignored = !r.neg; }
    }
    return ignored;
}

// Evaluates hierarchical `.gitignore` rules on `rel_path` (normalizes `\` -> `/` on Windows).
fn is_ignored(gi: const GitIgnore&, rel_path: const u8[:], is_dir: bool) -> bool {
    if find_byte(rel_path, '\\') < 0 { return is_ignored_norm(gi, rel_path, is_dir); }
    var norm: u8[>..] = [];
    for b in rel_path { norm.push(if b == '\\' { '/' } else { b }); }
    return is_ignored_norm(gi, norm[..], is_dir);
}

struct WalkOpts {
    respect_gitignore: bool = true,
    include_hidden:    bool = false,
    include_dirs:      bool = false,
    include_files:     bool = true,
    include_symlinks:  bool = false,
    strip_dot_prefix:  bool = false,
    lazy_file_paths:   bool = false, // when true, invokes `OnEntry(kind | 0x80, cur_full, cur_rel, name, ...)` before joining/gitignore on non-dirs
    max_depth:         i64  = -1, // -1 = unlimited
}

// Open-addressed 128-bit `(dev, ino)` hash set for exact zero-collision hardlink deduplication (`CP-171`).
root struct InodeSet {
    devs: u64[>..],
    inos: u64[>..],
    used: u8[>..],
    len:  i64 = 0,
}

pure fn mix_dev_ino(dev: u64, ino: u64) -> u64 {
    var h = dev ^ (ino * 0x9E3779B97F4A7C15);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9;
    h ^= h >> 27;
    h *= 0x94D049BB133111EB;
    return h ^ (h >> 31);
}

fn inode_grow(s: InodeSet&) {
    let old_cap = s.used.len;
    let new_cap = if old_cap == 0 { 256 } else { old_cap * 2 };
    var nd: u64[>..] = [];
    var ni: u64[>..] = [];
    var nu: u8[>..]  = [];
    nd.resize(new_cap, 0);
    ni.resize(new_cap, 0);
    nu.resize(new_cap, 0);
    let mask = (new_cap - 1) as! u64;
    for i in 0..old_cap {
        if s.used[i] != 0 {
            var slot = (mix_dev_ino(s.devs[i], s.inos[i]) & mask) as i64;
            while nu[slot] != 0 { slot = (slot + 1) & (new_cap - 1); }
            nd[slot] = s.devs[i];
            ni[slot] = s.inos[i];
            nu[slot] = 1;
        }
    }
    s.devs = copy(nd);
    s.inos = copy(ni);
    s.used = copy(nu);
}

// Inserts `(dev, ino)`. Returns `true` if first time seen, `false` if duplicate hardlink.
fn inode_insert(s: InodeSet&, dev: u64, ino: u64) -> bool {
    if s.used.len == 0 || (s.len + 1) * 10 >= s.used.len * 7 { inode_grow(s); }
    let cap = s.used.len;
    let mask = (cap - 1) as! u64;
    var slot = (mix_dev_ino(dev, ino) & mask) as i64;
    loop {
        if s.used[slot] == 0 {
            s.devs[slot] = dev;
            s.inos[slot] = ino;
            s.used[slot] = 1;
            s.len += 1;
            return true;
        }
        if s.devs[slot] == dev && s.inos[slot] == ino { return false; }
        slot = (slot + 1) & (cap - 1);
    }
}

// Flat compact path arena (zero per-path heap allocations).
root struct PathArena {
    text:  u8[>..],
    offs:  i64[>..],
    lens:  i32[>..],
    kinds: u8[>..],
}

pure fn arena_path(a: const PathArena&, i: i64) -> const u8[:] {
    let off = a.offs[i];
    return a.text[off..off + a.lens[i]];
}

fn arena_push(a: PathArena&, kind: u8, path: const u8[:]) {
    a.offs.push(a.text.len);
    a.lens.push(path.len as! i32);
    a.kinds.push(kind);
    a.text.append(path);
}

struct DirTask {
    full_off:  i32,
    full_len:  i32,
    rel_off:   i32,
    rel_len:   i32,
    depth:     i32,
    rule_end:  i32, // >= 0: pop ignore rules; -2: close `parent_fd`; -1: normal dir task
    parent_fd: i32 = -1,
    name_len:  i32 = 0,
}

// Decodes the next non-filtered `<kind><name>\0` entry from `read_dir_fast` output `raw`.
// Updates `pos`; returns `kind, name_start, name_end` (`kind == 0` at EOF).
fn next_fast_entry(raw: const u8[:], pos: i64&, opts: WalkOpts) -> u8, i64, i64 {
    while pos < raw.len {
        let kind = raw[pos];
        pos += 1;
        let ns = pos;
        let z = find_byte(raw[ns..], 0);
        let ne = if z >= 0 { ns + z } else { raw.len };
        pos = if z >= 0 { ne + 1 } else { raw.len };
        if ne <= ns { continue; }
        let name = raw[ns..ne];
        if !opts.include_hidden && name[0] == '.' { continue; }
        if opts.respect_gitignore && kind == 'd' && name == ".git" { continue; }
        return kind, ns, ne;
    }
    return 0, 0, 0;
}

// Unified zero-alloc iterative DFS subtree walker (`CP-171`): `openat`-chained fd reuse on Linux,
// hierarchical `.gitignore` stack, O(depth) path buffer, and monomorphized trailing-block callback:
//   `OnEntry(kind: u8, full: const u8[:], rel: const u8[:], name: const u8[:], dir_fd: i64, depth: i64) -> bool`
// For `kind == 'd'`, returning `false` prunes that directory without descending.
// For `kind != 'd'`, returning `false` cleanly stops the walk early (closing all open directory FDs).
// Returns `false` only if the initial root `read_dir_fast` call fails.
fn walk_subtree_with<OnEntry>(root_full: const u8[:], root_rel: const u8[:], start_depth: i64,
                              base_gi: const GitIgnore&, opts: WalkOpts) -> bool {
    var gi = GitIgnore { .. };
    if opts.respect_gitignore {
        gi.text.append(base_gi.text[..]);
        for i in 0..base_gi.rules.len { gi.rules.push(base_gi.rules[i]); }
    }

    var pbuf:  u8[>..]      = [];
    var stack: DirTask[>..] = [];
    let foff = pbuf.len as! i32;
    pbuf.append(root_full);
    let roff = pbuf.len as! i32;
    pbuf.append(root_rel);
    stack.push(DirTask {
        full_off: foff,
        full_len: root_full.len as! i32,
        rel_off:  roff,
        rel_len:  root_rel.len as! i32,
        depth:    start_depth as! i32,
        rule_end: -1,
    });

    var cur_full: u8[>..] = [];
    var cur_rel:  u8[>..] = [];
    var raw:      u8[>..] = [];
    var scratch:  u8[>..] = [];
    var child_f:  u8[>..] = [];
    var child_r:  u8[>..] = [];
    var open_fds: i64     = 0;

    var first_dir = true;
    var stop_all = false;
    while stack.len > 0 {
        let task = stack.pop();
        if task.rule_end == -2 {
            if task.parent_fd >= 0 {
                dir_close(task.parent_fd);
                open_fds -= 1;
            }
            continue;
        }
        if stop_all { continue; }
        if task.rule_end >= 0 {
            gi.rules.resize(task.rule_end, IgnoreRule { .. });
            gi.text.resize(task.full_off, 0);
            continue;
        }
        let is_root_dir = first_dir;
        first_dir = false;
        cur_full.clear();
        cur_full.append(pbuf[task.full_off..task.full_off + task.full_len]);
        cur_rel.clear();
        cur_rel.append(pbuf[task.rel_off..task.rel_off + task.rel_len]);
        // Reclaim popped path text immediately so `pbuf` stays O(depth), never O(total_dirs).
        pbuf.resize(task.full_off, 0);

        raw.clear();
        var cur_fd: i64 = -1;
        if TARGET_OS == "linux" {
            if task.parent_fd >= 0 && task.name_len > 0 && task.name_len <= cur_full.len {
                cur_fd = dir_openat(task.parent_fd, cur_full[cur_full.len - task.name_len..]);
            } else if open_fds < 48 {
                cur_fd = dir_open(cur_full[..]);
            }
        }
        let ok_read = if cur_fd >= 0 { read_dir_fast_fd(cur_fd, raw) } else { read_dir_fast(cur_full[..], raw) };
        if !ok_read {
            if cur_fd >= 0 { dir_close(cur_fd); }
            if is_root_dir { return false; }
            continue;
        }
        let saved_rules = gi.rules.len as! i32;
        let saved_text = gi.text.len as! i32;
        if opts.respect_gitignore {
            ignore_load_from_raw(gi, cur_rel[..], cur_full[..], raw[..], scratch);
            if gi.rules.len > saved_rules {
                stack.push(DirTask {
                    full_off: saved_text,
                    full_len: 0,
                    rel_off:  0,
                    rel_len:  0,
                    depth:    0,
                    rule_end: saved_rules,
                });
            } else if gi.text.len > saved_text {
                gi.text.resize(saved_text, 0);
            }
        }
        // Keep `cur_fd` open across immediate children (up to 48 open FDs) for O(1) `openat` chaining!
        var child_pfd:       i32 = -1;
        var fd_sentinel_idx: i64 = -1;
        if cur_fd >= 0 && open_fds < 48 && (opts.max_depth < 0 || task.depth + 1 < opts.max_depth) {
            fd_sentinel_idx = stack.len;
            stack.push(DirTask {
                full_off: 0, full_len: 0, rel_off: 0, rel_len: 0,
                depth:    0, rule_end: -2, parent_fd: cur_fd as! i32,
            });
            child_pfd = cur_fd as! i32;
        }
        let next_depth = task.depth + 1;
        var pos: i64 = 0;
        loop {
            let kind, ns, ne = next_fast_entry(raw[..], pos, opts);
            if kind == 0 { break; }
            let name = raw[ns..ne];

            let is_d = kind == 'd';
            if !is_d && opts.lazy_file_paths {
                if !OnEntry((kind | 0x80) as u8, cur_full[..], cur_rel[..], name, cur_fd, next_depth) {
                    continue;
                }
            }
            if opts.respect_gitignore || !opts.lazy_file_paths || is_d {
                child_r.clear();
                if cur_rel.len == 0 { child_r.append(name); }
                else { join(child_r, cur_rel[..], name); }
                if opts.respect_gitignore && is_ignored(gi, child_r[..], is_d) { continue; }
            }
            child_f.clear();
            if opts.strip_dot_prefix && cur_full[..] == "." { child_f.append(name); }
            else { join(child_f, cur_full[..], name); }

            if is_d {
                let descend = OnEntry('d' as u8, child_f[..], child_r[..], name, cur_fd, next_depth);
                if descend && (opts.max_depth < 0 || next_depth < opts.max_depth) {
                    let cf_off = pbuf.len as! i32;
                    pbuf.append(child_f[..]);
                    let cr_off = pbuf.len as! i32;
                    pbuf.append(child_r[..]);
                    stack.push(DirTask {
                        full_off:  cf_off,
                        full_len:  child_f.len as! i32,
                        rel_off:   cr_off,
                        rel_len:   child_r.len as! i32,
                        depth:     next_depth,
                        rule_end:  -1,
                        parent_fd: child_pfd,
                        name_len:  name.len as! i32,
                    });
                }
            } else {
                if !OnEntry(kind, child_f[..], child_r[..], name, cur_fd, next_depth) {
                    stop_all = true;
                    break;
                }
            }
        }
        if fd_sentinel_idx >= 0 {
            if stack.len == fd_sentinel_idx + 1 {
                let _ = stack.pop();
                dir_close(cur_fd);
            } else {
                open_fds += 1;
            }
        } else if cur_fd >= 0 {
            dir_close(cur_fd);
        }
    }
    return true;
}

// Fast iterative DFS subtree walk appending `<kind><path>\0` records into `out`.
// Returns `false` only if the initial root `read_dir_fast` call fails.
fn walk_subtree_dfs(root_full: const u8[:], root_rel: const u8[:], start_depth: i64,
                    base_gi: const GitIgnore&, opts: WalkOpts, out: u8[>..]&) -> bool {
    return walk_subtree_with(root_full, root_rel, start_depth, base_gi, opts) { kind, full, _rel, _name, _fd, _d =>
        if kind == 'd' {
            if opts.include_dirs {
                out.push('d');
                out.append(full);
                out.push(0);
            }
            true
        } else if kind == 'f' {
            if opts.include_files {
                out.push('f');
                out.append(full);
                out.push(0);
            }
            true
        } else {
            if kind == 'l' && opts.include_symlinks {
                out.push('l');
                out.append(full);
                out.push(0);
            }
            true
        }
    };
}

fn append_packed_entries(buf: const u8[:], out: PathArena&) {
    var bp: i64 = 0;
    while bp < buf.len {
        let k = buf[bp];
        bp += 1;
        let s = bp;
        let z = find_byte(buf[s..], 0);
        let e = if z >= 0 { s + z } else { buf.len };
        if e > s { arena_push(out, k, buf[s..e]); }
        bp = if z >= 0 { e + 1 } else { buf.len };
    }
}

// Single-threaded fast `d_type`-aware directory walker (zero `thread_fn` overhead;
// for multi-threaded walking over large trees, use `fs_par::walk_parallel`).
fn walk_fast(root: const u8[:], opts: WalkOpts, out: PathArena&) -> bool {
    if !is_dir(root) { return false; }
    if opts.max_depth == 0 { return true; }
    var root_gi = GitIgnore { .. };
    var local_out: u8[>..] = [];
    if !walk_subtree_dfs(root, "", 0, root_gi, opts, local_out) { return false; }
    append_packed_entries(local_out[..], out);
    return true;
}

// `53C-CLI-HONEST-PERF` (`EXP-BLSD-2`): Zero-C/zero-libgit2 lazy `git status --porcelain=v2 -z`
// dirty-path collector. Emits NUL-terminated paths relative to `root` (stripping subdir prefix via
// `git rev-parse --show-prefix`, expanding untracked dirs via `--untracked-files=all`, and optionally
// emitting `<origPath>` on type-2 renames when `include_orig` is true). Fails closed (`false`) if not a git repo.
fn git_dirty_paths(root: const u8[:], out_nul: u8[>..]&, include_orig: bool = false) -> bool {
    out_nul.clear();
    if root.len == 0 { return false; }
    var pfx_av: u8[>..] = [];
    pfx_av.append("git\0-C\0");
    pfx_av.append(root);
    pfx_av.append("\0rev-parse\0--show-prefix\0");
    var pfx_raw: u8[>..] = [];
    var pfx_err: u8[>..] = [];
    if exec_raw(pfx_av[..], "", "", 15000, pfx_raw, pfx_err) != 0 { return false; }
    var pfx_end = pfx_raw.len;
    while pfx_end > 0 && (pfx_raw[pfx_end - 1] == '\n' || pfx_raw[pfx_end - 1] == '\r') { pfx_end -= 1; }
    let pfx = pfx_raw[..pfx_end];

    var argv: u8[>..] = [];
    argv.append("git\0-C\0");
    argv.append(root);
    argv.append("\0status\0--porcelain=v2\0-z\0--untracked-files=all\0--\0.\0");
    var raw: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = exec_raw(argv[..], "", "", 15000, raw, err);
    if rc != 0 { return false; }
    var pos: i64 = 0;
    while pos < raw.len {
        let z = find_byte(raw[pos..], 0);
        let end = if z < 0 { raw.len } else { pos + z };
        let rec = raw[pos..end];
        pos = if z < 0 { raw.len } else { end + 1 };
        if rec.len < 3 || rec[1] != ' ' { continue; }
        let kind = rec[0];
        var path_slice = rec[0..0];
        var orig_slice = rec[0..0];
        if kind == '?' || kind == '!' {
            path_slice = rec[2..];
        } else if kind == '1' {
            var sp: i64 = 0;
            var pi: i64 = 0;
            while pi < rec.len && sp < 8 {
                if rec[pi] == ' ' { sp += 1; }
                pi += 1;
            }
            if sp == 8 && pi < rec.len { path_slice = rec[pi..]; }
        } else if kind == '2' {
            var sp: i64 = 0;
            var pi: i64 = 0;
            while pi < rec.len && sp < 9 {
                if rec[pi] == ' ' { sp += 1; }
                pi += 1;
            }
            if sp == 9 && pi < rec.len { path_slice = rec[pi..]; }
            if pos < raw.len {
                let z2 = find_byte(raw[pos..], 0);
                let end2 = if z2 < 0 { raw.len } else { pos + z2 };
                orig_slice = raw[pos..end2];
                pos = if z2 < 0 { raw.len } else { end2 + 1 };
            }
        } else if kind == 'u' {
            var sp: i64 = 0;
            var pi: i64 = 0;
            while pi < rec.len && sp < 10 {
                if rec[pi] == ' ' { sp += 1; }
                pi += 1;
            }
            if sp == 10 && pi < rec.len { path_slice = rec[pi..]; }
        }
        if path_slice.len > 0 {
            if pfx.len == 0 {
                out_nul.append(path_slice);
                out_nul.push(0);
            } else if path_slice.len > pfx.len && path_slice[..pfx.len] == pfx {
                out_nul.append(path_slice[pfx.len..]);
                out_nul.push(0);
            }
        }
        if include_orig && orig_slice.len > 0 {
            if pfx.len == 0 {
                out_nul.append(orig_slice);
                out_nul.push(0);
            } else if orig_slice.len > pfx.len && orig_slice[..pfx.len] == pfx {
                out_nul.append(orig_slice[pfx.len..]);
                out_nul.push(0);
            }
        }
    }
    return true;
}

pure fn read_u32_be(b: const u8[:], off: i64) -> i64 {
    return ((b[off] as i64) << 24) | ((b[off + 1] as i64) << 16) |
           ((b[off + 2] as i64) << 8) | b[off + 3];
}

// Normalizes an absolute or cwd-relative path with `/` separators and collapses `.` / `..`.
fn norm_abs_path(out: u8[>..]&, path: const u8[:]) -> bool {
    out.clear();
    var raw: u8[>..] = [];
    if !abs(raw, path) { return false; }
    for i in 0..raw.len { if raw[i] == '\\' { raw[i] = '/'; } }
    var root_len: i64 = 0;
    if raw.len >= 3 && raw[1] == ':' && raw[2] == '/' { root_len = 3; }
    else if raw.len >= 1 && raw[0] == '/' { root_len = 1; }
    var seg_s: i64[>..] = [];
    var seg_e: i64[>..] = [];
    var i = root_len;
    while i < raw.len {
        while i < raw.len && raw[i] == '/' { i += 1; }
        if i >= raw.len { break; }
        let s = i;
        while i < raw.len && raw[i] != '/' { i += 1; }
        let seg = raw[s..i];
        if seg == "." { continue; }
        if seg == ".." {
            if seg_s.len > 0 { let _ = seg_s.pop(); let _ = seg_e.pop(); }
            continue;
        }
        seg_s.push(s);
        seg_e.push(i);
    }
    out.append(raw[..root_len]);
    for k in 0..seg_s.len {
        if k > 0 { out.push('/'); }
        out.append(raw[seg_s[k]..seg_e[k]]);
    }
    return out.len > 0;
}

// Resolves `.git/index` (supporting `.git` directories and `.git` worktree/submodule `gitdir:` files)
// by walking up from `root`. Writes the resolved index file path into `index_out` and the slash-terminated
// subdir prefix relative to the repo root (or `""` at repo root) into `prefix_out`.
fn resolve_git_index(root: const u8[:], index_out: u8[>..]&, prefix_out: u8[>..]&) -> bool {
    index_out.clear();
    prefix_out.clear();
    if root.len == 0 || !is_dir(root) { return false; }
    var abs_root: u8[>..] = [];
    if !norm_abs_path(abs_root, root) { return false; }
    var cur: u8[>..] = [];
    cur.append(abs_root[..]);
    var cand:   u8[>..] = [];
    var gbuf:   u8[>..] = [];
    var gd_tmp: u8[>..] = [];
    var gd_abs: u8[>..] = [];
    loop {
        cand.clear();
        join(cand, cur[..], ".git");
        var found_git = false;
        if is_dir(cand[..]) {
            found_git = true;
            join(index_out, cand[..], "index");
        } else if file_exists(cand[..]) {
            found_git = true;
            gbuf.clear();
            if !read_file(cand[..], gbuf) { return false; }
            if gbuf.len < 7 || gbuf[..7] != "gitdir:" { return false; }
            var gs: i64 = 7;
            while gs < gbuf.len && (gbuf[gs] == ' ' || gbuf[gs] == '\t') { gs += 1; }
            var ge = gs;
            while ge < gbuf.len && gbuf[ge] != '\n' && gbuf[ge] != '\r' { ge += 1; }
            while ge > gs && (gbuf[ge - 1] == ' ' || gbuf[ge - 1] == '\t') { ge -= 1; }
            if ge <= gs { return false; }
            let gd = gbuf[gs..ge];
            gd_tmp.clear();
            if is_abs_path(gd) { gd_tmp.append(gd); }
            else { join(gd_tmp, cur[..], gd); }
            if !norm_abs_path(gd_abs, gd_tmp[..]) { return false; }
            join(index_out, gd_abs[..], "index");
        }
        if found_git {
            if !file_exists(index_out[..]) { index_out.clear(); return false; }
            if cur.len < abs_root.len {
                let off = if cur[cur.len - 1] == '/' { cur.len } else { cur.len + 1 };
                if off < abs_root.len {
                    prefix_out.append(abs_root[off..]);
                    prefix_out.push('/');
                }
            }
            return true;
        }
        // Stop at filesystem root (`/` or `X:/`).
        if cur.len <= 1 || (cur.len == 3 && cur[1] == ':' && cur[2] == '/') { return false; }
        let last_sl = rfind_byte(cur[..], '/');
        if last_sl < 0 { return false; }
        if last_sl == 0 { cur.resize(1, 0); }
        else if last_sl == 2 && cur[1] == ':' { cur.resize(3, 0); }
        else { cur.resize(last_sl, 0); }
    }
}

fn append_dirc_entry(rel_slice: const u8[:], ftype: i64, pfx_clean: const u8[:],
                     with_kind: bool, prev_path: u8[>..]&, out_nul: u8[>..]&) {
    if prev_path.len == rel_slice.len && prev_path[..] == rel_slice { return; }
    prev_path.clear();
    prev_path.append(rel_slice);
    if pfx_clean.len == 0 {
        if with_kind {
            let kind: u8 = if ftype == 0xA { 'l' } else if ftype == 0xE { 'd' } else { 'f' };
            out_nul.push(kind);
        }
        out_nul.append(rel_slice);
        out_nul.push(0);
    } else if rel_slice.len > pfx_clean.len + 1 &&
              rel_slice[..pfx_clean.len] == pfx_clean &&
              rel_slice[pfx_clean.len] == '/' {
        if with_kind {
            let kind: u8 = if ftype == 0xA { 'l' } else if ftype == 0xE { 'd' } else { 'f' };
            out_nul.push(kind);
        }
        out_nul.append(rel_slice[pfx_clean.len + 1..]);
        out_nul.push(0);
    }
}

// `53C-GIT-DIRC-FASTWALK`: Pure-Goose fail-closed `.git/index` (`DIRC` v2/v3/v4) binary parser.
// Supports v3 extended flags, v4 offset-varint prefix decompression, consecutive merge-stage dedup,
// optional uppercase extensions (`TREE`, `REUC`, `UNTR`, `EOIE`, `IEOT`, ...) + 20B checksum validation,
// and optional subdir `prefix` stripping. Rejects mandatory extensions (`link` split-index, `sdir`
// sparse-index), invalid modes, and malformed/truncated inputs. Emits `<rel>\0` (or `<kind><rel>\0`
// with `with_kind = true`, where `kind` is `'f'` regular, `'l'` symlink, `'d'` gitlink).
fn parse_git_index(data: const u8[:], out_nul: u8[>..]&,
                   prefix: const u8[:] = "", with_kind: bool = false) -> bool {
    out_nul.clear();
    if data.len < 12 || data[..4] != "DIRC" { return false; }
    let ver = read_u32_be(data, 4);
    if ver < 2 || ver > 4 { return false; }
    let n_entries = read_u32_be(data, 8);
    if n_entries > (data.len - 12) / 62 { return false; }

    var pfx_len = prefix.len;
    while pfx_len > 0 && prefix[pfx_len - 1] == '/' { pfx_len -= 1; }
    let pfx_clean = prefix[..pfx_len];

    var pos:       i64     = 12;
    var prev_path: u8[>..] = [];
    var cur_path:  u8[>..] = [];
    for _ in 0..n_entries {
        let entry_start = pos;
        if pos + 62 > data.len { out_nul.clear(); return false; }
        let mode = read_u32_be(data, pos + 24);
        let ftype = (mode >> 12) & 0xF;
        if ftype != 0x8 && ftype != 0xA && ftype != 0xE { out_nul.clear(); return false; }
        let flags = ((data[pos + 60] as i64) << 8) | data[pos + 61];
        pos += 62;
        if (flags & 0x4000) != 0 {
            if ver < 3 || pos + 2 > data.len { out_nul.clear(); return false; }
            pos += 2;
        }
        if ver == 4 {
            if pos >= data.len { out_nul.clear(); return false; }
            var c = data[pos] as i64;
            pos += 1;
            var strip_len = c & 0x7F;
            var vb: i64 = 1;
            while (c & 0x80) != 0 {
                if pos >= data.len || vb >= 9 || strip_len >= (1 << 54) { out_nul.clear(); return false; }
                c = data[pos];
                pos += 1;
                vb += 1;
                strip_len = ((strip_len + 1) << 7) | (c & 0x7F);
            }
            if strip_len > prev_path.len { out_nul.clear(); return false; }
            let z = find_byte(data[pos..], 0);
            if z < 0 { out_nul.clear(); return false; }
            cur_path.clear();
            cur_path.append(prev_path[..prev_path.len - strip_len]);
            cur_path.append(data[pos..pos + z]);
            pos += z + 1;
            if cur_path.len == 0 { out_nul.clear(); return false; }
            append_dirc_entry(cur_path[..], ftype, pfx_clean, with_kind, prev_path, out_nul);
        } else {
            let z = find_byte(data[pos..], 0);
            if z <= 0 { out_nul.clear(); return false; }
            let hint = flags & 0x0FFF;
            if (hint < 0x0FFF && z != hint) || (hint == 0x0FFF && z < 0x0FFF) { out_nul.clear(); return false; }
            let raw_len = (pos - entry_start) + z;
            let next_pos = entry_start + ((raw_len + 8) & ~7);
            if next_pos > data.len { out_nul.clear(); return false; }
            for pi in pos + z..next_pos {
                if data[pi] != 0 { out_nul.clear(); return false; }
            }
            append_dirc_entry(data[pos..pos + z], ftype, pfx_clean, with_kind, prev_path, out_nul);
            pos = next_pos;
        }
    }
    if pos < data.len {
        if data.len - pos < 20 { out_nul.clear(); return false; }
        let csum_pos = data.len - 20;
        while pos < csum_pos {
            if pos + 8 > csum_pos { out_nul.clear(); return false; }
            let sig0 = data[pos];
            if sig0 < 'A' || sig0 > 'Z' { out_nul.clear(); return false; }
            let ext_len = read_u32_be(data, pos + 4);
            pos += 8;
            if ext_len > csum_pos - pos { out_nul.clear(); return false; }
            pos += ext_len;
        }
    }
    return true;
}

// Reads tracked repository paths directly from `.git/index` (DIRC v2/v3/v4, incl. worktrees)
// relative to `root` without spawning `git` or walking the filesystem. Fails closed (`false`)
// if `root` is not inside a git repository or the index file is corrupt/unsupported.
fn read_git_index(root: const u8[:], out_nul: u8[>..]&, with_kind: bool = false) -> bool {
    out_nul.clear();
    var idx_path: u8[>..] = [];
    var prefix:   u8[>..] = [];
    if !resolve_git_index(root, idx_path, prefix) { return false; }
    var data: u8[>..] = [];
    if !read_file(idx_path[..], data) { return false; }
    return parse_git_index(data[..], out_nul, prefix[..], with_kind);
}
