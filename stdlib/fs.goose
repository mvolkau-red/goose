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
    let e = ext(path);
    return b[..b.len - e.len];
}

// Appends an absolute path (using `os::cwd` when `path` is relative).
fn abs(out: u8[>..]&, path: const u8[:]) -> bool {
    let is_abs = (path.len >= 1 && is_sep(path[0])) ||
                 (path.len >= 3 && path[1] == ':' && is_sep(path[2]));
    if is_abs {
        out.append(path);
        return true;
    }
    var cur: u8[>..] = [];
    if !cwd(cur) { return false; }
    join(out, cur, path);
    return true;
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
        var pos: i64 = 0;
        while pos < listing.len {
            let nl = find_byte(listing[pos..], '\n');
            let eol = if nl < 0 { listing.len } else { pos + nl };
            if eol - pos >= 3 {
                let kind = listing[pos];
                let name = listing[pos + 2..eol];
                child.clear();
                join(child, cur_copy, name);
                if kind == 'd' {
                    offs.push(text.len);
                    lens.push(child.len);
                    done.push(0);
                    text.append(child);
                } else {
                    if !delete_file(child) { return false; }
                }
            }
            pos = if eol < listing.len { eol + 1 } else { eol };
        }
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
        var pos: i64 = 0;
        while pos < listing.len {
            let nl = find_byte(listing[pos..], '\n');
            let eol = if nl < 0 { listing.len } else { pos + nl };
            if eol - pos >= 3 {
                let kind = listing[pos];
                let name = listing[pos + 2..eol];
                child.clear();
                join(child, cur, name);
                if kind == 'd' {
                    sub_offs.push(text.len);
                    sub_lens.push(child.len);
                    text.append(child);
                } else {
                    out.append(child);
                    out.push('\n');
                }
            }
            pos = if eol < listing.len { eol + 1 } else { eol };
        }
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
    var pos: i64 = 0;
    while pos < all.len {
        let nl = find_byte(all[pos..], '\n');
        let eol = if nl < 0 { all.len } else { pos + nl };
        let line = all[pos..eol];
        if line.len > 0 && glob_match(pattern, base(line)) {
            out.append(line);
            out.push('\n');
        }
        pos = if eol < all.len { eol + 1 } else { eol };
    }
    return true;
}
