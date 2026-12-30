// Stage 47B: Universal Pure-Goose Polyglot Bindgen CLI (`tools/bindgen.goose`).
// Invoked via `goose bindgen <src.goose> --lang=<lang> --out <dir> [--prefix=<pfx>] [--lib=<name>]`.
// Runs Stage-2 `#check #run` over `packages/gfork_bridge/glue.goose` (0 per-language C++ codegen in `src/`!).
import os, fs, proc, cli, json, comptime;
import bind_emit from "../packages/gfork_bridge";

fn print_usage() {
    print("Usage: goose bindgen <src.goose> --lang=abi|c|zig|roc|wasm|ts|wit|csharp|java|python|go|rust --out <dir> [options]\n");
    print("  --lang=<lang>       Target output: abi (gfork_abi.v1 JSON), c, zig, roc, wasm, ts, wit, ...\n");
    print("  --out <dir>         Output directory (created if missing)\n");
    print("  --prefix=<pfx>      Optional C symbol prefix (matches --symbol-prefix=<pfx>)\n");
    print("  --lib=<name>        Logical library name (defaults to source file stem)\n");
}

fn norm_slashes(s: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in s { out.push(if b == '\\' { '/' } else { b }); }
}

pure fn is_safe_ident(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    let c0 = s[0];
    if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') { return false; }
    for b in s {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
        if !ok { return false; }
    }
    return true;
}

fn escape_goose_str(s: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else { out.push(b); }
    }
}

fn escape_goose_path(s: const u8[:], out: u8[>..]&) {
    var norm: u8[>..] = [];
    norm_slashes(s, norm);
    escape_goose_str(norm[..], out);
}

fn find_bridge_pkg_dir(out: u8[>..]&) -> bool {
    out.clear();
    if is_dir("packages/gfork_bridge") {
        let _ = fs::abs(out, "packages/gfork_bridge");
        var tmp: u8[>..] = [];
        norm_slashes(out[..], tmp);
        out.clear();
        out.append(tmp[..]);
        return true;
    }
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var gabs: u8[>..] = [];
    if fs::abs(gabs, gbin[..]) {
        var cur: u8[>..] = [];
        norm_slashes(gabs[..], cur);
        for _ in 0..8 {
            let par = fs::dir(cur[..]);
            if par.len == 0 || par == cur[..] { break; }
            var cand: u8[>..] = [];
            fs::join(cand, par, "packages/gfork_bridge");
            if is_dir(cand[..]) {
                out.append(cand[..]);
                return true;
            }
            var next: u8[>..] = [];
            next.append(par);
            cur.clear();
            cur.append(next[..]);
        }
    }
    return false;
}

// Rewrites relative `import ... from "./..."` / `"../..."` paths against `src_dir` so the temporary
// reflection driver can live cleanly inside `temp_dir()` without touching read-only source trees.
fn rewrite_rel_imports(src: const u8[:], src_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    if src_dir.len == 0 { out.append(src); return; }
    var i: i64 = 0;
    while i < src.len {
        let ws = ct_skip_goose_ws_comments(src, i);
        if ws > i {
            out.append(src[i..ws]);
            i = ws;
            continue;
        }
        if src[i] == '"' || src[i] == '\'' {
            let ns = ct_skip_goose_string(src, i);
            out.append(src[i..ns]);
            i = ns;
            continue;
        }
        if i + 4 <= src.len && src[i..i + 4] == "from" &&
           (i + 4 == src.len || src[i + 4] == ' ' || src[i + 4] == '\t' || src[i + 4] == '\r' || src[i + 4] == '\n' || src[i + 4] == '/') &&
           (i == 0 || !((src[i - 1] >= 'a' && src[i - 1] <= 'z') || (src[i - 1] >= 'A' && src[i - 1] <= 'Z') ||
                        (src[i - 1] >= '0' && src[i - 1] <= '9') || src[i - 1] == '_')) {
            let q = ct_skip_goose_ws_comments(src, i + 4);
            if q < src.len && src[q] == '"' && !(q + 2 < src.len && src[q + 1] == '"' && src[q + 2] == '"') {
                let qend = ct_skip_goose_string(src, q);
                if qend > q + 1 && src[qend - 1] == '"' {
                    let inner = src[q + 1..qend - 1];
                    if inner == "." || inner == ".." || starts_with(inner, "./") || starts_with(inner, "../") {
                        out.append(src[i..q + 1]);
                        var joined: u8[>..] = [];
                        fs::join(joined, src_dir, inner);
                        var jesc: u8[>..] = [];
                        escape_goose_path(joined[..], jesc);
                        out.append(jesc[..]);
                        out.push('"');
                        i = qend;
                        continue;
                    }
                }
            }
        }
        out.push(src[i]);
        i += 1;
    }
}

fn main() {
    let av = args();
    var src_path: u8[>..] = [];
    var lang: u8[>..] = [];
    var out_dir: u8[>..] = [];
    var prefix: u8[>..] = [];
    var lib_name: u8[>..] = [];
    var as_json = false;

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help { print_usage(); return; }
        else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if a == "--lang" && i + 1 < av.len { lang.clear(); lang.append(av[i + 1]); i += 2; continue; }
        else if a.len > 7 && a[0..7] == "--lang=" { lang.clear(); lang.append(a[7..]); }
        else if (a == "--out" || a == "-o") && i + 1 < av.len { out_dir.clear(); out_dir.append(av[i + 1]); i += 2; continue; }
        else if a.len > 6 && a[0..6] == "--out=" { out_dir.clear(); out_dir.append(a[6..]); }
        else if (a == "--prefix" || a == "--symbol-prefix") && i + 1 < av.len { prefix.clear(); prefix.append(av[i + 1]); i += 2; continue; }
        else if a.len > 9 && a[0..9] == "--prefix=" { prefix.clear(); prefix.append(a[9..]); }
        else if a.len > 16 && a[0..16] == "--symbol-prefix=" { prefix.clear(); prefix.append(a[16..]); }
        else if a == "--lib" && i + 1 < av.len { lib_name.clear(); lib_name.append(av[i + 1]); i += 2; continue; }
        else if a.len > 6 && a[0..6] == "--lib=" { lib_name.clear(); lib_name.append(a[6..]); }
        else if a.len > 0 && a[0] == '-' {
            eprint("goose bindgen: unknown option: ", a);
            exit(2);
        } else {
            src_path.clear();
            src_path.append(a);
        }
        i += 1;
    }

    if src_path.len == 0 || !file_exists(src_path[..]) {
        eprint("goose bindgen: missing or unreadable source file: ", src_path[..]);
        print_usage();
        exit(2);
    }
    if lang.len == 0 { lang.append("abi"); }
    if out_dir.len == 0 { out_dir.append("."); }
    if lib_name.len == 0 { lib_name.append(fs::stem(src_path[..])); }
    if !is_safe_ident(lib_name[..]) {
        eprint("goose bindgen: --lib must be an ASCII identifier ([A-Za-z0-9_]+): ", lib_name[..]);
        exit(2);
    }
    if prefix.len > 0 && !is_safe_ident(prefix[..]) {
        eprint("goose bindgen: --prefix must be an ASCII identifier ([A-Za-z0-9_]+): ", prefix[..]);
        exit(2);
    }
    if !fs::make_dirs(out_dir[..]) {
        eprint("goose bindgen: failed to create output directory: ", out_dir[..]);
        exit(1);
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var abs_out: u8[>..] = [];
    if !fs::abs(abs_out, out_dir[..]) { abs_out.append(out_dir[..]); }
    var norm_out: u8[>..] = [];
    norm_slashes(abs_out[..], norm_out);

    // `--lang=c` directly uses the hosted `--flat-c-abi --header` C11 `_Static_assert` header emitter.
    if lang[..] == "c" {
        var hdr_path: u8[>..] = [];
        fs::join(hdr_path, norm_out[..], str(lib_name[..], ".h"));
        var td: u8[>..] = []; let ok_td = temp_dir(td);
        if !ok_td { eprint("goose bindgen: temp_dir failed"); exit(1); }
        let ext = if TARGET_OS == "windows" { ".dll" } else { ".so" };
        let tmp_base = str(td[..], "/gfork_bg_", pid(), "_", clock_ns());
        let tmp_lib = str(tmp_base[..], ext);
        defer {
            let _ = delete_file(tmp_lib[..]);
            let _ = delete_file(str(tmp_base[..], ".lib")[..]);
            let _ = delete_file(str(tmp_base[..], ".exp")[..]);
            let _ = delete_file(str(tmp_base[..], ".pdb")[..]);
        }
        var argv: (const u8[:])[>..] = [gbin[..], "build", "--shared", "--flat-c-abi", "--no-z3",
                                        "--header", hdr_path[..], "-o", tmp_lib[..]];
        var pfx_arg: u8[>..] = [];
        if prefix.len > 0 {
            format(pfx_arg, "--symbol-prefix=", prefix[..]);
            argv.push(pfx_arg[..]);
        }
        argv.push(src_path[..]);
        let r = proc::run(argv[..]);
        if r.code != 0 {
            if r.err.len > 0 { write_stderr(r.err[..]); }
            if r.out.len > 0 { write_stderr(r.out[..]); }
            exit(r.code);
        }
        if as_json {
            var jo: u8[>..] = [];
            jo.append("{\"ok\":true,\"tool\":\"bindgen\",\"lang\":\"c\",\"header\":");
            json::format_string(jo, hdr_path[..]);
            jo.append("}\n");
            print(jo[..]);
        } else {
            print("goose bindgen: wrote ", hdr_path[..], "\n");
        }
        return;
    }

    var bridge_dir: u8[>..] = [];
    if !find_bridge_pkg_dir(bridge_dir) {
        eprint("goose bindgen: cannot locate packages/gfork_bridge directory");
        exit(1);
    }

    // Stage 47C: Stage self-contained `glue.goose` in an isolated temp dir so `import glue`
    // NEVER collides with user files importing `arrow_c` or `gfork_bridge` from `packages/gfork_bridge/`!
    var gtd: u8[>..] = []; let ok_gtd = temp_dir(gtd);
    if !ok_gtd { eprint("goose bindgen: temp_dir failed"); exit(1); }
    var glue_dir: u8[>..] = [];
    fs::join(glue_dir, gtd[..], str("gfork_bg_glue_", pid(), "_", clock_ns()));
    if !fs::make_dirs(glue_dir[..]) { eprint("goose bindgen: failed creating temp glue dir"); exit(1); }
    defer { let _ = fs::remove_tree(glue_dir[..]); }
    var src_glue_p: u8[>..] = [];
    var dst_glue_p: u8[>..] = [];
    fs::join(src_glue_p, bridge_dir[..], "glue.goose");
    fs::join(dst_glue_p, glue_dir[..], "glue.goose");
    if !fs::copy_file(src_glue_p[..], dst_glue_p[..]) {
        eprint("goose bindgen: failed staging glue.goose");
        exit(1);
    }

    var src_bytes: u8[>..] = [];
    if !read_file(src_path[..], src_bytes) {
        eprint("goose bindgen: failed to read ", src_path[..]);
        exit(1);
    }

    var abs_src: u8[>..] = [];
    if !fs::abs(abs_src, src_path[..]) { abs_src.append(src_path[..]); }
    var norm_src: u8[>..] = [];
    norm_slashes(abs_src[..], norm_src);
    let src_dir = fs::dir(norm_src[..]);
    var drv_path: u8[>..] = [];
    fs::join(drv_path, glue_dir[..], str("gfork_bindgen_drv_", pid(), "_", clock_ns(), ".goose"));

    var abi_path: u8[>..] = [];
    fs::join(abi_path, norm_out[..], str(lib_name[..], ".abi.json"));
    var abi_esc: u8[>..] = [];
    escape_goose_path(abi_path[..], abi_esc);
    var lib_esc: u8[>..] = [];
    escape_goose_str(lib_name[..], lib_esc);
    var pfx_esc: u8[>..] = [];
    escape_goose_str(prefix[..], pfx_esc);
    var bridge_esc: u8[>..] = [];
    escape_goose_path(glue_dir[..], bridge_esc);

    var rewritten_src: u8[>..] = [];
    rewrite_rel_imports(src_bytes[..], src_dir, rewritten_src);
    let split_at = ct_after_leading_namespace(rewritten_src[..]);
    var drv: u8[>..] = [];
    if split_at > 0 { drv.append(rewritten_src[..split_at]); }
    format(drv, "import glue from \"", bridge_esc[..], "\";\n");
    drv.append(rewritten_src[split_at..]);
    drv.append("\n");
    format(drv, "#check #run gfork_glue::write_abi_v1(\"", abi_esc[..], "\", \"", lib_esc[..], "\", \"", pfx_esc[..], "\");\n");

    var extra_out: u8[>..] = [];
    if lang[..] == "zig" {
        fs::join(extra_out, norm_out[..], str(lib_name[..], ".zig"));
        var e_esc: u8[>..] = [];
        escape_goose_path(extra_out[..], e_esc);
        format(drv, "#check #run gfork_glue::write_glue(\"", e_esc[..], "\", \"\");\n");
    } else if lang[..] == "roc" {
        fs::join(extra_out, norm_out[..], str(lib_name[..], ".roc"));
        var e_esc: u8[>..] = [];
        escape_goose_path(extra_out[..], e_esc);
        format(drv, "#check #run gfork_glue::write_glue(\"\", \"", e_esc[..], "\");\n");
    } else if lang[..] == "wasm" {
        var jsp: u8[>..] = [];
        var dtsp: u8[>..] = [];
        fs::join(jsp, norm_out[..], str(lib_name[..], ".mjs"));
        fs::join(dtsp, norm_out[..], str(lib_name[..], ".d.ts"));
        extra_out.append(jsp[..]);
        var j_esc: u8[>..] = [];
        var d_esc: u8[>..] = [];
        escape_goose_path(jsp[..], j_esc);
        escape_goose_path(dtsp[..], d_esc);
        format(drv, "#check #run gfork_glue::write_wasm_glue(\"", j_esc[..], "\", \"", d_esc[..], "\", \"\", \"./", lib_esc[..], ".wasm\");\n");
    } else if lang[..] == "wit" {
        fs::join(extra_out, norm_out[..], str(lib_name[..], ".wit"));
        var w_esc: u8[>..] = [];
        escape_goose_path(extra_out[..], w_esc);
        format(drv, "#check #run gfork_glue::write_wasm_glue(\"\", \"\", \"", w_esc[..], "\", \"./", lib_esc[..], ".wasm\");\n");
    } else if lang[..] != "abi" && lang[..] != "csharp" && lang[..] != "java" && lang[..] != "python" &&
              lang[..] != "ts" && lang[..] != "go" && lang[..] != "rust" && lang[..] != "all" {
        eprint("goose bindgen: unsupported --lang=", lang[..]);
        exit(2);
    }

    if !write_file(drv_path[..], drv[..]) {
        eprint("goose bindgen: failed to write temporary reflection driver: ", drv_path[..]);
        exit(1);
    }
    defer { let _ = delete_file(drv_path[..]); }

    let chk_av: (const u8[:])[] = [gbin[..], "check", "--no-z3", drv_path[..]];
    let r = proc::run(chk_av[..]);
    if r.code != 0 {
        if r.err.len > 0 { write_stderr(r.err[..]); }
        if r.out.len > 0 { write_stderr(r.out[..]); }
        exit(r.code);
    }

    // Stage 47C: Run pure-Goose polyglot SDK emitters directly over the emitted `gfork_abi.v1` JSON!
    if lang[..] == "csharp" || lang[..] == "java" || lang[..] == "python" ||
       lang[..] == "ts" || lang[..] == "go" || lang[..] == "rust" || lang[..] == "all" {
        if !bind_emit::emit_lang(lang[..], abi_path[..], norm_out[..], extra_out) {
            eprint("goose bindgen: emitter failed writing SDK files to ", norm_out[..]);
            exit(1);
        }
    }
    if as_json {
        var jo: u8[>..] = [];
        jo.append("{\"ok\":true,\"tool\":\"bindgen\",\"abi\":");
        json::format_string(jo, abi_path[..]);
        jo.append(",\"extra\":");
        json::format_string(jo, extra_out[..]);
        jo.append("}\n");
        print(jo[..]);
    } else {
        print("goose bindgen: wrote ", abi_path[..]);
        if extra_out.len > 0 { print(" + ", extra_out[..]); }
        print("\n");
    }
}
