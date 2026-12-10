// Goose port of scripts/upstream_watch.py using `#platform script;` + `sh"..."` + `time`.
#platform script;
import time;

const REPO: const u8[:] = "aardappel/goose";
const STATE_PATH: const u8[:] = ".work/upstream_state.txt";
const DIGEST_PATH: const u8[:] = ".work/upstream_digest.md";

fn is_hot(text: const u8[:]) -> bool {
    let keys: (const u8[:])[14] = [
        "contract", "z3", "smt", "comptime", "#run", "simd", "par for",
        "bce", "jit", "tinycc", "tla", "soa", "coro", "test",
    ];
    for k in keys {
        if find(text, k) >= 0 { return true; }
    }
    return false;
}

var since: u8[>..] = [];
var has_flag = false;
var i: i64 = 1;
while i < args.len {
    if args[i] == "--since" && i + 1 < args.len {
        since.clear();
        since.append(args[i + 1]);
        has_flag = true;
        i += 2;
    } else {
        i += 1;
    }
}
if since.len == 0 {
    let saved, ok = read_file(STATE_PATH);
    if ok && trim(saved[..]).len > 0 { since.append(trim(saved[..])); }
    else { since.append("2026-11-27"); }
}

var now_buf: u8[>..] = [];
time::format_iso8601(now_buf, time_ns());
let fetch_r = sh"git fetch -q upstream".run();
if fetch_r.code != 0 { eprint("warn: git fetch upstream failed (exit ${fetch_r.code})"); }

var out: u8[>..] = [];
format(out, "# Upstream ", REPO, " since ", since[..], "\n\n");
format(out, "## Commits on upstream/master not in this branch\n\n");
let log_r = sh"git log '--format=%h %ad %s' --date=short HEAD..upstream/master".run();
let log_t = if log_r.code == 0 { trim(log_r.out[..]) } else { "(git log failed)" };
format(out, if log_t.len > 0 { log_t } else { "(none)" }, "\n\n");

format(out, "## Upstream branches with commits not in this branch\n\n");
let refs_r = sh"git for-each-ref --sort=-committerdate '--format=%(refname:short) %(committerdate:short)' refs/remotes/upstream".run();
if refs_r.code == 0 {
    each_line(refs_r.out[..]) { line =>
        let t = trim(line);
        let sp = find_byte(t, ' ');
        if sp > 0 {
            let ref_nm = t[..sp];
            let dt = trim(t[sp + 1..]);
            if ref_nm != "upstream/master" && ref_nm != "upstream/HEAD" && ref_nm != "upstream" {
                let cnt_r = sh"git rev-list --count HEAD..${ref_nm}".run();
                let n, ok = parse_int(trim(cnt_r.out[..]));
                if cnt_r.code == 0 && ok && n > 0 {
                    let mark = if is_hot(ref_nm) { "!" } else { " " };
                    format(out, mark, " ", ref_nm, " ", dt, ": ", n, " commit(s)\n");
                }
            }
        }
    };
}

let day = if since.len >= 10 { since[..10] } else { since[..] };
let pr_r = sh"gh pr list -R ${REPO} --state all --limit 40 --search updated:>=${day}".run();
if pr_r.code == 0 {
    format(out, "\n## Pull requests updated since ", day, "\n\n", pr_r.out[..], "\n");
}
let iss_r = sh"gh issue list -R ${REPO} --state all --limit 40 --search updated:>=${day}".run();
if iss_r.code == 0 {
    format(out, "\n## Issues updated since ", day, "\n\n", iss_r.out[..], "\n");
}

let _ = make_dir(".work");
let _ = write_file(DIGEST_PATH, out[..]);
print("${out}");
if !has_flag {
    let _ = write_file(STATE_PATH, "${now_buf}\n");
}
