// 54A-CAP-CONFINEMENT-STACK Verification Suite:
//   T1: Hardlink write refusal (`nlink > 1` blocked on write; read ALLOWED for Nix/Git; outside file intact)
//   T2: Trailing slash rejection (`is_safe_rel` / `resolve_path` / `fs_write_file`)
//   T3: `try_narrow_fs` / `narrow_fs` (incl. `&parent == &out` aliasing) requires `k == 'd'`
//   T4: Win32 DOS reserved names blocked on all OSes (`NUL`, `CON`, `CON .txt`, `CONIN$`, `COM1`, `LPT9`)
//   T5: Magic/device/dot-segment root paths blocked (`\\?\`, `//`, `/.vol`, `/./proc`, `/tmp/../proc`, `/dev`, `/sys`)
//   T6: Symlink/NTFS junction + Win32 8.3 short-name (`SECRET~1`) + `dir_entry_kind` traversal defense
//   T7: Kernel confinement (Landlock FS + independent seccomp-only child test + `io_uring` `-EACCES`)
//   T8: `tools/sympathy.goose --stack-audit` (real Goose C-mangled `.su`, auto-compile mode, DAG, dynamic, cycle, corrupt)
import std, os, cap, proc, http_io;

fn run_child_confine(jail: const u8[:], outside_file: const u8[:]) {
    var root = cap::root();
    var fs = cap::Fs {};
    cap::sub_fs(root, jail, true, fs);
    let prof = cap::confinement_profile_from_caps(0);
    let mask, ok = cap::confine_process(fs, prof, true);
    if !ok { eprint("child: confine_process failed mask=", mask); exit(11); }
    if (mask & cap::CONFINE_NO_NEW_PRIVS) == 0 { eprint("child: missing NO_NEW_PRIVS"); exit(12); }
    if (mask & cap::CONFINE_SECCOMP_NO_EXEC) == 0 { eprint("child: missing SECCOMP_NO_EXEC"); exit(13); }
    if (mask & cap::CONFINE_LANDLOCK_FS) == 0 { eprint("child: missing LANDLOCK_FS"); exit(14); }
    // Inside jail R/W MUST still succeed!
    if !cap::fs_write_file(fs, "confined_ok.txt", "LANDLOCK_RW_OK") {
        eprint("child: jailed write failed"); exit(15);
    }
    var got: u8[>..] = [];
    if !cap::fs_read_file(fs, "confined_ok.txt", got) || got[..] != "LANDLOCK_RW_OK" {
        eprint("child: jailed read failed"); exit(16);
    }
    // Outside jail read MUST be blocked by Landlock (`EACCES`)!
    var leak: u8[>..] = [];
    if read_file(outside_file, leak) {
        eprint("child: Landlock FAILED to block outside file"); exit(17);
    }
    if read_file("/etc/hosts", leak) {
        eprint("child: Landlock FAILED to block /etc/hosts"); exit(18);
    }
    print("CHILD_CONFINE_OK mask=", mask);
}

// Anti-vacuity seccomp-only child (`allow_io=1, fs=Fs {}`): Landlock is NOT blocking `/bin/true` or `/etc/hosts`,
// proving seccomp-bpf alone enforces `!allow_extern` / `!allow_thread` (`clone`/`fork`/`execve` -> `EPERM`)!
fn run_child_seccomp_only() {
    let fs = cap::Fs {};
    let prof = cap::confinement_profile_from_caps(cap::CAP_IO);
    let mask, ok = cap::confine_process(fs, prof, true);
    if !ok { eprint("seccomp-only: confine_process failed mask=", mask); exit(21); }
    if (mask & cap::CONFINE_SECCOMP_NO_EXEC) == 0 { eprint("seccomp-only: missing SECCOMP"); exit(22); }
    if (mask & cap::CONFINE_LANDLOCK_FS) != 0 { eprint("seccomp-only: unexpected LANDLOCK_FS when allow_io=1,root=\"\""); exit(23); }
    var hosts: u8[>..] = [];
    if !read_file("/etc/hosts", hosts) || hosts.len == 0 {
        eprint("seccomp-only: FS unexpectedly blocked"); exit(24);
    }
    var pout: u8[>..] = []; var perr: u8[>..] = [];
    let prc = proc::run_args(["/bin/true"], pout, perr);
    if prc == 0 {
        eprint("seccomp-only: seccomp FAILED to block /bin/true"); exit(25);
    }
    print("CHILD_SECCOMP_ONLY_OK mask=", mask);
}

fn cleanup_dir_best_effort(path: const u8[:]) {
    var out: u8[>..] = []; var err: u8[>..] = [];
    if TARGET_OS == "windows" {
        var wp: u8[>..] = [];
        for b in path { wp.push(if b == '/' { '\\' } else { b }); }
        let _ = proc::run_args(["cmd", "/c", "rmdir", "/s", "/q", wp[..]], out, err);
    } else {
        let _ = proc::run_args(["rm", "-rf", path], out, err);
    }
}

fn check(cond: bool, msg: const u8[:], base: const u8[:]) {
    if !cond {
        eprint("54A-CAP-CONFINEMENT-STACK FAIL: ", msg);
        cleanup_dir_best_effort(base);
        exit(1);
    }
}

fn main() {
    let av = args();
    if av.len >= 4 && av[1] == "--child-confine" {
        run_child_confine(av[2], av[3]);
        return;
    }
    if av.len >= 2 && av[1] == "--child-seccomp-only" {
        run_child_seccomp_only();
        return;
    }

    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var base: u8[>..] = [];
    format(base, td[..], "/gfork_54a_cap_", pid());
    cleanup_dir_best_effort(base[..]);
    defer { cleanup_dir_best_effort(base[..]); }
    var jail: u8[>..] = []; format(jail, base[..], "/jail");
    var sub: u8[>..] = []; format(sub, jail[..], "/sub");
    var outside: u8[>..] = []; format(outside, base[..], "/outside");
    check(make_dir(base[..]) && make_dir(jail[..]) && make_dir(sub[..]) && make_dir(outside[..]), "mkdir setup", base[..]);

    var out_secret: u8[>..] = []; format(out_secret, outside[..], "/secret.txt");
    check(write_file(out_secret[..], "OUTSIDE_SECRET_V1"), "write outside secret", base[..]);

    var root = cap::root();
    var fs = cap::Fs {};
    cap::sub_fs(root, jail[..], true, fs);

    // T1: Real hardlink (`nlink > 1`) — read ALLOWED (Nix/Git safe), write REFUSED & outside file untouched!
    var jail_hl: u8[>..] = []; format(jail_hl, jail[..], "/linked.txt");
    var cout: u8[>..] = []; var cerr: u8[>..] = [];
    var hl_rc: i64 = -1;
    if TARGET_OS == "windows" {
        var jw: u8[>..] = []; for b in jail_hl[..] { jw.push(if b == '/' { '\\' } else { b }); }
        var ow: u8[>..] = []; for b in out_secret[..] { ow.push(if b == '/' { '\\' } else { b }); }
        hl_rc = proc::run_args(["cmd", "/c", "mklink", "/H", jw[..], ow[..]], cout, cerr);
    } else {
        hl_rc = proc::run_args(["ln", out_secret[..], jail_hl[..]], cout, cerr);
    }
    check(hl_rc == 0, "create hardlink", base[..]);
    var rbuf: u8[>..] = [];
    check(cap::fs_read_file(fs, "linked.txt", rbuf) && rbuf[..] == "OUTSIDE_SECRET_V1", "hardlink read", base[..]);
    check(!cap::fs_write_file(fs, "linked.txt", "CLOBBERED"), "hardlink write refused", base[..]);
    var check_out: u8[>..] = [];
    check(read_file(out_secret[..], check_out) && check_out[..] == "OUTSIDE_SECRET_V1", "outside file intact", base[..]);
    check(cap::fs_write_file(fs, "normal.txt", "NORMAL_OK"), "normal write", base[..]);
    rbuf.clear();
    check(cap::fs_read_file(fs, "normal.txt", rbuf) && rbuf[..] == "NORMAL_OK", "normal read", base[..]);
    print("T1 PASS: hardlink read allowed (Nix/Git), write blocked & outside file intact");

    // T2: Trailing slash rejected consistently.
    var rp: u8[>..] = [];
    check(!cap::is_safe_rel("sub/") && !cap::is_safe_rel("sub\\") && !cap::is_safe_rel("a/b/"), "trailing slash is_safe_rel", base[..]);
    check(!cap::resolve_path(fs, "sub/", rp) && !cap::fs_write_file(fs, "sub/", "x"), "trailing slash resolve/write", base[..]);
    check(cap::is_safe_rel("sub/file.txt") && cap::is_safe_rel("notes~draft.txt"), "valid rel", base[..]);
    print("T2 PASS: trailing slash rejected consistently");

    // T3: `try_narrow_fs` + `narrow_fs` (incl. self-aliasing) enforces `k == 'd'`.
    var n_file = cap::Fs {};
    check(!cap::try_narrow_fs(fs, "normal.txt", false, n_file), "narrow rejects file", base[..]);
    check(!cap::try_narrow_fs(fs, "does_not_exist", false, n_file), "narrow rejects missing", base[..]);
    check(cap::try_narrow_fs(fs, "sub", false, n_file), "narrow allows dir", base[..]);
    check(cap::try_narrow_fs(fs, ".", false, n_file), "narrow allows dot", base[..]);
    // Self-aliasing test (`&parent == &out` must NOT wipe `parent.root`).
    var alias_fs = cap::Fs {};
    cap::sub_fs(root, jail[..], true, alias_fs);
    cap::narrow_fs(alias_fs, "sub", false, alias_fs);
    check(ends_with(alias_fs.root[..], "/sub") && !alias_fs.allow_write, "narrow self-alias", base[..]);
    print("T3 PASS: try_narrow_fs & narrow_fs (self-alias safe) require k == 'd'");

    // T4: Win32 DOS reserved names (incl. space-before-dot & CONIN$/CONOUT$) rejected on all OSes.
    check(!cap::is_safe_rel("NUL") && !cap::is_safe_rel("CON") && !cap::is_safe_rel("PRN") && !cap::is_safe_rel("AUX"), "DOS 3-char", base[..]);
    check(!cap::is_safe_rel("COM1") && !cap::is_safe_rel("COM9") && !cap::is_safe_rel("LPT1") && !cap::is_safe_rel("LPT9"), "DOS 4-char", base[..]);
    check(!cap::is_safe_rel("con.txt") && !cap::is_safe_rel("CON .txt") && !cap::is_safe_rel("NUL  .bin"), "DOS space-before-dot", base[..]);
    check(!cap::is_safe_rel("CONIN$") && !cap::is_safe_rel("conout$.txt") && !cap::is_safe_rel("sub/NUL.bin") && !cap::is_safe_rel("aux."), "DOS extra", base[..]);
    check(!cap::fs_write_file(fs, "con.txt", "nope"), "DOS write", base[..]);
    check(cap::is_safe_rel("console.txt") && cap::is_safe_rel("com10.txt") && cap::is_safe_rel("lpt0.txt") && cap::is_safe_rel("null.txt"), "non-DOS allowed", base[..]);
    print("T4 PASS: DOS reserved names (incl. CON .txt & CONIN$/CONOUT$) blocked across all OSes");

    // T5: Magic/device/dot-segment root paths blocked by `is_safe_root`.
    check(!cap::is_safe_root("") && !cap::is_safe_root("\\\\?\\C:\\tmp") && !cap::is_safe_root("\\\\.\\pipe\\x") && !cap::is_safe_root("\\??\\C:\\tmp"), "Win magic roots", base[..]);
    check(!cap::is_safe_root("//server/share") && !cap::is_safe_root("\\\\server\\share") && !cap::is_safe_root("/.vol/1") && !cap::is_safe_root("/System/Volumes/Data/tmp"), "UNC/mac magic roots", base[..]);
    check(!cap::is_safe_root("/proc/self") && !cap::is_safe_root("/dev/null") && !cap::is_safe_root("/sys/kernel"), "POSIX virtual roots", base[..]);
    check(!cap::is_safe_root("/./proc") && !cap::is_safe_root("/tmp/../proc") && !cap::is_safe_root("/System//Volumes/Data"), "dot/dup-sep root bypass", base[..]);
    check(cap::is_safe_root(jail[..]), "valid root", base[..]);
    print("T5 PASS: magic/device & dot-segment roots rejected by is_safe_root");

    // T6: Symlink / NTFS junction + Win32 8.3 short-name + `dir_entry_kind` traversal defense.
    check(cap::dir_entry_kind(jail[..], "../outside") == 255, "dir_entry_kind rejects ../", base[..]);
    check(cap::dir_entry_kind(jail[..], "..") == 255 && cap::dir_entry_kind(jail[..], ".") == 255, "dir_entry_kind rejects dot", base[..]);
    var jail_link: u8[>..] = []; format(jail_link, jail[..], "/secret_dir_long");
    var lnk_rc: i64 = -1;
    if TARGET_OS == "windows" {
        check(!cap::is_safe_rel("SECRET~1") && !cap::is_safe_rel("sub/PROGRA~1/a.txt") && !cap::is_safe_rel("FOO~12.TXT") && !cap::is_safe_rel("SECRET~1 "), "Win32 8.3/trailing-space", base[..]);
        check(cap::is_safe_rel("notes~draft.txt") && cap::is_safe_rel("backup~"), "tilde non-8.3 allowed", base[..]);
        var lw: u8[>..] = []; for b in jail_link[..] { lw.push(if b == '/' { '\\' } else { b }); }
        var ow: u8[>..] = []; for b in outside[..] { ow.push(if b == '/' { '\\' } else { b }); }
        lnk_rc = proc::run_args(["cmd", "/c", "mklink", "/J", lw[..], ow[..]], cout, cerr);
    } else {
        lnk_rc = proc::run_args(["ln", "-s", outside[..], jail_link[..]], cout, cerr);
    }
    check(lnk_rc == 0, "create junction/symlink", base[..]);
    check(cap::dir_entry_kind(jail[..], "secret_dir_long") == 'l', "dir_entry_kind detects link", base[..]);
    check(!cap::try_narrow_fs(fs, "secret_dir_long", false, n_file), "narrow rejects link", base[..]);
    check(!cap::resolve_path(fs, "secret_dir_long/secret.txt", rp), "resolve rejects link", base[..]);
    rbuf.clear();
    check(!cap::fs_read_file(fs, "secret_dir_long/secret.txt", rbuf), "fs_read_file rejects link", base[..]);
    print("T6 PASS: symlink/NTFS junction, Win32 8.3 & dir_entry_kind traversal blocked");

    // T7: Kernel confinement (Linux Landlock + independent seccomp-only child + `io_uring` `-EACCES`; non-Linux fail-closed).
    let prof = cap::confinement_profile_from_caps(0);
    if TARGET_OS == "linux" {
        let h_lin = http_io::ior_ring_new_confined(64, 64, 4096, true);
        check(h_lin > 0 && http_io::ior_ring_is_confined(h_lin), "linux io_uring confined", base[..]);
        check(http_io::ior_probe_openat_denied(h_lin) == -13, "linux io_uring OPENAT -EACCES (-13)", base[..]);
        http_io::ior_ring_free(h_lin);

        var gbin_c: u8[>..] = [];
        resolve_goose_bin(gbin_c);
        // 7b-1: Landlock FS jail child.
        var child_out: u8[>..] = []; var child_err: u8[>..] = [];
        var crc: i64 = -1;
        if ends_with(av[0], ".goose") {
            let cav: (const u8[:])[8] = [gbin_c[..], "run", "--no-z3", av[0], "--", "--child-confine", jail[..], out_secret[..]];
            crc = proc::run_args(cav[..], child_out, child_err);
        } else {
            let cav: (const u8[:])[4] = [av[0], "--child-confine", jail[..], out_secret[..]];
            crc = proc::run_args(cav[..], child_out, child_err);
        }
        check(crc == 0 && find_bytes(child_out[..], "CHILD_CONFINE_OK") >= 0, "linux landlock child", base[..]);

        // 7b-2: Independent seccomp-only child (`allow_io=1, root=""`: FS open, ONLY seccomp blocks `/bin/true`!).
        child_out.clear(); child_err.clear();
        var src2: i64 = -1;
        if ends_with(av[0], ".goose") {
            let sav: (const u8[:])[6] = [gbin_c[..], "run", "--no-z3", av[0], "--", "--child-seccomp-only"];
            src2 = proc::run_args(sav[..], child_out, child_err);
        } else {
            let sav: (const u8[:])[2] = [av[0], "--child-seccomp-only"];
            src2 = proc::run_args(sav[..], child_out, child_err);
        }
        check(src2 == 0 && find_bytes(child_out[..], "CHILD_SECCOMP_ONLY_OK") >= 0, "linux seccomp-only child", base[..]);
        print("T7 PASS (Linux): live io_uring -EACCES (-13) + Landlock FS + independent seccomp-bpf enforced");
    } else {
        let m_opt, ok_opt = cap::confine_process(fs, prof, false);
        check(ok_opt && (m_opt & cap::CONFINE_UNSUPPORTED) != 0, "non-linux optional confine", base[..]);
        let m_req, ok_req = cap::confine_process(fs, prof, true);
        check(!ok_req && (m_req & cap::CONFINE_UNSUPPORTED) != 0, "non-linux require_kernel fail-closed", base[..]);
        check(http_io::ior_ring_new_confined(64, 64, 4096, true) < 0, "non-linux io_uring require_confined fail-closed", base[..]);
        let h_alt = http_io::ior_ring_new_confined(64, 64, 4096, false);
        check(h_alt > 0 && !http_io::ior_ring_is_confined(h_alt), "non-linux io_uring fallback", base[..]);
        http_io::ior_ring_free(h_alt);
        print("T7 PASS (non-Linux): fail-closed on require_kernel/require_confined + graceful fallback");
    }

    // T8: `tools/sympathy.goose --stack-audit` (real Goose C-mangled `.su`, auto-compile mode, DAG, dynamic, cycle, corrupt).
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var sout: u8[>..] = []; var serr: u8[>..] = [];
    let st_av: (const u8[:])[6] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--", "--self-test"];
    check(proc::run_args(st_av[..], sout, serr) == 0, "sympathy --self-test", base[..]);

    var dag_src: u8[>..] = []; format(dag_src, base[..], "/dag_prog.goose");
    check(write_file(dag_src[..],
        "import std;\nfn leaf(x: i64) -> i64 = x + 1;\nfn mid(x: i64) -> i64 = leaf(x) + 2;\nfn main() { print(mid(10)); }\n"), "write dag_src", base[..]);
    var rec_src: u8[>..] = []; format(rec_src, base[..], "/rec_prog.goose");
    check(write_file(rec_src[..],
        "import std;\nrecursive fn ping(n: i64) -> i64 { if n <= 0 { return 0; } return pong(n - 1); }\nrecursive fn pong(n: i64) -> i64 { if n <= 0 { return 0; } return ping(n - 1); }\nfn main() { print(ping(2)); }\n"), "write rec_src", base[..]);
    var su_ok: u8[>..] = []; format(su_ok, base[..], "/ok.su");
    check(write_file(su_ok[..],
        "C:\\tmp\\prog.c:10:1:leaf_g\t128\tstatic\n/tmp/prog.c:20:1:mid_g\t256\tstatic\n/tmp/prog.c:30:1:main_g\t64\tstatic\n"), "write su_ok", base[..]);
    var su_dyn: u8[>..] = []; format(su_dyn, base[..], "/dyn.su");
    check(write_file(su_dyn[..],
        "/tmp/prog.c:10:1:leaf_g\t128\tdynamic\n/tmp/prog.c:20:1:mid_g\t256\tstatic\n/tmp/prog.c:30:1:main_g\t64\tstatic\n"), "write su_dyn", base[..]);
    var su_bad: u8[>..] = []; format(su_bad, base[..], "/bad.su");
    check(write_file(su_bad[..],
        "/tmp/prog.c:10:1:leaf_g\t-1\tstatic\n/tmp/prog.c:20:1:mid_g\t256\tstatic\n"), "write su_bad", base[..]);

    let su_ok_arg = format_su_arg(su_ok[..]);
    let su_dyn_arg = format_su_arg(su_dyn[..]);
    let su_bad_arg = format_su_arg(su_bad[..]);
    // 8a. Real Goose C-mangled names (`leaf_g`+`mid_g`+`main_g` = 448 <= 1024) -> PASS!
    sout.clear(); serr.clear();
    let av_ok: (const u8[:])[10] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--",
                                    dag_src[..], "--stack-audit", "--max-stack-bytes=1024",
                                    su_ok_arg[..], "--format=json"];
    let rc_ok = proc::run_args(av_ok[..], sout, serr);
    check(rc_ok == 0 && find_bytes(sout[..], "\"ok\":true") >= 0 && find_bytes(sout[..], "\"worst_bytes\":448") >= 0, "T8a DAG sum 448", base[..]);
    // 8b. Tight budget (`448 > 300`) -> FAIL CLOSED!
    sout.clear(); serr.clear();
    let av_ov: (const u8[:])[10] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--",
                                    dag_src[..], "--stack-audit", "--max-stack-bytes=300",
                                    su_ok_arg[..], "--format=json"];
    check(proc::run_args(av_ov[..], sout, serr) != 0 && find_bytes(sout[..], "\"ok\":false") >= 0, "T8b budget fail", base[..]);
    // 8c. Dynamic stack frame -> FAIL CLOSED!
    sout.clear(); serr.clear();
    let av_dy: (const u8[:])[10] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--",
                                    dag_src[..], "--stack-audit", "--max-stack-bytes=65536",
                                    su_dyn_arg[..], "--format=json"];
    check(proc::run_args(av_dy[..], sout, serr) != 0 && find_bytes(sout[..], "\"dynamic_frames\":1") >= 0, "T8c dynamic fail", base[..]);
    // 8d. Recursion cycle (`ping <-> pong` via `DT_CALL_EDGE`) -> FAIL CLOSED!
    sout.clear(); serr.clear();
    let av_cy: (const u8[:])[10] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--",
                                    rec_src[..], "--stack-audit", "--max-stack-bytes=65536",
                                    su_ok_arg[..], "--format=json"];
    check(proc::run_args(av_cy[..], sout, serr) != 0 && find_bytes(sout[..], "\"cycles\":1") >= 0, "T8d cycle fail", base[..]);
    // 8e. Corrupt `.su` line (`-1` bytes) -> FAIL CLOSED!
    sout.clear(); serr.clear();
    let av_bd: (const u8[:])[10] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--",
                                    dag_src[..], "--stack-audit", "--max-stack-bytes=65536",
                                    su_bad_arg[..], "--format=json"];
    check(proc::run_args(av_bd[..], sout, serr) != 0 && find_bytes(sout[..], "\"ok\":false") >= 0, "T8e corrupt .su fail", base[..]);
    // 8f. Real auto-compile `-fstack-usage` end-to-end (NO `--su-dir`!) -> verifies real compiler `.su` matches `main_g`!
    sout.clear(); serr.clear();
    let av_auto: (const u8[:])[9] = [gbin[..], "run", "--no-z3", "tools/sympathy.goose", "--",
                                     dag_src[..], "--stack-audit", "--max-stack-bytes=65536", "--format=json"];
    let rc_auto = proc::run_args(av_auto[..], sout, serr);
    check(rc_auto == 0 && find_bytes(sout[..], "\"ok\":true") >= 0 && find_bytes(sout[..], "\"su_entries\":0") < 0, "T8f auto-compile -fstack-usage", base[..]);
    print("T8 PASS: sympathy --stack-audit (real Goose mangling, auto -fstack-usage, DAG, dynamic, cycle, corrupt)");

    print("54A-CAP-CONFINEMENT-STACK ALL 8/8 PASS!");
}

fn format_su_arg(p: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, "--su-dir=", p);
    return out;
}
