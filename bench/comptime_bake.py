"""A table baked by `#run f()` against the same table printed as Goose literals by `#insert #run` and
parsed again (run in WSL/Linux; see bench/comptime_bake.md for the results):

    python3 bench/comptime_bake.py --exe ~/goose-build/goose

For each program of bench/comptime_bake/: Goose to C in CPU seconds with an empty cache (the compiler
runs the generator) and with the result kept (the least of --runs), the size of the C, and gcc -O2 on it.
"""
import os, pathlib, resource, subprocess, sys, tempfile

DIR = pathlib.Path(__file__).resolve().parent / "comptime_bake"
PROGRAMS = ["baked_u32", "literal_u32", "baked_rec", "literal_rec"]


def main():
    a = sys.argv[1:]
    opt = lambda n, d: a[a.index(n) + 1] if n in a else d
    exe = os.path.expanduser(opt("--exe", "~/goose-build/goose"))
    runs = int(opt("--runs", "3"))
    limit = int(opt("--cc-limit", "120"))
    def timed(cmd, limit):
        """CPU seconds of the child, which is ended at `limit` of them (a `+` in the table)."""
        u0 = resource.getrusage(resource.RUSAGE_CHILDREN)
        r = subprocess.run(["bash", "-c", f"ulimit -t {limit}; exec \"$@\"", "_", *cmd], capture_output=True, text=True)
        u1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        return (u1.ru_utime - u0.ru_utime) + (u1.ru_stime - u0.ru_stime), r
    print(f"{'program':<14} {'cold s':>7} {'kept s':>7} {'C MB':>7} {'gcc -O2 s':>10}")
    for name in PROGRAMS:
        with tempfile.TemporaryDirectory() as tmp:
            c = pathlib.Path(tmp) / (name + ".c")
            env = dict(os.environ, GOOSE_HOME=str(pathlib.Path(tmp) / "home"))
            cmd = [exe, "-o", str(c), str(DIR / (name + ".goose"))]

            def run_goose():
                u0 = os.times()
                r = subprocess.run(cmd, capture_output=True, text=True, env=env)
                u1 = os.times()
                assert r.returncode == 0, r.stderr[-2000:]
                return (u1.children_user - u0.children_user) + (u1.children_system - u0.children_system)

            cold = run_goose()
            kept = min(run_goose() for _ in range(runs))
            size = c.stat().st_size / 1e6
            # A literal of a million elements can take gcc minutes and gigabytes: ended at --cc-limit CPU s.
            cc, r = timed(["gcc", "-O2", "-c", "-w", str(c), "-o", str(c) + ".o"], limit=limit)
            print(f"{name:<14} {cold:>7.2f} {kept:>7.2f} {size:>7.1f} {cc:>9.2f}{'+' if r.returncode else ' '}")


if __name__ == "__main__":
    main()
