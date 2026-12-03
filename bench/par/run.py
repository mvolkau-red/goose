"""par for against the same loop written as for (run in WSL/Linux).

    python3 bench/par/run.py --exe ~/goose-build-simd/goose [--threads 1,2,4,8,12] [--runs 3]

For each program of bench/par: the sequential build (every `par for` written `for`), and the
`par for` build run with GOOSE_THREADS=n for each n. Reported per row: the wall time of the
timed passes the program prints (least of --runs), and the CPU time of the whole process
(user + system, from getrusage, least of --runs), which includes building the arrays.
"""
import argparse, os, pathlib, re, resource, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent


def build(exe, src, tmp, name, flags):
    c = pathlib.Path(tmp) / (name + ".c")
    out = pathlib.Path(tmp) / name
    subprocess.run([exe, "-O2", "--standalone", "-o", str(c), str(src)], check=True)
    subprocess.run(["gcc", "-O2", "-march=native", "-w", f"-DGS_STACK_RESERVE=2147483648ull", str(c),
                    "-o", str(out), "-lm", "-lpthread"], check=True)
    return out


def run(exe, env):
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    p = subprocess.run([str(exe)], capture_output=True, text=True, env={**os.environ, **env})
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
    m = re.match(r"([\d.]+) ms, checksum (\S+)", p.stdout)
    assert p.returncode == 0 and m, p.stdout + p.stderr
    return float(m[1]), cpu, m[2]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=os.path.expanduser("~/goose-build-simd/goose"))
    ap.add_argument("--threads", default="1,2,4,8,12")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("only", nargs="*")
    a = ap.parse_args()
    exe = os.path.expanduser(a.exe)
    threads = [int(t) for t in a.threads.split(",")]
    print(f"{'program':<12}{'build':<14}{'wall ms':>10}{'cpu s':>9}  checksum")
    with tempfile.TemporaryDirectory() as tmp:
        for src in sorted(HERE.glob("*.goose")):
            if a.only and src.stem not in a.only:
                continue
            seq = pathlib.Path(tmp) / (src.stem + "_seq.goose")
            seq.write_text(re.sub(r"\bpar for\b", "for", src.read_text()))
            sums = set()
            built = {"seq": build(exe, seq, tmp, src.stem + "_seq", []),
                     "par": build(exe, src, tmp, src.stem + "_par", [])}
            for label, which, env in ([("seq", "seq", {})] +
                                      [(f"par x{n}", "par", {"GOOSE_THREADS": str(n)}) for n in threads]):
                exe_path = built[which]
                runs = [run(exe_path, env) for _ in range(a.runs)]
                wall, cpu = min(r[0] for r in runs), min(r[1] for r in runs)
                sums.add(runs[0][2])
                print(f"{src.stem:<12}{label:<14}{wall:>10.1f}{cpu:>9.2f}  {runs[0][2]}")
            assert len(sums) == 1, f"{src.stem}: checksums differ: {sums}"


main()
