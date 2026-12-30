#!/usr/bin/env python3
"""Lays out a release of the compiler from a CMake build of it, for
.github/workflows/release.yml, and as a way to try one locally.

The compiler finds what it needs beside its own binary when the build tree
it was built in is not there (main.cpp's StdlibDirs, jit.h's JitLibPath,
builtin.h's BuiltinSrcDir and BuiltinPackageLinkFile), so a release is one
directory:

  goose[.exe]          the compiler, with the blessed packages compiled in
  stdlib/              the standard library
  tcclib/              TinyCC's headers and support archive, for in-process runs
  pkg/<package>/       each builtin package's Goose sources, sidecar, docs and
                       license, without its vendored dependencies (third_party/);
                       lib/ holding the static libraries a `goose build` of a
                       program using it links, and link-msvc.rsp and
                       link-cc.rsp naming them relative to themselves
  docs/, samples/      as in this tree (less the samples' test harness)
  vscode/              the prebuilt VS Code extension
  man/goose.1          the help as a man page (goose help --man)
  licenses/            the licenses of what the compiler and the packages'
                       libraries are built from
  README.md, LICENSE

Configure with -DGOOSE_BUILTIN_LIBS=all (or a subset) and build the configuration
given here first. Files from this tree are the ones git tracks, so nothing a run
left in samples/ or docs/ is shipped. If no packages are compiled in, the release
will omit the pkg/ directory.

  python scripts/package_release.py --build build --config Release --out dist/goose
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXE_SUFFIX = ".exe" if os.name == "nt" else ""

# What the samples directory holds for the test suite rather than for people.
SAMPLES_HARNESS = {"run_samples.py", "expected"}

LICENSE_NAME = re.compile(r"^(LICEN[CS]E|COPYING|RELICENSING)", re.IGNORECASE)


def fail(msg):
    sys.exit(f"package_release: {msg}")


def tracked(subdir):
    """The files git tracks under `subdir` of this tree, relative to it."""
    out = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "-z", "--", subdir],
                         check=True, capture_output=True).stdout
    return [Path(p) for p in out.decode("utf-8").split("\0") if p]


def copy_file(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def copy_tracked(subdir, out, skip=()):
    for rel in tracked(subdir):
        parts = rel.relative_to(subdir).parts
        if parts[0] in skip:
            continue
        copy_file(REPO_ROOT / rel, out / rel)


def builtin_packages(build):
    """(name, source directory) of each package compiled into the compiler,
    from the header cmake/package.cmake generated for it."""
    header = build / "generated" / "builtin_packages.h"
    if not header.exists():
        fail(f"{header} is missing: configure {build} first")
    rows = re.findall(r'\{ "(\w+)", \w+, "([^"]*)",', header.read_text(encoding="utf-8"))
    return [(name, Path(srcdir)) for name, srcdir in rows]


def rsp_items(path):
    items = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if len(line) > 1 and line[0] == '"' and line[-1] == '"':
            line = line[1:-1]
        if line:
            items.append(line)
    return items


def rsp_text(items):
    return "".join((f'"{i}"' if " " in i else i) + "\n" for i in items)


def under(path, root):
    try:
        path.resolve().relative_to(root)
        return True
    except ValueError:
        return False


def package_libraries(name, rspdir, build, out):
    """Copies the libraries of the package's link closure that its build
    made into out/lib/ and writes its response files naming them there,
    relative to the response files; system libraries stay as they are."""
    build = build.resolve()
    copied = {}
    for style in ("msvc", "cc"):
        rsp = rspdir / f"link-{style}.rsp"
        if not rsp.exists():
            fail(f"{rsp} is missing: build the compiler in this configuration first")
        items = []
        for item in rsp_items(rsp):
            path = Path(item)
            if path.is_absolute() and path.is_file() and under(path, build):
                rel = f"lib/{path.name}"
                if copied.setdefault(rel, path.resolve()) != path.resolve():
                    fail(f"package {name}: two libraries named {path.name}")
                item = rel
            elif build.as_posix().lower() in item.replace("\\", "/").lower():
                fail(f"package {name}: {rsp} names the build tree in {item!r}, "
                     f"which a release cannot carry")
            items.append(item)
        (out / f"link-{style}.rsp").write_text(rsp_text(items), encoding="utf-8", newline="\n")
    for rel, src in copied.items():
        copy_file(src, out / rel)


def package_sources(name, srcdir, out):
    """The package as its repository has it, less version control and its
    vendored dependencies, whose license files go to licenses/."""
    if not (srcdir / f"{name}.goose").exists():
        fail(f"package {name}: {srcdir} has no {name}.goose")
    for entry in sorted(srcdir.iterdir()):
        if entry.name.startswith(".git") or entry.name == "third_party":
            continue
        if entry.is_dir():
            shutil.copytree(entry, out / entry.name)
        else:
            copy_file(entry, out / entry.name)


def collect_licenses(third_party, out):
    if not third_party.is_dir():
        return
    for dep in sorted(third_party.iterdir()):
        if not dep.is_dir():
            continue
        for f in sorted(dep.iterdir()):
            if f.is_file() and LICENSE_NAME.match(f.name):
                copy_file(f, out / dep.name / f.name)


def find_z3_library(build, explicit_path=None):
    """Locate platform-matching libz3 shared library so unpacked releases run
    `goose check --verdict=full` and `goose --tla-prove` offline.
    Returns `(soname_filename, resolved_source_path)` or `None`."""
    def bundle_name(c, resolved):
        if sys.platform.startswith("linux") and c.name == "libz3.so" and resolved.name.startswith("libz3.so."):
            return resolved.name
        return c.name

    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            r = p.resolve()
            return bundle_name(p, r), r
        fail(f"--z3-lib path does not exist: {explicit_path}")

    names = ["libz3.dll", "z3.dll"] if os.name == "nt" else (
        ["libz3.dylib"] if sys.platform == "darwin" else ["libz3.so.4", "libz3.so"]
    )
    candidates = []
    # 1. Beside the built goose binary (e.g. build/Release/libz3.dll or build/libz3.so.4)
    for sub in ("Release", "Debug", "."):
        for nm in names:
            candidates.append(build / sub / nm)
    # 2. CMakeCache.txt GOOSE_Z3_LIB / GOOSE_Z3_DIR hints
    cache = build / "CMakeCache.txt"
    if cache.is_file():
        txt = cache.read_text(encoding="utf-8", errors="ignore")
        for key in ("GOOSE_Z3_LIB", "GOOSE_Z3_DIR"):
            m = re.search(rf"^{key}:[^=]*=(.+)$", txt, re.MULTILINE)
            if not m:
                continue
            val = Path(m.group(1).strip())
            if val.is_file():
                # Prefer platform SONAME siblings first (e.g. `libz3.so.4` beside `libz3.so`,
                # or `libz3.dll` beside Windows `bin/libz3.lib`).
                for nm in names:
                    candidates.append(val.parent / nm)
                if val.suffix in (".dll", ".so", ".dylib") or ".so." in val.name:
                    candidates.append(val)
            elif val.is_dir():
                for sub in ("bin", "lib", "lib64", "."):
                    for nm in names:
                        candidates.append(val / sub / nm)
    # 3. Environment variable GOOSE_Z3_DIR + common system roots
    env_dir = os.environ.get("GOOSE_Z3_DIR", "").strip()
    search_dirs = [Path(env_dir)] if env_dir else []
    if os.name != "nt":
        search_dirs.extend([
            Path("/usr/lib/x86_64-linux-gnu"),
            Path("/usr/lib/aarch64-linux-gnu"),
            Path("/usr/lib"),
            Path("/usr/local/lib"),
            Path("/opt/homebrew/lib"),
        ])
    for d in search_dirs:
        for sub in (".", "bin", "lib", "lib64"):
            for nm in names:
                candidates.append(d / sub / nm)

    seen = set()
    for c in candidates:
        key = str(c)
        if key in seen:
            continue
        seen.add(key)
        if c.is_file():
            r = c.resolve()
            return bundle_name(c, r), r
    return None


def patch_z3_loader_path(exe_path, z3_name, require_z3):
    """Ensure the unpacked `goose` binary resolves its bundled `libz3` beside itself
    (`$ORIGIN` on Linux, `@loader_path/<z3_name>` on macOS)."""
    if os.name == "nt":
        return
    if sys.platform == "darwin":
        ot = subprocess.run(["otool", "-L", str(exe_path)], capture_output=True, text=True)
        if ot.returncode != 0:
            if require_z3:
                fail(f"otool -L failed on {exe_path}:\n{ot.stderr}")
            return
        changed = False
        for line in ot.stdout.splitlines()[1:]:
            dep = line.strip().split(" ", 1)[0]
            if "libz3" in Path(dep).name:
                rc = subprocess.run(
                    ["install_name_tool", "-change", dep, f"@loader_path/{z3_name}", str(exe_path)],
                    capture_output=True, text=True
                )
                if rc.returncode != 0 and require_z3:
                    fail(f"install_name_tool failed on {exe_path}:\n{rc.stderr}")
                if rc.returncode == 0:
                    changed = True
        if changed:
            # Modifying Mach-O load commands invalidates the ad-hoc signature (Apple Silicon AMFI SIGKILL).
            cs = subprocess.run(["codesign", "--force", "--sign", "-", str(exe_path)],
                                capture_output=True, text=True)
            if cs.returncode != 0 and require_z3:
                fail(f"codesign failed on {exe_path}:\n{cs.stderr}")
    else:
        patchelf = shutil.which("patchelf")
        if patchelf:
            rc = subprocess.run([patchelf, "--set-rpath", "$ORIGIN", str(exe_path)],
                                capture_output=True, text=True)
            if rc.returncode != 0 and require_z3:
                fail(f"patchelf --set-rpath '$ORIGIN' failed on {exe_path}:\n{rc.stderr}")
        elif require_z3:
            fail("patchelf is required on Linux when --require-z3 is set")
        else:
            print("z3: note: patchelf not installed; set LD_LIBRARY_PATH=<release_dir> if system libz3 is absent")


def copy_local_blessed_packages(out, already_packaged):
    """Bundle local Gfork packages from src/blessed.txt under out/packages/.
    Kept alongside out/pkg/ so `goose tla` (`packages/gfork_tla/cli.goose`) and
    direct local package imports resolve offline even when built without GOOSE_BUILTIN_LIBS=all."""
    blessed = REPO_ROOT / "src" / "blessed.txt"
    if not blessed.is_file():
        return
    copied_dirs = set()
    for raw in blessed.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 4 or parts[3] != "local":
            continue
        src_rel = parts[2].removeprefix("./")
        if src_rel in copied_dirs:
            continue
        copied_dirs.add(src_rel)
        if not (REPO_ROOT / src_rel).is_dir():
            continue
        for rel in tracked(src_rel):
            # Exclude vendored third_party/ trees (mirrors package_sources).
            if "third_party" in rel.parts:
                continue
            copy_file(REPO_ROOT / rel, out / rel)
        pkg_name = parts[1]
        if pkg_name not in already_packaged:
            print(f"package {pkg_name}: bundled local source ({src_rel})")


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_sha256sums(out):
    """Write deterministic SHA256SUMS (sorted POSIX paths, sha256sum -c format)."""
    lines = []
    for p in sorted(out.rglob("*"), key=lambda x: x.relative_to(out).as_posix()):
        if not p.is_file():
            continue
        rel = p.relative_to(out).as_posix()
        if rel == "SHA256SUMS":
            continue
        lines.append(f"{sha256_file(p)}  {rel}\n")
    (out / "SHA256SUMS").write_text("".join(lines), encoding="utf-8", newline="\n")
    return len(lines)


def verify_sha256sums(out):
    sums = out / "SHA256SUMS"
    if not sums.is_file():
        fail(f"missing {sums}")
    checked = 0
    for lineno, line in enumerate(sums.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        if "  " not in line:
            fail(f"SHA256SUMS:{lineno}: malformed entry (expected '<sha256>  <path>')")
        digest, rel = line.split("  ", 1)
        target = out / rel
        if not target.is_file():
            fail(f"SHA256SUMS missing file: {rel}")
        actual = sha256_file(target)
        if actual != digest:
            fail(f"SHA256SUMS mismatch for {rel}: expected {digest}, got {actual}")
        checked += 1
    return checked


def check_exe_hygiene(path):
    """Anti-bench-tricking & supply-chain ELF hygiene check (53C-CLI-HONEST-PERF):
    rejects Linux ELF binaries importing memfd_create/fexecve self-unpacker symbols
    or embedding secondary ELF payloads after offset 4096."""
    data = Path(path).read_bytes()
    if not data.startswith(b"\x7fELF"):
        return True, "non-ELF skipped"
    for sym in (b"\x00memfd_create\x00", b"\x00memfd_create@", b"\x00fexecve\x00", b"\x00fexecve@"):
        if sym in data:
            label = sym.strip(b"\x00@").decode()
            return False, f"forbidden self-unpacker symbol `{label}` found in {path}"
    if len(data) > 4096:
        pos = data.find(b"\x7fELF", 4096)
        while pos >= 0:
            if pos + 20 <= len(data) and data[pos + 4] in (1, 2) and data[pos + 5] in (1, 2) and data[pos + 6] == 1:
                return False, f"embedded secondary ELF header found at offset {pos} in {path}"
            pos = data.find(b"\x7fELF", pos + 4)
    return True, "ok"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--build", default="build", help="the CMake build directory")
    ap.add_argument("--config", default="Release", help="the configuration that was built")
    ap.add_argument("--out", default=None, help="the release directory to write (replaced)")
    ap.add_argument("--check-exe", default=None, help="run ELF executable hygiene check on a single binary and exit")
    ap.add_argument("--z3-lib", default=None, help="explicit path to libz3 shared library to bundle")
    ap.add_argument("--require-z3", action="store_true", help="fail if libz3 shared library cannot be located")
    ap.add_argument("--verify-sums", action="store_true", help="verify generated SHA256SUMS after packaging")
    ap.add_argument("--profile", choices=("full", "tla"), default="full",
                    help="release profile: full (default) or tla (headless standalone TLA+ bundle, 0 SDL3/JVM/Node)")
    args = ap.parse_args()

    if args.check_exe:
        ok, msg = check_exe_hygiene(args.check_exe)
        if not ok:
            fail(f"exe hygiene check failed: {msg}")
        print(f"exe hygiene PASS: {args.check_exe} ({msg})")
        return

    if not args.out:
        fail("--out is required unless --check-exe is specified")

    build = Path(args.build).resolve()
    out = Path(args.out).resolve()
    exe_name = "goose" + EXE_SUFFIX
    exe = next((p for p in (build / args.config / exe_name, build / exe_name) if p.exists()), None)
    if not exe:
        fail(f"no {exe_name} under {build} for {args.config}")
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    copy_file(exe, out / exe_name)
    z3_found = find_z3_library(build, args.z3_lib)
    if z3_found:
        z3_name, z3_src = z3_found
        copy_file(z3_src, out / z3_name)
        patch_z3_loader_path(out / exe_name, z3_name, args.require_z3)
        print(f"z3: bundled {z3_name} from {z3_src}")
    elif args.require_z3:
        fail("could not locate libz3 shared library (--require-z3 set)")
    else:
        print("z3: not found (continuing without bundled libz3)")

    tcclib = build / "tcclib"
    if not (tcclib / "include" / "stddef.h").exists():
        fail(f"{tcclib} is incomplete: build the compiler first")
    shutil.copytree(tcclib, out / "tcclib")

    packages = builtin_packages(build) if (build / "generated" / "builtin_packages.h").exists() else []
    packaged_names = set()
    tla_only = (args.profile == "tla")
    if not tla_only:
        for name, srcdir in packages:
            pkgout = out / "pkg" / name
            package_sources(name, srcdir, pkgout)
            rspdir = build / "pkg" / name / args.config
            if rspdir.is_dir():
                package_libraries(name, rspdir, build, pkgout)
            collect_licenses(srcdir / "third_party", out / "licenses" / name)
            packaged_names.add(name)
            print(f"package {name}: from {srcdir}")
        copy_local_blessed_packages(out, packaged_names)

    copy_tracked("stdlib", out)
    copy_tracked("tools/tla", out)
    copy_tracked("packages/gfork_tla", out)
    if tla_only:
        # `packages/gfork_tla` imports `gfork_opt` & Cone-Foundation `gfork_pack` (`pac`/`riblt`/`tar_util`); bundle both.
        copy_tracked("packages/gfork_opt", out)
        copy_tracked("packages/gfork_pack", out)
    else:
        # `CP-210b`: bundle core Goose agentic/SDLC tools + the 2 portable skills into full releases!
        for rel in (
            "tools/init.goose", "tools/sdlc_verify.goose", "tools/store.goose", "tools/bindgen.goose",
            "tools/conformance_scan.goose", "tools/verify_claims.goose", "tools/verify_hw_leaves.goose",
            "tools/sympathy.goose", "tools/tune.goose", "tools/evidence_bundle.goose", "tools/cli/gmem.goose",
            ".agents/skills/gfork-cli/SKILL.md", ".agents/skills/tla-review/SKILL.md",
            ".agents/hooks.json", ".agents/hooks/gmem_wake_hook.ps1", ".agents/hooks/gmem_wake_hook.sh",
        ):
            if (REPO_ROOT / rel).is_file():
                copy_file(REPO_ROOT / rel, out / rel)
    # Place any prebuilt TLA+ (& in full profile, standalone agent CLI) tool binaries beside `out/goose`.
    tool_pairs = [
        ("tlc", "tlc"), ("tla2goose", "tla2goose"), ("gfork_tla", "gfork_tla"),
    ]
    if not tla_only:
        tool_pairs.extend([
            ("ggrep", "ggrep"), ("gfd", "gfd"), ("gdu", "gdu"),
            ("gjq", "gjq"), ("gawk", "gawk"), ("gmem", "gmem"),
        ])
    ok_h, msg_h = check_exe_hygiene(out / exe_name)
    if not ok_h:
        fail(f"exe hygiene check failed: {msg_h}")
    for src_tool, dst_tool in tool_pairs:
        dst_path = out / (dst_tool + EXE_SUFFIX)
        if dst_path.exists():
            continue
        for cand in (build / args.config / (src_tool + EXE_SUFFIX), build / (src_tool + EXE_SUFFIX)):
            if cand.is_file():
                ok_t, msg_t = check_exe_hygiene(cand)
                if not ok_t:
                    fail(f"exe hygiene check failed: {msg_t}")
                copy_file(cand, dst_path)
                break
    if not tla_only:
        copy_tracked("docs", out)
        copy_tracked("samples", out, skip=SAMPLES_HARNESS)
    for rel in (("README.md", "LICENSE") if tla_only else
                ("README.md", "LICENSE", "vscode/goose-language.vsix", "vscode/README.md", "vscode/LICENSE")):
        if (REPO_ROOT / rel).is_file():
            copy_file(REPO_ROOT / rel, out / rel)
    collect_licenses(REPO_ROOT / "third_party", out / "licenses")
    man = subprocess.run([str(out / exe_name), "help", "--man"], capture_output=True)
    if man.returncode != 0 or not man.stdout.startswith(b".TH GOOSE 1"):
        fail(f"goose help --man failed:\n{man.stderr.decode(errors='replace')}")
    (out / "man").mkdir()
    (out / "man" / "goose.1").write_bytes(man.stdout)
    n_files = write_sha256sums(out)
    if args.verify_sums:
        verified = verify_sha256sums(out)
        print(f"SHA256SUMS: verified {verified} files")
    print(f"wrote {out} ({n_files} hashed files)")


if __name__ == "__main__":
    main()
