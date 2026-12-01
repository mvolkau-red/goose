// The particles kernel of docs/design/soa.md as an array of structs and as a
// columns array of the same struct (docs/design/multi_column.md): seven
// fields, a loop that reads and writes all of them. The columns start
// 4096 / 7 apart (gs_cols_place), which keeps the loop clear of 4K aliasing.
// Usage: columns_particles N STEPS   (prints ms per step, best of 5, CPU time)
import std;
import os;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

struct P { px: f32, py: f32, pz: f32, vx: f32, vy: f32, vz: f32, age: i32 }
columns struct C { px: f32, py: f32, pz: f32, vx: f32, vy: f32, vz: f32, age: i32 }

fn step_aos(ps: P[>..]&, gy: f32) {
    for &p in ps {
        p.vy += gy;
        p.px += p.vx;
        p.py += p.vy;
        p.pz += p.vz;
        p.age++;
    }
}

fn step_cols(ps: C[>..]&, gy: f32) {
    for &v in ps.vy { v += gy; }
    for i in ps.len {
        ps.px[i] += ps.vx[i];
        ps.py[i] += ps.vy[i];
        ps.pz[i] += ps.vz[i];
        ps.age[i]++;
    }
}

// The same single loop as step_aos, to compare the layouts and not the loop shapes.
fn step_cols1(ps: C[>..]&, gy: f32) {
    for i in ps.len {
        ps.vy[i] += gy;
        ps.px[i] += ps.vx[i];
        ps.py[i] += ps.vy[i];
        ps.pz[i] += ps.vz[i];
        ps.age[i]++;
    }
}

fn main() {
    let a = args();
    let n = parse_int(a[1]);
    let steps = parse_int(a[2]);
    var aos:   P[>..] = [];
    var cols:  C[>..] = [];
    var cols1: C[>..] = [];
    for i in n {
        let x = (i % 1000) as f32;
        aos.push(P { x, 1.0, 0.0, 0.5, 0.0, 1.0, 0 });
        cols.push(C { x, 1.0, 0.0, 0.5, 0.0, 1.0, 0 });
        cols1.push(C { x, 1.0, 0.0, 0.5, 0.0, 1.0, 0 });
    }
    var best = [1e18, 1e18, 1e18];
    for rep in 5 {
        var t = cpu();
        for s in steps { step_aos(aos, -0.01); }
        var ms = (cpu() - t) * 1000.0 / steps; if ms < best[0] { best[0] = ms; }
        t = cpu();
        for s in steps { step_cols1(cols1, -0.01); }
        ms = (cpu() - t) * 1000.0 / steps; if ms < best[1] { best[1] = ms; }
        t = cpu();
        for s in steps { step_cols(cols, -0.01); }
        ms = (cpu() - t) * 1000.0 / steps; if ms < best[2] { best[2] = ms; }
    }
    print("array of structs   ms/step=", best[0]);
    print("columns, one loop  ms/step=", best[1]);
    print("columns, two loops ms/step=", best[2]);
    print("check ", aos[n - 1].py, " ", cols1.py[n - 1], " ", cols.py[n - 1]);
}
