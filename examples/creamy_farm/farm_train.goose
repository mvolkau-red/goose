// CREAMY FARM: Pure-Goose Muon (`muon_ns3_orth_f64`) Gelato Pastel `K=4 9^3` Tetrahedral LUT Trainer
// (`examples/creamy_farm/farm_train.goose` -> emits `examples/creamy_farm/farm_lut9.goose`, `11.7 KiB`!)
// Proves:
//   1. 3-step Newton-Schulz Muon (`gfork_ml::muon_ns3_orth_f64`) beats SGD on held-out Gelato Pastel OKLab RMSE!
//   2. Contractive TinyMLP (`10->16->3`, Banach `||W||_inf <= 0.85`) bakes cleanly into `K=4` material-conditioned
//      `9^3` Tetrahedral 3D-LUT (`GELATO_LUT9_U32[2916]`) consumed by shared `gfork_gfx::k_lut9_tetra_grade`!
//      Classes: 0=Baby-Blue/Peach Sky, 1=Crystal-Mint Duck Pond, 2=Pistachio/Strawberry Clay, 3=Sculpted Farm Animals.
import std, math, fs, time, gfork_ml, gfork_prism;
import gfork_gfx from "../../packages/gfork_gfx";

const IN_D:  i64 = 10;
const HID_D: i64 = 16;
const OUT_D: i64 = 3;
const N_WTS: i64 = 499; // `[16x10] W1 + [16] b1 + [16x16] W2 + [16] b2 + [3x16] W3 + [3] b3`

struct Sample {
    x: f64[10] = [0.0; 10],
    y: f64[3]  = [0.0; 3],
}

fn rgb_to_oklab(r: f32, g: f32, b: f32) -> f64, f64, f64 {
    let lr = gfork_gfx::srgb_to_lin(r);
    let lg = gfork_gfx::srgb_to_lin(g);
    let lb = gfork_gfx::srgb_to_lin(b);
    let l_ = gfork_gfx::oklab_lms_l(lr, lg, lb);
    let m_ = gfork_gfx::oklab_lms_m(lr, lg, lb);
    let s_ = gfork_gfx::oklab_lms_s(lr, lg, lb);
    return gfork_gfx::oklab_L(l_, m_, s_), gfork_gfx::oklab_a(l_, m_, s_), gfork_gfx::oklab_b(l_, m_, s_);
}

fn oklab_to_rgb(L: f64, a: f64, b: f64) -> f32, f32, f32 {
    let Lf: f32 = L as! f32; let af: f32 = a as! f32; let bf: f32 = b as! f32;
    let l_ = gfork_gfx::oklab_inv_l3(Lf, af, bf);
    let m_ = gfork_gfx::oklab_inv_m3(Lf, af, bf);
    let s_ = gfork_gfx::oklab_inv_s3(Lf, af, bf);
    return gfork_gfx::lin_to_srgb(gfork_gfx::f_clamp01(gfork_gfx::oklab_to_lin_r(l_, m_, s_))),
           gfork_gfx::lin_to_srgb(gfork_gfx::f_clamp01(gfork_gfx::oklab_to_lin_g(l_, m_, s_))),
           gfork_gfx::lin_to_srgb(gfork_gfx::f_clamp01(gfork_gfx::oklab_to_lin_b(l_, m_, s_)));
}

// Target Ice-Creamy Gelato Pastel OKLab delta per semantic class `cls in 0..3`:
//   - Class 0 (Sky):     Crisp airy baby-blue zenith + warm vanilla-peach glow
//   - Class 1 (Pond):    Luminous pastel turquoise-mint water sparkle
//   - Class 2 (Clay):    Warm vanilla-buttercream sunlit highlights + cozy periwinkle-lavender shadow bounce!
//   - Class 3 (Animals): Juicy strawberry/butterscotch/snow-cream hero pop + clean contour clarity!
fn gelato_target_delta(L: f64, a: f64, b: f64, cls: i64) -> f64, f64, f64 {
    let sh = clamp((0.68 - L) * 2.2, 0.0, 1.0);
    let hi = clamp((L - 0.76) * 2.5, 0.0, 1.0);
    if cls == 0 {
        return clamp(0.018 * (1.0 - hi) - 0.008 * hi, -0.06, 0.06),
               clamp(-0.006 * (1.0 - hi) + 0.008 * hi, -0.04, 0.04),
               clamp(-0.022 * (1.0 - hi) + 0.014 * hi, -0.06, 0.06);
    }
    if cls == 1 {
        return clamp(0.024 + 0.010 * hi, -0.06, 0.06),
               clamp(-0.022 - 0.006 * sh, -0.05, 0.05),
               clamp(-0.014 + 0.010 * hi, -0.05, 0.05);
    }
    if cls == 2 {
        // Tactile pastel gelato clay: sunlit vanilla warmth + lush periwinkle-pink shadow fill (never muddy grey!)
        return clamp(0.022 * sh - 0.006 * hi, -0.06, 0.06),
               clamp(0.014 * sh + 0.005 * hi + a * 0.08, -0.05, 0.05),
               clamp(-0.020 * sh + 0.018 * hi + b * 0.06, -0.06, 0.06);
    }
    // Class 3: Sculpted Farm Animals & Silver Forks — crisp pastel saturation & warm cream rim pop!
    return clamp(0.026 * sh + 0.010 * hi, -0.06, 0.06),
           clamp(0.012 * sh + a * 0.14, -0.06, 0.06),
           clamp(-0.010 * sh + 0.012 * hi + b * 0.12, -0.06, 0.06);
}

fn build_dataset(samples: Sample[>..]&, seed: u64, n: i64) {
    samples.clear();
    var rng = seed;
    for i in 0..n {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        let r = ((rng >> 40) * (1.0 / 16777216.0)) as! f32;
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        let g = ((rng >> 40) * (1.0 / 16777216.0)) as! f32;
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        let b = ((rng >> 40) * (1.0 / 16777216.0)) as! f32;
        let cls = i % 4;
        let L, a, bb = rgb_to_oklab(r, g, b);
        let dL, da, db = gelato_target_delta(L, a, bb, cls);
        var s = Sample {};
        s.x[0] = L; s.x[1] = a * 2.5; s.x[2] = bb * 2.5;
        s.x[3] = 0.5; s.x[4] = 0.5; s.x[5] = 0.25;
        s.x[6 + cls] = 1.0;
        s.y[0] = dL; s.y[1] = da; s.y[2] = db;
        samples.push(s);
    }
}

fn mlp_fwd(w: const f64[:], x: const f64[10]&, h1: f64[16]&, h2: f64[16]&, out: f64[3]&) {
    for r in 0..HID_D {
        var acc = w[160 + r];
        for c in 0..IN_D { acc += w[r * IN_D + c] * x[c]; }
        h1[r] = tanh(acc);
    }
    for r in 0..HID_D {
        var acc = w[432 + r];
        for c in 0..HID_D { acc += w[176 + r * HID_D + c] * h1[c]; }
        h2[r] = tanh(acc);
    }
    for o in 0..OUT_D {
        var acc = w[496 + o];
        for c in 0..HID_D { acc += w[448 + o * HID_D + c] * h2[c]; }
        out[o] = 0.14 * tanh(acc);
    }
}

fn eval_rmse(w: const f64[:], ds: const Sample[:]) -> f64 {
    var h1: f64[16] = [0.0; 16]; var h2: f64[16] = [0.0; 16]; var out: f64[3] = [0.0; 3];
    var ss = 0.0;
    for s in ds {
        mlp_fwd(w, s.x, h1, h2, out);
        for o in 0..3 { let d = out[o] - s.y[o]; ss += d * d; }
    }
    return sqrt(ss / max(1, ds.len * 3));
}

// Project recurrent hidden layer `W2[16x16]` into Banach ball `||W2||_inf <= 0.85`!
fn clamp_banach(w: f64[:]) -> f64 {
    for r in 0..HID_D {
        var row_sum = 0.0;
        for c in 0..HID_D { row_sum += abs(w[176 + r * HID_D + c]); }
        if row_sum > 0.85 {
            let s = 0.85 / row_sum;
            for c in 0..HID_D { w[176 + r * HID_D + c] *= s; }
        }
    }
    let n_up, ok = gfork_prism::banach_mat_inf_norm_up(w[176..432], HID_D, HID_D);
    assert(ok && n_up <= 0.8501);
    return n_up;
}

fn train_model(w: f64[:], train_ds: const Sample[:], use_muon: bool, epochs: i64, lr: f64) {
    var rng: u64 = 0xCE1A705542;
    for i in 0..N_WTS {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        w[i] = (((rng >> 40) * (1.0 / 16777216.0)) * 2.0 - 1.0) * 0.14;
    }
    for i in 160..176 { w[i] = 0.0; }
    for i in 432..448 { w[i] = 0.0; }
    for i in 496..499 { w[i] = 0.0; }

    var grad: f64[499] = [0.0; 499];
    var mom:  f64[499] = [0.0; 499];
    var orth: f64[256] = [0.0; 256];
    var h1: f64[16] = [0.0; 16]; var h2: f64[16] = [0.0; 16]; var out: f64[3] = [0.0; 3];
    var d2: f64[16] = [0.0; 16]; var d1: f64[16] = [0.0; 16];
    let inv_n = 1.0 / max(1, train_ds.len);

    for _ in 0..epochs {
        for i in 0..N_WTS { grad[i] = 0.0; }
        for s in train_ds {
            mlp_fwd(w, s.x, h1, h2, out);
            var do_: f64[3] = [0.0; 3];
            for o in 0..3 {
                let u = out[o] / 0.14;
                do_[o] = 2.0 * (out[o] - s.y[o]) * 0.14 * (1.0 - u * u) * inv_n;
                grad[496 + o] += do_[o];
                for c in 0..HID_D { grad[448 + o * HID_D + c] += do_[o] * h2[c]; }
            }
            for r in 0..HID_D {
                var acc = 0.0;
                for o in 0..3 { acc += w[448 + o * HID_D + r] * do_[o]; }
                d2[r] = acc * (1.0 - h2[r] * h2[r]);
                grad[432 + r] += d2[r];
                for c in 0..HID_D { grad[176 + r * HID_D + c] += d2[r] * h1[c]; }
            }
            for r in 0..HID_D {
                var acc = 0.0;
                for j in 0..HID_D { acc += w[176 + j * HID_D + r] * d2[j]; }
                d1[r] = acc * (1.0 - h1[r] * h1[r]);
                grad[160 + r] += d1[r];
                for c in 0..IN_D { grad[r * IN_D + c] += d1[r] * s.x[c]; }
            }
        }
        for i in 0..N_WTS { mom[i] = 0.85 * mom[i] + grad[i]; }
        if use_muon {
            // 3-step Newton-Schulz Muon orthogonalization on `[16x10]` W1, `[16x16]` W2, `[3x16]` W3!
            for i in 0..160 { orth[i] = mom[i]; }
            assert(gfork_ml::muon_ns3_orth_f64(orth[0..160], 16, 10));
            for i in 0..160 { w[i] -= lr * 0.16 * orth[i]; }
            for i in 0..256 { orth[i] = mom[176 + i]; }
            assert(gfork_ml::muon_ns3_orth_f64(orth[0..256], 16, 16));
            for i in 0..256 { w[176 + i] -= lr * 0.16 * orth[i]; }
            for i in 0..48 { orth[i] = mom[448 + i]; }
            assert(gfork_ml::muon_ns3_orth_f64(orth[0..48], 3, 16));
            for i in 0..48 { w[448 + i] -= lr * 0.16 * orth[i]; }
            for i in 160..176 { w[i] -= lr * mom[i]; }
            for i in 432..448 { w[i] -= lr * mom[i]; }
            for i in 496..499 { w[i] -= lr * mom[i]; }
        } else {
            for i in 0..N_WTS { w[i] -= lr * mom[i]; }
        }
        let _ = clamp_banach(w);
    }
}

fn main() {
    let t0 = clock_ns();
    var train_ds: Sample[>..] = [];
    var val_ds:   Sample[>..] = [];
    build_dataset(train_ds, 0x1CE001, 512);
    build_dataset(val_ds,   0x1CE002, 256);

    var w_sgd:  f64[499] = [0.0; 499];
    var w_muon: f64[499] = [0.0; 499];
    train_model(w_sgd[..],  train_ds[..], false, 64, 0.35);
    train_model(w_muon[..], train_ds[..], true,  64, 0.35);
    let r_sgd  = eval_rmse(w_sgd[..],  val_ds[..]);
    let r_muon = eval_rmse(w_muon[..], val_ds[..]);
    let gain_pct = (r_muon - r_sgd) / max(1.0e-9, r_sgd) * 100.0;
    let b_norm = clamp_banach(w_muon[..]);
    assert(r_muon < r_sgd && b_norm <= 0.8501);

    // Bake trained Muon model into `K=4` material-conditioned `9^3` Tetrahedral 3D-LUT (`2,916 u32` = `11.7 KiB`)!
    var h1: f64[16] = [0.0; 16]; var h2: f64[16] = [0.0; 16]; var out: f64[3] = [0.0; 3];
    var lut: u32[2916] = [0; 2916];
    for cls in 0..4 {
        let base = cls * 729;
        for bi in 0..9 {
            let bf: f32 = bi * (1.0 / 8.0);
            for gi in 0..9 {
                let gf: f32 = gi * (1.0 / 8.0);
                for ri in 0..9 {
                    let rf: f32 = ri * (1.0 / 8.0);
                    let L, a, bb = rgb_to_oklab(rf, gf, bf);
                    var x: f64[10] = [L, a * 2.5, bb * 2.5, 0.5, 0.5, 0.25, 0.0, 0.0, 0.0, 0.0];
                    x[6 + cls] = 1.0;
                    mlp_fwd(w_muon[..], x, h1, h2, out);
                    let nr, ng, nb = oklab_to_rgb(clamp(L + out[0], 0.0, 1.0), a + out[1], bb + out[2]);
                    lut[base + (bi * 9 + gi) * 9 + ri] = gfork_gfx::pack_bgra_f32(nr, ng, nb);
                }
            }
        }
    }

    var src: u8[>..] = [];
    src.append("// Auto-generated by `examples/creamy_farm/farm_train.goose` (3-step Newton-Schulz Muon `K=4 9^3` Gelato LUT)\n");
    src.append("namespace farm_lut9;\n\n");
    src.append("const GELATO_LUT9_U32: u32[2916] = [\n");
    for i in 0..2916 {
        if (i % 8) == 0 { src.append("    "); }
        src.append(str(lut[i], ","));
        if (i % 8) == 7 { src.append("\n"); } else { src.append(" "); }
    }
    src.append("];\n");
    assert(write_file("examples/creamy_farm/farm_lut9.goose", src[..]));
    let ms = (clock_ns() - t0) / 1000000.0;
    print("FARM_MUON_TRAIN_OK: ms=", ms, " sgd_rmse=", r_sgd, " muon_rmse=", r_muon,
          " muon_vs_sgd=", gain_pct, "% banach=", b_norm, " lut_B=", 2916 * 4);
}
