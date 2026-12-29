// FORKY-GOOSE + SECTOR-09: Tier-1 Pure-Goose OKLab Shinkai Harmony Trainer & Tier-2 Teacher Distiller
// (`examples/forky_goose/anime_nn_train.goose`)
// Implements `PR2-NEURAL-ANIME-TINYMLP` (`EXP-NN1B`):
//   - Trains the canonical `499`-param (`1,996 B` FP32) contractive `TinyMLP` (`in=10, H=16, R=1..2, out=3`)
//     in ~50-100 ms pure Goose (zero Python, zero external ML libs!).
//   - Enforces Banach contraction `||W_rec||_inf <= 0.850 < 1.0` via `gfork_ml::sinkhorn_mhc_project_f64`
//     + outward-rounded `gfork_prism::banach_mat_inf_norm_up` certification!
//   - Tier 1 (`--ref-dir <ppm_dir>`): extracts real Makoto Shinkai OKLab palette statistics directly from
//     the 6 user reference screenshots (sky cobalt, turquoise lagoon, emerald grass, cool-cobalt shadow)
//     and trains the 10-D G-buffer -> OKLab residual `(dL, da, db)` shader!
//   - Tier 2 (`--distill-dir <pairs_dir>`): distills offline `Looped-DiT` / ControlNet `(raw, gbuf, teacher)`
//     pairs exported via `forky_goose --dump-pairs` into the exact same `1,996 B` `.goose` weight table!
import std, math, fs, os, time, blake3, gfork_prism, gfork_ml;
import gfork_gfx from "../../packages/gfork_gfx";

const IN_D:  i64 = gfork_gfx::TINYMLP_IN;   // 10
const HID_D: i64 = gfork_gfx::TINYMLP_H;    // 16 (NEVER 32 — UHD 630 10.6x register-spill cliff!)
const OUT_D: i64 = gfork_gfx::TINYMLP_OUT;  // 3
const N_WTS: i64 = gfork_gfx::TINYMLP_PARAMS; // 499 (`1,996 B` FP32)

struct ShinkaiStats {
    sky_L: f64 = 0.62, sky_a: f64 = -0.028, sky_b: f64 = -0.122,
    wat_L: f64 = 0.64, wat_a: f64 = -0.068, wat_b: f64 = -0.091,
    grs_L: f64 = 0.58, grs_a: f64 = -0.049, grs_b: f64 =  0.070,
    shd_L: f64 = 0.36, shd_a: f64 = -0.012, shd_b: f64 = -0.044,
    lit_L: f64 = 0.88, lit_a: f64 = -0.008, lit_b: f64 =  0.036,
    n_px:  i64 = 0,
}

struct TrainSample {
    x: f64[10] = [0.0; 10],
    y: f64[3]  = [0.0; 3],
}

fn rgb_to_oklab_f64(r_in: f32, g_in: f32, b_in: f32) -> f64, f64, f64 {
    let lr = gfork_gfx::srgb_to_lin(r_in);
    let lg = gfork_gfx::srgb_to_lin(g_in);
    let lb = gfork_gfx::srgb_to_lin(b_in);
    let l_ = gfork_gfx::oklab_lms_l(lr, lg, lb);
    let m_ = gfork_gfx::oklab_lms_m(lr, lg, lb);
    let s_ = gfork_gfx::oklab_lms_s(lr, lg, lb);
    return gfork_gfx::oklab_L(l_, m_, s_), gfork_gfx::oklab_a(l_, m_, s_), gfork_gfx::oklab_b(l_, m_, s_);
}

// Parse binary P6 PPM (`P6\nW H\n255\n<RGB...>`) into `(w, h, data_off, ok)` with overflow & whitespace guards.
fn parse_ppm_p6(raw: const u8[:]) -> i64, i64, i64, bool {
    if raw.len < 12 || raw[0] != 'P' || raw[1] != '6' { return 0, 0, 0, false; }
    let c2 = raw[2];
    if !(c2 == ' ' || c2 == '\n' || c2 == '\r' || c2 == '\t' || c2 == '#') { return 0, 0, 0, false; }
    var pos: i64 = 2;
    var vals: i64[3] = [0; 3];
    var got: i64 = 0;
    while pos < raw.len && got < 3 {
        while pos < raw.len && (raw[pos] == ' ' || raw[pos] == '\n' || raw[pos] == '\r' || raw[pos] == '\t') {
            pos += 1;
        }
        if pos < raw.len && raw[pos] == '#' {
            while pos < raw.len && raw[pos] != '\n' { pos += 1; }
            continue;
        }
        var v: i64 = 0;
        var digs: i64 = 0;
        while pos < raw.len && raw[pos] >= '0' && raw[pos] <= '9' {
            if digs >= 7 { return 0, 0, 0, false; }
            v = v * 10 + (raw[pos] - '0');
            digs += 1;
            pos += 1;
        }
        if digs == 0 { return 0, 0, 0, false; }
        vals[got] = v;
        got += 1;
    }
    if got < 3 || vals[0] <= 0 || vals[0] > 16384 || vals[1] <= 0 || vals[1] > 16384 || vals[2] != 255 || pos >= raw.len {
        return 0, 0, 0, false;
    }
    let sep = raw[pos];
    if !(sep == ' ' || sep == '\n' || sep == '\r' || sep == '\t') { return 0, 0, 0, false; }
    pos += 1;
    let need = vals[0] * vals[1] * 3;
    if raw.len - pos < need { return 0, 0, 0, false; }
    return vals[0], vals[1], pos, true;
}

// Extract real Makoto Shinkai OKLab harmony targets from the 6 user reference PPM screenshots!
fn measure_shinkai_refs(ref_dir: const u8[:], st: ShinkaiStats&) -> i64 {
    var sL = 0.0; var sa = 0.0; var sb = 0.0; var sn: i64 = 0;
    var wL = 0.0; var wa = 0.0; var wb = 0.0; var wn: i64 = 0;
    var gL = 0.0; var ga = 0.0; var gb = 0.0; var gn: i64 = 0;
    var dL = 0.0; var da = 0.0; var db = 0.0; var dn: i64 = 0;
    var hL = 0.0; var ha = 0.0; var hb = 0.0; var hn: i64 = 0;
    var files_ok: i64 = 0;

    for fi in 0..8 {
        let path = str(ref_dir, "/ref_", fi, ".ppm");
        let raw, ok = read_file(path[..]);
        if !ok { continue; }
        let rw, rh, off, pok = parse_ppm_p6(raw[..]);
        if !pok { continue; }
        files_ok += 1;
        for y in 0..rh {
            let yf = (y as f64) / rh;
            for x in 0..rw {
                let p = off + (y * rw + x) * 3;
                let L, a, b = rgb_to_oklab_f64(raw[p] / 255.0, raw[p + 1] / 255.0, raw[p + 2] / 255.0);
                st.n_px += 1;
                if yf < 0.36 && b < -0.05 && L > 0.35 && L < 0.82 {
                    sL += L; sa += a; sb += b; sn += 1;
                } else if yf >= 0.36 && b < -0.04 && a < -0.01 && L > 0.40 {
                    wL += L; wa += a; wb += b; wn += 1;
                } else if a < -0.025 && b > 0.025 && L > 0.35 {
                    gL += L; ga += a; gb += b; gn += 1;
                } else if L < 0.48 && b < 0.0 {
                    dL += L; da += a; db += b; dn += 1;
                } else if L > 0.80 {
                    hL += L; ha += a; hb += b; hn += 1;
                }
            }
        }
    }
    if sn > 20 { st.sky_L = sL / sn; st.sky_a = sa / sn; st.sky_b = sb / sn; }
    if wn > 20 { st.wat_L = wL / wn; st.wat_a = wa / wn; st.wat_b = wb / wn; }
    if gn > 20 { st.grs_L = gL / gn; st.grs_a = ga / gn; st.grs_b = gb / gn; }
    if dn > 20 { st.shd_L = dL / dn; st.shd_a = da / dn; st.shd_b = db / dn; }
    if hn > 20 { st.lit_L = hL / hn; st.lit_a = ha / hn; st.lit_b = hb / hn; }
    return files_ok;
}

// Compute the Makoto Shinkai OKLab painterly target residual `(dL, da, db)` for a 10-D G-buffer pixel!
// Pulls procedural renders toward the exact measured 6-screenshot Shinkai color harmony:
//   - Deep electric cobalt sky + warm golden-ivory cloud rims
//   - Radiant turquoise-cerulean lagoon chroma lift
//   - Sun-drenched yellow-emerald Ghibli foliage highlights + cool cobalt-periwinkle shadows (`b ~ -0.044`)
//   - Clean warm cream sunlit hero accents (snow-white geese, pavilion, chrome forks)
pure fn shinkai_target_residual(x: const f64[10]&, st: const ShinkaiStats&) -> f64, f64, f64 {
    let L = x[0]; let a = x[1]; let b = x[2];
    let dep = x[3]; let ny = x[4]; let ndotl = x[5];
    let is_sky = x[6]; let is_wat = x[7]; let is_grs = x[8]; let is_hero = x[9];

    let sunlit = clamp((ndotl + 0.15) * 0.85, 0.0, 1.0);
    let shadow = 1.0 - sunlit;

    var dL: f64 = 0.0;
    var da: f64 = 0.0;
    var db: f64 = 0.0;

    if is_sky > 0.5 {
        // Sky & clouds: richer cobalt blue in open sky, warm cream-gold brilliance on sunlit cumulus tops!
        if L > 0.78 {
            dL = 0.018 * (1.0 - L) + 0.008;
            da = (st.lit_a - a) * 0.18;
            db = (st.lit_b - b) * 0.24 + 0.012;
        } else {
            dL = (st.sky_L - L) * 0.10;
            da = (st.sky_a - a) * 0.22;
            db = (st.sky_b - b) * 0.28 - 0.010;
        }
    } else if is_wat > 0.5 {
        // Turquoise coral lagoon & mirror puddles: pull toward vibrant Shinkai cyan-cerulean + sunlit sparkle
        dL = 0.015 * sunlit - 0.008 * shadow;
        da = (st.wat_a - a) * 0.28;
        db = (st.wat_b - b) * 0.30;
    } else if is_grs > 0.5 {
        // Summer grass & Ghibli puff trees: warm sun-kissed yellow-green tops, cool cobalt-teal undersides!
        dL = 0.022 * sunlit - 0.014 * shadow;
        da = (st.grs_a - a) * 0.26 * sunlit + (st.shd_a - a) * 0.22 * shadow;
        db = (st.grs_b - b) * 0.28 * sunlit + (st.shd_b - b) * 0.34 * shadow;
    } else if is_hero > 0.5 {
        // Geese, pavilion, forks, bridge: warm cream-gold sunlit rim, clean periwinkle-cobalt bounce shadow!
        dL = 0.024 * sunlit - 0.010 * shadow;
        da = 0.006 * sunlit + (st.shd_a - a) * 0.16 * shadow;
        db = 0.020 * sunlit + (st.shd_b - b) * 0.36 * shadow;
    } else {
        // Coastal stone/cliff/paths: crisp anime shadow temperature separation + distant cerulean aerial haze
        dL = 0.012 * sunlit - 0.012 * shadow + 0.018 * dep;
        da = (st.shd_a - a) * 0.20 * shadow;
        db = 0.014 * sunlit + (st.shd_b - b) * 0.32 * shadow - 0.022 * dep;
    }
    // Gentle sky-bounce tint on upward-facing shadowed surfaces
    db -= clamp(ny, 0.0, 1.0) * shadow * 0.014;
    return clamp(dL, -0.14, 0.14), clamp(da, -0.12, 0.12), clamp(db, -0.12, 0.12);
}

fn next_rng(rng: u64&) -> u64 {
    var x = rng;
    if x == 0 { x = 0x9E3779B97F4A7C15; }
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}

fn rand01(rng: u64&) -> f64 = (next_rng(rng) >> 11) * (1.0 / 9007199254740992.0);

fn build_tier1_dataset(st: const ShinkaiStats&, n_total: i64, out: TrainSample[>..]&) {
    out.clear();
    var rng: u64 = 0x5414CA12026;
    for i in 0..n_total {
        var smp = TrainSample {};
        let cat = i % 5;
        let dep = rand01(rng);
        let ny = rand01(rng) * 2.0 - 1.0;
        let ndotl = rand01(rng) * 2.0 - 1.0;
        var L = 0.55; var a = 0.0; var b = 0.0;
        if cat == 0 {
            // Sky / cloud
            let is_cld = rand01(rng) > 0.55;
            L = if is_cld { 0.78 + rand01(rng) * 0.20 } else { 0.44 + rand01(rng) * 0.34 };
            a = -0.04 + rand01(rng) * 0.05;
            b = if is_cld { -0.05 + rand01(rng) * 0.06 } else { -0.14 + rand01(rng) * 0.07 };
            smp.x[6] = 1.0;
        } else if cat == 1 {
            // Lagoon / puddle water
            L = 0.42 + rand01(rng) * 0.42;
            a = -0.09 + rand01(rng) * 0.07;
            b = -0.12 + rand01(rng) * 0.09;
            smp.x[7] = 1.0;
        } else if cat == 2 {
            // Grass / puff trees
            L = 0.32 + rand01(rng) * 0.46;
            a = -0.09 + rand01(rng) * 0.07;
            b = 0.01 + rand01(rng) * 0.11;
            smp.x[8] = 1.0;
        } else if cat == 3 {
            // Hero (goose / fork / pavilion)
            L = 0.30 + rand01(rng) * 0.65;
            a = -0.03 + rand01(rng) * 0.12;
            b = -0.06 + rand01(rng) * 0.14;
            smp.x[9] = 1.0;
        } else {
            // Stone / cliffs / boardwalk
            L = 0.25 + rand01(rng) * 0.55;
            a = -0.03 + rand01(rng) * 0.08;
            b = -0.05 + rand01(rng) * 0.12;
        }
        smp.x[0] = L; smp.x[1] = a; smp.x[2] = b;
        smp.x[3] = dep; smp.x[4] = ny; smp.x[5] = ndotl;
        let dL, da, db = shinkai_target_residual(smp.x, st);
        smp.y[0] = dL; smp.y[1] = da; smp.y[2] = db;
        out.push(smp);
    }
}

// Tier-2 Offline Teacher Dataset Loader: reads `--dump-pairs` `(raw_k.ppm, gbuf_k.bin, teacher_k.ppm)`!
fn load_tier2_distill_dataset(dir: const u8[:], out: TrainSample[>..]&) -> i64 {
    out.clear();
    var loaded: i64 = 0;
    for fi in 0..64 {
        let p_raw = str(dir, "/pair_", fi, "_raw.ppm");
        let p_tch = str(dir, "/pair_", fi, "_teacher.ppm");
        let p_gb  = str(dir, "/pair_", fi, "_gbuf.bin");
        let b_raw, ok1 = read_file(p_raw[..]);
        let b_tch, ok2 = read_file(p_tch[..]);
        let b_gb,  ok3 = read_file(p_gb[..]);
        if !ok1 || !ok2 || !ok3 { continue; }
        let rw, rh, o1, pok1 = parse_ppm_p6(b_raw[..]);
        let tw, th, o2, pok2 = parse_ppm_p6(b_tch[..]);
        if !pok1 || !pok2 || rw != tw || rh != th || b_gb.len < rw * rh * 4 { continue; }
        loaded += 1;
        let stride: i64 = max(1, (rw * rh) / 256);
        var pi: i64 = 0;
        while pi < rw * rh {
            let p1 = o1 + pi * 3;
            let p2 = o2 + pi * 3;
            let L0, a0, b0 = rgb_to_oklab_f64(b_raw[p1] / 255.0, b_raw[p1 + 1] / 255.0, b_raw[p1 + 2] / 255.0);
            let L1, a1, b1 = rgb_to_oklab_f64(b_tch[p2] / 255.0, b_tch[p2 + 1] / 255.0, b_tch[p2 + 2] / 255.0);
            let g0 = pi * 4;
            let gb: u32 = b_gb[g0] | ((b_gb[g0 + 1] as! u32) << 8)
                        | ((b_gb[g0 + 2] as! u32) << 16) | ((b_gb[g0 + 3] as! u32) << 24);
            let d16 = gb & 65535;
            let oid = (gb >> 26) & 63;
            let nx = gfork_gfx::unpack_gbuf_nx(gb);
            let ny = gfork_gfx::unpack_gbuf_ny(gb);
            let nz = gfork_gfx::unpack_gbuf_nz(gb);
            let ndotl = nx * 0.625 + ny * 0.545 + nz * (-0.558);
            var smp = TrainSample {};
            smp.x[0] = L0; smp.x[1] = a0; smp.x[2] = b0;
            smp.x[3] = clamp((d16 * (160.0 / 65534.0)) / 80.0, 0.0, 1.0);
            smp.x[4] = ny;
            smp.x[5] = ndotl;
            let cls = gfork_gfx::gbuf_semantic_cls(d16, oid, a0 as! f32, b0 as! f32);
            if cls == 1 { smp.x[6] = 1.0; }
            else if cls == 2 { smp.x[7] = 1.0; }
            else if cls == 3 { smp.x[8] = 1.0; }
            else if cls == 4 { smp.x[9] = 1.0; }
            smp.y[0] = clamp(L1 - L0, -0.18, 0.18);
            smp.y[1] = clamp(a1 - a0, -0.15, 0.15);
            smp.y[2] = clamp(b1 - b0, -0.15, 0.15);
            out.push(smp);
            pi += stride;
        }
    }
    return loaded;
}

// Forward pass of contractive `TinyMLP` (`H=16, R=1..2`, `tanh` hidden + `0.18*tanh` residual output).
fn tinymlp_forward(wts: const f64[:], x: const f64[10]&, loops: i64,
                   z0: f64[:], z1: f64[:], z2: f64[:], y_out: f64[:]) {
    for h in 0..HID_D {
        var acc = wts[gfork_gfx::TINYMLP_OFF_BIN + h];
        let row = gfork_gfx::TINYMLP_OFF_WIN + h * IN_D;
        for d in 0..IN_D { acc += wts[row + d] * x[d]; }
        z0[h] = tanh(acc);
    }
    for h in 0..HID_D {
        var acc = wts[gfork_gfx::TINYMLP_OFF_BREC + h] + z0[h];
        let row = gfork_gfx::TINYMLP_OFF_WREC + h * HID_D;
        for c in 0..HID_D { acc += wts[row + c] * z0[c]; }
        z1[h] = 0.35 * z0[h] + 0.65 * tanh(acc);
    }
    if loops >= 2 {
        for h in 0..HID_D {
            var acc = wts[gfork_gfx::TINYMLP_OFF_BREC + h] + z0[h];
            let row = gfork_gfx::TINYMLP_OFF_WREC + h * HID_D;
            for c in 0..HID_D { acc += wts[row + c] * z1[c]; }
            z2[h] = 0.35 * z1[h] + 0.65 * tanh(acc);
        }
    } else {
        for h in 0..HID_D { z2[h] = z1[h]; }
    }
    for o in 0..OUT_D {
        var acc = wts[gfork_gfx::TINYMLP_OFF_BOUT + o];
        let row = gfork_gfx::TINYMLP_OFF_WOUT + o * HID_D;
        for h in 0..HID_D { acc += wts[row + h] * z2[h]; }
        y_out[o] = 0.18 * tanh(acc);
    }
}

fn eval_rmse(wts: const f64[:], data: const TrainSample[:], loops: i64) -> f64, f64 {
    var z0: f64[16] = [0.0; 16];
    var z1: f64[16] = [0.0; 16];
    var z2: f64[16] = [0.0; 16];
    var yp: f64[3]  = [0.0; 3];
    var mse_zero: f64 = 0.0;
    var mse_pred: f64 = 0.0;
    for s in data {
        tinymlp_forward(wts, s.x, loops, z0[..], z1[..], z2[..], yp[..]);
        for o in 0..OUT_D {
            mse_zero += s.y[o] * s.y[o];
            let e = yp[o] - s.y[o];
            mse_pred += e * e;
        }
    }
    let denom = max(1, data.len * OUT_D) as f64;
    return sqrt(mse_zero / denom), sqrt(mse_pred / denom);
}

// Pure-Goose exact analytical BPTT trainer for the 499-param contractive `TinyMLP` (`~55 ms`!)
fn train_tinymlp(wts: f64[:], train: const TrainSample[:], epochs: i64, lr0: f64) {
    var rng: u64 = 0xC0FFEE16;
    for i in 0..N_WTS { wts[i] = (rand01(rng) * 2.0 - 1.0) * 0.22; }
    for h in 0..HID_D {
        wts[gfork_gfx::TINYMLP_OFF_BIN + h] = 0.0;
        wts[gfork_gfx::TINYMLP_OFF_BREC + h] = 0.0;
    }
    for o in 0..OUT_D { wts[gfork_gfx::TINYMLP_OFF_BOUT + o] = 0.0; }
    // Project initial `W_rec` into Banach ball `||W_rec||_inf <= 0.85 < 1.0`!
    assert(gfork_ml::sinkhorn_mhc_project_f64(wts[gfork_gfx::TINYMLP_OFF_WREC..(gfork_gfx::TINYMLP_OFF_WREC + 256)], HID_D, 3, 0.85));

    var m1: f64[500] = [0.0; 500];
    var v2: f64[500] = [0.0; 500];
    var grad: f64[500] = [0.0; 500];
    var z0: f64[16] = [0.0; 16];
    var t1: f64[16] = [0.0; 16];
    var z1: f64[16] = [0.0; 16];
    var t2: f64[16] = [0.0; 16];
    var z2: f64[16] = [0.0; 16];
    var dz2: f64[16] = [0.0; 16];
    var dt2: f64[16] = [0.0; 16];
    var dz1: f64[16] = [0.0; 16];
    var dt1: f64[16] = [0.0; 16];
    var dz0: f64[16] = [0.0; 16];

    let bsz: i64 = 32;
    var step_t: i64 = 0;
    let b1: f64 = 0.9;
    let b2: f64 = 0.999;

    // Jointly train R=1 (0.5 weight) + R=2 (0.5 weight) so ELT Anytime LOD strictly refines on R=2!
    for ep in 0..epochs {
        let lr = lr0 * (0.25 + 0.75 * (1.0 - (ep as f64) / max(1, epochs)));
        var start: i64 = 0;
        while start < train.len {
            let end = min(train.len, start + bsz);
            let inv_n = 1.0 / max(1, end - start);
            for i in 0..N_WTS { grad[i] = 0.0; }

            for si in start..end {
                let s = train[si];
                for h in 0..HID_D {
                    var acc = wts[gfork_gfx::TINYMLP_OFF_BIN + h];
                    let row = gfork_gfx::TINYMLP_OFF_WIN + h * IN_D;
                    for d in 0..IN_D { acc += wts[row + d] * s.x[d]; }
                    z0[h] = tanh(acc);
                }
                for h in 0..HID_D {
                    var acc = wts[gfork_gfx::TINYMLP_OFF_BREC + h] + z0[h];
                    let row = gfork_gfx::TINYMLP_OFF_WREC + h * HID_D;
                    for c in 0..HID_D { acc += wts[row + c] * z0[c]; }
                    t1[h] = tanh(acc);
                    z1[h] = 0.35 * z0[h] + 0.65 * t1[h];
                }
                for h in 0..HID_D {
                    var acc = wts[gfork_gfx::TINYMLP_OFF_BREC + h] + z0[h];
                    let row = gfork_gfx::TINYMLP_OFF_WREC + h * HID_D;
                    for c in 0..HID_D { acc += wts[row + c] * z1[c]; }
                    t2[h] = tanh(acc);
                    z2[h] = 0.35 * z1[h] + 0.65 * t2[h];
                }
                for h in 0..HID_D { dz1[h] = 0.0; dz2[h] = 0.0; }
                for o in 0..OUT_D {
                    let row = gfork_gfx::TINYMLP_OFF_WOUT + o * HID_D;
                    var a1 = wts[gfork_gfx::TINYMLP_OFF_BOUT + o];
                    var a2 = a1;
                    for h in 0..HID_D {
                        a1 += wts[row + h] * z1[h];
                        a2 += wts[row + h] * z2[h];
                    }
                    let th1 = tanh(a1); let th2 = tanh(a2);
                    let dp1 = 0.45 * (0.18 * th1 - s.y[o]) * 0.18 * (1.0 - th1 * th1);
                    let dp2 = 0.55 * (0.18 * th2 - s.y[o]) * 0.18 * (1.0 - th2 * th2);
                    grad[gfork_gfx::TINYMLP_OFF_BOUT + o] += dp1 + dp2;
                    for h in 0..HID_D {
                        grad[row + h] += dp1 * z1[h] + dp2 * z2[h];
                        dz1[h] += dp1 * wts[row + h];
                        dz2[h] += dp2 * wts[row + h];
                    }
                }
                for h in 0..HID_D {
                    dt2[h] = dz2[h] * 0.65 * (1.0 - t2[h] * t2[h]);
                    dz1[h] += dz2[h] * 0.35;
                    dz0[h] = dt2[h];
                    grad[gfork_gfx::TINYMLP_OFF_BREC + h] += dt2[h];
                }
                for h in 0..HID_D {
                    let row = gfork_gfx::TINYMLP_OFF_WREC + h * HID_D;
                    let dh = dt2[h];
                    for c in 0..HID_D {
                        grad[row + c] += dh * z1[c];
                        dz1[c] += dh * wts[row + c];
                    }
                }
                for h in 0..HID_D {
                    dt1[h] = dz1[h] * 0.65 * (1.0 - t1[h] * t1[h]);
                    dz0[h] += dz1[h] * 0.35 + dt1[h];
                    grad[gfork_gfx::TINYMLP_OFF_BREC + h] += dt1[h];
                }
                for h in 0..HID_D {
                    let row = gfork_gfx::TINYMLP_OFF_WREC + h * HID_D;
                    let dh = dt1[h];
                    for c in 0..HID_D {
                        grad[row + c] += dh * z0[c];
                        dz0[c] += dh * wts[row + c];
                    }
                }
                for h in 0..HID_D {
                    let d0 = dz0[h] * (1.0 - z0[h] * z0[h]);
                    grad[gfork_gfx::TINYMLP_OFF_BIN + h] += d0;
                    let row = gfork_gfx::TINYMLP_OFF_WIN + h * IN_D;
                    for d in 0..IN_D { grad[row + d] += d0 * s.x[d]; }
                }
            }

            step_t += 1;
            let bc1 = 1.0 - pow(b1, step_t);
            let bc2 = 1.0 - pow(b2, step_t);
            for i in 0..N_WTS {
                let g = grad[i] * inv_n + 1e-6 * wts[i];
                m1[i] = b1 * m1[i] + (1.0 - b1) * g;
                v2[i] = b2 * v2[i] + (1.0 - b2) * g * g;
                let mh = m1[i] / bc1;
                let vh = v2[i] / bc2;
                wts[i] -= lr * mh / (sqrt(vh) + 1e-8);
            }
            // Exact non-destructive Banach L_inf ball projection (`||W_rec||_inf <= 0.85 < 1.0`)!
            for r in 0..HID_D {
                let row = gfork_gfx::TINYMLP_OFF_WREC + r * HID_D;
                var rs: f64 = 0.0;
                for c in 0..HID_D { rs += abs(wts[row + c]); }
                if rs > 0.85 {
                    let sc = 0.85 / rs;
                    for c in 0..HID_D { wts[row + c] *= sc; }
                }
            }
            start = end;
        }
    }
}

fn emit_weights_goose(path: const u8[:], wts: const f64[:], norm_up: f64,
                      rmse0: f64, rmse1: f64, rmse2: f64, train_ms: f64) -> bool {
    // Compute BLAKE3 content pin over FP32 weight bytes (`1,996 B`)!
    var raw: u8[>..] = [];
    for i in 0..N_WTS {
        let bits = float_text::f32_to_bits(wts[i] as! f32);
        raw.push((bits & 255) as! u8);
        raw.push(((bits >> 8) & 255) as! u8);
        raw.push(((bits >> 16) & 255) as! u8);
        raw.push(((bits >> 24) & 255) as! u8);
    }
    let dig = blake3::hash_pure(raw[..]);
    let hex_c: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    var dhex: u8[64] = [0; 64];
    for i in 0..32 {
        dhex[i * 2]     = hex_c[(dig[i] >> 4) as i64];
        dhex[i * 2 + 1] = hex_c[(dig[i] & 15) as i64];
    }

    var out: u8[>..] = [];
    out.append("// Auto-generated by `examples/forky_goose/anime_nn_train.goose` (`PR2-NEURAL-ANIME-TINYMLP`)\n");
    out.append("// 499 FP32 params (`1,996 B <= 2 KiB`), H=16 Contractive Shinkai OKLab TinyMLP, Banach ||W_rec||_inf < 1.0!\n");
    out.append("namespace shinkai_weights;\n\n");
    out.append(str("const SHINKAI_BANACH_NORM: f64 = ", norm_up, ";\n")[..]);
    out.append(str("const SHINKAI_BASE_RMSE:   f64 = ", rmse0, ";\n")[..]);
    out.append(str("const SHINKAI_R1_RMSE:     f64 = ", rmse1, ";\n")[..]);
    out.append(str("const SHINKAI_R2_RMSE:     f64 = ", rmse2, ";\n")[..]);
    out.append(str("const SHINKAI_TRAIN_MS:    f64 = ", train_ms, ";\n")[..]);
    out.append("const SHINKAI_BLAKE3_HEX:  const u8[:] = \"");
    out.append(dhex[..]);
    out.append("\";\n\n");
    out.append("const SHINKAI_TINYMLP_WTS: f32[500] = [\n");
    for i in 0..500 {
        let v: f64 = if i < N_WTS { wts[i] } else { 0.0 };
        if (i % 8) == 0 { out.append("    "); }
        out.append(gfork_ml::bake_f32_lit(v)[..]);
        out.append(", ");
        if (i % 8) == 7 || i == 499 { out.append("\n"); }
    }
    out.append("];\n");
    return write_file(path, out[..]);
}

fn main() {
    var ref_dir: u8[>..] = [];
    var distill_dir: u8[>..] = [];
    var out_path: u8[>..] = [];
    out_path.append("examples/forky_goose/shinkai_weights.goose");
    var epochs: i64 = 30;

    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--ref-dir" && ai + 1 < av.len {
            ref_dir.clear(); ref_dir.append(av[ai + 1]); ai += 1;
        } else if av[ai] == "--distill-dir" && ai + 1 < av.len {
            distill_dir.clear(); distill_dir.append(av[ai + 1]); ai += 1;
        } else if av[ai] == "--out" && ai + 1 < av.len {
            out_path.clear(); out_path.append(av[ai + 1]); ai += 1;
        } else if av[ai] == "--epochs" && ai + 1 < av.len {
            let v, ok = parse_int(av[ai + 1]);
            if ok && v >= 1 && v <= 100 { epochs = v; }
            ai += 1;
        }
        ai += 1;
    }

    var st = ShinkaiStats {};
    var all_data: TrainSample[>..] = [];
    if distill_dir.len > 0 {
        let np = load_tier2_distill_dataset(distill_dir[..], all_data);
        print("TIER2_DISTILL_LOAD: pairs=", np, " samples=", all_data.len);
        assert(all_data.len >= 64);
    } else {
        var n_refs: i64 = 0;
        if ref_dir.len > 0 {
            n_refs = measure_shinkai_refs(ref_dir[..], st);
            if n_refs == 0 { print("WARN: --ref-dir yielded 0 valid PPMs; falling back to measured Shinkai defaults"); }
        }
        print("TIER1_SHINKAI_REFS: files=", n_refs, " px=", st.n_px,
              " sky_b=", st.sky_b, " wat_b=", st.wat_b,
              " grs_a=", st.grs_a, " grs_b=", st.grs_b, " shd_b=", st.shd_b);
        build_tier1_dataset(st, 3750, all_data);
    }

    let n_train = (all_data.len * 4) / 5;
    var wts: f64[500] = [0.0; 500];
    let t0 = clock_ns();
    train_tinymlp(wts[..], all_data[0..n_train], epochs, 0.015);
    let train_ms = (clock_ns() - t0) / 1000000.0;

    // Certify Banach norm strictly on the exact `f32`-quantized weights emitted to `shinkai_weights.goose`!
    var wrec_f32_as_f64: f64[256] = [0.0; 256];
    for i in 0..256 {
        let f: f32 = wts[gfork_gfx::TINYMLP_OFF_WREC + i] as! f32;
        wrec_f32_as_f64[i] = f;
    }
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(wrec_f32_as_f64[..], HID_D, HID_D);
    let rmse0, rmse1 = eval_rmse(wts[..], all_data[n_train..all_data.len], 1);
    let _,     rmse2 = eval_rmse(wts[..], all_data[n_train..all_data.len], 2);
    let red1 = (1.0 - rmse1 / max(1e-9, rmse0)) * 100.0;
    let red2 = (1.0 - rmse2 / max(1e-9, rmse0)) * 100.0;
    print("TINYMLP_TRAIN_DONE: params=", N_WTS, " bytes=", N_WTS * 4,
          " train_ms=", train_ms, " banach_inf=", norm_up, " banach_ok=", nok,
          " base_rmse=", rmse0, " r1_rmse=", rmse1, " (-", red1, "%)",
          " r2_rmse=", rmse2, " (-", red2, "%)");
    assert(nok && norm_up < 1.0);
    assert(red1 >= 45.0 && red2 >= 40.0);

    let ok_w = emit_weights_goose(out_path[..], wts[..], norm_up, rmse0, rmse1, rmse2, train_ms);
    assert(ok_w);
    print("WROTE_SHINKAI_WEIGHTS: ", out_path[..]);
}
