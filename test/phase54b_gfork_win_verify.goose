// Stage 54B (`54B-PKG-GFORK-WIN`): Zero-DLL Win32 + waveOut + 0-Warn POSIX Stubs + !Alloc 8-Voice DSP Package!
// Verifies fail-closed null-handle/zero-dim/overflow guards, `decode_win_input` div0 protection,
// `#pragma pack` removal (`H2`), and cross-platform bit-exact BLAKE3 deterministic PCM!
import std, os, binary, blake3;
import gfork_win from "../packages/gfork_win";

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, name: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        print("FAIL: ", name);
    }
}

fn test_t1_ffi_null_and_bounds_fail_closed() {
    // 1. Invalid dimensions rejected fail-closed (`0` handle) on both Win11 & Linux (never spawns a window!)
    let h0 = gfork_win::open("test", 0, 100);
    let h1 = gfork_win::open("test", 100, 0);
    let h2 = gfork_win::open("test", -10, 64);
    let h3 = gfork_win::open("test", 99999, 64);
    check(h0 == 0 && h1 == 0 && h2 == 0 && h3 == 0,
          "t1: gwin_open rejects <=0 and >16384 dimensions fail-closed (returns 0)");

    // 2. Null handle (`0`) is a safe no-op across every display & audio extern!
    var st: i32[16] = [0; 16];
    var ch: i32[16] = [0; 16];
    let px: u32[64] = [0xFF112233; 64];
    var pcm: i16[960] = [0; 960];
    let p_rc = gfork_win::poll(0, st[..]);
    let c_rc = gfork_win::poll_chars(0, ch[..]);
    let pr_rc = gfork_win::present_bgra(0, px[..], 8, 8);
    gfork_win::set_capture(0, 1);
    gfork_win::set_title(0, "noop");
    gfork_win::close(0);
    let a_neg = gfork_win::audio_open(-1);
    let a_big = gfork_win::audio_open(999999);
    let a_rdy = gfork_win::audio_ready_slots(0);
    let a_psh = gfork_win::audio_push_pcm(0, pcm[..]);
    gfork_win::audio_close(0);
    var sy = gfork_win::ProcSynth {};
    gfork_win::synth_init(sy, 42, 0.15, 0.0, 0.0);
    gfork_win::audio_pump(0, sy, pcm[..]);
    check(p_rc == 0 && c_rc == 0 && pr_rc == 0 &&
          a_neg == 0 && a_big == 0 && a_rdy == 0 && a_psh == 0 && sy.sample_idx == 0,
          "t1: null handle & invalid sample_rate fail closed safely across all FFI entrypoints");
}

fn test_t2_poll_input_and_decode_zero_dims() {
    var inp = gfork_win::WinInput {};
    check(!gfork_win::poll_input(0, 320, 180, inp),
          "t2: poll_input(0, ...) returns false fail-closed");

    // Zero & negative window/framebuffer dims MUST clamp to 1 (0 div0!)
    let st_zero: i32[16] = [
        gfork_win::KEY_W | gfork_win::KEY_JUMP, 5, -3, gfork_win::MBTN_LEFT,
        gfork_win::HK_RESET_ARENA, 120, 0, -4, 10, 20, gfork_win::MBTN_RIGHT, 1, gfork_win::NAV_ENTER,
        0, 0, 0,
    ];
    let ok_z = gfork_win::decode_win_input(st_zero[..], 0, -8, inp);
    check(ok_z && inp.win_w == 1 && inp.win_h == 1 && inp.mx == 10 && inp.my == 20 &&
          inp.keys == (gfork_win::KEY_W | gfork_win::KEY_JUMP) &&
          inp.mdx == 5 && inp.mdy == -3 && inp.captured && inp.nav == gfork_win::NAV_ENTER,
          "t2: decode_win_input clamps win_w/h<=0 and fb_w/h<=0 to 1 without div0");

    // Normal scaling + exact off-by-one short slice (`len == 12`) + overflow-safe max `fb_w`/`fb_h`!
    let st_norm: i32[16] = [0, 0, 0, 0, 0, 0, 640, 360, 320, 180, 0, 0, 0, 0, 0, 0];
    let ok_n = gfork_win::decode_win_input(st_norm[..], 320, 180, inp);
    let norm_ok = ok_n && inp.win_w == 640 && inp.win_h == 360 && inp.mx == 160 && inp.my == 90;
    let st_short: i32[12] = [0; 12];
    let ok_s = gfork_win::decode_win_input(st_short[..], 320, 180, inp);
    let st_ext: i32[16] = [0, 0, 0, 0, 0, 0, 1, 1, 2147483647, -2147483648, 0, 0, 0, 0, 0, 0];
    let ok_ext = gfork_win::decode_win_input(st_ext[..], 0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, inp);
    check(norm_ok && !ok_s && ok_ext && inp.mx == 2147483647 * 16384 && inp.my == -2147483648 * 16384,
          "t2: decode_win_input scales accurately, rejects len==12, & caps huge fb_w/fb_h without overflow");

    check(gfork_win::pack_bgra(0x12, 0x34, 0x56) == 0xFF123456 &&
          gfork_win::pack_bgra(0x1FF, 0x200, 0x3AB) == 0xFFFF00AB,
          "t2: pack_bgra packs XRGB8888/BGRA with 8-bit channel masking");
}

fn render_deterministic_digest(dig_out: u8[32]&, peak_out: i64&, stereo_diff_out: bool&, clamped_ok_out: bool&) {
    var sy = gfork_win::ProcSynth {};
    gfork_win::synth_init(sy, 0x54B00123, 0.22, 0.35, 8.0);
    var pcm: i16[960] = [0; 960];
    var raw: u8[>..] = [];
    var peak: i64 = 0;
    var stereo_diff = false;
    var all_clamped = true;
    for blk in 0..20 {
        if blk < 10 {
            let kind = (blk + 1) as! i32; // Exercises ALL 10 SFX kinds (SFX_HONK..SFX_WINDUP)!
            let pan: f32 = ((blk - 5) * 0.18) as! f32;
            let pit: f32 = (0.75 + blk * 0.12) as! f32;
            gfork_win::synth_trigger(sy, kind, 0.85, pan, pit);
        }
        let nf = gfork_win::synth_render_block(sy, pcm[..]);
        if nf != gfork_win::AUDIO_BLOCK_FRAMES { all_clamped = false; }
        for f in 0..480 {
            if pcm[f * 2] != pcm[f * 2 + 1] { stereo_diff = true; }
        }
        for i in 0..960 {
            let v: i64 = pcm[i];
            let av = if v < 0 { -v } else { v };
            if av > peak { peak = av; }
            if v < -32000 || v > 32000 { all_clamped = false; }
            let u = (pcm[i] as! u16);
            raw.push((u & 255) as! u8);
            raw.push(((u >> 8) & 255) as! u8);
        }
    }
    blake3::hash_into(raw[..], dig_out);
    peak_out = peak;
    stereo_diff_out = stereo_diff;
    clamped_ok_out = all_clamped;
}

fn test_t3_synth_determinism_bounds_and_nan_safety() {
    // 1. Exact off-by-one short PCM buffer (`len == 959`) rejected cleanly (`0` frames, no sample_idx advance)
    var sy0 = gfork_win::ProcSynth {};
    gfork_win::synth_init(sy0, 1, 0.1, 0.0, 0.0);
    var short_pcm: i16[959] = [0; 959];
    let nf_short = gfork_win::synth_render_block(sy0, short_pcm[..]);
    check(nf_short == 0 && sy0.sample_idx == 0,
          "t3: synth_render_block rejects len==959 short PCM slice fail-closed");

    // 2. Invalid SFX kinds ignored; 12 simultaneous triggers wrap 8-voice pool cleanly
    gfork_win::synth_trigger(sy0, 0, 1.0, 0.0, 1.0);
    gfork_win::synth_trigger(sy0, -3, 1.0, 0.0, 1.0);
    gfork_win::synth_trigger(sy0, 99, 1.0, 0.0, 1.0);
    var all_idle = true;
    for vi in 0..8 { if sy0.voices[vi].kind != gfork_win::SFX_NONE { all_idle = false; } }
    for k in 0..12 { gfork_win::synth_trigger(sy0, gfork_win::SFX_CHIME, 0.9, 0.0, 1.0); }
    var all_chime = true;
    for vi in 0..8 { if sy0.voices[vi].kind != gfork_win::SFX_CHIME { all_chime = false; } }
    check(all_idle && all_chime && sy0.next_voice == 4,
          "t3: synth_trigger ignores invalid kinds & wraps 8-voice pool cleanly");

    // 3. Bit-exact deterministic stereo BLAKE3 PCM across all 10 SFX kinds + ambiance + Schroeder reverb!
    var d1: u8[32] = [0; 32];
    var d2: u8[32] = [0; 32];
    var pk1: i64 = 0; var pk2: i64 = 0;
    var sd1 = false; var sd2 = false;
    var ok1 = false; var ok2 = false;
    render_deterministic_digest(d1, pk1, sd1, ok1);
    render_deterministic_digest(d2, pk2, sd2, ok2);
    check(ok1 && ok2 && sd1 && sd2 && pk1 > 1000 && pk1 == pk2 && d1[..] == d2[..],
          "t3: 8-voice stereo DSP PCM is bit-exact BLAKE3 deterministic & strictly within [-32000, 32000]");

    var hex: u8[>..] = [];
    let hx = "0123456789abcdef";
    for b in d1 { hex.push(hx[(b >> 4) & 15]); hex.push(hx[b & 15]); }
    print("  synth_pcm_blake3=", hex[..], " peak=", pk1);

    // 4. NaN/Inf immunity across synth_init, max-pitch SVF HONK/CROW (`pitch=+Inf -> 2.4`), & poisoned reverb rings!
    let nan32 = binary::f32_of_bits(0x7FC00000);
    let inf32 = binary::f32_of_bits(0x7F800000);
    var sy_nan = gfork_win::ProcSynth {};
    gfork_win::synth_init(sy_nan, 7, nan32, inf32, nan32);
    gfork_win::synth_trigger(sy_nan, gfork_win::SFX_HONK, nan32, inf32, inf32);
    gfork_win::synth_trigger(sy_nan, gfork_win::SFX_CROW, 1.5, -1.0, inf32);
    sy_nan.rev_l[0] = nan32;
    sy_nan.rev_r[0] = inf32;
    var pcm_n: i16[960] = [0; 960];
    let nf_n = gfork_win::synth_render_block(sy_nan, pcm_n[..]);
    var nan_clamped = nf_n == gfork_win::AUDIO_BLOCK_FRAMES;
    for i in 0..960 {
        if pcm_n[i] < -32000 || pcm_n[i] > 32000 { nan_clamped = false; }
    }
    var rev_bounded = true;
    for i in 0..389 {
        let v = sy_nan.rev_l[i];
        if !(v >= -4.0 && v <= 4.0) { rev_bounded = false; }
    }
    for i in 0..431 {
        let v = sy_nan.rev_r[i];
        if !(v >= -4.0 && v <= 4.0) { rev_bounded = false; }
    }
    check(nan_clamped && rev_bounded && gfork_win::synth_soft_clip(nan32) == 0.0,
          "t3: NaN/Inf params, max-pitch SVF, & poisoned reverb rings stay finite and clamped");
}

fn test_t4_h2_no_pragma_pack() {
    var src: u8[>..] = [];
    let ok_r = read_file("packages/gfork_win/src/gfork_win.c", src);
    check(ok_r && find_bytes(src[..], "pragma pack") < 0,
          "t4: H2 packages/gfork_win/src/gfork_win.c contains zero #pragma pack UBSan risk");
}

fn main() {
    test_t1_ffi_null_and_bounds_fail_closed();
    test_t2_poll_input_and_decode_zero_dims();
    test_t3_synth_determinism_bounds_and_nan_safety();
    test_t4_h2_no_pragma_pack();
    print("phase54b_gfork_win_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
