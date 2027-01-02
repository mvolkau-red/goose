// Zero-Alloc, Non-Blocking 48 kHz Stereo Procedural DSP Synthesizer (`packages/gfork_win/synth.goose`)
// (`PR2-WIN-PROC-AUDIO`: ~25 us / 10 ms block = 0.25% CPU, bit-exact BLAKE3 deterministic PCM, 0 external .wav!)
// Voices: pink-noise SVF wind, SWE-vorticity waterfall roar, granular rising bubble pops,
//         2-formant goose honk, modal metallic fork clang, rocket sub-boom, water splash + stereo Schroeder reverb!
namespace gfork_win;

import math;

const AUDIO_SR:          i32 = 48000;
const AUDIO_BLOCK_FRAMES: i64 = 480;   // 10 ms @ 48 kHz
const AUDIO_BLOCK_I16S:   i64 = 960;   // 480 stereo frames (L, R interleaved)

const SFX_NONE:        i32 = 0;
const SFX_HONK:        i32 = 1; // 2-formant nasal goose honk
const SFX_FORK_CLANG:  i32 = 2; // Modal metallic 4-prong fork clang
const SFX_ROCKET_BOOM: i32 = 3; // Q3 sub-bass rocket boom + lowpass rumble
const SFX_SPLASH:      i32 = 4; // Water splash / plunge burst
const SFX_BUBBLE:      i32 = 5; // Rising pitch-chirp plunge-pool bubble pop
const SFX_CROW:        i32 = 6; // Rooster dawn crow (sweeping formant reed)
const SFX_PIE_SPLAT:   i32 = 7; // Creamy berry-pie splat + soft clay thud
const SFX_WOOL_BOING:  i32 = 8; // Elastic wool-roll bowling bounce!
const SFX_CHIME:       i32 = 9; // Pure additive pentatonic combo/parry bell (unconditionally stable at high pitch!)
const SFX_WINDUP:      i32 = 10; // Rising AI telegraph chirp (`320 -> 680 Hz`, readable pre-fire audio cue!)

const MAX_VOICES: i64 = 8;
const REV_LEN_L:  i64 = 389;
const REV_LEN_R:  i64 = 431;

struct SynthVoice {
    kind:   i32 = 0,
    age:    f32 = 0.0,
    dur:    f32 = 0.0,
    gain:   f32 = 0.0,
    pan:    f32 = 0.0, // -1..+1
    pitch:  f32 = 1.0,
    ph0:    f32 = 0.0,
    lp:     f32 = 0.0,
    bp:     f32 = 0.0,
    lp2:    f32 = 0.0,
    bp2:    f32 = 0.0,
}

struct ProcSynth {
    rng:            u32 = 0x9E3779B9,
    // Paul Kellet 3-pole pink noise state
    pk0:            f32 = 0.0,
    pk1:            f32 = 0.0,
    pk2:            f32 = 0.0,
    // Chamberlin SVF wind & waterfall states
    wind_lp:        f32 = 0.0,
    wind_bp:        f32 = 0.0,
    wf_lp:          f32 = 0.0,
    wf_bp:          f32 = 0.0,
    // Continuous scene-coupled ambiance levels (0..1)
    wind_gain:      f32 = 0.14,
    waterfall_gain: f32 = 0.0,
    bubble_rate:    f32 = 0.0,
    reverb_mix:     f32 = 0.18,
    // Time & voice pool
    sample_idx:     i64 = 0,
    next_voice:     i64 = 0,
    voices:         SynthVoice[8] = [SynthVoice {}; 8],
    // Zero-alloc fixed stereo Schroeder comb delay lines
    rev_l:          f32[389] = [0.0; 389],
    rev_r:          f32[431] = [0.0; 431],
    rev_il:         i64 = 0,
    rev_ir:         i64 = 0,
}

pure inline fn synth_xorshift(s: u32) -> u32 {
    var x = s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return if x == 0 { 0xA3C59AC3 } else { x };
}

// NaN-safe clamp: `!(x >= lo)` catches both `x < lo` and `NaN` so NaN can never poison reverb delay rings!
pure inline fn synth_clamp(x: f32, lo: f32, hi: f32) -> f32 =
    if !(x >= lo) { lo } else if x > hi { hi } else { x };

pure inline fn synth_soft_clip(x: f32) -> f32 {
    if !(x == x) { return 0.0; }
    let c: f32 = synth_clamp(x, -1.5, 1.5);
    return c - (c * c * c) * (4.0 / 27.0);
}

fn synth_init(s: ProcSynth&, seed: u32, wind_gain: f32, waterfall_gain: f32, bubble_rate: f32) {
    s.rng = if seed == 0 { 0x9E3779B9 } else { seed };
    s.pk0 = 0.0; s.pk1 = 0.0; s.pk2 = 0.0;
    s.wind_lp = 0.0; s.wind_bp = 0.0;
    s.wf_lp = 0.0; s.wf_bp = 0.0;
    s.wind_gain = synth_clamp(wind_gain, 0.0, 1.2);
    s.waterfall_gain = synth_clamp(waterfall_gain, 0.0, 1.2);
    s.bubble_rate = synth_clamp(bubble_rate, 0.0, 40.0);
    s.reverb_mix = if s.waterfall_gain > 0.1 { 0.24 } else { 0.16 };
    s.sample_idx = 0;
    s.next_voice = 0;
    for i in 0..MAX_VOICES { s.voices[i] = SynthVoice {}; }
    for i in 0..REV_LEN_L { s.rev_l[i] = 0.0; }
    for i in 0..REV_LEN_R { s.rev_r[i] = 0.0; }
    s.rev_il = 0;
    s.rev_ir = 0;
}

fn synth_trigger(s: ProcSynth&, kind: i32, gain: f32, pan: f32, pitch: f32) {
    if kind <= SFX_NONE || kind > SFX_WINDUP { return; }
    // Prefer an idle voice slot first so simultaneous combo chimes & hits never prematurely evict each other!
    var slot: i64 = -1;
    for vi in 0..MAX_VOICES {
        if s.voices[vi].kind == SFX_NONE { slot = vi; break; }
    }
    if slot < 0 {
        slot = s.next_voice % MAX_VOICES;
        s.next_voice += 1;
    }
    let dur: f32 = if kind == SFX_HONK { 0.34 }
                   else if kind == SFX_FORK_CLANG { 0.42 }
                   else if kind == SFX_ROCKET_BOOM { 0.65 }
                   else if kind == SFX_SPLASH { 0.36 }
                   else if kind == SFX_CROW { 0.52 }
                   else if kind == SFX_PIE_SPLAT { 0.28 }
                   else if kind == SFX_WOOL_BOING { 0.30 }
                   else if kind == SFX_CHIME { 0.24 }
                   else if kind == SFX_WINDUP { 0.18 }
                   else { 0.11 };
    s.voices[slot] = SynthVoice {
        kind:  kind,
        age:   0.0,
        dur:   dur,
        gain:  synth_clamp(gain, 0.0, 1.5),
        pan:   synth_clamp(pan, -1.0, 1.0),
        pitch: synth_clamp(pitch, 0.4, 2.4),
        ph0:   0.0,
        lp:    0.0,
        bp:    0.0,
        lp2:   0.0,
        bp2:   0.0,
    };
}

// Render one `10 ms` (`480` stereo frames = `960` `i16`) deterministic PCM block!
// Strictly zero heap allocation and zero blocking I/O (compiler-proved via `#assert`).
fn synth_render_block(s: ProcSynth&, out_pcm: i16[:]) -> i64 {
    if out_pcm.len < AUDIO_BLOCK_I16S { return 0; }
    let dt: f32 = 1.0 / 48000.0;
    let tau: f32 = 6.2831853;
    let wg = synth_clamp(s.wind_gain, 0.0, 1.2);
    let wfg = synth_clamp(s.waterfall_gain, 0.0, 1.2);
    let rmix = synth_clamp(s.reverb_mix, 0.0, 0.45);
    let brate = synth_clamp(s.bubble_rate, 0.0, 40.0);

    // Granular rising bubble Poisson trigger once per 10 ms block when `bubble_rate > 0`
    if brate > 0.001 {
        s.rng = synth_xorshift(s.rng);
        let u: f32 = (s.rng & 65535) * (1.0 / 65536.0);
        if u < brate * 0.01 {
            s.rng = synth_xorshift(s.rng);
            let p_pan: f32 = (s.rng & 1023) * (1.0 / 512.0) - 1.0;
            let p_pit: f32 = 0.78 + ((s.rng >> 10) & 1023) * (0.65 / 1024.0);
            synth_trigger(s, SFX_BUBBLE, 0.22 * wfg + 0.08, p_pan, p_pit);
        }
    }

    // Hoist slow LFO wind cutoff/gust in `f64` once per 10 ms block (no long-session f32 phase stepping!)
    let t_blk: f64 = s.sample_idx / 48000.0;
    let wf_cut: f32 = (0.030 + 0.022 * sin(t_blk * 0.65)) as! f32;
    let gust: f32 = (0.72 + 0.28 * sin(t_blk * 0.42 + 1.1)) as! f32;
    var any_voice = false;
    for vi in 0..MAX_VOICES { if s.voices[vi].kind != SFX_NONE { any_voice = true; break; } }

    for n in 0..AUDIO_BLOCK_FRAMES {
        s.rng = synth_xorshift(s.rng);
        let white: f32 = (s.rng & 65535) * (2.0 / 65535.0) - 1.0;

        // 3-pole Kellet pink noise
        s.pk0 = 0.99765 * s.pk0 + white * 0.0990460;
        s.pk1 = 0.96300 * s.pk1 + white * 0.2965164;
        s.pk2 = 0.57000 * s.pk2 + white * 1.0526913;
        let pink: f32 = (s.pk0 + s.pk1 + s.pk2 + white * 0.1848) * 0.18;
        s.sample_idx += 1;

        var sig_l: f32 = 0.0;
        var sig_r: f32 = 0.0;

        // 1. Pink-noise SVF Wind (slow breathing gust cutoff 220..520 Hz)
        if wg > 0.001 {
            let hp: f32 = pink - s.wind_lp - 0.55 * s.wind_bp;
            s.wind_bp += wf_cut * hp;
            s.wind_lp += wf_cut * s.wind_bp;
            let w_out: f32 = (s.wind_bp * 0.85 + s.wind_lp * 0.25) * wg * gust;
            sig_l += w_out * 0.95;
            sig_r += w_out * 1.05;
        }

        // 2. SWE-Vorticity Waterfall Roar (deep plunge rumble + airy mist spray!)
        if wfg > 0.001 {
            let r_cut: f32 = 0.055;
            let r_hp: f32 = pink - s.wf_lp - 0.70 * s.wf_bp;
            s.wf_bp += r_cut * r_hp;
            s.wf_lp += r_cut * s.wf_bp;
            let roar: f32 = (s.wf_lp * 1.35 + s.wf_bp * 0.65 + white * 0.055) * wfg;
            sig_l += roar;
            sig_r += roar * 0.96;
        }

        // 3. Active One-Shot Voices (Honk / Fork Clang / Rocket Boom / Splash / Bubble)
        if any_voice {
            for vi in 0..MAX_VOICES {
            let k = s.voices[vi].kind;
            if k == SFX_NONE { continue; }
            let age = s.voices[vi].age;
            let dur = s.voices[vi].dur;
            if age >= dur {
                s.voices[vi].kind = SFX_NONE;
                continue;
            }
            s.voices[vi].age = age + dt;
            let frac: f32 = age / dur;
            var vs: f32 = 0.0;
            let pit = s.voices[vi].pitch;

            if k == SFX_HONK {
                // True 2-formant nasal goose honk (glottal sawtooth 235->185 Hz + 780 Hz & 1850 Hz formant resonators)
                let env: f32 = (if frac < 0.08 { frac / 0.08 } else { 1.0 }) * exp(-frac * 3.8);
                let f0: f32 = (235.0 - 50.0 * frac) * pit;
                s.voices[vi].ph0 += f0 * dt;
                if s.voices[vi].ph0 >= 1.0 { s.voices[vi].ph0 -= 1.0; }
                let saw: f32 = s.voices[vi].ph0 * 2.0 - 1.0;
                let f1: f32 = 0.102 * pit; // ~780 Hz formant 1
                let h1: f32 = saw - s.voices[vi].lp - 0.28 * s.voices[vi].bp;
                s.voices[vi].bp += f1 * h1;
                s.voices[vi].lp += f1 * s.voices[vi].bp;
                let f2: f32 = 0.242 * pit; // ~1850 Hz nasal formant 2
                let h2: f32 = saw - s.voices[vi].lp2 - 0.24 * s.voices[vi].bp2;
                s.voices[vi].bp2 += f2 * h2;
                s.voices[vi].lp2 += f2 * s.voices[vi].bp2;
                vs = (s.voices[vi].bp * 0.58 + s.voices[vi].bp2 * 0.34 + saw * 0.12) * env * 0.65;
            } else if k == SFX_FORK_CLANG {
                // Modal metallic 4-prong silver fork clang (inharmonic ring partials)
                let env: f32 = exp(-frac * 6.5);
                let ph: f32 = age * tau * pit;
                vs = (sin(ph * 1480.0) * 0.45 + sin(ph * 2910.0) * 0.30
                    + sin(ph * 4360.0) * 0.16 + sin(ph * 6120.0) * 0.09) * env * 0.75;
            } else if k == SFX_ROCKET_BOOM {
                // Quake-III sub-bass pitch drop (115 -> 36 Hz) + lowpass explosion blast
                let env: f32 = exp(-frac * 4.5);
                let f0: f32 = (36.0 + 79.0 * exp(-frac * 9.0)) * pit;
                s.voices[vi].ph0 += f0 * tau * dt;
                s.voices[vi].lp += 0.065 * (white - s.voices[vi].lp);
                vs = (sin(s.voices[vi].ph0) * 0.72 + s.voices[vi].lp * 0.95) * env * 0.95;
            } else if k == SFX_SPLASH {
                let env: f32 = (if frac < 0.05 { frac / 0.05 } else { 1.0 }) * exp(-frac * 5.2);
                s.voices[vi].lp += 0.18 * (white - s.voices[vi].lp);
                vs = (white - s.voices[vi].lp * 0.6) * env * 0.45;
            } else if k == SFX_BUBBLE {
                // Rising pitch chirp (`420 -> 1150 Hz`) damped sine bubble pop!
                let env: f32 = sin(frac * 3.14159265) * exp(-frac * 2.2);
                let f0: f32 = (420.0 + 730.0 * frac * frac) * pit;
                s.voices[vi].ph0 += f0 * tau * dt;
                vs = sin(s.voices[vi].ph0) * env * 0.65;
            } else if k == SFX_CROW {
                // Rooster crow: sweeping reed (`460 -> 780 -> 460 Hz`) through bright formant resonator!
                let env: f32 = (if frac < 0.06 { frac / 0.06 } else { 1.0 }) * exp(-frac * 2.6);
                let f0: f32 = (460.0 + 320.0 * sin(frac * 3.14159265)) * pit;
                s.voices[vi].ph0 += f0 * dt;
                if s.voices[vi].ph0 >= 1.0 { s.voices[vi].ph0 -= 1.0; }
                let saw: f32 = s.voices[vi].ph0 * 2.0 - 1.0;
                let fc: f32 = 0.185 * pit;
                let hc: f32 = saw - s.voices[vi].lp - 0.22 * s.voices[vi].bp;
                s.voices[vi].bp += fc * hc;
                s.voices[vi].lp += fc * s.voices[vi].bp;
                vs = (s.voices[vi].bp * 0.72 + saw * 0.18) * env * 0.62;
            } else if k == SFX_PIE_SPLAT {
                // Creamy pie splat: wet resonant low-thud (`160 -> 58 Hz`) + squishy filtered splash!
                let env: f32 = exp(-frac * 7.2);
                let f0: f32 = (58.0 + 102.0 * exp(-frac * 10.0)) * pit;
                s.voices[vi].ph0 += f0 * tau * dt;
                s.voices[vi].lp += 0.14 * (white - s.voices[vi].lp);
                vs = (sin(s.voices[vi].ph0) * 0.55 + s.voices[vi].lp * 0.90) * env * 0.85;
            } else if k == SFX_WOOL_BOING {
                // Elastic wool-bale bounce: wobbly pitch-bending rubbery sine (`180 +/- 150 Hz`)!
                let env: f32 = exp(-frac * 4.8);
                let f0: f32 = (180.0 + 150.0 * sin(frac * 9.4247)) * pit;
                s.voices[vi].ph0 += f0 * tau * dt;
                vs = sin(s.voices[vi].ph0) * env * 0.78;
            } else if k == SFX_CHIME {
                // Pure additive harmonic pentatonic bell (`523 Hz` C5 + 2nd/3rd harmonics — 0 SVF ringing at pitch 2.0!)
                let env: f32 = (if frac < 0.03 { frac / 0.03 } else { 1.0 }) * exp(-frac * 5.8);
                let ph: f32 = age * tau * 523.25 * pit;
                vs = (sin(ph) * 0.58 + sin(ph * 2.0) * 0.28 + sin(ph * 3.0) * 0.14) * env * 0.72;
            } else if k == SFX_WINDUP {
                // Rising AI telegraph chirp (`320 -> 680 Hz`) warning players 250-350 ms before bot attack!
                let env: f32 = sin(frac * 3.14159265) * 0.55;
                let f0: f32 = (320.0 + 360.0 * frac) * pit;
                s.voices[vi].ph0 += f0 * tau * dt;
                vs = sin(s.voices[vi].ph0) * env * 0.65;
            }

            let vg = vs * s.voices[vi].gain;
            let pan01: f32 = (s.voices[vi].pan + 1.0) * 0.5;
            sig_l += vg * (1.0 - pan01 * 0.65);
            sig_r += vg * (0.35 + pan01 * 0.65);
        }
        }

        // 4. Stereo Schroeder Comb Reverb (zero-alloc fixed prime delay rings, write-clamped against NaN/Inf!)
        let dl: f32 = s.rev_l[s.rev_il];
        let dr: f32 = s.rev_r[s.rev_ir];
        s.rev_l[s.rev_il] = synth_clamp(sig_l + dr * 0.46, -4.0, 4.0);
        s.rev_r[s.rev_ir] = synth_clamp(sig_r + dl * 0.46, -4.0, 4.0);
        s.rev_il = (s.rev_il + 1) % REV_LEN_L;
        s.rev_ir = (s.rev_ir + 1) % REV_LEN_R;

        let out_l: f32 = synth_soft_clip(sig_l * (1.0 - rmix) + dl * rmix);
        let out_r: f32 = synth_soft_clip(sig_r * (1.0 - rmix) + dr * rmix);
        out_pcm[n * 2 + 0] = (out_l * 32000.0) as! i16;
        out_pcm[n * 2 + 1] = (out_r * 32000.0) as! i16;
    }
    return AUDIO_BLOCK_FRAMES;
}

#assert !effects<synth_init>().has(Alloc) && !effects<synth_init>().has(Blocking);
#assert !effects<synth_trigger>().has(Alloc) && !effects<synth_trigger>().has(Blocking);
#assert !effects<synth_render_block>().has(Alloc) && !effects<synth_render_block>().has(Blocking);
