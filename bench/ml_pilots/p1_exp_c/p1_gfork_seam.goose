// Stage 40.5A P1 (Exp C+) Pure-Goose Seam Benchmark:
// Measures `.rodata` SCHEMA_PREFIX assembly (<200 ns), `GforkKV` AVX2-BLAKE3 prefix cache (~150 ns),
// and Stage 40B `gfork_opt::CrcCalibrator` abstention gate (alpha = 0.05).
import time, blake3, gfork_kv;
#import spec, gpu;
import gfork_opt from "../../../packages/gfork_opt";

const SCHEMA_PREFIX: const u8[:] = "{\"model\":\"smollm2\",\"temperature\":0.0,\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{\"strict\":true,\"schema\":{\"type\":\"object\",\"properties\":{\"action\":{\"enum\":[\"U1\",\"U8\",\"U10\",\"Shield\"]}},\"required\":[\"action\"]}}},\"prompt\":\"";
const SCHEMA_SUFFIX: const u8[:] = "\"}";

fn main() {
    // 1. Pre-baked `.rodata` SCHEMA_PREFIX request assembly latency (<200 ns target)
    let prompt: const u8[:] = "var total: i64 = x + 1; return total * 2;";
    var req_buf: u8[>..] = [];
    req_buf.resize(512, 0);
    let n_asm: i64 = 100000;
    var asm_sink: i64 = 0;
    let t0 = clock_ns();
    for _ in 0..n_asm {
        req_buf.clear();
        req_buf.append(SCHEMA_PREFIX);
        req_buf.append(prompt);
        req_buf.append(SCHEMA_SUFFIX);
        asm_sink += req_buf.len;
    }
    let asm_ns = (clock_ns() - t0) / (n_asm as f64);

    // 2. `GforkKV` AVX2-BLAKE3 prefix cache lookup (`BLAKE3(SCHEMA_PREFIX || prompt)`)
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv, gfork_kv::KvConfig { durability: gfork_kv::Durability.Volatile });
    var key_raw: u8[>..] = [];
    key_raw.append(SCHEMA_PREFIX);
    key_raw.append(prompt);
    var dig = blake3::hash(key_raw[..]);
    let cached_val: const u8[:] = "{\"action\":\"U1\",\"confidence\":0.94}";
    let _ = gfork_kv::kv_upsert_mem(kv, 0, dig[..], cached_val, 1, 1, false);

    let n_kv: i64 = 100000;
    var kv_sink: i64 = 0;
    let t1 = clock_ns();
    for _ in 0..n_kv {
        dig = blake3::hash(key_raw[..]);
        let v, ok = gfork_kv::kv_get_view(kv, dig[..]);
        if ok { kv_sink += v.len; }
    }
    let kv_hit_ns = (clock_ns() - t1) / (n_kv as f64);

    // 3. Stage 40B `CrcCalibrator` (alpha = 0.05) verification
    let grid: f64[8] = [0.2, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.01];
    var cal = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(cal, 0.05, 1.0, grid[..]));
    for i in 0..200 {
        let req_tau: f64 = if (i % 50) == 0 { 0.85 } else { 0.3 };
        let _ = gfork_opt::crc_observe_step(cal, req_tau, 1.0);
    }
    let tau = gfork_opt::crc_threshold(cal);
    let rhi = gfork_opt::crc_certified_risk_hi(cal);
    assert(asm_sink > 0 && kv_sink > 0 && rhi <= 0.05);
    print(str("P1_GFORK_SEAM: schema_asm_ns=", asm_ns, " kv_blake3_hit_ns=", kv_hit_ns,
              " crc_tau=", tau, " crc_risk_hi=", rhi, "\n"));
}
