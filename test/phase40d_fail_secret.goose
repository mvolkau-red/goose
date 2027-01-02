// Negative Compile-Fail Test (Contract #1): `#secret` MUST be rejected by `gfork_decide`!
import secret;
#import spec, gpu;
import gfork_ml from "../packages/gfork_ml";
import gfork_decide from "../packages/gfork_decide";

fn main() {
    var dec = gfork_decide::DecideHandle {};
    gfork_decide::init_from_env(dec);
    let tok, ok = secret::from_bytes("sk-live-secret-token");
    defer secret::zeroize(tok);
    assert(ok);
    let _ = gfork_decide::decide_noul_ctx(dec, "check", tok, false);
}
