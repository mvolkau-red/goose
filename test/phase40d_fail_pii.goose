// Negative Compile-Fail Test (Contract #1): transitive `#pii` MUST be rejected by `gfork_decide`!
#import spec, gpu;
import gfork_ml from "../packages/gfork_ml";
import gfork_decide from "../packages/gfork_decide";

#pii
struct UserEmail {
    addr: u8[32] = [0; 32],
}

struct RequestWithPii {
    id:    i64       = 1,
    email: UserEmail = UserEmail {},
}

fn main() {
    var dec = gfork_decide::DecideHandle {};
    gfork_decide::init_from_env(dec);
    let req = RequestWithPii {};
    let _ = gfork_decide::decide_choice_ctx(dec, "route", req, 3, 0);
}
