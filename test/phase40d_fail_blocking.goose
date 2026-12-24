// Negative Compile-Fail Test (Contract #2): `http_post_decide` MUST carry transitive `Blocking` effect!
#import spec, gpu;
import gfork_ml from "../packages/gfork_ml";
import gfork_decide from "../packages/gfork_decide";

#assert !effects<gfork_decide::http_post_decide>().has(Blocking), "expected to fail because HTTP POST blocks";

fn main() {}
