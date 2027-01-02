// regex::compile's cost, which is mostly build_dfa's state interning (its
// table was a dictionary over a key buffer, now a string_dictionary): compiles
// the patterns below `reps` times, best of 5 (CPU ns per pattern).
// Usage: dl_regex [reps]
import std;
import os;
import regex;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

let PATTERNS = [
    "agggtaaa|tttaccct", "[cgt]gggtaaa|tttaccc[acg]", "a[act]ggtaaa|tttacc[agt]t", "<[^>]*>", "\\|[^|][^|]*\\|",
    "(foo|bar|baz)+[0-9]{2,5}x?", "[a-z]+@[a-z]+\\.(com|org|net)", "(a|b)*abb(a|b){6}", "(\\w+)\\s+\\w+ing",
    "[0-9]{1,3}(\\.[0-9]{1,3}){3}", "(a*)*b|[^b]*c{3,8}",
];

fn main() {
    let args = args();
    let reps = if args.len > 1 { parse_int(args[1]) } else { 200 };
    var best = 1e18;
    var check = 0;
    for rep in 5 {
        let t = cpu();
        for k in reps { for p in PATTERNS { let re = regex::compile(p); check += 1; } }
        let ns = (cpu() - t) * 1000000000.0 / (reps * PATTERNS.len);
        if ns < best { best = ns; }
    }
    print("compile ns/pattern=", best, " check=", check);
}
