// 1M-entry u32 table baked by `#run`: the compiler writes it as static data.
import std;
import .gen;

let T = #run table(1000000);

fn main() {
    var s: u64 = 0;
    for x in T { s += x as u64; }
    print(T.len, " ", s);
}
