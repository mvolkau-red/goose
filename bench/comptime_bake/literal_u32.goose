// The same 1M-entry u32 table printed as one Goose literal by `#insert #run`, and parsed again.
import std;
import .gen;

#insert #run literal_table("T", 1000000);

fn main() {
    var s: u64 = 0;
    for x in T { s += x as u64; }
    print(T.len, " ", s);
}
