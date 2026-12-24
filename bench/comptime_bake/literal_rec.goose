// The same 10K-entry table of structs printed as Goose literals by `#insert #run`.
import std;
import .gen;

#insert #run literal_records("T", 10000);

fn main() {
    var s: f64 = 0;
    var c: i64 = 0;
    for r in T { s += r.a; c += r.b as i64 + r.id as i64; }
    print(T.len, " ", s, " ", c);
}
