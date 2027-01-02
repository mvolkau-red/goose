// Generators for bench/comptime_bake.py: the same table as a baked `#run` value and as Goose
// literals printed by `#insert #run`, so that the two ways of getting data into a program
// can be timed against each other.
import std;
import comptime;

struct Rec { id: u32, a: f64, b: i32 }

fn next(x: u32) -> u32 { return x * 1664525 + 1013904223; }

fn table(n: i64) -> u32[>..] {
    var t: u32[>..] = [];
    var x: u32 = 1;
    for i in 0..n { x = next(x); t.push(x); }
    return t;
}

fn records(n: i64) -> Rec[>..] {
    var t: Rec[>..] = [];
    var x: u32 = 1;
    for i in 0..n {
        x = next(x);
        t.push(Rec { id: x, a: (x % 1000) as f64 * 0.25, b: (x % 2001) as i32 - 1000 });
    }
    return t;
}

fn literal_table(name: u8[:], n: i64) {
    var out: u8[>..] = [];
    format(out, "let ", name, ": u32[", n, "] = [");
    var x: u32 = 1;
    for i in 0..n {
        x = next(x);
        if i > 0 { out.append(", "); }
        format(out, x);
    }
    format(out, "];\n");
    emit(out);
}

fn literal_records(name: u8[:], n: i64) {
    var out: u8[>..] = [];
    format(out, "let ", name, ": Rec[", n, "] = [\n");
    var x: u32 = 1;
    for i in 0..n {
        x = next(x);
        format(out, "    Rec { id: ", x, ", a: ", (x % 1000) as f64 * 0.25, ", b: ", (x % 2001) as i32 - 1000, " },\n");
    }
    format(out, "];\n");
    emit(out);
}
