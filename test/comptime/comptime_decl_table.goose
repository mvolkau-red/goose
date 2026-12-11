// comptime.decl_*: the declarations parsed before a directive as flat structs, one array of
// each kind, with strings as spans of a pool. The generator prints a report of them in a function.
import std;
import .lib.decltab;

struct Point { x: i64, y: i64 }
enum Shape { Circle { r: f64 }, Square { side: f64 } }
type Id = i64;
let LIMIT: i64 = 3;
const SCALE = 2;

fn clamp(a: i64, var b: i64) -> i64
    requires a >= 0
    ensures result <= b
{
    var r = a;
    if b < r { r = b; }
    return r;
}

fn pick<T>(x: T) -> T { return x; }

#insert #run make_report();

fn main() { report(); }
