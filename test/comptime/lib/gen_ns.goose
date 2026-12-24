// A generator in a namespace of its own: `#run gen_ns::square_text()`.
namespace gen_ns;

import std;
import comptime;

fn square_text() {
    emit("fn square(x: i64) -> i64 { return x * x; }\n");
}
