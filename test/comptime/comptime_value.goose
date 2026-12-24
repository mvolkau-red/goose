// `#run f(args)` as a value (docs/goose_spec.md 11.4): the compiler runs f while it parses and
// bakes what it returns as static data. A growable array or a string comes out as a read-only
// view, a number, struct or fixed array as itself; the same in a global and in a function body.
import std;
import .lib.bake;

let SQUARES = #run squares(10);
let ENTRIES = #run entries(4);
let FIRST = #run first_entry();
let GRID = #run grid();
let GREETING = #run word("hello ", 7);
let ANSWER = #run answer();
let EMPTY = #run nothing();
let TABLE: const u32[:] = #run squares(3);

fn sum(t: const u32[:]) -> i64 {
    var s = 0;
    for x in t { s += x; }
    return s;
}

fn main() {
    print(SQUARES.len, " ", SQUARES[9], " ", sum(SQUARES));                  // 10 81 285
    print(ENTRIES.len, " ", ENTRIES[3].id, " ", ENTRIES[3].weight, " ", ENTRIES[3].ok);   // 4 3 1.5 true
    print(FIRST.id, " ", FIRST.weight, " ", FIRST.ok);                       // 7 2.25 true
    print(GRID[0], " ", GRID[3], " ", GRID.len);                             // 10 40 4
    print(GREETING);                                                         // hello 7
    print(ANSWER, " ", EMPTY.len, " ", TABLE.len);                           // 42 0 3

    // In a function body: a local, an operand and an argument.
    let local = #run squares(5);
    var x: i64 = #run answer();
    x += #run answer() + 1;
    print(local.len, " ", local[4], " ", x, " ", #run ratio());              // 5 16 85 0.125
    print(sum(#run squares(4)));                                             // 14

    // `#insert #run` in a body: statements, and an expression.
    #insert #run make_sum("total", "x", "100");
    print(total, " ", #insert #run make_expr(9));                            // 185 81
}
