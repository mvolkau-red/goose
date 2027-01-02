// error: the #run's program aborted: no value today
import std;
import .comptime_lib.bad;

let X = #run abort_value();

fn main() { print(X); }
