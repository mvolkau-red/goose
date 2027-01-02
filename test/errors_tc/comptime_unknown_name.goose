// error: unknown function: no_such_fn
import std;
import .comptime_lib.bad;

#insert #run emit_unknown();

fn main() {}
