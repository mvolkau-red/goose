// error: expected identifier in parameter list
import std;
import .comptime_lib.bad;

#insert #run emit_broken();

fn main() {}
