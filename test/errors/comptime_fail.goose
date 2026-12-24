// error: no such action: Frobnicate
import std;
import .comptime_lib.bad;

#insert #run fail_at();

fn main() {}
