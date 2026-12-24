// error: the #run's program aborted: the generator gave up
import std;
import .comptime_lib.bad;

fn main() {
    #insert #run abort_now();
}
