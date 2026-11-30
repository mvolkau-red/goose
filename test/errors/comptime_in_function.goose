// error: #insert #run is for file scope
import std;
import .comptime_lib.bad;

fn main() {
    #insert #run abort_now();
}
