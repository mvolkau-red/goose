// error: a #run's value must be flat, fixed-size data
import std;
import .comptime_lib.bad;

fn main() {
    let x = #run limited_value();
    print(x.len);
}
