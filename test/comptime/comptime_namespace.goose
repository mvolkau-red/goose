// A #run names a function of a namespace as any call does.
import std;
#import .lib.gen_ns;

#insert #run gen_ns::square_text();

fn main() {
    print(square(6));   // 36
}
