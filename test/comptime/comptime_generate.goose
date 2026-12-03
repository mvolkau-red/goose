// `#insert #run f(args);` at file scope: the programs run while the compiler
// parses, and the text they emit becomes declarations of this file. A table
// from a file (its path is relative to this file, and declared), a struct and a function.
import std;
import .lib.gen;

#import_file "lib/primes.txt" as primes;
#insert #run table_from("PRIMES", primes);
#insert #run make_struct("Pair", "a b");
#insert #run make_square();

fn main() {
    print(PRIMES.len, " ", PRIMES[4], " ", PRIMES_SUM);   // 6 11 41
    let p = Pair { a: 3, b: 4 };
    print(square(p.a) + square(p.b));                     // 25
}
