// #import: a module for the #run programs alone. The generator's make_main is not in this
// program, which declares its own, and the text the run emits defines the program's main.
import std;
#import .lib.gen_imp;

fn make_main() -> i64 {
    return 41;
}

fn helper() -> i64 {
    return make_main();
}

#insert #run make_main();
