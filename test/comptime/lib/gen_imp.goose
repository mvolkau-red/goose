// A generator that is imported with #import, so it is not part of the program: its
// names, one of which the program declares too, and what it imports stay out.
import std;
import comptime;

fn make_main() {
    emit("fn main() { print(helper() + 1); }\n");
}
