// The text of a #run may hold a #run: it runs when the text is parsed, as
// this one's does.
import std;
import .lib.gen;

#insert #run make_nested();

fn main() {
    print(square(5));   // 25
}
