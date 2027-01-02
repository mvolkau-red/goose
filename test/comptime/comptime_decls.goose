// comptime.decls: a program run at compile time reads the declarations parsed
// before its directive, and writes a function for each struct among them.
import std;
import .lib.gen;

struct Point { x: i64, y: i64 }
struct Size { w: i64, h: i64, d: i64 }

#insert #run make_field_counts();

fn main() {
    print(fields_of_Point(), " ", fields_of_Size());   // 2 3
}
