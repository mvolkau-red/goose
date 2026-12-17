// A DUST file read at compile time: `#run load(text)` decodes it once, into the table's type, and
// the compiler bakes the result as static data. The program neither parses nor allocates: TABLE is
// a read-only slice of records that is in the binary, as the image dust::read<T> built.
import std;
import .lib.dust_table;

#import_file "lib/table.dust" as table_text;
let TABLE = #run load(table_text);

fn main() {
    var paid = 0;
    var sum = 0.0;
    for r in TABLE {
        if r.ok { paid++; }
        sum += r.price * r.qty;
    }
    print(TABLE.len, " ", paid, " ", sum);   // 4 3 15.25
    print(TABLE[1].id, " ", TABLE[1].price, " ", TABLE[3].qty);
}
