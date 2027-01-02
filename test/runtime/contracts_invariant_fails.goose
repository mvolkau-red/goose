// A loop invariant that stops holding aborts with the clause and its line (step C4).
// Expected to abort.

fn main() {
    var k: i64 = 0;
    while k < 5
        invariant k < 3
    {
        print(k);
        k += 1;
    }
}
