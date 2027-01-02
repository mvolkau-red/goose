// error: only an integer converts to u32 in nodes, not bool
// An index type is made from an integer, which a bool is not, even though `as` takes it.
var nodes: i32[>..] = [];
type NodeId = u32 in nodes;
fn main() {
    nodes.push(1);
    let w = (3 > 2) as NodeId;
    print(w);
}
