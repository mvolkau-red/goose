// A generator that reads the declarations as flat structs (comptime.decl_*) and writes a function
// that prints what it found.
import std;
import comptime;

fn make_report() {
    let pool = decl_pool();
    let structs = decl_structs();
    let fields = decl_fields();
    let enums = decl_enums();
    let variants = decl_variants();
    let aliases = decl_aliases();
    let globals = decl_globals();
    let fns = decl_fns();
    let params = decl_params();
    let rets = decl_rets();
    let clauses = decl_clauses();
    var out: u8[>..] = [];
    out.append("fn report() {\n");
    for s in structs {
        var n = 0;
        for f in fields { if decl_str(pool, f.owner) == decl_str(pool, s.name) { n += 1; } }
        format(out, "    print(\"struct ", decl_str(pool, s.name), " fields ", n, "\");\n");
    }
    for e in enums {
        var n = 0;
        for v in variants { if decl_str(pool, v.owner) == decl_str(pool, e.name) { n += 1; } }
        format(out, "    print(\"enum ", decl_str(pool, e.name), " variants ", n, "\");\n");
    }
    for a in aliases {
        format(out, "    print(\"type ", decl_str(pool, a.name), " = ", decl_str(pool, a.target), "\");\n");
    }
    for g in globals {
        format(out, "    print(\"global ", g.kind, " ", decl_str(pool, g.name), ": ", decl_str(pool, g.ty), "\");\n");
    }
    for i in 0..fns.len {
        format(out, "    print(\"fn ", decl_str(pool, fns[i].name), " flags ", fns[i].flags, "\");\n");
        for p in params {
            if p.fn_ == i {
                format(out, "    print(\"  param ", decl_str(pool, p.name), ": ", decl_str(pool, p.ty),
                       " var ", p.isvar, "\");\n");
            }
        }
        for r in rets {
            if r.fn_ == i { format(out, "    print(\"  returns ", decl_str(pool, r.ty), "\");\n"); }
        }
        for c in clauses {
            if c.fn_ == i {
                var kind: const u8[:] = "requires";
                if c.ensures != 0 { kind = "ensures"; }
                format(out, "    print(\"  ", kind, " ", decl_str(pool, c.text), "\");\n");
            }
        }
    }
    out.append("}\n");
    emit(out);
}
