// `#platform script;` port of bench/net/summarize.py: median E1 metrics as a markdown table.
#platform script;

if args.len < 2 {
    eprint("usage: goose run bench/net/summarize.goose -- <run_output.txt>");
    return 2;
}
let text, ok = read_file(args[1]);
if !ok { eprint("cannot read ${args[1]}"); return 1; }

struct Sample {
    group: i64,
    comp: f64,
    p50: f64,
    p99: f64,
    cpu: f64,
    rate: f64,
    hwm: f64,
}

fn median(vals: f64[:]) -> f64 {
    if vals.len == 0 { return 0.0; }
    var cp: f64[>..] = [];
    for v in vals { cp.push(v); }
    for i in 1..cp.len {
        let key = cp[i];
        var j = i - 1;
        while j >= 0 && cp[j] > key { cp[j + 1] = cp[j]; j -= 1; }
        cp[j + 1] = key;
    }
    let m = cp.len / 2;
    return if (cp.len & 1) == 1 { cp[m] } else { (cp[m - 1] + cp[m]) * 0.5 };
}

var g_srv: u8[..64][>..] = [];
var g_n: i64[>..] = [];
var samples: Sample[>..] = [];

each_line(text[..]) { raw =>
    let ln = trim(raw);
    let sp = find_byte(ln, ' ');
    if sp > 0 && find(ln, "n=") > sp && find(ln, "complete=") > sp {
        let srv = ln[..sp];
        var n: i64 = -1;
        var comp = 0.0; var p50 = 0.0; var p99 = 0.0; var cpu = 0.0; var rate = 0.0; var hwm = 0.0;
        var pos = sp + 1;
        while pos < ln.len {
            while pos < ln.len && ln[pos] == ' ' { pos += 1; }
            var end = pos;
            while end < ln.len && ln[end] != ' ' { end += 1; }
            let tok = ln[pos..end];
            let eq = find_byte(tok, '=');
            if eq > 0 {
                let k = tok[..eq];
                let vs = tok[eq + 1..];
                if k == "n" { let v, ok = parse_int(vs); if ok { n = v; } }
                else {
                    let v, ok = parse_flt(vs);
                    if ok {
                        if k == "complete" { comp = v; }
                        else if k == "p50_ms" { p50 = v; }
                        else if k == "p99_ms" { p99 = v; }
                        else if k == "cpu_ms_per_update" { cpu = v; }
                        else if k == "rate_per_s" { rate = v; }
                        else if k == "hwm_mb" { hwm = v; }
                    }
                }
            }
            pos = end;
        }
        if n >= 0 {
            var idx: i64 = -1;
            for i in 0..g_n.len {
                if g_n[i] == n && g_srv[i][..] == srv { idx = i; break; }
            }
            if idx < 0 {
                var sn: u8[..64] = [];
                let clen = if srv.len < 64 { srv.len } else { 64 };
                for b in srv[..clen] { sn.push(b); }
                g_srv.push(sn);
                g_n.push(n);
                idx = g_n.len - 1;
            }
            samples.push(Sample { group: idx, comp: comp, p50: p50, p99: p99, cpu: cpu, rate: rate, hwm: hwm });
        }
    }
};

var order: i64[>..] = [];
for i in 0..g_n.len { order.push(i); }
for i in 1..order.len {
    var j = i;
    while j > 0 {
        let a = order[j - 1];
        let b = order[j];
        if g_n[a] > g_n[b] || (g_n[a] == g_n[b] && compare(g_srv[a][..], g_srv[b][..]) > 0) {
            swap(order[j - 1], order[j]);
            j -= 1;
        } else {
            break;
        }
    }
}

print("| N | server | runs | complete | p50 ms | p99 ms | CPU ms/update | updates/s | RSS MB |");
print("|---|---|---|---|---|---|---|---|---|");
for g in order {
    var vc: f64[>..] = []; var v50: f64[>..] = []; var v99: f64[>..] = [];
    var vcpu: f64[>..] = []; var vr: f64[>..] = []; var vh: f64[>..] = [];
    for s in samples {
        if s.group == g {
            vc.push(s.comp); v50.push(s.p50); v99.push(s.p99);
            vcpu.push(s.cpu); vr.push(s.rate); vh.push(s.hwm);
        }
    }
    print("| ", g_n[g], " | ", g_srv[g][..], " | ", vc.len, " | ",
          median(vc[..]) as i64, " | ", median(v50[..]), " | ", median(v99[..]),
          " | ", median(vcpu[..]), " | ", median(vr[..]), " | ", median(vh[..]), " |");
}
