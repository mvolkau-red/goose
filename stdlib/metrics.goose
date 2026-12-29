// Stage 37A-2: Lock-Free `#align(128)` Cache-Padded Metrics & Prometheus Text Exposition.
// Zero mutexes, zero false sharing (`CachePadded<u64>`), ~1-2 ns/op atomic counters/gauges/histograms.
import std;

namespace metrics;

// Monotonic lock-free counter (`fetch_add_u64`).
#align(128)
struct Counter {
    val: CachePadded<u64>,
}

fn counter_init(initial: u64 = 0) -> Counter {
    return Counter { val: CachePadded<u64> { val: initial } };
}

fn counter_inc(c: Counter&) {
    let _ = atomic_detail::fetch_add_u64(c.val.val, 1);
}

fn counter_add(c: Counter&, delta: u64) {
    let _ = atomic_detail::fetch_add_u64(c.val.val, delta);
}

fn counter_get(c: const Counter&) -> u64 {
    return atomic_detail::load_u64(c.val.val);
}

// Lock-free signed gauge stored as two's-complement `u64`.
#align(128)
struct Gauge {
    val: CachePadded<u64>,
}

fn gauge_init(initial: i64 = 0) -> Gauge {
    return Gauge { val: CachePadded<u64> { val: initial as! u64 } };
}

fn gauge_set(g: Gauge&, v: i64) {
    atomic_detail::store_u64(g.val.val, v as! u64);
}

fn gauge_add(g: Gauge&, delta: i64) {
    let _ = atomic_detail::fetch_add_u64(g.val.val, delta as! u64);
}

fn gauge_inc(g: Gauge&) { gauge_add(g, 1); }
fn gauge_dec(g: Gauge&) { gauge_add(g, -1); }

fn gauge_get(g: const Gauge&) -> i64 {
    return atomic_detail::load_u64(g.val.val) as! i64;
}

// Fixed-capacity lock-free histogram (up to 12 finite upper bounds + `+Inf` bucket).
// Stores sum in integer micro-units (`sum_micros`) using lock-free saturating CAS so
// `observe` never wraps `u64` while buckets & count remain wait-free `fetch_add_u64`.
const HIST_MAX_BUCKETS: i64 = 12;

struct Histogram {
    n_bounds:   i64,
    bounds:     f64[12],
    buckets:    CachePadded<u64>[13],
    count:      CachePadded<u64>,
    sum_micros: CachePadded<u64>,
}

fn histogram_init(bounds: const f64[:]) -> Histogram {
    var h = default<Histogram>();
    var n = bounds.len;
    if n > HIST_MAX_BUCKETS { n = HIST_MAX_BUCKETS; }
    var prev: f64 = 0.0;
    var has_prev = false;
    var out_n: i64 = 0;
    for i in 0..n {
        let b = bounds[i];
        // Accept only finite strictly increasing upper bounds (reject NaN and ±Inf).
        if (b - b) == 0.0 && (!has_prev || b > prev) {
            h.bounds[out_n] = b;
            prev = b;
            has_prev = true;
            out_n += 1;
        }
    }
    h.n_bounds = out_n;
    return h;
}

// Default HTTP/RPC latency histogram in milliseconds (0.1 ms .. 1000 ms).
fn histogram_latency_ms() -> Histogram {
    let b: f64[12] = [0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0];
    return histogram_init(b[..]);
}

fn saturating_add_u64(slot: u64&, delta: u64) {
    if delta == 0 { return; }
    var cur = atomic_detail::load_u64(slot);
    loop {
        let nxt = if cur > 0xFFFFFFFFFFFFFFFF - delta { 0xFFFFFFFFFFFFFFFF } else { cur + delta };
        let prev = atomic_detail::cas_u64(slot, cur, nxt);
        if prev == cur { return; }
        cur = prev;
    }
}

// Records a non-negative finite observation (standard Prometheus histogram contract).
fn histogram_observe(h: Histogram&, v: f64) {
    if v < 0.0 || v != v || (v - v) != 0.0 { return; }
    let n = h.n_bounds;
    var bi = n;
    for i in 0..n {
        if v <= h.bounds[i] {
            bi = i;
            break;
        }
    }
    let _ = atomic_detail::fetch_add_u64(h.buckets[bi].val, 1);
    let _ = atomic_detail::fetch_add_u64(h.count.val, 1);
    let scaled: u64 = if v >= 9.0e12 { 9000000000000000000 } else { (v * 1000000.0 + 0.5) as! u64 };
    saturating_add_u64(h.sum_micros.val, scaled);
}

fn histogram_count(h: const Histogram&) -> u64 {
    return atomic_detail::load_u64(h.count.val);
}

fn histogram_sum(h: const Histogram&) -> f64 {
    return atomic_detail::load_u64(h.sum_micros.val) / 1000000.0;
}

// ---- Prometheus Text Exposition Format (0.0.4) ----

fn append_prom_escaped(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.push(' '); }
        else if b == '"' { out.append("\\\""); }
        else { out.push(b); }
    }
}

// Sanitizes metric names/label lists against CR/LF line injection.
fn append_prom_line_safe(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '\r' || b == '\n' || b == 0 { continue; }
        out.push(b);
    }
}

fn append_prom_header(out: u8[>..]&, name: const u8[:], help: const u8[:], kind: const u8[:]) {
    if help.len > 0 {
        out.append("# HELP ");
        append_prom_line_safe(out, name);
        out.push(' ');
        append_prom_escaped(out, help);
        out.push('\n');
    }
    out.append("# TYPE ");
    append_prom_line_safe(out, name);
    out.push(' ');
    out.append(kind);
    out.push('\n');
}

// Sanitizes Prometheus 0.0.4 label identifier to `[a-zA-Z_][a-zA-Z0-9_]*`.
fn append_prom_ident_safe(out: u8[>..]&, key: const u8[:]) {
    if key.len == 0 { out.push('_'); return; }
    if key[0] >= '0' && key[0] <= '9' { out.push('_'); }
    for b in key {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
                 (b >= '0' && b <= '9') || b == '_';
        out.push(if ok { b } else { '_' });
    }
}

// Appends one Prometheus 0.0.4 label (`key="escaped_val"`), properly escaping `\`, `"`, and `\n` in `val`.
fn append_prom_label(out: u8[>..]&, first: bool&, key: const u8[:], val: const u8[:]) {
    if !first { out.push(','); }
    first = false;
    append_prom_ident_safe(out, key);
    out.append("=\"");
    append_prom_escaped(out, val);
    out.push('"');
}

// Parses comma-separated `k="v"` pairs and escapes every label value via `append_prom_escaped`
// (closes `"` / `\` / `\n` Prometheus label-value injection while preserving pre-escaped `\"`/`\\`/`\n`).
fn append_prom_labels_safe(out: u8[>..]&, labels: const u8[:]) {
    var i: i64 = 0;
    var first = true;
    while i < labels.len {
        while i < labels.len && (labels[i] == ',' || labels[i] == ' ' || labels[i] == '\t') { i += 1; }
        if i >= labels.len { break; }
        let k0 = i;
        while i < labels.len && labels[i] != '=' && labels[i] != ',' { i += 1; }
        if i >= labels.len || labels[i] != '=' {
            while i < labels.len && labels[i] != ',' { i += 1; }
            continue;
        }
        let key = labels[k0..i];
        i += 1; // skip '='
        var raw_val = labels[i..i];
        if i < labels.len && labels[i] == '"' {
            i += 1;
            let v0 = i;
            // Find the closing quote followed by end-of-string or `,` (with optional OWS);
            // any inner unescaped `"` inside a value is safely escaped by `append_prom_escaped`!
            var vend = labels.len;
            var j = i;
            while j < labels.len {
                if labels[j] == '\\' && j + 1 < labels.len { j += 2; continue; }
                if labels[j] == '"' {
                    var k = j + 1;
                    while k < labels.len && (labels[k] == ' ' || labels[k] == '\t') { k += 1; }
                    if k >= labels.len || labels[k] == ',' { vend = j; i = k; break; }
                }
                j += 1;
            }
            if vend == labels.len { i = labels.len; }
            raw_val = labels[v0..vend];
        } else {
            let v0 = i;
            while i < labels.len && labels[i] != ',' { i += 1; }
            raw_val = labels[v0..i];
        }
        if !first { out.push(','); }
        first = false;
        append_prom_ident_safe(out, key);
        out.append("=\"");
        // Emit already-escaped `\n`/`\"`/`\\` pairs once; escape bare `\`, `"`, `\n`, `\r`.
        var p: i64 = 0;
        while p < raw_val.len {
            let b = raw_val[p];
            if b == '\\' && p + 1 < raw_val.len &&
               (raw_val[p + 1] == '\\' || raw_val[p + 1] == '"' || raw_val[p + 1] == 'n') {
                out.push('\\'); out.push(raw_val[p + 1]); p += 2; continue;
            }
            append_prom_escaped(out, raw_val[p..p + 1]);
            p += 1;
        }
        out.push('"');
    }
}

// Emits `{sanitized_labels}` only when `labels` yields at least one valid label pair.
fn append_prom_labels_braced(out: u8[>..]&, labels: const u8[:]) {
    if labels.len == 0 { return; }
    let start = out.len;
    out.push('{');
    let before = out.len;
    append_prom_labels_safe(out, labels);
    if out.len == before { out.resize(start, 0); return; }
    out.push('}');
}

// ---- Prometheus 0.0.4 Sample-Only Emitters (emit `append_prom_header` ONCE per family, then N samples!) ----

fn format_prometheus_counter_value(out: u8[>..]&, name: const u8[:], val: u64, labels: const u8[:] = "") {
    append_prom_line_safe(out, name);
    append_prom_labels_braced(out, labels);
    out.push(' ');
    format(out, val);
    out.push('\n');
}

fn format_prometheus_counter_sample(out: u8[>..]&, name: const u8[:], c: const Counter&, labels: const u8[:] = "") {
    format_prometheus_counter_value(out, name, counter_get(c), labels);
}

fn format_prometheus_gauge_value(out: u8[>..]&, name: const u8[:], val: i64, labels: const u8[:] = "") {
    append_prom_line_safe(out, name);
    append_prom_labels_braced(out, labels);
    out.push(' ');
    format(out, val);
    out.push('\n');
}

fn format_prometheus_gauge_sample(out: u8[>..]&, name: const u8[:], g: const Gauge&, labels: const u8[:] = "") {
    format_prometheus_gauge_value(out, name, gauge_get(g), labels);
}

fn format_prometheus_histogram_sample(out: u8[>..]&, name: const u8[:], h: const Histogram&,
                                      labels: const u8[:] = "") {
    var cum: u64 = 0;
    for i in 0..h.n_bounds {
        cum += atomic_detail::load_u64(h.buckets[i].val);
        append_prom_line_safe(out, name);
        out.append("_bucket{");
        if labels.len > 0 {
            let before = out.len;
            append_prom_labels_safe(out, labels);
            if out.len > before { out.push(','); }
        }
        out.append("le=\"");
        format(out, h.bounds[i]);
        out.append("\"} ");
        format(out, cum);
        out.push('\n');
    }
    cum += atomic_detail::load_u64(h.buckets[h.n_bounds].val);
    append_prom_line_safe(out, name);
    out.append("_bucket{");
    if labels.len > 0 {
        let before = out.len;
        append_prom_labels_safe(out, labels);
        if out.len > before { out.push(','); }
    }
    out.append("le=\"+Inf\"} ");
    format(out, cum);
    out.push('\n');

    append_prom_line_safe(out, name);
    out.append("_sum");
    append_prom_labels_braced(out, labels);
    out.push(' ');
    format(out, histogram_sum(h));
    out.push('\n');

    // Emit `cum` for `_count` so `le="+Inf" == _count` holds unconditionally even under concurrency.
    append_prom_line_safe(out, name);
    out.append("_count");
    append_prom_labels_braced(out, labels);
    out.push(' ');
    format(out, cum);
    out.push('\n');
}

fn format_prometheus_counter(out: u8[>..]&, name: const u8[:], help: const u8[:], c: const Counter&,
                             labels: const u8[:] = "") {
    append_prom_header(out, name, help, "counter");
    format_prometheus_counter_sample(out, name, c, labels);
}

fn format_prometheus_gauge(out: u8[>..]&, name: const u8[:], help: const u8[:], g: const Gauge&,
                           labels: const u8[:] = "") {
    append_prom_header(out, name, help, "gauge");
    format_prometheus_gauge_sample(out, name, g, labels);
}

fn format_prometheus_histogram(out: u8[>..]&, name: const u8[:], help: const u8[:], h: const Histogram&,
                               labels: const u8[:] = "") {
    append_prom_header(out, name, help, "histogram");
    format_prometheus_histogram_sample(out, name, h, labels);
}
