// Stage 50A-2 (`CP-180b`): Zero-Dep `<500`L `dm-style` Hypermedia/SSE `goose tla studio`.
// Serves an embedded OKLCH accessible hypermedia/SSE single-file workbench over `http_io` + `stdlib/sse`:
//   - Trace Explorer (Init / Step / O(1) Back / Goto)
//   - Swimlanes SVG (per-action timeline)
//   - `AnimView` SVG (live state variable canvas)
//   - Action / Explosion Profiler (edge counts + max branching factor)
//   - `--hist-expr` Histograms (value distribution across reachable states)
//   - Radius-2/3 Ego-Graph SVG
//   - Alloy/Sterling "Next Witness" cycler (`/api/witness?pred=...&skip=...`)
namespace gfork_tla;

import std, os, proc, http_io, sse, json, core, session;

fn studio_url_decode(s: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c == '+' { out.push(' '); i += 1; }
        else if c == '%' && i + 2 < s.len {
            let h1 = s[i + 1];
            let h2 = s[i + 2];
            fn hexv(ch: u8) -> i64 {
                if ch >= '0' && ch <= '9' { return ch - '0'; }
                if ch >= 'a' && ch <= 'f' { return 10 + (ch - 'a'); }
                if ch >= 'A' && ch <= 'F' { return 10 + (ch - 'A'); }
                return -1;
            }
            let v1 = hexv(h1);
            let v2 = hexv(h2);
            if v1 >= 0 && v2 >= 0 { out.push(((v1 << 4) | v2) as! u8); i += 3; continue; }
            out.push(c); i += 1;
        } else { out.push(c); i += 1; }
    }
}

fn studio_qparam(query: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < query.len {
        let amp = find_byte(query[p..], '&');
        let seg = if amp < 0 { query[p..] } else { query[p..p + amp] };
        let eq = find_byte(seg, '=');
        if eq > 0 && seg[..eq] == key {
            studio_url_decode(seg[eq + 1..], out);
            return true;
        }
        if amp < 0 { break; }
        p += amp + 1;
    }
    return false;
}

fn studio_html_escape(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c == '&' { out.append("&amp;"); }
        else if c == '<' { out.append("&lt;"); }
        else if c == '>' { out.append("&gt;"); }
        else if c == '"' { out.append("&quot;"); }
        else if c == '\'' { out.append("&#39;"); }
        else { out.push(c); }
    }
}

// Compact `<250`L embedded `dm-style` OKLCH hypermedia/SSE Studio UI (zero npm/CDN/React deps!).
fn build_studio_html(spec_name: const u8[:], hist_expr: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\n");
    out.append("<title>Gfork TLA+ Studio — "); studio_html_escape(out, spec_name); out.append("</title>\n");
    out.append("<style>\n");
    out.append(":root{--bg:oklch(16% 0.015 255);--card:oklch(21% 0.02 255);--fg:oklch(94% 0.01 255);--mut:oklch(72% 0.02 255);--acc:oklch(74% 0.14 210);--ok:oklch(74% 0.15 150);--warn:oklch(78% 0.14 75);--bd:oklch(30% 0.02 255);}\n");
    out.append("*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--fg);padding:14px}\n");
    out.append("header{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:12px}h1{font-size:17px;margin:0;color:var(--acc)}\n");
    out.append("button,input{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:6px 10px;font:inherit}\n");
    out.append("button:hover{border-color:var(--acc);cursor:pointer}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}\n");
    out.append(".card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px}.card h2{margin:0 0 8px;font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}\n");
    out.append("pre{margin:0;white-space:pre-wrap;font:12px/1.4 ui-monospace,monospace}.row{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}\n");
    out.append("svg{width:100%;height:180px;background:oklch(13% 0.01 255);border-radius:6px;border:1px solid var(--bd)}\n");
    out.append(".bar{height:14px;background:var(--acc);border-radius:3px;display:inline-block;vertical-align:middle;margin-right:6px}\n");
    out.append("</style></head><body>\n");
    out.append("<header><h1>Gfork TLA+ Studio</h1><span id='spec'>"); studio_html_escape(out, spec_name); out.append("</span>");
    out.append("<button onclick=\"act('/api/init')\">Init</button><button onclick=\"act('/api/back')\">Step Back (O(1))</button>");
    out.append("<input id='wpred' placeholder='Witness predicate (e.g. TRUE)' value='TRUE'><button onclick='nextWitness()'>Next Witness</button>");
    out.append("<input id='hexpr' placeholder='--hist-expr' value='"); studio_html_escape(out, hist_expr); out.append("'><button onclick='loadHist()'>Histogram</button></header>\n");
    out.append("<main class='grid'>\n");
    out.append("<section class='card'><h2>Trace Explorer &amp; Enabled Actions</h2><pre id='state'></pre><div id='nexts' class='row'></div><pre id='dis'></pre></section>\n");
    out.append("<section class='card'><h2>AnimView SVG</h2><svg id='anim' viewBox='0 0 360 180'></svg></section>\n");
    out.append("<section class='card'><h2>Swimlanes &amp; Next Witness</h2><svg id='swim' viewBox='0 0 360 180'></svg><pre id='wit'></pre></section>\n");
    out.append("<section class='card'><h2>Action / Explosion Profiler</h2><div id='prof'></div></section>\n");
    out.append("<section class='card'><h2>Radius-2 Ego-Graph</h2><svg id='ego' viewBox='0 0 360 180'></svg></section>\n");
    out.append("<section class='card'><h2>Expression Histogram</h2><div id='hist'></div></section>\n");
    out.append("</main><script>\n");
    out.append("let wskip=0,trace=[];\n");
    out.append("function esc(s){return String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}\n");
    out.append("function renderState(d){if(!d||!d.state)return;document.getElementById('state').textContent='Cursor #'+d.cursor+'\\n'+JSON.stringify(d.state,null,2);\n");
    out.append("let nb='';(d.next||[]).forEach(n=>{nb+='<button onclick=\"act(\\'/api/step?idx='+n.idx+'\\')\">'+esc(n.action)+' #'+n.idx+'</button>'});document.getElementById('nexts').innerHTML=nb;\n");
    out.append("document.getElementById('dis').textContent=(d.disabled&&d.disabled.length)?('Disabled: '+d.disabled.join(', ')):'';\n");
    out.append("const ks=Object.keys(d.state);let svg='';ks.forEach((k,i)=>{const y=18+i*28;svg+='<rect x=\"10\" y=\"'+(y-12)+'\" width=\"340\" height=\"22\" rx=\"4\" fill=\"oklch(24% 0.03 255)\"/><text x=\"18\" y=\"'+(y+3)+'\" fill=\"oklch(92% 0.02 210)\" font-size=\"12\">'+esc(k)+' = '+esc(JSON.stringify(d.state[k]))+'</text>'});document.getElementById('anim').innerHTML=svg;\n");
    out.append("trace.push({c:d.cursor,s:d.state});let sw='';trace.slice(-6).forEach((t,i)=>{const x=20+i*56;sw+='<circle cx=\"'+x+'\" cy=\"90\" r=\"14\" fill=\"oklch(74% 0.14 210)\"/><text x=\"'+(x-6)+'\" y=\"94\" fill=\"#111\" font-size=\"11\">'+t.c+'</text>'});document.getElementById('swim').innerHTML=sw;}\n");
    out.append("function renderGraph(g){if(!g||!g.ok)return;let p='<div>States: '+g.states_total+' | Edges: '+g.edges_total+' | Max Branch: '+g.max_branch+'</div>';const mx=Math.max(1,...(g.action_counts||[]).map(a=>a.edges));\n");
    out.append("(g.action_counts||[]).forEach(a=>{p+='<div><span class=\"bar\" style=\"width:'+Math.round(160*a.edges/mx)+'px\"></span>'+esc(a.action)+': '+a.edges+'</div>'});document.getElementById('prof').innerHTML=p;\n");
    out.append("let es='';const ns=g.nodes||[];ns.slice(0,12).forEach((n,i)=>{const ang=2*Math.PI*i/Math.max(1,Math.min(ns.length,12));const cx=180+Math.round(62*Math.cos(ang)),cy=90+Math.round(58*Math.sin(ang));const col=(n.id===g.center)?'oklch(78% 0.15 150)':'oklch(70% 0.12 220)';es+='<circle cx=\"'+cx+'\" cy=\"'+cy+'\" r=\"12\" fill=\"'+col+'\"/><text x=\"'+(cx-6)+'\" y=\"'+(cy+4)+'\" fill=\"#111\" font-size=\"10\">'+n.id+'</text>'});document.getElementById('ego').innerHTML=es;}\n");
    out.append("async function act(u){const r=await fetch(u);const d=await r.json();renderState(d);fetch('/api/graph?radius=2').then(r=>r.json()).then(renderGraph);}\n");
    out.append("async function nextWitness(){const p=encodeURIComponent(document.getElementById('wpred').value||'TRUE');const r=await fetch('/api/witness?pred='+p+'&skip='+(wskip++));const d=await r.json();document.getElementById('wit').textContent=JSON.stringify(d,null,2);}\n");
    out.append("async function loadHist(){const e=document.getElementById('hexpr').value;if(!e)return;const r=await fetch('/api/hist?expr='+encodeURIComponent(e));const d=await r.json();const mx=Math.max(1,...(d.bins||[]).map(b=>b.count));document.getElementById('hist').innerHTML=(d.bins||[]).map(b=>'<div><span class=\"bar\" style=\"width:'+Math.round(160*b.count/mx)+'px\"></span>'+esc(JSON.stringify(b.value))+': '+b.count+'</div>').join('');}\n");
    out.append("const ev=new EventSource('/events');ev.addEventListener('state',e=>renderState(JSON.parse(e.data)));\n");
    out.append("act('/api/step');loadHist();\n");
    out.append("</script></body></html>\n");
}

fn studio_send_http(fd: i64, status: const u8[:], ctype: const u8[:], body: const u8[:]) {
    var hdr: u8[>..] = [];
    format(hdr, "HTTP/1.1 ", status, "\r\nContent-Type: ", ctype,
           "\r\nContent-Length: ", body.len, "\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n");
    let _ = http_io::send_all(fd, hdr[..]);
    if body.len > 0 { let _ = http_io::send_all(fd, body); }
}

fn run_studio(spec: const u8[:], cfg: const u8[:], port: i64 = 7474, hist_expr: const u8[:] = "",
              dump_html_only: bool = false, max_reqs: i64 = 0, tlc_bin: const u8[:] = "") -> i64 {
    var html_buf: u8[>..] = [];
    build_studio_html(spec, hist_expr, html_buf);
    if dump_html_only {
        write_stdout(html_buf[..]);
        return 0;
    }
    let ch0, ok, err = sess_spawn(spec, cfg, tlc_bin);
    if !ok {
        let _ = proc::kill(ch0);
        eprint("goose tla studio: ", err);
        return 2;
    }
    var ch: linear proc::Child = ch0;
    var state_json: u8[>..] = [];
    let _ = sess_call(ch, "{\"cmd\":\"init\"}", state_json);
    let _ = sess_call(ch, "{\"cmd\":\"step\"}", state_json);

    let lp = http_io::loop_new(64);
    if lp == 0 { sess_close(ch); eprint("goose tla studio: http_io::loop_new failed"); return 2; }
    let lfd = http_io::listen(lp, "127.0.0.1", port, false);
    if lfd < 0 { http_io::loop_free(lp); sess_close(ch); eprint("goose tla studio: failed to bind port ", port); return 2; }
    let actual_port = http_io::local_port(lfd);
    print("Gfork TLA+ Studio listening at http://127.0.0.1:", actual_port, "/");

    var fds: i64[>..] = [];
    var kinds: i64[>..] = [];
    var req_buf: u8[>..] = [];
    var resp: u8[>..] = [];
    var qval: u8[>..] = [];
    var handled: i64 = 0;

    on_signal();
    while signal_fired() == 0 {
        if max_reqs > 0 && handled >= max_reqs { break; }
        let nev = http_io::poll(lp, fds, kinds, 250);
        if nev <= 0 { continue; }
        for ei in 0..nev {
            if fds[ei] != lfd { continue; }
            let cfd = http_io::accept(lp, lfd);
            if cfd < 0 { continue; }
            req_buf.clear();
            let nr = http_io::recv(cfd, req_buf, 16384);
            if nr <= 0 { http_io::close(lp, cfd); continue; }
            handled += 1;
            // Parse `GET /path?query HTTP/1.1`
            let sp1 = find_byte(req_buf[..], ' ');
            var t_lo: i64 = 0;
            var t_hi: i64 = 0;
            if sp1 >= 0 {
                let sp2 = find_byte(req_buf[sp1 + 1..], ' ');
                if sp2 > 0 { t_lo = sp1 + 1; t_hi = sp1 + 1 + sp2; }
            }
            let target: const u8[:] = if t_hi > t_lo { req_buf[t_lo..t_hi] } else { "/" };
            let qpos = find_byte(target, '?');
            let route: const u8[:] = if qpos < 0 { target } else { target[..qpos] };
            let query: const u8[:] = if qpos < 0 { "" } else { target[qpos + 1..] };

            if route == "/" || route == "/index.html" {
                studio_send_http(cfd, "200 OK", "text/html; charset=utf-8", html_buf[..]);
            } else if route == "/events" {
                var sse_hdr: u8[>..] = [];
                sse_hdr.append("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n");
                let ev_data: const u8[:] = if state_json.len > 0 { state_json[..] } else { "{}" };
                sse::write_event(sse_hdr, "state", "1", ev_data);
                let _ = http_io::send_all(cfd, sse_hdr[..]);
            } else if route == "/api/init" {
                let _ = sess_call(ch, "{\"cmd\":\"init\"}", state_json);
                let _ = sess_call(ch, "{\"cmd\":\"step\"}", state_json);
                studio_send_http(cfd, "200 OK", "application/json", state_json[..]);
            } else if route == "/api/back" {
                let _ = sess_call(ch, "{\"cmd\":\"back\"}", state_json);
                let _ = sess_call(ch, "{\"cmd\":\"step\"}", state_json);
                studio_send_http(cfd, "200 OK", "application/json", state_json[..]);
            } else if route == "/api/step" {
                var req_j: u8[>..] = [];
                if studio_qparam(query, "idx", qval) {
                    let v, okv = parse_int(qval[..]);
                    if okv { format(req_j, "{\"cmd\":\"step\",\"idx\":", v, "}"); }
                    else { req_j.append("{\"cmd\":\"step\"}"); }
                } else { req_j.append("{\"cmd\":\"step\"}"); }
                let _ = sess_call(ch, req_j[..], state_json);
                studio_send_http(cfd, "200 OK", "application/json", state_json[..]);
            } else if route == "/api/witness" {
                var pred_s: u8[>..] = [];
                if !studio_qparam(query, "pred", pred_s) || pred_s.len == 0 { pred_s.append("TRUE"); }
                var sk: i64 = 0;
                if studio_qparam(query, "skip", qval) { let v, okv = parse_int(qval[..]); if okv { sk = v; } }
                var req_j: u8[>..] = [];
                req_j.append("{\"cmd\":\"witness\",\"pred\":"); sess_j_escape(req_j, pred_s[..]);
                format(req_j, ",\"skip\":", sk, "}");
                let _ = sess_call(ch, req_j[..], resp);
                studio_send_http(cfd, "200 OK", "application/json", resp[..]);
            } else if route == "/api/graph" {
                var rad: i64 = 2;
                if studio_qparam(query, "radius", qval) { let v, okv = parse_int(qval[..]); if okv { rad = v; } }
                var req_j: u8[>..] = [];
                format(req_j, "{\"cmd\":\"graph\",\"radius\":", rad, "}");
                let _ = sess_call(ch, req_j[..], resp);
                studio_send_http(cfd, "200 OK", "application/json", resp[..]);
            } else if route == "/api/hist" {
                var ex_s: u8[>..] = [];
                if !studio_qparam(query, "expr", ex_s) || ex_s.len == 0 { ex_s.append(hist_expr); }
                var req_j: u8[>..] = [];
                req_j.append("{\"cmd\":\"hist\",\"expr\":"); sess_j_escape(req_j, ex_s[..]); req_j.push('}');
                let _ = sess_call(ch, req_j[..], resp);
                studio_send_http(cfd, "200 OK", "application/json", resp[..]);
            } else {
                studio_send_http(cfd, "404 Not Found", "text/plain", "not found");
            }
            http_io::close(lp, cfd);
        }
    }

    http_io::close(lp, lfd);
    http_io::loop_free(lp);
    sess_close(ch);
    return 0;
}
