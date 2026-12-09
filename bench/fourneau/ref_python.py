# Minimal Python 3.12 stdlib reference server for apples-to-apples Fourneau dragrace comparison.
import sys, os, tempfile, html, json, sqlite3, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

req_port = 8082
allow_quit = False
i = 1
while i < len(sys.argv):
    if sys.argv[i] == "--port" and i + 1 < len(sys.argv):
        req_port = int(sys.argv[i + 1]); i += 2
    elif sys.argv[i] == "--allow-quit":
        allow_quit = True; i += 1
    else:
        i += 1

db_path = os.path.join(tempfile.gettempdir(), f"fourneau_ref_py_{os.getpid()}.sqlite")
if os.path.exists(db_path):
    os.remove(db_path)

db_lock = threading.Lock()
db = sqlite3.connect(db_path, check_same_thread=False)
db.execute("PRAGMA journal_mode=WAL;")
db.execute("PRAGMA synchronous=NORMAL;")
db.execute("CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;")
for k in range(1, 21):
    db.execute("INSERT INTO articles(slug, title, body) VALUES (?, ?, ?)",
               (f"article-{k}", f"Goose Fourneau #{k}", f"Zero-alloc HTML & SQLite WAL article body #{k}"))
db.commit()

CATALOG = [
    (k, f"SKU-{1000+k}", f"Fourneau Widget #{k} <A&B>",
     f"High-throughput mechanical-sympathy item #{k} with SWAR HTML escaping & zero-alloc streaming.", 100 + k * 7)
    for k in range(1, 97)
]
art_seq = 1000

def render_catalog():
    parts = ['<!doctype html><html><head><meta charset="utf-8"><title>Fourneau 96-Item Catalog</title></head><body><main id="catalog"><h1>Fourneau 96-Item Catalog</h1><table><thead><tr><th>#</th><th>SKU</th><th>Title</th><th>Description</th><th>Price</th></tr></thead><tbody>']
    esc = html.escape
    for cid, sku, title, desc, price in CATALOG:
        parts.append(f'<tr data-id="{cid}"><td>{cid}</td><td>{esc(sku)}</td><td><a href="/items/{esc(sku)}">{esc(title)}</a></td><td>{esc(desc)}</td><td>{price}</td></tr>')
    parts.append('</tbody></table></main></body></html>')
    return "".join(parts).encode("utf-8")

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        pass
    def _send(self, code, ctype, body, close=False):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        p = self.path
        if p == "/plaintext":
            self._send(200, "text/plain", b"Hello, World!")
        elif p == "/templates":
            self._send(200, "text/html; charset=utf-8", render_catalog())
        elif p == "/sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for n in range(1, 11):
                ev = f'id: {n}\nevent: tick\ndata: {{"seq":{n},"msg":"fourneau"}}\n\n'.encode("utf-8")
                self.wfile.write(f"{len(ev):x}\r\n".encode("ascii") + ev + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif p == "/churn":
            self._send(200, "text/plain", b"ok", close=True)
        elif p == "/api/articles":
            with db_lock:
                rows = [{"id": r[0], "slug": r[1], "title": r[2]}
                        for r in db.execute("SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20")]
            self._send(200, "application/json", json.dumps({"articles": rows}).encode("utf-8"))
        elif allow_quit and p == "/quit":
            self._send(200, "text/plain", b"bye", close=True)
            threading.Thread(target=self.server.shutdown, daemon=True).start()
        else:
            self._send(404, "text/plain", b"not found")
    def do_POST(self):
        global art_seq
        cl = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(cl) if cl > 0 else b""
        if self.path == "/echo":
            self._send(200, "application/octet-stream", body)
        elif self.path == "/api/articles":
            with db_lock:
                art_seq += 1
                sid = art_seq
                db.execute("INSERT INTO articles(slug, title, body) VALUES (?, ?, ?)",
                           (f"post-{sid}", "Benchmark Article", "WAL write"))
                db.commit()
            self._send(201, "application/json", json.dumps({"ok": True, "id": sid}).encode("utf-8"))
        else:
            self._send(404, "text/plain", b"not found")

srv = ThreadingHTTPServer(("127.0.0.1", req_port), Handler)
port = srv.server_address[1]
print(f"READY {port} backend=python-{sys.version_info.major}.{sys.version_info.minor}", flush=True)
try:
    srv.serve_forever(poll_interval=0.05)
finally:
    srv.server_close()
    db.close()
    if os.path.exists(db_path):
        os.remove(db_path)
