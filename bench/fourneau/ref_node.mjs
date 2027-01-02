// Minimal Node.js (v24+) reference server for apples-to-apples Fourneau dragrace comparison.
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const args = process.argv.slice(2);
let reqPort = 8081;
let allowQuit = false;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--port' && i + 1 < args.length) reqPort = parseInt(args[++i], 10);
  else if (args[i] === '--allow-quit') allowQuit = true;
}

const dbPath = path.join(os.tmpdir(), `fourneau_ref_node_${process.pid}.sqlite`);
try { fs.unlinkSync(dbPath); } catch {}
const db = new DatabaseSync(dbPath);
db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;');
db.exec('CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;');
const seedStmt = db.prepare('INSERT INTO articles(slug, title, body) VALUES (?, ?, ?)');
db.exec('BEGIN;');
for (let k = 1; k <= 20; k++) {
  seedStmt.run(`article-${k}`, `Goose Fourneau #${k}`, `Zero-alloc HTML & SQLite WAL article body #${k}`);
}
db.exec('COMMIT;');
const listStmt = db.prepare('SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20');
const insertStmt = db.prepare('INSERT INTO articles(slug, title, body) VALUES (?, ?, ?)');

const catalog = Array.from({ length: 96 }, (_, idx) => {
  const i = idx + 1;
  return {
    id: i,
    sku: `SKU-${1000 + i}`,
    title: `Fourneau Widget #${i} <A&B>`,
    desc: `High-throughput mechanical-sympathy item #${i} with SWAR HTML escaping & zero-alloc streaming.`,
    price: 100 + i * 7,
  };
});

function escHtml(s) {
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

function renderCatalog() {
  let out = '<!doctype html><html><head><meta charset="utf-8"><title>Fourneau 96-Item Catalog</title></head><body><main id="catalog"><h1>Fourneau 96-Item Catalog</h1><table><thead><tr><th>#</th><th>SKU</th><th>Title</th><th>Description</th><th>Price</th></tr></thead><tbody>';
  for (const it of catalog) {
    out += `<tr data-id="${it.id}"><td>${it.id}</td><td>${escHtml(it.sku)}</td><td><a href="/items/${escHtml(it.sku)}">${escHtml(it.title)}</a></td><td>${escHtml(it.desc)}</td><td>${it.price}</td></tr>`;
  }
  out += '</tbody></table></main></body></html>';
  return out;
}

let artSeq = 1000;
const server = http.createServer((req, res) => {
  const url = req.url || '/';
  if (url === '/plaintext') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': '13' });
    res.end('Hello, World!');
  } else if (url === '/echo') {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const buf = Buffer.concat(chunks);
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(buf.length) });
      res.end(buf);
    });
  } else if (url === '/templates') {
    const html = Buffer.from(renderCatalog());
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': String(html.length) });
    res.end(html);
  } else if (url === '/sse') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'Transfer-Encoding': 'chunked' });
    for (let i = 1; i <= 10; i++) {
      res.write(`id: ${i}\nevent: tick\ndata: {"seq":${i},"msg":"fourneau"}\n\n`);
    }
    res.end();
  } else if (url === '/churn') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': '2', 'Connection': 'close' });
    res.end('ok');
  } else if (url === '/api/articles' && req.method === 'GET') {
    const rows = listStmt.all();
    const body = Buffer.from(JSON.stringify({ articles: rows }));
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(body.length) });
    res.end(body);
  } else if (url === '/api/articles' && req.method === 'POST') {
    req.resume();
    req.on('end', () => {
      artSeq++;
      insertStmt.run(`post-${artSeq}`, 'Benchmark Article', 'WAL write');
      const body = Buffer.from(JSON.stringify({ ok: true, id: artSeq }));
      res.writeHead(201, { 'Content-Type': 'application/json', 'Content-Length': String(body.length) });
      res.end(body);
    });
  } else if (allowQuit && url === '/quit') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': '3', 'Connection': 'close' });
    res.end('bye', () => {
      server.close(() => {
        db.close();
        try { fs.unlinkSync(dbPath); } catch {}
        process.exit(0);
      });
    });
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain', 'Content-Length': '9' });
    res.end('not found');
  }
});

server.keepAliveTimeout = 60000;
server.listen(reqPort, '127.0.0.1', () => {
  const addr = server.address();
  console.log(`READY ${addr.port} backend=node-${process.version}`);
});
