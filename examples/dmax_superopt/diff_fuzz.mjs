#!/usr/bin/env node
// Standalone Differential Fuzzer + Retained-Heap Leak Checker for `dadhi/dmax` superopt verification.
// Usage: node examples/dmax_superopt/diff_fuzz.mjs --dmax-root=<path> [--base-ref=origin/main]
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { createRequire } from 'node:module';

function argVal(prefix, fallback) {
  const hit = process.argv.find((a) => a.startsWith(prefix));
  return hit ? hit.slice(prefix.length) : fallback;
}

const DMAX_ROOT = argVal('--dmax-root=', process.env.DMAX_ROOT || '');
const BASE_REF = argVal('--base-ref=', process.env.BASE_REF || 'origin/main');
if (!DMAX_ROOT || !fs.existsSync(path.join(DMAX_ROOT, 'dmax.js'))) {
  process.stderr.write(`diff_fuzz.mjs: missing --dmax-root=<path> containing dmax.js (got ${JSON.stringify(DMAX_ROOT)})\n`);
  process.exit(2);
}

const req = createRequire(path.join(DMAX_ROOT, 'package.json'));
const { JSDOM } = req('jsdom');

function makeRng(seed) {
  let s = seed >>> 0;
  return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 0x100000000);
}

function loadDmax(src, expose = false) {
  const dom = new JSDOM('<!doctype html><html><body><div id="host"></div></body></html>', {
    runScripts: 'outside-only', url: 'http://localhost/'
  });
  dom.window.dmNoAutoScan = true;
  dom.window.eval(expose ? src + '\nglobalThis.__subs = _subs; globalThis.__toName = toName;' : src);
  return dom;
}

const baseSrc = execSync(`git show ${BASE_REF}:dmax.js`, { cwd: DMAX_ROOT, encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });
const candSrc = fs.readFileSync(path.join(DMAX_ROOT, 'dmax.js'), 'utf8');
const candMin = fs.readFileSync(path.join(DMAX_ROOT, 'dist/dmax.min.js'), 'utf8');

console.log(`=== Differential Fuzz Oracle: ${BASE_REF} vs cand dmax.js vs dist/dmax.min.js ===`);

// 1. 1,200 randomized tryFastFn expressions x 2 states = 2,400 exact checks (src + min)
{
  const rand = makeRng(0x2026D4A9);
  const pick = (a) => a[Math.floor(rand() * a.length)];
  const atoms = [
    'dm.a', 'dm.b', 'dm.s', 'dm.n', 'dm.u', 'dm.obj.x', 'dm.obj?.y', 'dm.missing?.z',
    'el.id', 'el.tagName', 'trig.root', 'val', 'detail?.k', 'wc?.v',
    '0', '1', '-3', '2.5', 'true', 'false', 'null', 'undefined', "'hi'", '"yo"', "''"
  ];
  const unaries = ['', '', '', '!', '!!', '+'];
  const ops = ['+', '-', '*', '/', '%', '===', '!==', '==', '!=', '>', '<', '>=', '<=', '||', '??', '&&'];

  const exprs = [];
  for (let i = 0; i < 1200; i++) {
    const kind = i % 3;
    const mkAt = () => {
      const a = pick(atoms);
      const u = /^[a-z]/.test(a) && !/^(true|false|null|undefined)$/.test(a) ? pick(unaries) : '';
      return u + a;
    };
    if (kind === 0) exprs.push(mkAt());
    else if (kind === 1) exprs.push(`${mkAt()} ${pick(ops)} ${mkAt()}`);
    else exprs.push(`${mkAt()} ${pick(ops)} ${mkAt()} ? ${mkAt()} : ${mkAt()}`);
  }

  const runBatch = (src) => {
    const dom = loadDmax(src);
    try {
      const w = dom.window, d = w.document;
      w.dmSet({ a: 7, b: 0, s: '42', n: null, u: undefined, obj: { x: 11, y: 'ok' } });
      const host = d.getElementById('host');
      host._wc = { v: 99 };
      const out = [];
      let html = '';
      const esc = (s) => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
      for (let i = 0; i < exprs.length; i++) {
        html += `<span id="e${i}" data-m-ex:.text-content@a="${esc(exprs[i])}"></span>`;
      }
      host.innerHTML = html;
      w.dmScan(host);
      for (let i = 0; i < exprs.length; i++) out.push(d.getElementById('e' + i).textContent);
      w.dmSet({ a: 0, b: 5, s: '', obj: { x: -2, y: null } });
      for (let i = 0; i < exprs.length; i++) out.push(d.getElementById('e' + i).textContent);
      return out;
    } finally {
      dom.window.close();
    }
  };

  const rBase = runBatch(baseSrc);
  const rCand = runBatch(candSrc);
  const rMin = runBatch(candMin);
  assert.strictEqual(rCand.length, rBase.length);
  for (let i = 0; i < rBase.length; i++) {
    const expr = exprs[i % exprs.length];
    assert.strictEqual(rCand[i], rBase[i], `cand mismatch on expr[${i % exprs.length}] = ${expr}`);
    assert.strictEqual(rMin[i], rBase[i], `min mismatch on expr[${i % exprs.length}] = ${expr}`);
  }
  console.log('  PASS [1/4]: 2,400 randomized tryFastFn expression evaluations exact match (src + min)!');
}

// 2. 500x dynamic signal-key mount/unmount `_subs` bucket leak check
{
  const runLeak = async (src) => {
    const dom = loadDmax(src, true);
    try {
      const w = dom.window, d = w.document;
      const host = d.getElementById('host');
      w.dmScan(host);
      for (let i = 0; i < 500; i++) {
        host.innerHTML = `<div data-m-ex:.text-content@ephem-key-${i}="val"></div>`;
        const el = host.firstElementChild;
        w.dmScan(el);
        w.dmSet(`ephemKey${i}`, i);
        el.remove();
        await Promise.resolve();
      }
      await new Promise((r) => setTimeout(r, 10));
      return { size: w.__subs.size, keys: [...w.__subs.keys()].slice(0, 5) };
    } finally {
      dom.window.close();
    }
  };
  const bLeak = await runLeak(baseSrc);
  const cLeak = await runLeak(candSrc);
  assert.strictEqual(cLeak.size, 0, `expected _subs.size === 0 after 500 unmount cycles, got ${cLeak.size}`);
  console.log(`  PASS [2/4]: 500 dynamic mount/unmount cycles -> _subs.size: base=${bLeak.size} vs cand=${cLeak.size}!`);
}

// 3. Nested path vivification + null-prototype safety (`ensurePath`)
{
  const dom = loadDmax(candSrc);
  try {
    const w = dom.window, d = w.document;
    const host = d.getElementById('host');
    w.dmSet('deep.a.b.c', 123);
    w.dmSetHost(host, 'h.x.y', 'ok');
    assert.strictEqual(w.dm.deep.a.b.c, 123);
    assert.strictEqual(Object.getPrototypeOf(w.dm.deep), null);
    assert.strictEqual(Object.getPrototypeOf(w.dm.deep.a), null);
    assert.strictEqual(w.dmGetHost(host, 'h.x.y'), 'ok');
    assert.strictEqual(Object.getPrototypeOf(host._wc.h), null);
    console.log('  PASS [3/4]: Nested path vivification + null-prototype safety verified!');
  } finally {
    dom.window.close();
  }
}

// 4. 500 randomized `toName(s, 0/1)` differential equivalence checks
{
  const rand = makeRng(0xCAFEBABE);
  const alphabet = 'abcdeABCDE---_01';
  const strings = ['', 'a', 'A', 'foo', 'fooBar', 'foo-bar', '-webkit-line', 'data-m-ex', 'ABC', 'a--b-'];
  for (let i = 0; i < 490; i++) {
    let s = '';
    const len = Math.floor(rand() * 14);
    for (let j = 0; j < len; j++) s += alphabet[Math.floor(rand() * alphabet.length)];
    strings.push(s);
  }
  const evalToName = (src) => {
    const dom = loadDmax(src, true);
    try {
      const fn = dom.window.__toName;
      return strings.map((s) => `${fn(s, 0)}|${fn(s, 1)}`);
    } finally {
      dom.window.close();
    }
  };
  const b = evalToName(baseSrc);
  const c = evalToName(candSrc);
  for (let i = 0; i < strings.length; i++) {
    assert.strictEqual(c[i], b[i], `toName mismatch on ${JSON.stringify(strings[i])}: ${c[i]} !== ${b[i]}`);
  }
  console.log('  PASS [4/4]: 500 randomized toName(s, 0/1) differential checks exact match!');
}

console.log('ALL DIFFERENTIAL FUZZ & LEAK CHECKS PASSED!');
