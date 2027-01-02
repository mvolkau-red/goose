#!/usr/bin/env node
// Persistent Node/V8/JSDOM evaluation oracle for `examples/dmax_superopt/dmax_superopt.goose`.
// Usage: node --expose-gc examples/dmax_superopt/worker.mjs --dmax-root=<path> [--work-dir=<path>]
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import readline from 'node:readline';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';

function argVal(prefix, fallback) {
  const hit = process.argv.find((a) => a.startsWith(prefix));
  return hit ? hit.slice(prefix.length) : fallback;
}

const DMAX_ROOT = argVal('--dmax-root=', process.env.DMAX_ROOT || '');
const WORK_DIR = argVal('--work-dir=', process.env.WORK_DIR || path.resolve('.work/dmax_superopt'));
if (!DMAX_ROOT || !fs.existsSync(path.join(DMAX_ROOT, 'dmax.js'))) {
  process.stderr.write(`worker.mjs: missing --dmax-root=<path> containing dmax.js (got ${JSON.stringify(DMAX_ROOT)})\n`);
  process.exit(2);
}
fs.mkdirSync(WORK_DIR, { recursive: true });

const req = createRequire(path.join(DMAX_ROOT, 'package.json'));
const { minify } = req('terser');
const { minifySync: oxcMinify } = req('oxc-minify');
const { JSDOM } = req('jsdom');

const ORIG_SRC = fs.readFileSync(path.join(DMAX_ROOT, 'dmax.js'), 'utf8');
const BASE_PROPS = 'isImmediate|siChangeM|clearId|taEl|readEl|evName|prPath|readPath|wch|view|own|off|_m|_j|_tx|_tr|_i|_e|_g|_q|an|isSi|isEv|isSp|mods|trig|sp';
// Strictly internal-only fields (PR #212 public-contract audited: excludes `tick|onRetry|onId|onClose`!).
const EXTRA_PROPS = 'rm|dead|ta|_f|spread|io|mq|_fv|_k|kb';

// Apply bitmask of 15 clean, dmax.naming.js-compliant semantic & mechanical transforms
function transformSource(flags) {
  let src = ORIG_SRC;

  // Always repair pre-existing `ROOTS.trig` minification hazard when present (caught by diff_fuzz.mjs!)
  src = src.replace(
    'const ROOTS = { dm: (a) => a, el: (_, e) => e, trig: (_, _2, t) => t, val: (_, _2, _3, v) => v, detail: (_, _2, _3, _4, d) => d, wc: (_, _2, _3, _4, _5, w) => w }',
    'const ROOT_FNS = [(a) => a, (_, e) => e, (_, _2, t) => t, (_, _2, _3, v) => v, (_, _2, _3, _4, d) => d, (_, _2, _3, _4, _5, w) => w]'
  );
  src = src.replace('const rf = ROOTS[r]', 'const rf = ROOT_FNS[FN_ARGS.indexOf(r)]');

  // Op 0 (1): `ensurePath` unified 3x nested object-path vivification (+ null-prototype safety)
  if (flags & 1) {
    src = src.replace(
      '    const ensureWcObj = (h) =>',
      "    const ensurePath = (o, p, n = p.length) => { for (let i = 0; i < n; ++i) o = o[p[i]] && typeof o[p[i]] === 'object' ? o[p[i]] : (o[p[i]] = noProto()); return o }\n    const ensureWcObj = (h) =>"
    );
    src = src.replace(
      /let parent = ensureWcObj\(host\)\r?\n      for \(let i = 0; i < path\.length - 1; \+\+i\) parent = parent\[path\[i\]\] && typeof parent\[path\[i\]\] === 'object' \? parent\[path\[i\]\] : \(parent\[path\[i\]\] = noProto\(\)\)\r?\n      parent\[path\.at\(-1\)\] = val/,
      'ensurePath(ensureWcObj(host), path, path.length - 1)[path.at(-1)] = val'
    );
    src = src.replace(
      "for (const seg of stat.path || NIL) parent = parent[seg] && typeof parent[seg] === 'object' ? parent[seg] : (parent[seg] = noProto())",
      'if (stat.path) parent = ensurePath(parent, stat.path)'
    );
    src = src.replace(
      /let siVal = wc \? ensureWcObj\(actualHost\) : _dm\.get\(root\), curVal = siVal, parent = siVal, d = 0, last = null\r?\n      if \(path\) \{\r?\n        if \(!path\.length\) return null\r?\n        if \(!parent \|\| typeof parent !== 'object'\) parent = siVal = wc \? \(actualHost\._wc = noProto\(\)\) : \(_dm\.set\(root, \{\}\), _dm\.get\(root\)\)\r?\n        for \(; d < path\.length - 1; \+\+d\) parent = parent\[path\[d\]\] && typeof parent\[path\[d\]\] === 'object' \? parent\[path\[d\]\] : \(parent\[path\[d\]\] = \{\}\)\r?\n        curVal = parent\[last = path\[d\]\]\r?\n      \}/,
      "let siVal = wc ? ensureWcObj(actualHost) : _dm.get(root), curVal = siVal, parent = siVal, last = null\n      if (path) {\n        if (!path.length) return null\n        if (!parent || typeof parent !== 'object') parent = siVal = wc ? (actualHost._wc = noProto()) : (_dm.set(root, curVal = noProto()), curVal)\n        parent = ensurePath(parent, path, path.length - 1)\n        curVal = parent[last = path.at(-1)]\n      }"
    );
  }

  // Op 2 (4): eliminate per-tick 6-element rest-array alloc in `tryFastFn` (fixed 6 args `(a,b,c,d,e,w)`)
  if (flags & 4) {
    src = src.replace(
      'const ev = (x, a) => x[0] ? x[1] : x[1](...a)',
      'const ev = (x,a,b,c,d,e,w) => x[0] ? x[1] : x[1](a,b,c,d,e,w)'
    );
    src = src.replace(
      ': segs.length === 1 ? (...a) => rf(...a)?.[k] : (...a) => getOpt(rf(...a), segs)',
      ': segs.length === 1 ? (a,b,c,d,e,w) => rf(a,b,c,d,e,w)?.[k] : (a,b,c,d,e,w) => getOpt(rf(a,b,c,d,e,w), segs)'
    );
    src = src.replace(
      "return [0, u ? (...a) => u === '!' ? !f(...a) : u === '!!' ? !!f(...a) : +f(...a) : f]",
      "return [0, u ? (a,b,c,d,e,w) => u === '!' ? !f(a,b,c,d,e,w) : u === '!!' ? !!f(a,b,c,d,e,w) : +f(a,b,c,d,e,w) : f]"
    );
    src = src.replace(
      "if (op === '||' || op === '??' || op === '&&') return (...x) => op === '||' ? ev(la, x) || ev(ra, x) : op === '??' ? ev(la, x) ?? ev(ra, x) : ev(la, x) && ev(ra, x)",
      "if (op === '||' || op === '??' || op === '&&') return (a,b,c,d,e,w) => op === '||' ? ev(la,a,b,c,d,e,w) || ev(ra,a,b,c,d,e,w) : op === '??' ? ev(la,a,b,c,d,e,w) ?? ev(ra,a,b,c,d,e,w) : ev(la,a,b,c,d,e,w) && ev(ra,a,b,c,d,e,w)"
    );
    src = src.replace(
      'return (...x) => applyOp(op, ev(la, x), ev(ra, x))',
      'return (a,b,c,d,e,w) => applyOp(op, ev(la,a,b,c,d,e,w), ev(ra,a,b,c,d,e,w))'
    );
    src = src.replace(
      'return (...x) => cf(...x) ? ev(ta, x) : ev(fa, x)',
      'return (a,b,c,d,e,w) => cf(a,b,c,d,e,w) ? ev(ta,a,b,c,d,e,w) : ev(fa,a,b,c,d,e,w)'
    );
  }

  // Op 3 (8): eliminate per-write `writeVal` closure in `setSiAndNotifySubs`
  if (flags & 8) {
    src = src.replace(
      /const writeVal = \(\) => \{ if \(!path\) \{ if \(wc\) actualHost\._wc = val && typeof val === 'object' \? val : noProto\(\); else _dm\.set\(root, val\) \} else parent\[last\] = val \}\r?\n      if \(!handlers \|\| !handlers\.length\) return writeVal\(\)/,
      "if (!handlers || !handlers.length) { if (!path) { if (wc) actualHost._wc = val && typeof val === 'object' ? val : noProto(); else _dm.set(root, val) } else parent[last] = val; return }"
    );
    src = src.replace(
      '      writeVal()',
      "      if (!path) { if (wc) actualHost._wc = val && typeof val === 'object' ? val : noProto(); else _dm.set(root, val) } else parent[last] = val"
    );
  }

  // Op 4 (16): hoist 4x duplicated `(globalThis.applyDmaxPatchElements || applyPatchEls)`
  if (flags & 16) {
    const marker = 'const applyPatchEls =';
    if (src.includes(marker)) {
      src = src.replace(/\(globalThis\.applyDmaxPatchElements \|\| applyPatchEls\)/g, 'runPatchEls');
      src = src.replace(
        marker,
        'const runPatchEls = (a, b, c, d) => (globalThis.applyDmaxPatchElements || applyPatchEls)(a, b, c, d)\n    ' + marker
      );
    }
  }

  // Op 5 (32): hoist 4x duplicated form-control tag check `INPUT`/`SELECT`/`TEXTAREA`
  if (flags & 32) {
    src = src.replace(
      "const getDefaultPr = (el) => { const t = el.type, n = el.tagName; return t === 'checkbox' || t === 'radio' ? 'checked' : n === 'DETAILS' ? 'open' : n === 'INPUT' || n === 'SELECT' || n === 'TEXTAREA'",
      "const isCtlTag = (t) => t === 'INPUT' || t === 'SELECT' || t === 'TEXTAREA'\n    const getDefaultPr = (el) => { const t = el.type, n = el.tagName; return t === 'checkbox' || t === 'radio' ? 'checked' : n === 'DETAILS' ? 'open' : isCtlTag(n)"
    );
    src = src.replace("n === 'INPUT' || n === 'SELECT' || n === 'TEXTAREA'", 'isCtlTag(n)');
    src = src.replace("obj.tagName === 'INPUT' || obj.tagName === 'TEXTAREA' || obj.tagName === 'SELECT'", 'isCtlTag(obj.tagName)');
    src = src.replace("tn === 'INPUT' || tn === 'SELECT' || tn === 'TEXTAREA'", 'isCtlTag(tn)');
  }

  // Op 6 (64): `toName` fast-path bypass (0 Map lookup & 0 Map leak for already-normalized strings)
  if (flags & 64) {
    src = src.replace(
      /      if \(!s\) return s\r?\n      const m = k \? _CAMELS : _KEBABS, cached = m\.get\(s\)/,
      "      if (!s || (k ? s.indexOf('-') < 0 : !/[A-Z]/.test(s))) return s\n      const m = k ? _CAMELS : _KEBABS, cached = m.get(s)"
    );
  }

  // Op 7 (128): `isObj` helper
  if (flags & 128) {
    src = src.replace(
      "const isPlainObj = (val) => !!val && typeof val === 'object' && !isArr(val)",
      'const isPlainObj = (val) => isObj(val) && !isArr(val)'
    );
    src = src.replace(/([A-Za-z_$][\w$.\[\]]*)\s*&&\s*typeof\s+\1\s*===\s*'object'/g, 'isObj($1)');
    src = src.replace(/([A-Za-z_$][\w$.\[\]]*)\s*&&\s*typeof\s+\1\s*==\s*'object'/g, 'isObj($1)');
    src = src.replace(/!([A-Za-z_$][\w$.\[\]]*)\s*\|\|\s*typeof\s+\1\s*!==\s*'object'/g, '!isObj($1)');
    src = src.replace(/!([A-Za-z_$][\w$.\[\]]*)\s*\|\|\s*typeof\s+\1\s*!=\s*'object'/g, '!isObj($1)');
    src = src.replace(/typeof\s+obj\[k\]\s*===\s*'object'\s*&&\s*obj\[k\]/g, 'isObj(obj[k])');
  }

  // Op 8 (256): `isStr` helper (avoid TDZ shadow on `dmSub` param `isStr`)
  if (flags & 256) {
    src = src.replace('isStr = typeof a === \'string\'', 'isA = typeof a === \'string\'');
    src = src.replace('isStr ? a : \'\'', 'isA ? a : \'\'');
    src = src.replace('isStr ? b : a', 'isA ? b : a');
    src = src.replace('isStr ? c : b', 'isA ? c : b');
    src = src.replace(/typeof\s+([A-Za-z_$][\w$.?]*)\s*===\s*'string'/g, 'isStr($1)');
    src = src.replace(/typeof\s+([A-Za-z_$][\w$.?]*)\s*==\s*'string'/g, 'isStr($1)');
    src = src.replace(/typeof\s+([A-Za-z_$][\w$.?]*)\s*!==\s*'string'/g, '!isStr($1)');
  }

  // Op 9 (512): `isFn` helper (skips bare globals like `requestAnimationFrame` & `CSSStyleSheet`)
  if (flags & 512) {
    src = src.replace(/typeof\s+(?!requestAnimationFrame\b|CSSStyleSheet\b)([A-Za-z_$][\w$.?]*)\s*===\s*'function'/g, 'isFn($1)');
    src = src.replace(/typeof\s+(?!requestAnimationFrame\b|CSSStyleSheet\b)([A-Za-z_$][\w$.?]*)\s*!==\s*'function'/g, '!isFn($1)');
  }

  // Inject compact helper definitions AFTER regex replacements (prevents self-recursion)
  const helpers = [];
  if (flags & 128) helpers.push("isObj = (v) => !!v && typeof v === 'object'");
  if (flags & 256) helpers.push("isStr = (v) => typeof v === 'string'");
  if (flags & 512) helpers.push("isFn = (v) => typeof v === 'function'");
  if (helpers.length) {
    src = src.replace(
      'const isNil = (v) => v === null || v === undefined',
      `const isNil = (v) => v === null || v === undefined, ${helpers.join(', ')}`
    );
  }

  // Op 10 (1024): Share `mkScript` + `walkKids` helpers
  if (flags & 1024) {
    src = src.replace(
      /const mkFn = \(args, body\) => \{\r?\n      if \(!NONCE\) return Function\(\.\.\.args, body\)\r?\n      const s = doc\.createElement\('script'\)\r?\n      s\.setAttribute\('nonce', NONCE\), s\.text = `document\.currentScript\.f=function\(\$\{args\}\)\{\$\{body\}\}`\r?\n      doc\.head\.appendChild\(s\)\.remove\(\)\r?\n      if \(!s\.f\) throw new SyntaxError\('not compiled \(syntax error or CSP nonce mismatch\)'\)\r?\n      return s\.f\r?\n    \}/,
      "const mkScript = (txt) => { const s = doc.createElement('script'); s.setAttribute('nonce', NONCE), s.text = txt, doc.head.appendChild(s).remove(); return s.f }\n    const mkFn = (args, body) => {\n      if (!NONCE) return Function(...args, body)\n      const f = mkScript(`document.currentScript.f=function(${args}){${body}}`)\n      if (!f) throw new SyntaxError('not compiled (syntax error or CSP nonce mismatch)')\n      return f\n    }"
    );
    src = src.replace(
      /const s = doc\.createElement\('script'\)\r?\n      s\.setAttribute\('nonce', NONCE\), s\.text = `document\.currentScript\.f=\[\$\{bodies\.join\(','\)\}\]`, doc\.head\.appendChild\(s\)\.remove\(\)\r?\n      if \(s\.f\) \{ let i = 0; for \(const k of keys\) cacheFn\(k, s\.f\[i\+\+\]\) \}/,
      "const fns = mkScript(`document.currentScript.f=[${bodies.join(',')}]`)\n      if (fns) { let i = 0; for (const k of keys) cacheFn(k, fns[i++]) }"
    );
    src = src.replace(
      /        if \(el\.shadowRoot\) walk\(el\.shadowRoot\)\r?\n        if \(el\.tagName !== 'TEMPLATE'\) for \(let ch = el\.firstElementChild; ch; ch = ch\.nextElementSibling\) walk\(ch\)/,
      '        walkKids(el, walk)'
    );
    src = src.replace(
      /        if \(n\.shadowRoot\) walk\(n\.shadowRoot\)\r?\n        if \(n\.tagName !== 'TEMPLATE'\) for \(let ch = n\.firstElementChild; ch; ch = ch\.nextElementSibling\) walk\(ch\)/,
      '        walkKids(n, walk)'
    );
    src = src.replace(
      '    const precompile = (roots) => {',
      "    const walkKids = (el, fn) => { if (el.shadowRoot) fn(el.shadowRoot); if (el.tagName !== 'TEMPLATE') for (let ch = el.firstElementChild; ch; ch = ch.nextElementSibling) fn(ch) }\n    const precompile = (roots) => {"
    );
  }

  // Op 11 (2048): Prune empty `_subs` buckets + eliminate outer closure in `dmCl`/`dmSh` via `bindView`
  if (flags & 2048) {
    src = src.replace(
      /      if \(i < subs\.length\) subs\[i\] = last, last\._i = i\r?\n      sub\._i = -1/,
      '      if (i < subs.length) subs[i] = last, last._i = i; else if (!subs.length) map.delete(key)\n      sub._i = -1'
    );
    src = src.replace(
      /    const bindView = \(el, dKey, dVal, it, name, apply, own = null\) => \{[\s\S]*?bindView\(el, dKey, dVal, it, 'dmSh', \(v\) => applyDisplayValue\(taEl, inline, v, mode\), taEl === el \? \(mode \? 'hidden' : 'style'\) : null\)\r?\n    \}/,
      "    const bindView = (el, dKey, dVal, it, name, taEl, a1, a2, isCl, own = null) => {\n      const mods = it[MOD], fn = !dVal ? null : dVal === 'val' ? idValFn : compileFn(dVal, dKey)\n      if (dVal && !fn) return\n      const trigs = getTrigs(it, dVal, fn)\n      if (!trigs.length) return fn && hasOnce(mods) ? (isCl ? applyClVal(a1, taEl, fn(DM, el, null, null, null, getWcObj(el))) : applyDisplayValue(taEl, a1, fn(DM, el, null, null, null, getWcObj(el)), a2)) : logErr(name + ' needs a trigger:', dKey)\n      bindTrigs(el, dKey, trigs, mods, (dm, e, t, v, d, wc) => { const rv = fn ? fn(dm, e, t, v, d, wc) : t.isSi || t.sp?.mq ? v : true; isCl ? applyClVal(a1, taEl, rv) : applyDisplayValue(taEl, a1, rv, a2) }, null, 1 | (dVal && dVal.includes('wc') ? 2 : 0), own)\n    }\n    const dmCl = (el, dKey, dVal) => {\n      const it = parseCached(dKey), adds = it[ADD], taEl = getTaFromTars(el, dKey, it[TARG])\n      if (!adds.length) return logErr('dmCl needs +class:', dKey)\n      if (taEl) bindView(el, dKey, dVal, it, 'dmCl', taEl, adds, null, 1)\n    }\n    const dmSh = (el, dKey, dVal) => {\n      const it = parseCached(dKey), mods = it[MOD], taEl = getTaFromTars(el, dKey, it[TARG])\n      if (!taEl) return\n      const mode = mods.some((m) => m.root === 'untilFound') ? 'untilFound' : mods.some((m) => m.root === 'hidden') ? 'hidden' : null\n      const inline = mode ? '' : (taEl.style.display !== 'none' && taEl.style.display || '')\n      bindView(el, dKey, dVal, it, 'dmSh', taEl, inline, mode, 0, taEl === el ? (mode ? 'hidden' : 'style') : null)\n    }"
    );
  }

  // Op 12 (4096): `setCap` shared bounded Map helper
  if (flags & 4096) {
    src = src.replace(
      'const parseCached = (dKey) => { let r = _parseCache.get(dKey); if (!r) { if (_parseCache.set(dKey, r = parse(dKey)[0]).size > 2048) _parseCache.delete(_parseCache.keys().next().value) } return r }',
      'const setCap = (m, k, v, cap) => (m.set(k, v).size > cap && m.delete(m.keys().next().value), v)\n    const parseCached = (dKey) => _parseCache.get(dKey) || setCap(_parseCache, dKey, parse(dKey)[0], 2048)'
    );
    src = src.replace(
      'const cacheFn = (key, fn) => { if (_compiledFnCache.set(key, fn).size > 1024) _compiledFnCache.delete(_compiledFnCache.keys().next().value) }',
      'const cacheFn = (key, fn) => setCap(_compiledFnCache, key, fn, 1024)'
    );
  }

  // Op 13 (8192): `selDirty` zero-closure `<select multiple>` check
  if (flags & 8192) {
    src = src.replace(
      'const defSelIdx = (c) => {',
      'const selDirty = (c) => { for (let i = 0, o; o = c.options[i]; i++) if (o.selected !== o.defaultSelected) return true; return false }\n    const defSelIdx = (c) => {'
    );
    src = src.replace(
      '!Array.prototype.some.call(c.options, (o) => o.selected !== o.defaultSelected)',
      '!selDirty(c)'
    );
  }

  // Op 14 (16384): `mkMod` internal `_mr`/`_mp` fields
  if (flags & 16384) {
    src = src.replace(
      "const mkMod = (not, root, path) => ({ not, root, path, isImmediate: root === 'immediate' ? true : root === 'notImmediate' ? false : null })",
      "const mkMod = (not, _mr, _mp) => ({ not, _mr, _mp, isImmediate: _mr === 'immediate' ? true : _mr === 'notImmediate' ? false : null })"
    );
    src = src.replace("for (const m of it[MOD]) m.root === 'persist' ? (persistMod = m) : m.root === 'session' ? (useSession = true) : m.root === 'query' ? (useQuery = m) : (badMod = true)",
      "for (const m of it[MOD]) m._mr === 'persist' ? (persistMod = m) : m._mr === 'session' ? (useSession = true) : m._mr === 'query' ? (useQuery = m) : (badMod = true)");
    src = src.replace("const sk = persistMod?.path || 'dmax'", "const sk = persistMod?._mp || 'dmax'");
    src = src.replace("useQuery.path === 'push'", "useQuery._mp === 'push'");
    src = src.replace("const r = m.root", "const r = m._mr");
    src = src.replace("else if (r === M_EL) rm.push({ s: MV_EL, r: m.path?.root || '', v: m.path?.path || NIL })",
      "else if (r === M_EL) rm.push({ s: MV_EL, r: m._mp?.root || '', v: m._mp?.path || NIL })");
    src = src.replace("else if (r === M_ATTRS) rm.push({ s: MV_ATTRS, r: m.path?.r || '', v: m.path?.v || '' })",
      "else if (r === M_ATTRS) rm.push({ s: MV_ATTRS, r: m._mp?.r || '', v: m._mp?.v || '' })");
    src = src.replace("else if (r === 'sel' || r === M_SEL_ALL) rm.push({ s: r === 'sel' ? MV_SEL : MV_SEL_ALL, v: m.path || '' })",
      "else if (r === 'sel' || r === M_SEL_ALL) rm.push({ s: r === 'sel' ? MV_SEL : MV_SEL_ALL, v: m._mp || '' })");
    src = src.replace("modPath(m.path)", "modPath(m._mp)");
    src = src.replace("const raw = m.path == null ? '' : '' + m.path", "const raw = m._mp == null ? '' : '' + m._mp");
    src = src.replace("j = m.path ?? 2", "j = m._mp ?? 2");
    src = src.replace(/resolveMPathVal\(m\.path\)/g, "resolveMPathVal(m._mp)");
    src = src.replace("const p = mod.path", "const p = mod._mp");
    src = src.replace("const mode = wm?.root || wm", "const mode = wm?._mr || wm");
    src = src.replace("wm?.path != null ? (+resolveMPathVal(wm.path, host) || 0) : 1", "wm?._mp != null ? (+resolveMPathVal(wm._mp, host) || 0) : 1");
    src = src.replace("if (m.root in WRITE_MODES) return m.path != null ? m : m.root", "if (m._mr in WRITE_MODES) return m._mp != null ? m : m._mr");
    src = src.replace("const permitVal = (m, val, n = m.root, v = resolveMPathVal(m.path))", "const permitVal = (m, val, n = m._mr, v = resolveMPathVal(m._mp))");
    src = src.replace("mods.some((m) => m.root === M_ONCE)", "mods.some((m) => m._mr === M_ONCE)");
    src = src.replace(".some((m) => m.root === 'rw')", ".some((m) => m._mr === 'rw')");
    src = src.replace(".some((m) => m.root === M_JSOS)", ".some((m) => m._mr === M_JSOS)");
    src = src.replace("mods.some((m) => m.root === 'untilFound') ? 'untilFound' : mods.some((m) => m.root === 'hidden') ? 'hidden' : null",
      "mods.some((m) => m._mr === 'untilFound') ? 'untilFound' : mods.some((m) => m._mr === 'hidden') ? 'hidden' : null");
    src = src.replace("const mr = m.root, p = m.path", "const mr = m._mr, p = m._mp");
    src = src.replace("const hPath = f.hs?.path, aPath = f.auth?.path", "const hPath = f.hs?._mp, aPath = f.auth?._mp");
    src = src.replace("const mode = htmlDomMod?.root || 'outer', hp = htmlDomMod?.path", "const mode = htmlDomMod?._mr || 'outer', hp = htmlDomMod?._mp");
    src = src.replace(".some((m) => m.root === 'spread')", ".some((m) => m._mr === 'spread')");
    src = src.replace("vt: f.vt ? (f.vt.path || true) : false", "vt: f.vt ? (f.vt._mp || true) : false");
    src = src.replace("resolveMPathVal(rMod.path)", "resolveMPathVal(rMod._mp)");
    src = src.replace("if (m.root === 'dom') { const p = isArr(m.path) ? m.path[0] : m.path", "if (m._mr === 'dom') { const p = isArr(m._mp) ? m._mp[0] : m._mp");
    src = src.replace("else if (m.root === 'noChildren' || m.root === 'children')", "else if (m._mr === 'noChildren' || m._mr === 'children')");
  }

  return src;
}

async function compileVariant(flags, stageMode, passes, quoteStyle) {
  const src = transformSource(flags);
  const normSrc = src.replace(/\r\n/g, '\n');
  const lineParts = normSrc.split('\n');
  if (lineParts[lineParts.length - 1] === '') lineParts.pop();
  const lines = lineParts.length;
  const rawBytes = Buffer.byteLength(normSrc, 'utf8');

  const input = `(() => {\n${src}\n})();`;
  let propsStr = BASE_PROPS;
  if (flags & 2) propsStr += `|${EXTRA_PROPS}`;
  if (flags & 16384) propsStr += '|_mr|_mp';
  const mangleRe = new RegExp(`^(?:${propsStr})$`);

  const terserOpts = {
    compress: {
      passes: Math.max(1, Math.min(7, passes | 0)),
      ecma: 2022,
      unsafe: true, unsafe_arrows: true, unsafe_comps: true, unsafe_math: true,
      unsafe_methods: true, unsafe_proto: true, unsafe_undefined: true,
      pure_getters: true, hoist_funs: true, keep_fargs: false
    },
    mangle: { properties: { regex: mangleRe } },
    format: { comments: false, ecma: 2022, ...(quoteStyle ? { quote_style: quoteStyle } : {}) }
  };

  let code = '';
  if (stageMode === 0) {
    const tOut = await minify(input, terserOpts);
    const oOut = oxcMinify('dmax.js', tOut.code, { compress: { target: 'es2022' }, mangle: { toplevel: true } });
    code = oOut.code;
  } else if (stageMode === 1) {
    const oOut = oxcMinify('dmax.js', input, { compress: { target: 'es2022' }, mangle: { toplevel: true } });
    const tOut = await minify(oOut.code, terserOpts);
    code = oOut.code ? tOut.code : '';
  } else {
    const o1 = oxcMinify('dmax.js', input, { compress: { target: 'es2022' }, mangle: { toplevel: true } });
    const tOut = await minify(o1.code, terserOpts);
    const o2 = oxcMinify('dmax.js', tOut.code, { compress: { target: 'es2022' }, mangle: { toplevel: true } });
    code = o2.code;
  }

  new vm.Script(code);
  const minBuf = Buffer.from(code + '\n');
  const gzBuf = zlib.gzipSync(minBuf, { level: 9 });
  const brBuf = zlib.brotliCompressSync(minBuf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } });
  return { src, code, lines, rawBytes, minBuf, gzLen: gzBuf.length, brLen: brBuf.length };
}

const DIFF_EXPRS = [
  "dm.count > 10 ? 'hi' : 'lo'",
  "dm.count + 'px'",
  "!dm.flag",
  "!!dm.count",
  "+dm.strNum",
  "dm.count === 5 || dm.flag",
  "dm.count >= 12 && !dm.flag",
  "dm.missing ?? 'fb'",
  "dm.nested?.a ?? 99",
  "dm.count * 2",
  "dm.count - 3",
  "val + '!'"
];

let GOLDEN_SIG = null;

function runWorkloads(code, scale = 1, checkDiff = true) {
  let html = '<!doctype html><html><body><div id="sigs">';
  for (let i = 0; i < 48; i++) {
    const expr = DIFF_EXPRS[i % DIFF_EXPRS.length];
    html += `<div id="s${i}" data-m-ex:.text-content@count@flag@str-num@nested="${expr}"></div>`;
  }
  html += '</div><div id="boot">';
  for (let i = 0; i < 120; i++) {
    html += `<span id="b${i}" data-m-cl+active@flag data-m-sh@flag data-m-ex:.title@count="dm.count + 'x'"></span>`;
  }
  html += '</div><table id="tbl"><tbody id="tb">';
  for (let i = 0; i < 40; i++) {
    html += `<tr id="r${i}"><td>${i}</td><td>v0</td></tr>`;
  }
  html += '</tbody></table></body></html>';

  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'http://localhost/' });
  try {
    const win = dom.window;
    win.dmNoAutoScan = true;
    win.eval(code);

    win.dmScan(win.document.body);
    win.dmSet('flag', false);
    win.dmSet('strNum', '42');
    win.dmSet('nested', { a: 7 });
    win.dmSet('count', 12);

    if (checkDiff) {
      let sig = '';
      for (let i = 0; i < 12; i++) sig += win.document.getElementById('s' + i).textContent + '|';
      win.dmSet('flag', true);
      win.dmSet('count', 5);
      for (let i = 0; i < 12; i++) sig += win.document.getElementById('s' + i).textContent + '|';
      const rows = Array.from({ length: 40 }, (_, i) =>
        i === 20 ? `<tr id="r20"><td>20</td><td>CHANGED</td></tr>` : `<tr id="r${i}"><td>${i}</td><td>v0</td></tr>`
      ).join('');
      win.applyDmaxPatchElements(`<tbody id="tb">${rows}</tbody>`);
      sig += win.document.getElementById('r20').textContent + '|' + win.document.getElementById('b0').className;
      if (GOLDEN_SIG === null) GOLDEN_SIG = sig;
      else if (sig !== GOLDEN_SIG) return { ok: false, err: 'diff_mismatch' };
    }

    const sigIters = Math.round(1200 * scale);
    const morphIters = Math.round(60 * scale);
    for (let i = 0; i < Math.round(120 * scale); i++) {
      win.dmSet('count', i & 31);
      if ((i & 7) === 0) win.dmSet('flag', (i & 8) !== 0);
    }

    const mkRows = (v) => '<tbody id="tb">' + Array.from({ length: 40 }, (_, i) =>
      i === 20 ? `<tr id="r20"><td>20</td><td>${v}</td></tr>` : `<tr id="r${i}"><td>${i}</td><td>v0</td></tr>`
    ).join('') + '</tbody>';
    const patchA = mkRows('A'), patchB = mkRows('B');

    if (global.gc) global.gc();
    const h0 = process.memoryUsage().heapUsed;
    const t0 = performance.now();
    for (let i = 0; i < sigIters; i++) {
      win.dmSet('count', i & 31);
      if ((i & 15) === 0) win.dmSet('flag', (i & 16) !== 0);
    }
    for (let m = 0; m < morphIters; m++) {
      win.applyDmaxPatchElements((m & 1) === 0 ? patchA : patchB);
    }
    const dtUs = (performance.now() - t0) * 1000.0;
    const h1 = process.memoryUsage().heapUsed;
    const allocB = Math.max(0, h1 - h0);
    return { ok: true, dtUs, allocB };
  } finally {
    dom.window.close();
  }
}

const cache = new Map();
async function getCompiled(flags, stageMode, passes, quoteStyle) {
  const key = `${flags}:${stageMode}:${passes}:${quoteStyle}`;
  if (cache.has(key)) return cache.get(key);
  const res = await compileVariant(flags, stageMode, passes, quoteStyle);
  cache.set(key, res);
  return res;
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
;(async () => {
  for await (const line of rl) {
    const parts = line.trim().split(/\s+/);
    const cmd = parts[0];
    try {
      if (cmd === 'EVAL') {
        const flags = +parts[1], stageMode = +parts[2], passes = +parts[3], qStyle = +parts[4], benchScale = +parts[5];
        const res = await getCompiled(flags, stageMode, passes, qStyle);
        fs.writeFileSync(path.join(WORK_DIR, 'cand_latest.min.js'), res.minBuf);
        fs.writeFileSync(path.join(WORK_DIR, 'cand_latest.src.js'), res.src);
        const b = runWorkloads(res.code, benchScale > 0 ? benchScale : 0.35, true);
        if (!b.ok) { process.stdout.write(`ERR ${b.err}\n`); continue; }
        process.stdout.write(`OK ${res.lines} ${res.rawBytes} ${res.minBuf.length} ${res.gzLen} ${res.brLen} ${b.dtUs.toFixed(1)} ${b.allocB}\n`);
      } else if (cmd === 'BENCH_PAIR') {
        const fa = +parts[1], sa = +parts[2], pa = +parts[3], qa = +parts[4];
        const fb = +parts[5], sb = +parts[6], pb = +parts[7], qb = +parts[8];
        const nPairs = +parts[9];
        const ra = await getCompiled(fa, sa, pa, qa);
        const rb = await getCompiled(fb, sb, pb, qb);
        const out = [];
        for (let p = 0; p < nPairs; p++) {
          let ba, bb;
          if ((p & 1) === 0) {
            ba = runWorkloads(ra.code, 1, false);
            bb = runWorkloads(rb.code, 1, false);
          } else {
            bb = runWorkloads(rb.code, 1, false);
            ba = runWorkloads(ra.code, 1, false);
          }
          out.push(`${ba.dtUs.toFixed(1)},${bb.dtUs.toFixed(1)},${ba.allocB},${bb.allocB}`);
        }
        process.stdout.write(`PAIR ${out.join(' ')}\n`);
      } else if (cmd === 'WRITE_WINNER') {
        const flags = +parts[1], stageMode = +parts[2], passes = +parts[3], qStyle = +parts[4];
        const res = await getCompiled(flags, stageMode, passes, qStyle);
        fs.writeFileSync(path.join(WORK_DIR, 'winner.src.js'), res.src);
        fs.writeFileSync(path.join(WORK_DIR, 'winner.min.js'), res.minBuf);
        process.stdout.write(`WROTE ${res.lines} ${res.rawBytes} ${res.minBuf.length} ${res.gzLen} ${res.brLen}\n`);
      } else if (cmd === 'QUIT') {
        process.stdout.write('BYE\n');
        process.exit(0);
      } else {
        process.stdout.write('ERR unknown_cmd\n');
      }
    } catch (e) {
      process.stdout.write(`ERR ${(e && e.message ? e.message : String(e)).replace(/\s+/g, '_')}\n`);
    }
  }
})();
