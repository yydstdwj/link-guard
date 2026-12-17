// 用 JS 引擎跑同一份语料，与 py_out.json 逐字段比对（全部字段，含理由文案、标签、命中、嵌套跳转报告）。
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const HERE = __dirname;
const ROOT = path.resolve(HERE, '..', '..');
const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'web/assets/lg-data.js'), 'utf8'), ctx);
const LG = require(path.join(ROOT, 'web/assets/engine.js'));
LG.init(JSON.parse(JSON.stringify(ctx.window.LG_DATA)));

function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === 'object') { const o = {}; Object.keys(v).sort().forEach(k => { o[k] = canon(v[k]); }); return o; }
  return v;
}
function firstDiff(a, b, p) {
  if (JSON.stringify(a) === JSON.stringify(b)) return null;
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of keys) { const d = firstDiff(a[k], b[k], p + '.' + k); if (d) return d; }
  }
  return p + ': py=' + String(JSON.stringify(a)).slice(0, 200) + ' js=' + String(JSON.stringify(b)).slice(0, 200);
}
const corpus = JSON.parse(fs.readFileSync(path.join(HERE, 'corpus.json'), 'utf8'));
const py = JSON.parse(fs.readFileSync(path.join(HERE, 'py_out.json'), 'utf8'));
let bad = 0, lvBad = 0; const out = [];
const t0 = Date.now();
corpus.links.forEach((x, i) => {
  const j = canon(LG.analyzeLink(x.u, x.t)), p = canon(py.links[i]);
  const d = firstDiff(p, j, 'link');
  if (d) { bad++; if (p.level !== j.level) lvBad++; if (out.length < 40) out.push(JSON.stringify(x.u) + '\n    ' + d); }
});
corpus.messages.forEach((t, i) => {
  const j = canon(LG.checkMessage(t)), p = canon(py.messages[i]);
  const d = firstDiff(p, j, 'msg');
  if (d) { bad++; if (p.level !== j.level) lvBad++; if (out.length < 40) out.push(JSON.stringify(t).slice(0, 120) + '\n    ' + d); }
});
const n = corpus.links.length + corpus.messages.length;
console.log(out.join('\n'));
console.log(`parity: ${n - bad}/${n} identical (links ${corpus.links.length}, messages ${corpus.messages.length}); level mismatches ${lvBad}; js time ${Date.now() - t0}ms`);
process.exit(bad ? 1 : 0);
