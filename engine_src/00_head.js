/*!
 * 反诈链接体检 · 检测引擎（JS 版）v2.2.0
 * 这是 linkguard_core（Python）的逐行移植：library.py / rules.py / score.py / analyzer.py / message.py。
 * 完全离线运行，不联网、不上传任何内容。与 Python 版的一致性由 tests/parity 对拍验证。
 * 用法：浏览器里先加载 lg-data.js（定义 LG_DATA），再加载本文件，调用 LinkGuard.checkMessage(text)。
 *       Node 里：const LG = require('./engine.js'); LG.init(data); LG.checkMessage(text)
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.LinkGuard = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ════════════════ Python 语义辅助 ════════════════
  var WS = '\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
  var WS_ONE = new RegExp('^[' + WS + ']$');
  var WS_ANY = new RegExp('[' + WS + ']');

  function cps(s) { return Array.from(s); }
  function cpLen(s) { var n = 0; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) { var d = s.charCodeAt(i + 1); if (d >= 0xDC00 && d <= 0xDFFF) i++; } n++; } return n; }
  function cpSlice(s, a, b) { if (/[\uD800-\uDFFF]/.test(s)) return cps(s).slice(a, b).join(''); return s.slice(a, b); }
  function strip(s, chars) {
    var a = 0, b = s.length;
    var has = chars == null ? function (c) { return WS_ONE.test(c); } : function (c) { return chars.indexOf(c) >= 0; };
    while (a < b && has(s[a])) a++;
    while (b > a && has(s[b - 1])) b--;
    return s.slice(a, b);
  }
  function lstrip(s, chars) { var a = 0; while (a < s.length && chars.indexOf(s[a]) >= 0) a++; return s.slice(a); }
  function rstrip(s, chars) { var b = s.length; while (b > 0 && chars.indexOf(s[b - 1]) >= 0) b--; return s.slice(0, b); }
  function isAscii(s) { return /^[\x00-\x7f]*$/.test(s); }
  function isDigits(s) { return /^[0-9]+$/.test(s); }
  function isPyDigit(s) { return s.length > 0 && /^[\p{Nd}\u00b2\u00b3\u00b9\u2070\u2074-\u2079\u2080-\u2089]+$/u.test(s); }
  function isAlpha(s) { return s.length > 0 && /^\p{L}+$/u.test(s); }
  function isAlnumAscii(s) { return /^[A-Za-z0-9]+$/.test(s); }
  function startsWith(s, p) { return s.slice(0, p.length) === p; }
  function endsWith(s, p) { return p.length <= s.length && s.slice(s.length - p.length) === p; }
  function count(s, sub) { if (!sub) return s.length + 1; var n = 0, i = 0; while ((i = s.indexOf(sub, i)) >= 0) { n++; i += sub.length; } return n; }
  function replaceAll(s, a, b) { return s.split(a).join(b); }
  function replaceOnce(s, a, b) { var i = s.indexOf(a); return i < 0 ? s : s.slice(0, i) + b + s.slice(i + a.length); }
  function split1(s, sep) { var i = s.indexOf(sep); return i < 0 ? [s] : [s.slice(0, i), s.slice(i + sep.length)]; }
  function rsplit1(s, sep) { var i = s.lastIndexOf(sep); return i < 0 ? [s] : [s.slice(0, i), s.slice(i + sep.length)]; }
  function splitMax(s, sep, max) { var out = [], rest = s; while (out.length < max) { var i = rest.indexOf(sep); if (i < 0) break; out.push(rest.slice(0, i)); rest = rest.slice(i + sep.length); } out.push(rest); return out; }
  function lastPart(s, sep) { var i = s.lastIndexOf(sep); return i < 0 ? s : s.slice(i + sep.length); }
  function afterFirst(s, sep) { var i = s.indexOf(sep); return i < 0 ? s : s.slice(i + sep.length); }
  function floorDiv(a, b) { return Math.floor(a / b); }
  function maxBy(arr, key) { var best = arr[0], bk = key(best); for (var i = 1; i < arr.length; i++) { var k = key(arr[i]); if (k > bk) { bk = k; best = arr[i]; } } return best; }
  function sortBy(arr, key) { return arr.map(function (x, i) { return [key(x), i, x]; }).sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; }).map(function (t) { return t[2]; }); }
  function inArr(arr, x) { return arr.indexOf(x) >= 0; }
  function has(obj, k) { return Object.prototype.hasOwnProperty.call(obj, k); }
  var _dec = (typeof TextDecoder !== 'undefined') ? new TextDecoder('utf-8', { ignoreBOM: true }) : null;
  function unquote(s) {
    // 与 urllib.parse.unquote(errors='replace') 一致
    if (s.indexOf('%') < 0) return s;
    return s.replace(/[\x00-\x7f]+/g, function (chunk) {
      if (chunk.indexOf('%') < 0) return chunk;
      var bytes = [];
      for (var i = 0; i < chunk.length; i++) {
        var c = chunk.charCodeAt(i);
        if (c === 37 && /^[0-9a-fA-F]{2}$/.test(chunk.slice(i + 1, i + 3))) { bytes.push(parseInt(chunk.slice(i + 1, i + 3), 16)); i += 2; }
        else bytes.push(c);
      }
      return _dec.decode(new Uint8Array(bytes));
    });
  }
  function nfkc(s) { return (s || '').normalize('NFKC'); }
