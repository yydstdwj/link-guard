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

  // ════════════════ IDNA 2003（与 Python encodings.idna 一致） ════════════════
  var IDNA = { b1: [], b2: {}, prohibited: [], d1: [], d2: [] };
  function inRanges(cp, rs) { var lo = 0, hi = rs.length - 1; while (lo <= hi) { var m = (lo + hi) >> 1; if (cp < rs[m][0]) hi = m - 1; else if (cp > rs[m][1]) lo = m + 1; else return true; } return false; }
  function nameprep(label) {
    var out = '', arr = cps(label);
    for (var i = 0; i < arr.length; i++) {
      var cp = arr[i].codePointAt(0);
      if (inRanges(cp, IDNA.b1)) continue;
      var m = IDNA.b2[cp];
      out += (m !== undefined) ? m : arr[i];
    }
    out = out.normalize('NFKC');
    var cs = cps(out);
    for (var j = 0; j < cs.length; j++) if (inRanges(cs[j].codePointAt(0), IDNA.prohibited)) throw new Error('idna prohibited');
    var ral = cs.map(function (c) { return inRanges(c.codePointAt(0), IDNA.d1); });
    if (ral.some(Boolean)) {
      for (var k = 0; k < cs.length; k++) if (inRanges(cs[k].codePointAt(0), IDNA.d2)) throw new Error('bidi 2');
      if (!ral[0] || !ral[ral.length - 1]) throw new Error('bidi 3');
    }
    return out;
  }
  function adapt(delta, first, numchars) {
    delta = first ? floorDiv(delta, 700) : floorDiv(delta, 2);
    delta += floorDiv(delta, numchars);
    var k = 0;
    while (delta > 455) { delta = floorDiv(delta, 35); k += 36; }
    return k + floorDiv(36 * delta, delta + 38);
  }
  function punyEncode(input) {
    var arr = cps(input).map(function (c) { return c.codePointAt(0); });
    var basic = arr.filter(function (c) { return c < 0x80; });
    var out = basic.map(function (c) { return String.fromCharCode(c); }).join('');
    var h = basic.length, b = basic.length;
    if (b > 0) out += '-';
    var n = 0x80, delta = 0, bias = 72;
    function digit(d) { return String.fromCharCode(d < 26 ? 97 + d : 22 + d); }
    while (h < arr.length) {
      var m = Infinity;
      for (var a = 0; a < arr.length; a++) if (arr[a] >= n && arr[a] < m) m = arr[a];
      delta += (m - n) * (h + 1);
      n = m;
      for (var i = 0; i < arr.length; i++) {
        var c = arr[i];
        if (c < n) delta++;
        if (c === n) {
          var q = delta;
          for (var k = 36; ; k += 36) {
            var t = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias);
            if (q < t) break;
            out += digit(t + (q - t) % (36 - t));
            q = floorDiv(q - t, 36 - t);
          }
          out += digit(q);
          bias = adapt(delta, h === b, h + 1);
          delta = 0;
          h++;
        }
      }
      delta++; n++;
    }
    return out;
  }
  function punyDecode(text) {
    // 与 CPython encodings/punycode.py 相同的流程
    var pos = text.lastIndexOf('-');
    var base, ext;
    if (pos === -1) { base = []; ext = text.toUpperCase(); }
    else { base = cps(text.slice(0, pos)); ext = text.slice(pos + 1).toUpperCase(); }
    var ch = 0x80, p = -1, bias = 72, extpos = 0;
    while (extpos < ext.length) {
      var start = extpos, result = 0, w = 1, j = 0;
      for (;;) {
        if (extpos >= ext.length) throw new Error('incomplete punycode');
        var c = ext.charCodeAt(extpos); extpos++;
        var dg;
        if (c >= 0x41 && c <= 0x5A) dg = c - 0x41; else if (c >= 0x30 && c <= 0x39) dg = c - 22; else throw new Error('bad punycode');
        var t = 36 * (j + 1) - bias; t = t < 1 ? 1 : (t > 26 ? 26 : t);
        result += dg * w;
        if (dg < t) break;
        w = w * (36 - t); j++;
      }
      var delta = result;
      p += delta + 1;
      ch += floorDiv(p, base.length + 1);
      if (ch > 0x10FFFF) throw new Error('bad char');
      p = p % (base.length + 1);
      base.splice(p, 0, String.fromCodePoint(ch));
      bias = adapt(delta, start === 0, base.length);
    }
    return base.join('');
  }
  function toASCII(label) {
    if (isAscii(label)) { if (label.length > 0 && label.length < 64) return label; throw new Error('label len'); }
    label = nameprep(label);
    if (isAscii(label)) { if (label.length > 0 && label.length < 64) return label; throw new Error('label len'); }
    if (startsWith(label.toLowerCase(), 'xn--')) throw new Error('ace prefix');
    var a = 'xn--' + punyEncode(label);
    if (a.length < 64) return a;
    throw new Error('label too long');
  }
  function toUnicode(label) {
    if (label.length > 1024) throw new Error('too long');
    if (!isAscii(label)) { label = nameprep(label); if (!isAscii(label)) throw new Error('bad'); }
    if (!startsWith(label.toLowerCase(), 'xn--')) return label;
    var res = punyDecode(label.slice(4));
    var l2 = toASCII(res);
    if (label.toLowerCase() !== l2) throw new Error('roundtrip');
    return res;
  }

  // ════════════════ IP 地址（与 Python ipaddress 一致） ════════════════
  function parseV4(s) {
    if (!s || s.indexOf('/') >= 0) return null;
    var parts = s.split('.');
    if (parts.length !== 4) return null;
    var vals = [];
    for (var i = 0; i < 4; i++) {
      var o = parts[i];
      if (!/^[0-9]+$/.test(o) || o.length > 3) return null;
      if (o !== '0' && o[0] === '0') return null;
      var v = parseInt(o, 10); if (v > 255) return null; vals.push(v);
    }
    return vals;
  }
  function parseV6(s) {
    if (!s || s.indexOf('/') >= 0) return null;
    var scope = null, pi = s.indexOf('%');
    if (pi >= 0) { scope = s.slice(pi + 1); s = s.slice(0, pi); if (!scope || scope.indexOf('%') >= 0) return null; }
    if (!s || s.length > 45) return null;
    var parts = splitMax(s, ':', 9);
    if (parts.length < 3) return null;
    if (parts[parts.length - 1].indexOf('.') >= 0) {
      var v4 = parseV4(parts.pop());
      if (!v4) return null;
      parts.push(((v4[0] << 8) | v4[1]).toString(16));
      parts.push(((v4[2] << 8) | v4[3]).toString(16));
    }
    if (parts.length > 9) return null;
    var skip = null;
    for (var i = 1; i < parts.length - 1; i++) { if (!parts[i]) { if (skip !== null) return null; skip = i; } }
    var hi, lo, skipped;
    if (skip !== null) {
      hi = skip; lo = parts.length - skip - 1;
      if (!parts[0]) { hi -= 1; if (hi) return null; }
      if (!parts[parts.length - 1]) { lo -= 1; if (lo) return null; }
      skipped = 8 - (hi + lo);
      if (skipped < 1) return null;
    } else {
      if (parts.length !== 8 || !parts[0] || !parts[parts.length - 1]) return null;
      hi = parts.length; lo = 0; skipped = 0;
    }
    var hex = [];
    function ph(x) { if (!/^[0-9a-fA-F]+$/.test(x) || x.length > 4) throw 0; return parseInt(x, 16); }
    try {
      for (var a = 0; a < hi; a++) hex.push(ph(parts[a]));
      for (var z = 0; z < skipped; z++) hex.push(0);
      for (var b = parts.length - lo; b < parts.length; b++) hex.push(ph(parts[b]));
    } catch (e) { return null; }
    return { h: hex, scope: scope };
  }
  function v6str(ip) {
    var h = ip.h, str;
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
      str = '::ffff:' + [h[6] >> 8, h[6] & 255, h[7] >> 8, h[7] & 255].join('.');
    } else {
      var hx = h.map(function (x) { return x.toString(16); });
      var bs = -1, bl = 0, cs = -1, cl = 0;
      for (var i = 0; i < hx.length; i++) {
        if (hx[i] === '0') { cl++; if (cs === -1) cs = i; if (cl > bl) { bl = cl; bs = cs; } }
        else { cl = 0; cs = -1; }
      }
      if (bl > 1) {
        var be = bs + bl;
        if (be === hx.length) hx.push('');
        hx.splice(bs, bl, '');
        if (bs === 0) hx.unshift('');
      }
      str = hx.join(':');
    }
    return ip.scope ? str + '%' + ip.scope : str;
  }
  function ipAddress(s) { // Python ipaddress.ip_address(str) -> [规范字符串, 版本, 原始值] | null
    var v4 = parseV4(s); if (v4) return [v4.join('.'), 4, v4];
    var v6 = parseV6(s); if (v6) return [v6str(v6), 6, v6];
    return null;
  }
  function intToV4(n) { return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.'); }
  function parseIp(host) {
    var h = strip(host, '[]');
    if (endsWith(h, '.') && host.indexOf(':') < 0) h = h.slice(0, -1);  // 对应 Python：末尾的点
    if (host.indexOf(':') >= 0 || startsWith(host, '[')) {
      var r = ipAddress(h);
      return r ? [r[0], 'ipv6'] : [null, null];
    }
    var r4 = ipAddress(h);
    if (r4) return [r4[0], 'ipv4'];
    if (/^[0-9]{8,10}$/.test(h)) { var n = parseInt(h, 10); if (n <= 0xFFFFFFFF) return [intToV4(n), 'ipv4-int']; }
    if (/^0x[0-9a-f]{1,8}$/i.test(h)) return [intToV4(parseInt(h.slice(2), 16)), 'ipv4-hex'];
    var parts = h.split('.');
    if (parts.length === 4 && parts.every(function (p) { return /^(?:0x[0-9a-f]+|0[0-7]*|[0-9]+)$/i.test(p); })) {
      var vals = parts.map(function (p) { return p.toLowerCase().slice(0, 2) === '0x' ? parseInt(p.slice(2), 16) : ((p[0] === '0' && p.length > 1) ? parseInt(p, 8) : parseInt(p, 10)); });
      if (vals.every(function (v) { return v >= 0 && v <= 255; }) && parts.some(function (p) { return p.toLowerCase().slice(0, 2) === '0x' || (p[0] === '0' && p.length > 1); })) return [vals.join('.'), 'ipv4-obf'];
    }
    return [null, null];
  }
  function parseIpShort(host) {  // 对应 Python _parse_ip_short（WHATWG 1～3 段简写 IPv4）
    var h = strip(host, ' ').toLowerCase();
    if (endsWith(h, '.')) h = h.slice(0, -1);
    var parts = h.split('.');
    if (parts.length < 1 || parts.length > 4) return null;
    var vals = [];
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (/^0x[0-9a-f]*$/.test(p)) vals.push(parseInt(p.slice(2) || '0', 16));
      else if (/^0[0-7]+$/.test(p)) vals.push(parseInt(p, 8));
      else if (/^(?:0|[1-9][0-9]*)$/.test(p)) vals.push(parseInt(p, 10));
      else return null;
    }
    for (var j = 0; j < vals.length - 1; j++) if (vals[j] > 255) return null;
    var last = vals[vals.length - 1];
    if (!(last < Math.pow(256, 5 - vals.length))) return null;
    var n = last;
    for (var k = 0; k < vals.length - 1; k++) n += vals[k] * Math.pow(256, 3 - k);
    return intToV4(n);
  }
  function ipClass(ip) {
    var r = ipAddress(ip);
    if (!r) return 'public';
    if (r[1] === 4) {
      var v = r[2], n = ((v[0] * 256 + v[1]) * 256 + v[2]) * 256 + v[3];
      var nets = [[0x0A000000, 8], [0xAC100000, 12], [0xC0A80000, 16], [0x7F000000, 8], [0xA9FE0000, 16], [0x64400000, 10], [0, 8]];
      for (var i = 0; i < nets.length; i++) { var size = Math.pow(2, 32 - nets[i][1]); if (Math.floor(n / size) === Math.floor(nets[i][0] / size)) return 'private'; }
      return 'public';
    }
    var h = r[2].h;
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {  // ::ffff:a.b.c.d
      return ipClass([h[6] >> 8, h[6] & 255, h[7] >> 8, h[7] & 255].join('.'));
    }
    if (h.every(function (x, i) { return i < 7 ? x === 0 : x === 1; })) return 'private';
    if ((h[0] & 0xFE00) === 0xFC00) return 'private';
    if ((h[0] & 0xFFC0) === 0xFE80) return 'private';
    return 'public';
  }

  // ════════════════ rules.py ════════════════
  // v2.1.0：规则常量不再写死在这里，统一来自 linkguard_core/data/rules.json（与 Python 共用），由 init() 调 applyRules() 填入
  var RULES = null, RISKY_KEYWORDS = [], SCHOOL_KEYWORDS = [], HIGH_RISK_TLDS = [], CN_TLDS = [], TWO_LEVEL_TLDS = [], BRANDS = [], OFFICIAL_DOMAINS = [],
    WEIGHTS = {}, RULE_ORDER = [], CAT_WEIGHTS = {}, PINYIN_BAIT = new Set(), SHORT_BRAND_MAX_LEN = 3, SHORT_BRAND_AFFIXES = new Set(), PLAIN_SUBDOMAIN_PREFIXES = [], MULTI_SUFFIXES = [], KNOWN_TLDS = [], EDU_RE = /(?!)/, ACTION_RE = /(?!)/g, NEG_RE = /(?!)/;
  function reAlt(words, flags) { return new RegExp('(' + words.map(function (w) { return w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }).join('|') + ')', flags || ''); }
  function applyRules(r) {
    if (!r || !r.risky_keywords) throw new Error('LG_DATA 缺少 rules（请运行 python3 tools/build_web.py）');
    RULES = r;
    SCHOOL_KEYWORDS = r.school_keywords.slice();
    RISKY_KEYWORDS = r.risky_keywords.concat(r.school_keywords);
    HIGH_RISK_TLDS = r.high_risk_tlds.slice(); CN_TLDS = r.cn_tlds.slice(); TWO_LEVEL_TLDS = r.two_level_tlds.slice();
    BRANDS = r.brands.map(function (b) { return [b[0], b[1]]; });
    OFFICIAL_DOMAINS = r.official_domains.slice();
    WEIGHTS = JSON.parse(JSON.stringify(r.weights)); RULE_ORDER = r.rule_order.slice();
    CAT_WEIGHTS = JSON.parse(JSON.stringify(r.cat_weights));
    PINYIN_BAIT = new Set(r.pinyin_bait);
    SHORT_BRAND_MAX_LEN = r.short_brand_max_len; SHORT_BRAND_AFFIXES = new Set(r.short_brand_affixes); PLAIN_SUBDOMAIN_PREFIXES = r.plain_subdomain_prefixes.slice();
    MULTI_SUFFIXES = r.multi_suffixes.slice(); KNOWN_TLDS = r.known_tlds.slice();
    EDU_RE = reAlt(r.edu_words); ACTION_RE = reAlt(r.action_words, 'g'); NEG_RE = reAlt(r.neg_words);
  }
  // 供 tests/test_rules_shared.py 检查：把 JS 里实际生效的常量按 rules.json 的结构导出
  function rulesSnapshot() {
    var sorted = function (a) { return Array.from(a).sort(); };
    return {
      risky_keywords: RISKY_KEYWORDS.slice(0, RISKY_KEYWORDS.length - SCHOOL_KEYWORDS.length), school_keywords: SCHOOL_KEYWORDS.slice(),
      high_risk_tlds: HIGH_RISK_TLDS.slice(), cn_tlds: CN_TLDS.slice(), two_level_tlds: TWO_LEVEL_TLDS.slice(),
      brands: BRANDS.map(function (b) { return [b[0], b[1]]; }), official_domains: sorted(OFFICIAL_DOMAINS),
      weights: WEIGHTS, rule_order: RULE_ORDER.slice(), cat_weights: CAT_WEIGHTS, pinyin_bait: sorted(PINYIN_BAIT),
      short_brand_max_len: SHORT_BRAND_MAX_LEN, short_brand_affixes: sorted(SHORT_BRAND_AFFIXES), plain_subdomain_prefixes: PLAIN_SUBDOMAIN_PREFIXES.slice(),
      multi_suffixes: sorted(MULTI_SUFFIXES), known_tlds: sorted(KNOWN_TLDS),
      edu_re: EDU_RE.source, action_re: ACTION_RE.source, neg_re: NEG_RE.source
    };
  }
  function isOfficial(domain) {
    var d = rstrip(strip((domain || '').toLowerCase()), '.');
    if (!d) return false;
    if (inArr(OFFICIAL_DOMAINS, d)) return true;
    return OFFICIAL_DOMAINS.some(function (o) { return endsWith(d, '.' + o); });
  }

  // ════════════════ score.py ════════════════
  var HINTS = {
    high: '该链接符合已知诈骗或引流站点的多项特征。请不要点击、不要登录、不要转账，不要提供验证码。',
    suspicious: '该链接存在若干可疑特征。请先停下来：不要注册、不要充值、不要提供任何个人信息。',
    unknown: '未命中已知风险特征，但这不代表可以放心，陌生链接请自行核实。'
  };
  function splitTld(domain) {
    var parts = domain.split('.');
    if (parts.length < 2) return { label: domain, tld: '', sld: domain };
    var last2 = parts.slice(-2).join('.');
    if (inArr(TWO_LEVEL_TLDS, last2)) {
      var label = parts.slice(0, -2).join('.');
      return { label: label, tld: last2, sld: parts.length >= 3 ? parts[parts.length - 3] : label };
    }
    return { label: parts.slice(0, -1).join('.'), tld: parts[parts.length - 1], sld: parts[parts.length - 2] };
  }
  // v2.1.0（F17）：<=3 字母的品牌词按词块匹配；（F18）长度/层级去掉 www 前缀
  function affixOk(rest) { return PINYIN_BAIT.has(rest) || SHORT_BRAND_AFFIXES.has(rest) || (rest.length >= 3 && inArr(RISKY_KEYWORDS, rest)); }
  function shortBrandHit(word, tokens) {
    for (var i = 0; i < tokens.length; i++) {
      var t = tokens[i];
      if (t === word) return true;
      if (t.length > word.length) {
        if (t.slice(0, word.length) === word && affixOk(t.slice(word.length))) return true;
        if (t.slice(t.length - word.length) === word && affixOk(t.slice(0, t.length - word.length))) return true;
      }
    }
    return false;
  }
  function buildContext(domain) {
    var ctx = { domain: domain, hit_keywords: [], imitation_brand: null, hyphen_count: 0, digit_count: 0, label_length: 0, tld: '', sld: '', dot_count: 0, sub_count: 0 };
    if (!domain) return ctx;
    if (/^\p{Nd}{1,3}(?:\.\p{Nd}{1,3}){3}$/u.test(domain)) { ctx.tld = 'ip'; ctx.sld = domain; return ctx; }
    ctx.dot_count = count(domain, '.');
    var parts = splitTld(domain);
    ctx.tld = parts.tld; ctx.sld = parts.sld;
    var label = parts.label.toLowerCase();
    var coreParts = label.split('.');
    if (coreParts.length > 1 && inArr(PLAIN_SUBDOMAIN_PREFIXES, coreParts[0])) coreParts = coreParts.slice(1);
    ctx.sub_count = coreParts.length - 1;
    ctx.label_length = Math.max.apply(null, coreParts.map(cpLen));
    ctx.hyphen_count = count(label, '-');
    ctx.digit_count = (label.match(/[0-9]/g) || []).length;
    var tokens = label.split(/[-0-9.]+/).filter(Boolean);
    var hits = [];
    RISKY_KEYWORDS.forEach(function (kw) {
      if (kw.length < 3) { if (inArr(tokens, kw) && !inArr(hits, kw)) hits.push(kw); }
      else if (label.indexOf(kw) >= 0 && !inArr(hits, kw)) hits.push(kw);
    });
    tokens.forEach(function (t) { RISKY_KEYWORDS.forEach(function (kw) { if (kw.length >= 4 && t.indexOf(kw) >= 0 && !inArr(hits, kw)) hits.push(kw); }); });
    ctx.hit_keywords = hits;
    if (!isOfficial(domain)) {
      for (var i = 0; i < BRANDS.length; i++) {
        var b = BRANDS[i];
        if (b[0] === 'gov') {
          if ((shortBrandHit('gov', tokens) || /(zhengwu|zhengfu)/.test(label)) && !endsWith(domain, '.gov.cn')) { ctx.imitation_brand = b[1]; break; }
          continue;
        }
        if (/^[a-z]+$/.test(b[0]) && b[0].length <= SHORT_BRAND_MAX_LEN) {
          if (shortBrandHit(b[0], tokens)) { ctx.imitation_brand = b[1]; break; }
          continue;
        }
        if (label.indexOf(b[0]) >= 0) { ctx.imitation_brand = b[1]; break; }
      }
    }
    return ctx;
  }
  var TESTS = {
    RISKY_KEYWORD: function (c) { return c.hit_keywords.length > 0; },
    IMITATION_BRAND: function (c) { return !!c.imitation_brand; },
    MANY_HYPHENS: function (c) { return c.hyphen_count >= 2; },
    DIGIT_HEAVY: function (c) { return c.digit_count >= 4; },
    LONG_DOMAIN: function (c) { return c.label_length >= 15; },
    RISKY_TLD: function (c) { return inArr(HIGH_RISK_TLDS, c.tld); },
    SUBDOMAIN_DEEP: function (c) { return (c.sub_count || 0) >= 2; }
  };
  function reasonFor(rid, ctx) {
    if (rid === 'RISKY_KEYWORD') return '域名包含高危词「' + ((ctx.hit_keywords && ctx.hit_keywords.length) ? ctx.hit_keywords[0] : '高危词') + '」';
    if (rid === 'IMITATION_BRAND') return '疑似仿冒「' + (ctx.imitation_brand || '知名品牌') + '」';
    if (rid === 'RISKY_TLD') return '使用高风险后缀 .' + (ctx.tld || '?');
    if (rid === 'MANY_HYPHENS') return '连字符过多';
    if (rid === 'DIGIT_HEAVY') return '数字过多';
    if (rid === 'LONG_DOMAIN') return '域名过长';
    if (rid === 'SUBDOMAIN_DEEP') return '子域名层级过多';
    return '命中风险特征';
  }
  function scoreDomain(domain) {
    var d = typeof domain === 'string' ? rstrip(strip(domain).toLowerCase(), '.') : '';
    var ctx;
    try { ctx = buildContext(d); } catch (e) { ctx = buildContext(''); }
    var hits = [], total = 0;
    RULE_ORDER.forEach(function (rid) { var h = false; try { h = !!TESTS[rid](ctx); } catch (e) { h = false; } if (h) { hits.push(rid); total += WEIGHTS[rid]; } });
    return { domain: d, score: Math.min(100, total), hits: hits };
  }

  // ════════════════ library.py ════════════════
  var CONFUSABLE = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w',
    'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b', 'ь': 'b', 'ɡ': 'g', 'ӏ': 'l', 'ո': 'n', 'ս': 'u', 'ɑ': 'a',
    'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ε': 'e', 'β': 'b', 'η': 'n', 'μ': 'u',
    'ı': 'i', 'ɩ': 'l', 'ǀ': 'l', 'ⅼ': 'l', 'ℓ': 'l', 'ꞵ': 'b', 'ɴ': 'n', 'ʀ': 'r', 'ꜱ': 's', 'ᴀ': 'a', 'ᴏ': 'o', 'ᴘ': 'p', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w',
    'ᴢ': 'z', 'ᴇ': 'e', 'ᴄ': 'c', 'ᴅ': 'd', 'ɢ': 'g', 'ʜ': 'h', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', '０': '0', '１': '1'
  };
  var COMBINING_RE = /\p{Mn}/gu;
  function stripMarks(s) {
    s = nfkc(s).toLowerCase().normalize('NFKD');
    s = s.replace(COMBINING_RE, '');
    return cps(s).map(function (ch) { return has(CONFUSABLE, ch) ? CONFUSABLE[ch] : ch; }).join('');
  }
  function skeleton(s) {
    s = stripMarks(s);
    s = replaceAll(replaceAll(replaceAll(s, 'rn', 'm'), 'vv', 'w'), 'cl', 'd');
    return cps(s).map(function (ch) {
      if ('1i|!'.indexOf(ch) >= 0) return 'l';
      if (ch === '0') return 'o';
      if (ch === '3') return 'e';
      if (ch === '5' || ch === '$') return 's';
      return ch;
    }).join('');
  }
  function osaDistance(a, b, limit) {
    var la = a.length, lb = b.length;
    if (Math.abs(la - lb) > limit) return limit + 1;
    var prev2 = null, prev = [];
    for (var x = 0; x <= lb; x++) prev.push(x);
    for (var i = 1; i <= la; i++) {
      var cur = [i]; for (var y = 0; y < lb; y++) cur.push(0);
      var best = cur[0];
      for (var j = 1; j <= lb; j++) {
        var cost = a[i - 1] === b[j - 1] ? 0 : 1;
        var v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1] && prev2 !== null) v = Math.min(v, prev2[j - 2] + 1);
        cur[j] = v;
        best = Math.min(best, v);
      }
      if (best > limit) return limit + 1;
      prev2 = prev; prev = cur;
    }
    return prev[lb];
  }

  function Library(data) {
    var d = { brands: [], hosts: [], paths: [], shorteners: [], hosting: [], app_dist: [], restricted: [], extensions: {}, schemes: {}, categories: [], bait: [], bait_weak: [], redirect_params: [], extra_risky_tlds: [], login_path: [] };
    ['brands', 'sites', 'fraud'].forEach(function (k) {
      var part = (data && data[k]) || {};
      Object.keys(part).forEach(function (key) { if (key[0] !== '_' && key !== 'version') d[key] = part[key]; });
    });
    var self = this;
    this.brands = JSON.parse(JSON.stringify(d.brands));
    this.brand_domains = new Map();
    this.tokens = new Map();
    this.brands.forEach(function (b) {
      (b.domains || []).forEach(function (dom) { var k = dom.toLowerCase(); if (!self.brand_domains.has(k)) self.brand_domains.set(k, b); });
      var toks = new Set((b.tokens || []).map(function (t) { return t.toLowerCase(); }));
      (b.domains || []).forEach(function (dom) {
        var labels = dom.toLowerCase().split('.');
        var sld = (labels.length >= 3 && inArr(MULTI_SUFFIXES, labels.slice(-2).join('.'))) ? labels[labels.length - 3] : (labels.length >= 2 ? labels[labels.length - 2] : labels[0]);
        if (cpLen(sld) >= 8 && isAlpha(sld)) toks.add(sld);
      });
      b._tokens = Array.from(toks).sort(function (x, y) { return x < y ? -1 : (x > y ? 1 : 0); });
      b._tokens.forEach(function (t) { if (!self.tokens.has(t)) self.tokens.set(t, b); });
    });
    function table(list) { var m = new Map(); list.forEach(function (h) { m.set(h.d.toLowerCase(), h); }); return m; }
    this.site_hosts = table(d.hosts);
    this.site_paths = new Map();
    d.paths.forEach(function (p) { var k = p.d.toLowerCase(); if (!self.site_paths.has(k)) self.site_paths.set(k, []); self.site_paths.get(k).push(p); });
    this.shorteners = table(d.shorteners);
    this.hosting = table(d.hosting);
    this.app_dist = table(d.app_dist);
    this.restricted = table(d.restricted);
    this.extensions = d.extensions;
    this.schemes = d.schemes;
    this.categories = d.categories;
    this.bait = new Set(d.bait.map(function (x) { return x.toLowerCase(); }));
    this.baitList = Array.from(this.bait);
    this.bait_weak = new Set(this.baitList.concat((d.bait_weak || []).map(function (x) { return x.toLowerCase(); })));
    this.redirect_params = new Set(d.redirect_params.map(function (x) { return x.toLowerCase(); }));
    this.extra_risky_tlds = new Set(d.extra_risky_tlds.map(function (x) { return x.toLowerCase(); }));
    this.login_path = new Set(d.login_path.map(function (x) { return x.toLowerCase(); }));
    this.tokenList = Array.from(this.tokens.entries());
    this.fuzzy_tokens = this.tokenList.filter(function (e) { return e[0].length >= 6; });
    this.suffixes = new Set(MULTI_SUFFIXES.concat(Array.from(this.hosting.keys())));
    this.skeletons = new Map();
    this.tokenSkel = new Map();
    this.tokenList.forEach(function (e) {
      var sk = skeleton(e[0]);
      self.tokenSkel.set(e[0], sk);
      if (e[0].length >= 5 && !self.skeletons.has(sk)) self.skeletons.set(sk, e);
    });
  }
  Library.prototype._suffixMatch = function (host, table) {
    var labels = host.split('.');
    for (var i = 0; i < labels.length - 1; i++) { var cand = labels.slice(i).join('.'); if (table.has(cand)) return [cand, table.get(cand)]; }
    return [null, null];
  };
  Library.prototype.matchBrand = function (h) { return this._suffixMatch(h, this.brand_domains); };
  Library.prototype.matchSite = function (h) { return this._suffixMatch(h, this.site_hosts); };
  Library.prototype.matchShortener = function (h) { return this._suffixMatch(h, this.shorteners); };
  Library.prototype.matchHosting = function (h) { return this._suffixMatch(h, this.hosting); };
  Library.prototype.matchAppDist = function (h) { return this._suffixMatch(h, this.app_dist); };
  Library.prototype.matchRestricted = function (h) { return this._suffixMatch(h, this.restricted); };
  Library.prototype.regDomain = function (host) {
    var labels = host.split('.');
    if (labels.length <= 2) return host;
    for (var i = 0; i < labels.length - 1; i++) {
      var suf = labels.slice(i).join('.');
      if (this.suffixes.has(suf) && i >= 1) return labels.slice(i - 1).join('.');
    }
    if (cpLen(labels[labels.length - 1]) === 2 && inArr(['com', 'co', 'net', 'org', 'ac', 'or', 'ne', 'edu', 'gov', 'go', 'gob', 'gv', 'nom', 'in'], labels[labels.length - 2])) return labels.slice(-3).join('.');
    return labels.slice(-2).join('.');
  };

  // ════════════════ analyzer.py ════════════════
  var LEVELS = { safe: '未见异常', unknown: '无法判断', notice: '注意', suspicious: '可疑', high: '高度可疑' };
  var ADVICE = {
    high: HINTS.high, suspicious: HINTS.suspicious, unknown: HINTS.unknown,
    notice: '这类链接本身不一定有问题，但请留意上面的提示，别在陌生页面输入密码或付款。',
    safe: '域名属于已收录的官方站点；仍请确认地址栏没有被替换，不要把验证码告诉任何人。'
  };
  var URL_CLEAN_CUT_RE = /[\u3000-\u303f\uff00-\uffef]/;
  var CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff]/;
  var SCHEME_RE = /^([a-z][a-z0-9+.\-]*):/i;
  var DOMAINISH_RE = /^(?:https?:)?(?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[:\/?#]|$)/i;
  var TRAIL = '.,;:!?)]}>\'"';
  var MAX_ANALYZE_LEN = 2048;
  var FW_DOT_RE = /([A-Za-z0-9-])[\u3002\uff0e\uff61](?=[A-Za-z0-9-])/g;  // 对应 Python _FW_DOT_RE（v2.2.0）
  var HIDDEN_URL_RE = /https?:\/{1,2}[^\/\s]/i;
  var INVIS_RE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;  // 对应 Python _INVIS_RE（v2.2.0）
  var GOOGLE_STYLE_KEYS = ['q', 'adurl', 'imgurl'];
  var IMPERSONATE_CATS = ['gov_service', 'express', 'refund', 'kefu', 'police', 'etc', 'school_fee', 'loan', 'shuadan'];

  function cleanUrl(raw) {
    var s = strip(raw || '');
    s = strip(s, '<>"\'` ');
    var m0 = /^([a-z][a-z0-9+.\-]*:\/\/)?([^\/?#\\]*)/i.exec(s);
    if (m0) { FW_DOT_RE.lastIndex = 0; if (FW_DOT_RE.test(m0[0])) { FW_DOT_RE.lastIndex = 0; s = m0[0].replace(FW_DOT_RE, '$1.') + s.slice(m0[0].length); } }
    var m = /^([a-z][a-z0-9+.\-]*:\/\/)?([^\/?#\\]*)/i.exec(s);
    if (m) {
      var headEnd = m[0].length;
      var auth = s.slice(0, headEnd), rest = s.slice(headEnd);
      var cut = URL_CLEAN_CUT_RE.exec(auth);
      if (cut) return rstrip(auth.slice(0, cut.index), TRAIL);
      var c1 = URL_CLEAN_CUT_RE.exec(rest), c2 = CJK_RE.exec(rest);
      var idxs = [c1, c2].filter(Boolean).map(function (x) { return x.index; });
      var idx = idxs.length ? Math.min.apply(null, idxs) : rest.length;
      s = auth + rest.slice(0, idx);
    }
    return rstrip(s, TRAIL);
  }

  function toAsciiHost(host) {
    host = strip(replaceAll(replaceAll(replaceAll(nfkc(host), '。', '.'), '．', '.'), '｡', '.').toLowerCase(), '.');
    var labels = host.split('.');
    var out = [], uni = [], bad = false;
    labels.forEach(function (lb) {
      if (isAscii(lb)) {
        out.push(lb);
        if (startsWith(lb, 'xn--')) { try { uni.push(toUnicode(lb)); } catch (e) { uni.push(lb); } }
        else uni.push(lb);
      } else {
        var a;
        try { a = toASCII(lb); } catch (e) { a = lb; bad = true; }
        out.push(a); uni.push(lb);
      }
    });
    return [out.join('.'), uni.join('.'), bad];
  }

  function parseLink(raw) {
    raw = raw || '';
    var p = { raw: raw, url: '', scheme: '', has_scheme: false, userinfo: '', host: '', host_unicode: '', port: '', path: '', query: '', fragment: '', ip: null, ip_kind: null, backslash: false, idna_bad: false, invisible: false, orig_len: cpLen(raw) };
    try {
      var s = cleanUrl(cpSlice(raw, 0, MAX_ANALYZE_LEN * 4));
      p.orig_len = cpLen(s);
      s = cpSlice(s, 0, MAX_ANALYZE_LEN);
      p.url = s;
      var m = SCHEME_RE.exec(s);
      var scheme = m ? m[1].toLowerCase() : '';
      var rest = s;
      if (scheme && !startsWith(s.slice(scheme.length + 1), '//') && scheme !== 'http' && scheme !== 'https') {
        p.scheme = scheme; p.has_scheme = true; p.path = s.slice(scheme.length + 1); return p;
      }
      if (scheme) {
        p.has_scheme = true;
        rest = s.slice(scheme.length + 1);
        rest = startsWith(rest, '//') ? rest.slice(2) : lstrip(rest, '/');
      } else {
        scheme = 'http';
        rest = startsWith(s, '//') ? lstrip(s, '/') : s;
      }
      p.scheme = scheme;
      if (split1(split1(rest, '?')[0], '#')[0].indexOf('\\') >= 0) p.backslash = true;
      var mm = /^([^\/?#\\]*)([\s\S]*)$/.exec(rest);
      var auth = mm[1], tail = startsWith(mm[2], '\\') ? replaceOnce(mm[2], '\\', '/') : mm[2];
      if (auth.indexOf('@') >= 0) { var ua = rsplit1(auth, '@'); p.userinfo = ua[0]; auth = ua[1]; }
      var host = auth, hostpart, port;
      if (startsWith(host, '[')) {
        var end = host.indexOf(']');
        hostpart = end > 0 ? host.slice(0, end + 1) : host;
        port = (end > 0 && host.slice(end + 1, end + 2) === ':') ? host.slice(end + 2) : '';
      } else if (count(host, ':') === 1) {
        var hp = host.split(':'); hostpart = hp[0]; port = hp[1];
      } else { hostpart = host; port = ''; }
      p.port = isPyDigit(port) ? port : '';
      INVIS_RE.lastIndex = 0;
      if (INVIS_RE.test(hostpart)) { p.invisible = true; INVIS_RE.lastIndex = 0; hostpart = hostpart.replace(INVIS_RE, ''); }
      var ipr = parseIp(hostpart);
      if (!ipr[0] && p.has_scheme && (scheme === 'http' || scheme === 'https')) {
        var sip = parseIpShort(hostpart);
        ipr = sip ? [sip, 'ipv4-obf'] : [null, null];
      }
      if (ipr[0]) { p.ip = ipr[0]; p.ip_kind = ipr[1]; p.host = ipr[0]; p.host_unicode = ipr[0]; }
      else { var ah = toAsciiHost(hostpart); p.host = ah[0]; p.host_unicode = ah[1]; p.idna_bad = ah[2]; }
      var q = tail, frag = '';
      if (q.indexOf('#') >= 0) { var f = split1(q, '#'); q = f[0]; frag = f[1]; }
      var qs = '';
      if (q.indexOf('?') >= 0) { var g = split1(q, '?'); q = g[0]; qs = g[1]; }
      p.path = q; p.query = qs; p.fragment = frag;
    } catch (e) { if (DEBUG) throw e; }
    return p;
  }

  function Hits() { this.items = new Map(); }
  Hits.prototype.add = function (rid, weight, reason, group) {
    if (!this.items.has(rid) || this.items.get(rid)[0] < weight) this.items.set(rid, [weight, reason, group || rid]);
  };
  Hits.prototype.total = function () {
    var byGroup = new Map();
    this.items.forEach(function (v) { byGroup.set(v[2], Math.max(byGroup.has(v[2]) ? byGroup.get(v[2]) : 0, v[0])); });
    var s = 0; byGroup.forEach(function (v) { s += v; }); return s;
  };
  Hits.prototype.reasons = function () {
    var best = new Map();
    this.items.forEach(function (v, rid) { var g = v[2]; if (!best.has(g) || best.get(g)[0] < v[0]) best.set(g, [v[0], v[1], rid]); });
    return sortBy(Array.from(best.values()), function (x) { return -x[0]; });
  };

  var CC_SECOND = ['com', 'co', 'net', 'org', 'ne', 'or', 'ac', 'gr'];
  function ccSuffix(lib, reg, sld) {
    var rest = reg.split('.').slice(1);
    if (!rest.length || reg.split('.')[0] !== sld) return false;
    var last = rest[rest.length - 1];
    if (inArr(HIGH_RISK_TLDS, last) || lib.extra_risky_tlds.has(last) || !/^[a-z]{2}$/.test(last)) return false;
    return rest.length === 1 || (rest.length === 2 && inArr(CC_SECOND, rest[0]));
  }
  function bf(b, ch) { return (b.flags || '').indexOf(ch) >= 0; }
  function pieces(label) { return label.split(/[^a-z0-9]+/).filter(Boolean); }

  var COMMON_WORDS = new Set(['finance', 'balance', 'advance', 'switch', 'applied', 'apples', 'applet', 'chrome', 'amazing', 'amazon', 'google', 'paypay', 'linked',
    'uniswap', 'github', 'gitlab', 'tumblr', 'reddit', 'redbit', 'binary', 'tether', 'bitcoin', 'ledger', 'ledgers', 'discord', 'discover', 'steamy',
    'telegram', 'wechats', 'airbnbs', 'twitter', 'twitch', 'shopify', 'shopped', 'stripes', 'revolut', 'mastercard', 'microsoft', 'uber', 'chases',
    'phantom', 'phantoms', 'kraken', 'cracken', 'wiser', 'boxes', 'signals', 'signaling', 'targets', 'targeted', 'logitech', 'garmin', 'nvidia',
    'adobes', 'canvas', 'canvass', 'notions', 'figment', 'figma', 'slacker', 'slacks', 'zooms', 'shopee', 'shopper', 'rakuten', 'netflix', 'spotify',
    'bluesky', 'pinterest', 'snapchat', 'instagram', 'facebook', 'whatsapp', 'tiktok', 'youtube', 'baidu', 'tmall', 'alibaba']);

  // PINYIN_BAIT 来自 rules.json（见 02_rules_lib.js applyRules）
  function brandMatches(lib, host, reg) {
    var labels = host.split('.');
    var regLabels = reg.split('.');
    var sld = regLabels[0];
    var subLabels = labels.slice(0, labels.length - regLabels.length);
    var sldIsHosted = reg !== labels.slice(-2).join('.') && regLabels.length > 2 && regLabels.slice(1).length > 0 && lib.hosting.has(regLabels.slice(1).join('.'));
    var found = [], seen = new Set();
    var baitW = lib.bait_weak;
    function checkPiece(piece, where, wholeLabel) {
      var variants = [piece];
      var nodig = piece.replace(/[0-9]+/g, '');
      if (nodig && nodig !== piece && nodig.length >= 4) variants.push(nodig);
      for (var vi = 0; vi < variants.length; vi++) {
        var pv = variants[vi];
        if (pv.length < 2) continue;
        var b = lib.tokens.get(pv);
        if (b && (pv.length >= 4 || wholeLabel)) {
          var key = b.id + '|exact|' + where;
          if (!seen.has(key)) { seen.add(key); found.push(['exact', b, pv, piece, where]); }
          continue;
        }
        if (pv.length < 4) continue;
        if (!isDigits(pv)) {
          var hit = lib.skeletons.get(skeleton(pv));
          if (hit && hit[0] !== pv && pv.length >= 5) {
            var key2 = hit[1].id + '|homoglyph|' + where;
            if (!seen.has(key2)) { seen.add(key2); found.push(['homoglyph', hit[1], hit[0], piece, where]); }
            continue;
          }
        }
        var done = false;
        for (var e = 0; e < lib.tokenList.length; e++) {
          var t = lib.tokenList[e][0], bb = lib.tokenList[e][1], kind;
          if (t.length < 4 || isDigits(t) || t === pv) continue;
          if (startsWith(pv, t) && baitW.has(pv.slice(t.length))) kind = 'embedded';
          else if (endsWith(pv, t) && baitW.has(pv.slice(0, pv.length - t.length))) kind = 'embedded';
          else if (t.length >= 7 && pv.indexOf(t) >= 0 && !bf(bb, 'w')) kind = 'embedded';
          else continue;
          var key3 = bb.id + '|' + kind + '|' + where;
          if (!seen.has(key3)) { seen.add(key3); found.push([kind, bb, t, piece, where]); }
          done = true;
          break;
        }
        if (done) continue;
        if (pv.length >= 6 && !isDigits(pv)) {
          var lim = pv.length < 10 ? 1 : 2;
          for (var fi = 0; fi < lib.fuzzy_tokens.length; fi++) {
            var ft = lib.fuzzy_tokens[fi][0], fb = lib.fuzzy_tokens[fi][1];
            if (isDigits(ft) || Math.abs(ft.length - pv.length) > lim || ft === pv) continue;
            if (osaDistance(pv, ft, lim) <= lim && !lib.tokens.has(pv) && !COMMON_WORDS.has(pv)) {
              var key4 = fb.id + '|fuzzy|' + where;
              if (!seen.has(key4)) { seen.add(key4); found.push(['fuzzy', fb, ft, piece, where]); }
              break;
            }
          }
        }
      }
    }
    subLabels.forEach(function (lb) { pieces(lb).forEach(function (pc) { checkPiece(pc, 'sub', lb === pc); }); });
    if (!sldIsHosted) {
      var whole = sld.replace(/[^a-z0-9]/g, '');
      var sp = pieces(sld);
      checkPiece(whole, 'sld', sp.length === 1);
      sp.forEach(function (pc) {
        if (pc !== whole) {
          var sibBait = pc.length >= 2 && sp.some(function (x) { return x !== pc && (PINYIN_BAIT.has(x) || lib.bait.has(x)); });
          checkPiece(pc, 'sld', sibBait);
        }
      });
    } else {
      pieces(sld).forEach(function (pc) { checkPiece(pc, 'sub', pieces(sld).length === 1); });
    }
    return found;
  }

  function fraudHits(lib, hostPieces, pathPieces, legacyKw) {
    var hc = [], pc = [];
    lib.categories.forEach(function (cat) {
      var toks = (cat.url || []).map(function (t) { return t.toLowerCase(); });
      var hitH = null, hitP = null, i, j;
      for (i = 0; i < toks.length; i++) {
        var t = toks[i];
        if (legacyKw.has(t)) continue;
        for (j = 0; j < hostPieces.length; j++) { var piece = hostPieces[j]; if (piece === t || (t.length >= 6 && piece.indexOf(t) >= 0)) { hitH = t; break; } }
        if (hitH) break;
      }
      for (i = 0; i < toks.length; i++) {
        var t2 = toks[i];
        for (j = 0; j < pathPieces.length; j++) { var pp = pathPieces[j]; if (pp === t2 || (t2.length >= 6 && pp.indexOf(t2) >= 0)) { hitP = t2; break; } }
        if (hitP) break;
      }
      if (hitH) hc.push(cat);
      if (hitP) pc.push(cat);
    });
    return [hc, pc];
  }

  // CAT_WEIGHTS 来自 rules.json（见 02_rules_lib.js applyRules）
  function cw(id, def) { return has(CAT_WEIGHTS, id) ? CAT_WEIGHTS[id] : def; }
  var asciiKwCache = new Map();
  function kwIn(kw, low) {
    var k = kw.toLowerCase();
    if (isAlnumAscii(k)) {
      var rx = asciiKwCache.get(k);
      if (!rx) { rx = new RegExp('(?<![a-z0-9])' + k + '(?![a-z0-9])'); asciiKwCache.set(k, rx); }
      return rx.test(low);
    }
    return low.indexOf(k) >= 0;
  }
  function textHits(lib, text) {
    if (!text) return [];
    var low = text.toLowerCase(), out = [];
    lib.categories.forEach(function (cat) {
      var n = 0;
      (cat.text || []).forEach(function (kw) { if (kwIn(kw, low)) n++; });
      if (n) out.push([cat, n]);
    });
    return out;
  }
  function queryPairs(query) {
    var out = [];
    query.split('&').slice(0, 60).forEach(function (part) {
      if (!part) return;
      var kv = split1(part, '=');
      out.push([unquote(kv[0]).toLowerCase(), kv.length > 1 ? kv[1] : '']);
    });
    return out;
  }
  function findRedirectTarget(lib, p, myReg, knownRedir) {
    var cands = queryPairs(p.query);
    if (p.fragment && p.fragment.indexOf('=') >= 0) cands = cands.concat(queryPairs(afterFirst(p.fragment, '?')));
    for (var i = 0; i < cands.length; i++) {
      var k = cands[i][0], v = cands[i][1];
      if (!lib.redirect_params.has(k) && !(knownRedir && inArr(GOOGLE_STYLE_KEYS, k))) continue;
      var val = v;
      for (var r = 0; r < 3; r++) { var nv = unquote(val); if (nv === val) break; val = nv; }
      val = strip(val);
      if (!val) continue;
      var lv = val.toLowerCase();
      if (startsWith(lv, 'http://') || startsWith(lv, 'https://') || startsWith(lv, '//') || DOMAINISH_RE.test(val)) {
        var tp = parseLink(val);
        if (tp.host && tp.host !== p.host) { if (lib.regDomain(tp.host) !== myReg) return val; }
      }
    }
    return null;
  }
  function extOf(lib, p) {
    var path = rstrip(unquote(p.path).toLowerCase(), '/');
    var last = lastPart(path, '/');
    if (last.indexOf('.') >= 0) {
      var ext = lastPart(last, '.');
      var n = cpLen(ext);
      if (n >= 1 && n <= 12) return ext;
    }
    var qp = queryPairs(p.query);
    for (var i = 0; i < qp.length; i++) {
      var v = unquote(qp[i][1]).toLowerCase();
      var m = /\.([a-z0-9]{2,12})(?:(?=\n?$)|[?&#])/.exec(v);
      if (m && has(lib.extensions, m[1])) return m[1];
    }
    return '';
  }
  function scriptWord(ch) {
    if (/\p{Script=Latin}/u.test(ch)) return 'LATIN';
    if (/\p{Script=Cyrillic}/u.test(ch)) return 'CYRILLIC';
    if (/\p{Script=Greek}/u.test(ch)) return 'GREEK';
    if (/\p{Script=Armenian}/u.test(ch)) return 'ARMENIAN';
    return 'OTHER';
  }
  function scriptsOf(lb) { var s = new Set(); cps(lb).forEach(function (ch) { if (/^\p{L}$/u.test(ch)) s.add(scriptWord(ch)); }); return s; }

  var LIB = null, DEBUG = false;
  function getLibrary() {
    if (!LIB) init(typeof LG_DATA !== 'undefined' ? LG_DATA : ((typeof globalThis !== 'undefined' && globalThis.LG_DATA) || {}));
    return LIB;
  }
  function analyzeLink(raw, text, depth, lib) {
    text = text || ''; depth = depth || 0; lib = lib || getLibrary();
    var p = parseLink(raw);
    var rep = { url: p.url, host: p.host, type: '', tags: [], level: 'unknown', label: LEVELS.unknown, score: 0, reasons: [], top_reason: null, brand: null, official: false,
      hidden_dest: false, target: null, advice: ADVICE.unknown, flags: [], hits: [], registrable: '' };
    try { analyze(rep, p, text, depth, lib); } catch (e) { if (DEBUG) throw e; rep.reasons = rep.reasons || []; }
    finalize(rep);
    return rep;
  }
  function finalize(rep) {
    var s = Math.max(0, Math.min(100, Math.trunc(rep.score)));
    rep.score = s;
    var lv = s >= 70 ? 'high' : (s >= 40 ? 'suspicious' : (s >= 15 ? 'notice' : (rep.official ? 'safe' : 'unknown')));
    rep.level = lv; rep.label = LEVELS[lv]; rep.advice = ADVICE[lv];
    rep.top_reason = rep.reasons.length ? rep.reasons[0] : null;
    if (!rep.type) rep.type = '普通网站（未收录）';
  }

  function analyze(rep, p, text, depth, lib) {
    var H = new Hits();
    var scheme = p.scheme, host = p.host, tips = [];
    var NN = [null, null];
    // ── 1. 非网页协议 ──
    if (!inArr(['http', 'https', 'ftp'], scheme) || !host) {
      host = '';
      var sc = has(lib.schemes, scheme) ? lib.schemes[scheme] : null;
      if (sc === null && scheme !== 'http' && scheme !== 'https') {
        rep.type = '未知协议链接（' + scheme + ':）';
        H.add('SCHEME_UNKNOWN', 20, '「' + scheme + ':」不是普通网页地址，点开会交给手机/电脑上的其他程序处理');
      } else if (sc) {
        rep.type = sc.t;
        var k = sc.k;
        if (k === 'js') H.add('SCHEME_JS', 90, '这不是网址，而是一段会直接执行的脚本，常被用来偷账号或弹假页面');
        else if (k === 'data') H.add('SCHEME_DATA', 80, '这是把整个页面内容塞进链接里的写法，看不到真实网址，常用来做钓鱼页');
        else if (k === 'sideload') H.add('SCHEME_SIDELOAD', 80, '点开会在苹果手机上安装来路不明的 App（企业签名/侧载），可能是木马或诈骗软件');
        else if (k === 'file') H.add('SCHEME_FILE', 40, '这是本机文件路径，对别人没有意义，通常是想骗你点开本地文件');
        else if (k === 'intent') H.add('SCHEME_INTENT', 35, '会唤起安卓手机里的某个程序，可能被用来绕过浏览器拦截');
        else if (k === 'deeplink') H.add('SCHEME_DEEPLINK', 15, '点开会直接拉起手机里的 App，无法在浏览器里看到真实去向', 'type');
        else if (k === 'p2p') H.add('SCHEME_P2P', 20, '下载的文件来路不明，可能夹带木马或违规内容', 'type');
        else if (k === 'ftp') H.add('SCHEME_FTP', 20, 'FTP 文件服务器链接，现在很少正规网站用，请谨慎', 'type');
        else rep.flags.push(k);
      }
      if (!host || !inArr(['http', 'https', 'ftp'], scheme)) {
        rep.hits = Array.from(H.items.keys());
        rep.score = H.total();
        rep.reasons = H.reasons().map(function (x) { return x[1]; });
        return;
      }
    }
    // ── 2. 主机结构 ──
    var reg = !p.ip ? lib.regDomain(host) : host;
    rep.registrable = reg;
    var labels = host.split('.');
    var ext = extOf(lib, p);
    var pathL = unquote(p.path).toLowerCase();
    var fullLen = p.orig_len;
    var best = null;
    if (p.ip) {
      if (ipClass(p.ip) === 'private') {
        rep.type = '内网/本机地址链接';
        H.add('IP_PRIVATE', 20, '这是内网/本机地址（' + p.ip + '），对群里的其他人没有意义，别人发来多半是误导你操作自己的设备');
        if (p.ip_kind !== 'ipv4' && p.ip_kind !== 'ipv6') H.add('IP_OBFUSCATED', 25, '把 IP 地址写成了数字/十六进制等怪样子，目的是躲开检测');
      } else {
        rep.type = 'IP 地址直连网站';
        H.add('IP_HOST', 40, '直接用 IP 地址（' + p.ip + '）当网址，正规网站几乎不会这样，钓鱼和木马站常见');
        if (p.ip_kind !== 'ipv4' && p.ip_kind !== 'ipv6') H.add('IP_OBFUSCATED', 25, '把 IP 地址写成了数字/十六进制等怪样子，目的是躲开检测');
      }
      if (p.port && p.port !== '80' && p.port !== '443') H.add('IP_PORT', 10, '带非常规端口 :' + p.port);
    } else if (p.port && !inArr(['80', '443', ''], p.port)) {
      H.add('PORT_ODD', 10, '使用非常规端口 :' + p.port);
    }
    if (p.userinfo) {
      var ui = unquote(p.userinfo);
      if (ui.indexOf('.') >= 0 || ui.indexOf('/') >= 0) H.add('AT_USERINFO', 50, '网址里有个「@」：@ 前面的「' + cpSlice(ui, 0, 40) + '」只是障眼法，真正访问的是 ' + host);
      else H.add('AT_USERINFO', 25, '网址里带了「@」账号信息，正常分享的链接很少这样写');
    }
    if (p.backslash) H.add('BACKSLASH', 15, '网址里混入了反斜杠「\\」，是常见的绕过检测的写法');
    if (p.invisible) H.add('INVISIBLE_CHAR', 35, '域名里藏着看不见的字符（零宽空格/方向控制符），是伪装网址的常见手法', 'invisible');
    if (p.idna_bad) H.add('IDNA_BAD', 25, '域名里有无法正常解析的特殊字符');
    if (fullLen >= 600) H.add('LONG_URL', 15, '链接特别长（' + fullLen + ' 个字符），常用来藏真实去向');
    else if (fullLen >= 200) H.add('LONG_URL', 8, '链接很长（' + fullLen + ' 个字符）');
    var pct = (p.url.match(/%[0-9a-fA-F]{2}/g) || []).length;
    if (p.url.indexOf('%25') >= 0 || pct >= 12) H.add('HEAVY_ENCODE', 10, '链接里有大量编码字符（%xx），可能在隐藏真实内容');
    if (p.url.indexOf('%25') >= 0) {
      var dec = p.path + '?' + p.query;
      for (var di = 0; di < 4; di++) { var nd = unquote(dec); if (nd === dec) break; dec = nd; }
      if (HIDDEN_URL_RE.test(dec)) H.add('HIDDEN_URL', 30, '链接用多层编码（%25…）藏了另一个网址，正常链接不会这样写', 'hidden');
    }

    // ── 3. 识别站点 ──
    var bm = !p.ip ? lib.matchBrand(host) : NN, brandDom = bm[0], brand = bm[1];
    var sm = !p.ip ? lib.matchSite(host) : NN, siteDom = sm[0], site = sm[1];
    var rm = !p.ip ? lib.matchRestricted(host) : NN, rdom = rm[0], rest_ = rm[1];
    var pathSite = null;
    var keyDoms = (siteDom ? [siteDom] : []).concat(brandDom ? [brandDom] : []).concat(lib.site_paths.has(host) ? [host] : []);
    keyDoms.forEach(function (kd) {
      (kd ? (lib.site_paths.get(kd) || []) : []).forEach(function (ps) {
        var pp = ps.p.toLowerCase();
        if (startsWith(pathL, pp) || (cpSlice(pathL, 0, 12).indexOf(pp) >= 0 && startsWith(ps.p, '/+'))) {
          if (pathSite === null || cpLen(ps.p) > cpLen(pathSite.p)) pathSite = ps;
        }
      });
    });
    var hm = !p.ip ? lib.matchHosting(host) : NN, hostingDom = hm[0], hosting = hm[1];
    var isHosted = !!hosting && !(brand && (brandDom || '').indexOf(hostingDom) >= 0);
    var official = !!(brand || rdom || (site && !hosting));
    if (hosting && !brand) official = false;
    rep.official = official;
    if (brand) rep.brand = brand.name;
    var flags = new Set();
    if (site) (site.f || '').split(',').forEach(function (f) { if (f) flags.add(f); });
    if (pathSite) (pathSite.f || '').split(',').forEach(function (f) { if (f) flags.add(f); });
    if (brand && bf(brand, 'u')) flags.add('ugc');
    var shortener = (!p.ip ? lib.matchShortener(host) : NN)[1];
    if (site && flags.has('short')) shortener = shortener || { n: site.t };
    if (shortener) flags.add('short');
    if (pathSite) rep.type = pathSite.t;
    else if (site) rep.type = site.t;
    else if (brand) {
      if (brand.cat === '网盘云服务') { rep.type = brand.name + '网盘/云存储链接'; flags.add('ugc'); }
      else rep.type = brand.name + '官方网站';
    } else if (rdom) rep.type = rest_.t;
    if (shortener && !(site && (site.f || '').indexOf('short') >= 0) && !pathSite) rep.type = '短链接（' + shortener.n + '）';
    rep.flags = Array.from(flags).sort();

    if (official && !isHosted) {
      var bump = function (w, id, why) { H.add('SITE_' + id, w, why, 'site'); };
      if (flags.has('ugc')) bump(15, 'UGC', '这个网站上的内容是用户自己上传/发布的，域名正规不代表里面的文件、表单或页面可信');
      if (flags.has('pay')) bump(15, 'PAY', '这是收款/付款类链接：付款前务必核对金额和收款方，陌生人发来的不要付');
      if (flags.has('invite')) bump(15, 'INVITE', '这是邀请进群/加好友的链接：陌生人拉群常是刷单、投资、博彩诈骗的入口');
      if (flags.has('short')) { bump(15, 'SHORT', '这是短链接，看不到最终会去哪个网站'); rep.hidden_dest = true; }
      if (flags.has('dl')) bump(15, 'DL', '这是安装包/内测应用的下载入口，只装官方渠道的软件');
      if (flags.has('login')) tips.push('这是登录/授权页：输入密码前确认地址栏确实是该官方域名');
      if (flags.has('redir')) rep.hidden_dest = true;
    }

    // ── 4. 托管/短链/应用分发 ──
    var ad = (!p.ip ? lib.matchAppDist(host) : NN)[1];
    if (ad && !official) {
      rep.type = '应用分发/第三方商店（' + ad.n + '）';
      H.add('APP_DIST', ad.x ? 40 : 25, !ad.x ? ad.n + ' 不是官方应用商店，骗子常用它发假 App、改包软件，装之前先确认来源' : ad.n + '是 App 内测分发平台，不是应用商店；骗子很爱用它派发假客服 App、刷单 App、投资 App，千万别装陌生人给的');
    }
    if (hosting && !(brand && isHosted === false)) {
      var kinds = { free: '免费托管网站', tunnel: '内网穿透临时地址', ddns: '动态域名', storage: '云存储/CDN 文件链接', builder: '建站/表单工具页面' };
      var kd = hosting.k;
      if (!site || !official) rep.type = kinds[kd] + '（' + hosting.n + '）';
      var base = { free: 15, builder: 12, storage: 12, tunnel: 30, ddns: 30 }[kd];
      var why = {
        free: hosting.n + ' 是免费托管平台，任何人几分钟就能搭一个页面，页面内容与「' + hosting.n + '」本身无关',
        builder: hosting.n + ' 是任何人都能用的建站/表单工具，页面内容由制作者决定，钓鱼表单也常用它',
        storage: hosting.n + ' 是谁都能上传文件的云存储，文件/页面内容由上传者决定',
        tunnel: hosting.n + ' 是临时的内网穿透地址，正规服务几乎不会用它对外提供网站',
        ddns: hosting.n + ' 是动态域名服务（免费二级域名），骗子常用来快速搭站、频繁换地址'
      }[kd];
      H.add('HOSTING_' + kd.toUpperCase(), base, why, 'hosting');
      var subText = endsWith(host, '.' + hostingDom) ? host.slice(0, host.length - hostingDom.length - 1) : '';
      var pcs = pieces(subText).concat(pieces(pathL));
      var EXCL = ['com', 'net', 'cn', 'app', 'web', 'online', 'store', 'shop', 'mall', 'team', 'id', 'mobile', 'center', 'vip', 'portal'];
      var baitHit = pcs.filter(function (x) { return lib.bait.has(x) && !inArr(EXCL, x); });
      var brandHit = null;
      for (var bi = 0; bi < pcs.length; bi++) { var bt = lib.tokens.get(pcs[bi]); if (bt && pcs[bi].length >= 4) { brandHit = [bt, pcs[bi]]; break; } }
      if (brandHit) H.add('HOSTING_BRAND', 40, '在 ' + hosting.n + ' 这种谁都能注册的地方出现了「' + brandHit[0].name + '」字样，很可能是冒牌页面', 'brandgroup');
      else if (baitHit.length) H.add('HOSTING_BAIT', 30, '在 ' + hosting.n + ' 上放着“登录/验证/账号”之类的页面，是典型的钓鱼套路', 'hosting_bait');
    }

    // ── 5. 非官方站点：旧规则 + 品牌仿冒 + 后缀 ──
    var legacyKw = new Set();
    if (!official || isHosted) {
      if (!p.ip) {
        var lg = scoreDomain(host);
        var ctx = buildContext(host);
        legacyKw = new Set(ctx.hit_keywords || []);
        if (ctx.imitation_brand) { rep.brand = ctx.imitation_brand; best = ['legacy', ctx.imitation_brand]; }
        var kwl = ctx.hit_keywords || [];
        for (var ki = 0; ki < kwl.length; ki++) {
          for (var ci = 0; ci < lib.categories.length; ci++) {
            var cat = lib.categories[ci];
            if (inArr((cat.url || []).map(function (t) { return t.toLowerCase(); }), kwl[ki])) { if (!has(rep, '_fraud_top')) rep._fraud_top = cat.name; break; }
          }
          if (has(rep, '_fraud_top')) break;
        }
        (lg.hits || []).forEach(function (rid) {
          var w = has(WEIGHTS, rid) ? WEIGHTS[rid] : 0;
          if (rid === 'MANY_HYPHENS' && host.indexOf('xn--') >= 0 && count(replaceAll(host, 'xn--', ''), '-') < 2) return;
          H.add('L_' + rid, w, reasonFor(rid, ctx), rid === 'IMITATION_BRAND' ? 'brandgroup' : rid);
        });
      }
      var tld = labels.length ? labels[labels.length - 1] : '';
      if (lib.extra_risky_tlds.has(tld) && !inArr(HIGH_RISK_TLDS, tld) && !p.ip) {
        H.add('RISKY_TLD_EXT', 15, (tld === 'zip' || tld === 'mov') ? '.zip/.mov 和文件后缀同名，容易被当成文件名，其实是网址' : '使用了垃圾/钓鱼站点常见的后缀 .' + tld, 'tld');
      }
    }

    var brandFound = [];
    if ((!official || isHosted) && !p.ip) {
      brandFound = brandMatches(lib, host, reg);
      if (labels.some(function (l) { return startsWith(l, 'xn--'); })) {
        var uni = p.host_unicode;
        stripMarks(uni).split('.').slice(0, -1).forEach(function (lb) {
          var lb2 = lb.replace(/[^a-z0-9]/g, '');
          var sk2 = skeleton(lb2);
          for (var e = 0; e < lib.tokenList.length; e++) {
            var t = lib.tokenList[e][0], b = lib.tokenList[e][1];
            if (t.length >= 4 && (lb2 === t || sk2 === lib.tokenSkel.get(t)) && isAscii(lb2)) { brandFound.push(['idn', b, t, lb, 'sld']); break; }
          }
        });
        var single = true, latinMix = false;
        uni.split('.').slice(0, -1).forEach(function (lb) {
          var sc_ = scriptsOf(lb);
          if (sc_.has('LATIN') && sc_.size >= 1 && !isAscii(lb)) { single = false; latinMix = true; }
        });
        if (single && !brandFound.some(function (f) { return f[0] === 'idn'; })) H.add('PUNYCODE', 15, '域名用了非英文字符（xn--），浏览器里显示为「' + uni + '」，请确认是不是你认识的网站', 'puny');
        else H.add('PUNYCODE', latinMix ? 40 : 30, '域名用了国际化字符（xn--），浏览器里显示的可能是「' + uni + '」——这类域名常用“长得一样的外文字母”冒充大站', 'puny');
      }
      if (p.host_unicode.split('.').some(function (l) { return !isAscii(l); }) || labels.some(function (l) { return startsWith(l, 'xn--'); })) {
        p.host_unicode.split('.').slice(0, -1).forEach(function (lb) {
          var scripts = scriptsOf(lb);
          if (scripts.has('LATIN') && (scripts.has('CYRILLIC') || scripts.has('GREEK') || scripts.has('ARMENIAN'))) H.add('MIXED_SCRIPT', 45, '域名「' + lb + '」混用了拉丁字母和西里尔/希腊字母，肉眼看不出区别，是典型的同形字钓鱼', 'puny_mix');
        });
      }
    }
    var ccNote = false;
    var sldName = reg ? reg.split('.')[0] : '';
    var lastLabel = labels[labels.length - 1];
    if (brandFound.length) {
      var rank = { idn: 55, homoglyph: 45, exact: 40, embedded: 40, fuzzy: 25 };
      var strength = function (f) {
        var kind = f[0], b = f[1], t = f[2], piece = f[3], where = f[4];
        var w = rank[kind];
        if (where === 'sub' && (kind === 'exact' || kind === 'embedded')) w = 50;
        if (bf(b, 'w') && (kind === 'exact' || kind === 'embedded') && !(pieces(host + '.' + pathL).some(function (x) { return lib.bait.has(x); }) || legacyKw.size > 0)) w = 0;
        if (kind === 'exact' && where === 'sld' && t === sldName && ccSuffix(lib, reg, t)) { w = (bf(b, 'c') && count(reg, '.') === 1) ? 0 : 15; ccNote = true; }
        if (kind === 'embedded') {
          var rem = replaceOnce(piece, t, '');
          var strong = lib.bait.has(rem) || lib.baitList.some(function (x) { return x.length >= 5 && rem.indexOf(x) >= 0; });
          w = where === 'sld' ? (strong ? 55 : 25) : (strong ? 60 : 30);
        }
        if (kind === 'exact' && where === 'sld' && t === sldName && count(reg, '.') === 1 && !inArr(HIGH_RISK_TLDS, lastLabel) && !lib.extra_risky_tlds.has(lastLabel) && w === 40) { w = 25; ccNote = true; }
        if (kind === 'exact' && where === 'sld' && t.length < 4 && !pieces(sldName).some(function (x) { return x !== t && (PINYIN_BAIT.has(x) || lib.bait.has(x)); })) w = Math.min(w, 20);
        return w;
      };
      var scored = sortBy(brandFound.map(function (f) { return [strength(f), f]; }), function (x) { return -x[0]; });
      if (scored.length && scored[0][0] > 0) {
        var w = scored[0][0], f = scored[0][1];
        var kind = f[0], b = f[1], t = f[2], piece = f[3], where = f[4];
        var offi = b.domains.slice(0, 2).join('、');
        var nm = b.name;
        var hp = pieces(host).concat(pieces(pathL));
        var baitPresent = hp.some(function (x) { return lib.bait.has(x) || PINYIN_BAIT.has(x); }) || hp.some(function (x) { return isDigits(x) && x.length >= 4 && x.length <= 6; }) || legacyKw.size > 0;
        if (baitPresent && (kind === 'exact' || kind === 'embedded')) w += 15;
        else if (baitPresent && (kind === 'homoglyph' || kind === 'fuzzy')) w += 10;
        var msg;
        if (kind === 'idn') msg = '域名用外文字母“扮”成了「' + nm + '」，真正的官方域名是 ' + offi;
        else if (kind === 'homoglyph') msg = '「' + piece + '」是把「' + t + '」里的字母换成了形近字符（如 1→l、0→o、rn→m），疑似仿冒「' + nm + '」，官方域名是 ' + offi;
        else if (kind === 'fuzzy') msg = '「' + piece + '」和「' + t + '」只差一两个字母，疑似拼写仿冒「' + nm + '」，官方域名是 ' + offi;
        else if (where === 'sub') msg = '域名里藏着「' + nm + '」字样，但网站真正的主域是 ' + reg + '，不是' + nm + '官方（官方是 ' + offi + '）';
        else if (ccNote && (w === 15 || w === 25 || w === 40)) msg = '域名里是「' + nm + '」的名字但不在已收录的官方域名里，可能是它的地区站，也可能是仿冒，请对照官方域名（' + offi + '）确认';
        else msg = '域名带有「' + nm + '」字样，但并不是' + nm + '官方域名（官方是 ' + offi + '）';
        H.add('BRAND_' + kind.toUpperCase(), w, msg, 'brandgroup');
        rep.brand = nm;
        best = [kind, nm];
      }
    }
    var regN = reg.split('.').length;
    if ((!official || isHosted) && !p.ip && labels.length - regN >= 2) {
      for (var li = 0; li < labels.length - regN - 1; li++) {
        var cand = labels[li] + '.' + labels[li + 1];
        if (cand !== reg && (lib.brand_domains.has(cand) || lib.shorteners.has(cand) || lib.site_hosts.has(cand))) {
          H.add('DOMAIN_IN_SUB', 50, '域名前半段写成了「' + cand + '」，让人以为是知名网站，但网站真正的主域是 ' + reg, 'brandgroup');
          break;
        }
      }
    }
    if (best && best[0] === 'legacy' && !official && !p.ip) {
      var hp2 = pieces(host).concat(pieces(pathL));
      if (hp2.some(function (x) { return lib.bait.has(x); }) || hp2.some(function (x) { return isDigits(x) && x.length >= 4 && x.length <= 6; }) || legacyKw.size > 0) {
        H.add('BRAND_LEGACY_BAIT', 55, '疑似仿冒「' + best[1] + '」，而且域名里还带着“客服/积分/验证”这类诱导词', 'brandgroup');
      }
    }
    if (!official && !p.ip) {
      var govPiece = null;
      var gp = pieces(labels.slice(0, -1).join('.'));
      for (var gi = 0; gi < gp.length; gi++) { if (inArr(['gov', 'govcn', 'zhengfu', 'zhengwu', 'gongan', 'jiancha', 'fayuan'], gp[gi])) { govPiece = gp[gi]; break; } }
      var L1 = labels[labels.length - 1] || '';
      var foreignGov = (labels.length >= 3 && /^[a-z]{2}$/.test(L1) && !inArr(HIGH_RISK_TLDS, L1) && !lib.extra_risky_tlds.has(L1)
        && inArr(['gov', 'gob', 'gouv', 'govt', 'go', 'gv', 'gc'], labels[labels.length - 2])) || (labels.length === 2 && inArr(['gov', 'gob', 'gouv'], labels[0]) && /^[a-z]{2}$/.test(labels[1]));
      if (foreignGov && !endsWith(host, '.gov.cn') && host.indexOf('gov-cn') < 0 && (host + '.').indexOf('.gov.cn.') < 0) {
        if (rep.type === '' || rep.type === '普通网站（未收录）') rep.type = '外国政府网站（.' + labels.slice(-2).join('.') + '）';
        if (rep.brand === '政府网站') {
          H.items.delete('L_IMITATION_BRAND');
          rep.brand = null;
          if (best && best[0] === 'legacy') best = null;
        }
      } else if ((host + '.').indexOf('.gov.cn.') >= 0 || host.indexOf('gov-cn') >= 0 || replaceOnce(host, '.gov.cn', '').indexOf('gov.cn') >= 0 || govPiece) {
        if (!endsWith(host, '.gov.cn') && !rdom) {
          H.add('GOV_FAKE', 45, '域名假装成政府网站，但真正的政务网站域名都以 .gov.cn 结尾', 'brandgroup');
          if (!rep.brand) rep.brand = '政府网站';
          best = best || ['gov', '政府网站'];
        }
      }
      if (endsWith(host, '.edu.cn.') || (host.indexOf('edu-cn') >= 0 && !endsWith(host, '.edu.cn'))) H.add('EDU_FAKE', 30, '域名假装成高校网站，但真正的高校域名以 .edu.cn 结尾', 'brandgroup');
    }

    // ── 6. 诈骗关键词（域名/路径/消息） ──
    if (!official || isHosted) {
      var hostPieces = !p.ip ? pieces(labels.slice(0, -1).join('.')) : [];
      var pathPieces = pieces(pathL).concat(pieces(unquote(p.query).toLowerCase()).slice(0, 30));
      var fh = fraudHits(lib, hostPieces, pathPieces, legacyKw), hc = fh[0], pcats = fh[1];
      var hs = 0;
      sortBy(hc, function (c) { return -cw(c.id, [10, 5, 5])[0]; }).forEach(function (c, i) {
        var wv = cw(c.id, [10, 5, 5])[0];
        hs += i === 0 ? wv : Math.max(5, floorDiv(wv, 2));
        if (hs > 45) hs = 45;
      });
      if (hc.length >= 2) hs = Math.min(45, hs + 10);
      if (hc.length) {
        var top = maxBy(hc, function (c) { return cw(c.id, [10, 5, 5])[0]; });
        if (cw(top.id, [10])[0] >= 15 || hc.length >= 2) H.add('FRAUD_HOST', hs, '域名里带有' + top.name + '类常见词', 'fraud_host');
        else H.add('FRAUD_HOST', hs, '域名里带有“' + top.name + '”相关的词', 'fraud_host');
        rep._fraud_top = top.name;
        var tldF = labels.length ? labels[labels.length - 1] : '';
        if (!p.ip && (inArr(HIGH_RISK_TLDS, tldF) || lib.extra_risky_tlds.has(tldF)) && hc.some(function (c) { return inArr(IMPERSONATE_CATS, c.id); })) H.add('FRAUD_TLD', 15, '诈骗常用词配上了常被滥用的廉价后缀 .' + tldF, 'fraud_tld');
      }
      var ps = 0;
      sortBy(pcats, function (c) { return -cw(c.id, [10, 5, 5])[1]; }).forEach(function (c, i) {
        var wv = cw(c.id, [10, 5, 5])[1];
        ps += i === 0 ? wv : Math.max(3, floorDiv(wv, 2));
        ps = Math.min(ps, 30);
      });
      if (pcats.length && !(official && !isHosted)) {
        var topp = maxBy(pcats, function (c) { return cw(c.id, [10, 5, 5])[1]; });
        H.add('FRAUD_PATH', ps, '链接路径里出现' + topp.name + '相关的词', 'fraud_path');
        if (!has(rep, '_fraud_top')) rep._fraud_top = topp.name;
      }
      if (pieces(pathL).some(function (x) { return lib.login_path.has(x); }) && !official && !p.ip) H.add('LOGIN_PATH', 8, '路径里有“登录/验证/支付”之类的字眼，而网站本身并非官方', 'loginpath');
      if (!official) {
        var pp12 = pieces(pathL).slice(0, 12);
        for (var xi = 0; xi < pp12.length; xi++) {
          var x = pp12[xi], b2 = lib.tokens.get(x);
          if (b2 && x.length >= 4 && !bf(b2, 'w') && b2.name !== rep.brand) {
            H.add('BRAND_IN_PATH', 20, '路径里写着「' + b2.name + '」，但网站并不是' + b2.name + '官方域名，有“借名”嫌疑', 'brandpath');
            if (!rep.brand) rep.brand = b2.name;
            break;
          }
        }
      }
      var th = text ? textHits(lib, text) : [];
      if (th.length) {
        var ts = 0, names = [];
        sortBy(th, function (tt) { return -cw(tt[0].id, [0, 0, 5])[2]; }).forEach(function (tt) {
          var wv = cw(tt[0].id, [0, 0, 5])[2];
          ts += tt[1] >= 2 ? wv : Math.max(3, floorDiv(wv, 2));
          names.push(tt[0].name);
        });
        ts = Math.min(ts, 30);
        if (ts >= 6) {
          H.add('FRAUD_TEXT', ts, '发消息的话术带有“' + names[0] + '”特征（只是提醒，不代表链接一定有问题）', 'fraud_text');
          if (!has(rep, '_fraud_top')) rep._fraud_top = names[0];
        }
      }
    }

    // ── 7. 下载/扩展名 ──
    if (ext && has(lib.extensions, ext)) {
      var e7 = lib.extensions[ext], k7 = e7.k, tag = e7.t;
      rep.tags.push(tag);
      var trusted = official && !isHosted && !flags.has('ugc');
      if (k7 === 'exec') H.add('DL_EXEC', trusted ? 15 : 45, '链接直接下载「' + tag + '」；' + (trusted ? '来自已收录的官方站点，仍请核对来源' : '来源不明的安装包是木马、盗号软件的主要载体，不要装'), 'dl');
      else if (k7 === 'profile') H.add('DL_PROFILE', trusted ? 20 : 55, '链接下载「' + tag + '」；描述文件装上后可被用来监控流量、劫持网络，来路不明的千万别装', 'dl');
      else if (k7 === 'macro') H.add('DL_MACRO', trusted ? 15 : 40, '链接下载「' + tag + '」；打开后若提示“启用宏/启用内容”，请不要点', 'dl');
      else if (k7 === 'archive') H.add('DL_ARCHIVE', trusted ? 5 : 15, '链接下载「' + tag + '」；压缩包里可能装着木马，来源不明别解压运行', 'dl');
      else if (k7 === 'p2p') H.add('DL_P2P', 12, '链接下载「' + tag + '」；BT 资源常夹带木马或违规内容', 'dl');
      if (!rep.type || rep.type === '普通网站（未收录）') rep.type = '文件下载链接（' + tag + '）';
    }

    // ── 8. 跳转参数：递归分析目标（网页版不做联网的短链展开） ──
    var targetUrl = null;
    if (depth < 2) targetUrl = findRedirectTarget(lib, p, reg, !!(site && flags.has('redir')) || !!(pathSite && (pathSite.f || '').indexOf('redir') >= 0));
    if (targetUrl) {
      var sub = analyzeLink(targetUrl, '', depth + 1, lib);
      rep.target = { url: sub.url, host: sub.host, type: sub.type, level: sub.level, label: sub.label, score: sub.score, reasons: sub.reasons, brand: sub.brand };
      var thost = sub.host || cpSlice(targetUrl, 0, 40);
      var knownRedir = !!(site && flags.has('redir')) || !!(pathSite && (pathSite.f || '').indexOf('redir') >= 0);
      if (knownRedir) H.add('REDIRECT', 0, '这是跳转页，点开后实际去往 ' + thost + '（' + sub.type + '）', 'redir');
      else H.add('OPEN_REDIRECT', 25, '链接带有跳转参数，点开后会被送到另一个网站 ' + thost, 'redir');
      rep.hidden_dest = true;
      if (sub.score >= 15) H.add('TARGET_RISK', Math.min(100, sub.score), '跳转/展开后的目标「' + thost + '」：' + sub.label + '（' + (sub.top_reason || sub.type) + '）', 'target');
      if ((sub.level === 'suspicious' || sub.level === 'high') && (rep.type === '' || rep.type === '普通网站（未收录）')) rep.type = '跳转链接 → ' + sub.type;
    } else if (shortener && !official) {
      H.add('SHORTENER', 15, '这是短链接（' + shortener.n + '），看不出最终会去哪个网站；陌生人发来的短链先别点', 'short');
      rep.hidden_dest = true;
    } else if (shortener && official && !rep.hidden_dest) {
      rep.hidden_dest = true;
    }
    if (shortener && !targetUrl && !H.reasons().some(function (x) { return startsWith(x[1], '这是短链接'); })) {
      if (official) H.add('SHORT_OFFICIAL', 15, '这是短链接，看不到最终会去哪个网站', 'site');
    }

    // ── 9. 最终类型与分数 ──
    var score = H.total();
    var reasons = H.reasons();
    if ((rep.type === '' || rep.type === '普通网站（未收录）') && !p.ip) {
      if (best && score >= 40) rep.type = '疑似仿冒「' + rep.brand + '」的站点';
      else if (rep._fraud_top && score >= 40) rep.type = '疑似' + rep._fraud_top + '类站点';
      else if (hosting) { /* 保持 */ }
      else if (rdom) rep.type = rest_.t;
    }
    if (p.ip && rep.type === 'IP 地址直连网站' && ext) rep.type = 'IP 地址直连的文件下载';
    var PFX = ['普通网站', '免费托管', '建站', '云存储', '动态域名', '内网穿透', '文件下载'];
    if (best && score >= 40 && !official && PFX.some(function (x) { return startsWith(rep.type, x); })) rep.type = best[0] === 'gov' ? '疑似冒充' + best[1] + '的站点' : '疑似仿冒「' + best[1] + '」的站点';
    if (rep.type === '普通网站（未收录）' && best && score >= 40) rep.type = best[0] === 'gov' ? '疑似冒充' + best[1] + '的站点' : '疑似仿冒「' + best[1] + '」的站点';
    rep.hits = Array.from(H.items.keys());
    rep.score = score;
    rep.reasons = reasons.filter(function (x) { return x[0] > 0 || x[2] === 'SHORT_RESOLVED' || x[2] === 'REDIRECT'; }).map(function (x) { return x[1]; });
    if (tips.length) rep.tips = tips;
    delete rep._fraud_top;
  }

  // ════════════════ 提取链接（analyzer.extract_links） ════════════════
  // 提取前先把全角折成半角、中文句号当域名点（对应 Python 的 normalize_for_extract）
  var NORM_DOT_RE = /[\u3002\uff61]/g;
  function normalizeForExtract(text) {
    if (!text) return text;
    INVIS_RE.lastIndex = 0;
    var t0 = text.replace(INVIS_RE, '');  // v2.2.0：零宽字符先去掉再提取
    var t = t0.normalize ? t0.normalize('NFKC') : t0;
    return t.replace(NORM_DOT_RE, '.').split('](').join('] (');  // v2.2.0：[显示网址](真实网址) 分开提取
  }
  // 修“链接被空格打断”（对应 Python 的 _bridge_spaces）：只在空格后紧跟半角字母数字/-/. 时拼接
  var BRIDGE_TAIL_RE = /^[A-Za-z0-9._~:\/?#\[\]@!$&()*+,;=%-]+/;  // 对应 Python _BRIDGE_TAIL_RE
  function bridgeSpaces(raw, tail) {
    if (!tail || (tail.charAt(0) !== ' ' && tail.charAt(0) !== '\t')) return raw;
    var rest = tail.slice(1);
    if (!rest.length || !/[a-z0-9\-.]/i.test(rest.charAt(0))) return raw;
    var host = parseLink(raw).host;
    var tld = host.indexOf('.') >= 0 ? lastPart(host, '.') : '';
    var unfinished = rest.charAt(0) === '-' || rest.charAt(0) === '.' || raw.slice(-1) === '-' || raw.slice(-1) === '.' || !tld || (!inArr(KNOWN_TLDS, tld) && !inArr(HIGH_RISK_TLDS, tld));
    if (!unfinished) return raw;
    var m = rest.match(BRIDGE_TAIL_RE);
    return m ? raw + m[0] : raw;
  }
  var URL_RE = new RegExp('https?://[^' + WS + '<>"\']+', 'gi');
  // Python 的 \b 是 Unicode 感知的（汉字也算“单词字符”），这里用 \p{L}\p{N}_ 模拟
  var BARE_DOMAIN_RE = /(?<![a-z0-9_-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,12}[a-z]{2,}(?![a-z0-9_-])/gi;
  var SPECIAL_RE = new RegExp('(?<![a-z0-9+.\\-])((?:javascript|vbscript|data|file|itms-services|intent|blob)[' + WS + ']*:[^' + WS + '<>"\']{0,300}|(?:weixin|wechat|alipays?|taobao|tmall|mqq|mqqapi|mqqopensdkapi|tg|snssdk1128|bilibili|sinaweibo|pinduoduo|meituan|dingtalk|whatsapp|steam|discord|magnet|thunder|ed2k|ftp|sms|smsto|tel|mailto)://?[^' + WS + '<>"\']{0,300}|magnet:\\?[^' + WS + '<>"\']{0,300})', 'gi');
  function extractLinks(text, limit) {
    if (limit == null) limit = 5;
    if (!text || typeof text !== 'string') return [];
    var lib = getLibrary();
    var out = [];
    var norm = normalizeForExtract(text);
    var urls = [];
    var re = new RegExp(URL_RE.source, 'gi'), mm;
    while ((mm = re.exec(norm)) !== null) {
      var r0 = mm[0];
      var cand = bridgeSpaces(r0, norm.slice(mm.index + r0.length));
      if (cand !== r0) {
        var pc = parseLink(cand);
        urls.push((pc.host && pc.host.indexOf('.') >= 0) ? cand : r0);
      } else {
        urls.push(r0);
      }
    }
    var masked = norm.replace(new RegExp(URL_RE.source, 'gi'), function (x) { return new Array(x.length + 1).join(' '); });
    var nHttp = urls.length;
    urls = urls.concat(masked.match(BARE_DOMAIN_RE) || []);
    var seenHosts = new Set();
    for (var i = 0; i < urls.length; i++) {
      if (out.length >= limit) break;
      var bare = i >= nHttp;
      var raw = urls[i];
      var p = parseLink(raw);
      var h = p.host;
      if (!h || (h.indexOf('.') < 0 && !p.ip)) continue;  // v2.2.0：纯 IPv6 链接也要检测
      if (bare && seenHosts.has(h)) continue;
      seenHosts.add(h);
      if (bare && !p.ip) {
        var tld = lastPart(h, '.');
        if (!inArr(KNOWN_TLDS, tld) && !lib.extra_risky_tlds.has(tld) && !startsWith(tld, 'xn--')) continue;
      }
      out.push([raw, h]);
    }
    SPECIAL_RE.lastIndex = 0;
    var m;
    while ((m = SPECIAL_RE.exec(norm)) !== null) {
      if (out.length >= limit) break;
      var raw2 = m[1];
      var p2 = parseLink(raw2);
      if (p2.scheme && p2.scheme !== 'http' && p2.scheme !== 'https') out.push([raw2, p2.scheme + ':']);
    }
    return out;
  }

  // ════════════════ message.py ════════════════
  var MSG_RULES = { redflags: [], sources: {}, category_tips: {} };
  var MAX_INPUT = 5000, MAX_LINKS = 8;
  var RANK = { unknown: 0, safe: 0, notice: 1, suspicious: 2, high: 3 };
  var SUMMARY = {
    high: '高度可疑：请不要点击、不要转账、不要提供验证码。',
    suspicious: '可疑：先停下来，核实清楚之前不要做任何操作。',
    notice: '需要注意：有值得留意的地方，请按下面的提示核实。',
    safe: '未见异常：链接属于已收录的官方站点，但这不代表绝对没有风险。',
    unknown: '未发现已知的风险特征，但这不等于没有风险，陌生来源仍需核实。'
  };
  var GENERAL_TIPS = {
    high: ['不要点击链接、不要扫码、不要下载对方给的 App。', '不要转账，不要说出或转发验证码。', '如果已经转账或填了银行卡信息，立即拨打 110 报警，并联系银行冻结。'],
    suspicious: ['先别操作，通过官方 App 或官网自己查证，不用对方给的电话和链接。', '拿不准就问家人、老师，或拨打反诈咨询电话。'],
    notice: ['留意上面的提示，在陌生页面不要输入密码、银行卡和验证码。'],
    safe: ['仍请确认地址栏里的域名，不要把验证码告诉任何人。'],
    unknown: ['陌生人发来的链接，先核实来源再打开。']
  };
  function textCategories(text, lib) {
    lib = lib || getLibrary();
    var low = (text || '').toLowerCase(), out = [];
    if (!low) return out;
    lib.categories.forEach(function (cat) {
      var kws = (cat.text || []).filter(function (kw) { return kwIn(kw, low); });
      if (kws.length) out.push({ id: cat.id, name: cat.name, keywords: kws });
    });
    return out;
  }
  function textRedflags(text) {
    var low = (text || '').toLowerCase(), out = [];
    if (!low) return out;
    (MSG_RULES.redflags || []).forEach(function (r) {
      if ((r.none || []).some(function (w) { return low.indexOf(w.toLowerCase()) >= 0; })) return;
      var matched = [], ok = true, groups = r.all || [];
      for (var i = 0; i < groups.length; i++) {
        var hit = null;
        for (var j = 0; j < groups[i].length; j++) if (low.indexOf(groups[i][j].toLowerCase()) >= 0) { hit = groups[i][j]; break; }
        if (hit === null) { ok = false; break; }
        matched.push(hit);
      }
      if (ok) {
        var src = (MSG_RULES.sources || {})[r.src || ''] || {};
        out.push({ id: r.id, level: r.level, cat: r.cat || '', reason: r.reason, matched: matched, source: src.title || '', source_url: src.url || '' });
      }
    });
    return out;
  }
  // 警示教育语境（对应 Python message.py 的 _EDU_RE/_ACTION_RE/_NEG_RE/edu_context）
  // EDU_RE / ACTION_RE / NEG_RE 由 rules.json 的词表生成（见 02_rules_lib.js applyRules）
  var DOWNGRADE = { high: 'suspicious', suspicious: 'notice', notice: 'unknown' };
  function eduContext(text) {
    var t = text || '';
    if (!EDU_RE.test(t)) return false;
    ACTION_RE.lastIndex = 0;
    var m;
    while ((m = ACTION_RE.exec(t)) !== null) {
      var pre = t.slice(Math.max(0, m.index - 8), m.index);
      if (!NEG_RE.test(pre)) return false;
    }
    return true;
  }
  // Markdown/HTML「显示网址 ≠ 真实去向」（对应 Python message.link_text_mismatch，v2.2.0）
  var DOMAINLIKE_RE = /^(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:[\/?#]\S*)?$/i;
  var MD_LINK_RE = /\[([^\]\n]{1,200})\]\(\s*<?([^)\s>]{1,2048})>?\s*\)/g;
  var HTML_A_RE = /<a\b[^>]{0,500}?href\s*=\s*["']?([^"'\s>]{1,2048})["']?[^>]{0,500}>([^<]{1,200})<\/a\s*>/gi;
  var INVIS_LINK_RE = /[A-Za-z0-9.\/:-][\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+[A-Za-z0-9.\/:-]/;
  function invisibleInLink(text) {
    if (INVIS_LINK_RE.test(text || '')) return [{ id: 'invisible_in_link', level: 'suspicious', cat: '', matched: [], reason: '链接里夹着看不见的字符（零宽空格/方向控制符），常被用来让假网址看起来像真的、躲过检测', source: '', source_url: '' }];
    return [];
  }
  function linkTextMismatch(text, lib) {
    lib = lib || getLibrary();
    var norm = (text || '').normalize ? (text || '').normalize('NFKC') : (text || '');
    var pairs = [], m;
    MD_LINK_RE.lastIndex = 0; while ((m = MD_LINK_RE.exec(norm)) !== null) pairs.push([m[1], m[2]]);
    HTML_A_RE.lastIndex = 0; while ((m = HTML_A_RE.exec(norm)) !== null) pairs.push([m[2], m[1]]);
    var out = [];
    pairs.slice(0, 10).forEach(function (pr) {
      var vis = strip(pr[0]), href = pr[1];
      if (!DOMAINLIKE_RE.test(vis)) return;
      var pv = parseLink(vis), ph = parseLink(href);
      if (!pv.host || pv.host.indexOf('.') < 0 || !ph.host || ph.host.indexOf('.') < 0) return;
      var rv = pv.ip ? pv.host : lib.regDomain(pv.host), rh = ph.ip ? ph.host : lib.regDomain(ph.host);
      if (rv === rh) return;
      out.push({ id: 'link_text_mismatch', level: 'high', cat: '', matched: [cpSlice(vis, 0, 60), cpSlice(href, 0, 60)],
        reason: '链接上写的是「' + pv.host + '」，点开实际去的却是「' + ph.host + '」：这是钓鱼常用的“挂羊头卖狗肉”写法', source: '', source_url: '' });
    });
    return out;
  }
  function textLevel(cats, flags) {
    var lv = 'unknown', ts = 0;
    sortBy(cats, function (c) { return -cw(c.id, [0, 0, 5])[2]; }).forEach(function (c) {
      var w = cw(c.id, [0, 0, 5])[2];
      ts += c.keywords.length >= 2 ? w : Math.max(3, floorDiv(w, 2));
    });
    ts = Math.min(ts, 30);
    if (ts >= 6) lv = 'notice';
    flags.forEach(function (f) { if (RANK[f.level] > RANK[lv]) lv = f.level; });
    return [lv, ts];
  }
  function publicReport(rep) {
    var keys = ['url', 'host', 'registrable', 'type', 'tags', 'level', 'label', 'score', 'reasons', 'brand', 'official', 'hidden_dest', 'target', 'advice'];
    var out = {};
    keys.forEach(function (k) { out[k] = has(rep, k) ? rep[k] : null; });
    out.tips = (rep.tips || []).slice();
    return out;
  }
  function checkMessage(text, maxLinks) {
    var lib = getLibrary();
    if (maxLinks == null) maxLinks = MAX_LINKS;
    if (typeof text !== 'string') text = '';
    text = cpSlice(text, 0, MAX_INPUT);
    var stripped = strip(text);
    var res = { kind: 'empty', level: 'unknown', label: '', summary: '', links: [], redflags: [], categories: [], tips: [], text_score: 0, truncated_links: false, edu_context: false };
    if (!stripped) { res.label = '请先输入内容'; return res; }
    var links = extractLinks(text, maxLinks + 1);
    if (links.length > maxLinks) { res.truncated_links = true; links = links.slice(0, maxLinks); }
    if (!links.length && !WS_ANY.test(stripped) && (stripped.indexOf('.') >= 0 || stripped.indexOf(':') >= 0) && cpLen(stripped) <= 2048) links = [[stripped, '']];
    var single = links.length === 1 && (strip(links[0][0]) === stripped || strip(links[0][0]) === normalizeForExtract(stripped));
    res.kind = single ? 'link' : 'message';
    var level = 'unknown', allOfficial = links.length > 0;
    links.forEach(function (l) {
      var rep;
      try { INVIS_RE.lastIndex = 0; var useOrig = single && INVIS_RE.test(stripped); rep = analyzeLink(useOrig ? stripped : l[0], single ? '' : text, 0, lib); } catch (e) { if (DEBUG) throw e; return; }
      res.links.push(publicReport(rep));
      if (RANK[rep.level] > RANK[level]) level = rep.level;
      if (rep.level !== 'safe') allOfficial = false;
    });
    if (!single) {
      var cats = textCategories(text, lib), flags = textRedflags(text).concat(linkTextMismatch(text, lib)).concat(invisibleInLink(text));
      res.categories = cats; res.redflags = flags;
      var tl = textLevel(cats, flags);
      res.text_score = tl[1];
      // 警示/教育语境降一档（对应 Python message.py 的同名逻辑）
      if (tl[0] !== 'unknown' && !flags.some(function (f) { return f.level === 'high'; }) && eduContext(text)) {
        res.edu_context = true;
        tl = [DOWNGRADE[tl[0]] || tl[0], tl[1]];
      }
      if (RANK[tl[0]] > RANK[level]) level = tl[0];
      if (tl[0] !== 'unknown') allOfficial = false;
    }
    if (level === 'unknown' && allOfficial && res.links.length) level = 'safe';
    res.level = level;
    res.label = (level !== 'unknown' || res.links.length) ? LEVELS[level] : '未发现已知诈骗特征';
    res.summary = SUMMARY[level];
    var tips = GENERAL_TIPS[level].slice();
    var ctips = MSG_RULES.category_tips || {}, seen = new Set();
    res.redflags.map(function (f) { return f.cat; }).concat(res.categories.map(function (c) { return c.id; })).forEach(function (cid) {
      var t = ctips[cid];
      if (t && !seen.has(t) && (level === 'notice' || level === 'suspicious' || level === 'high')) { seen.add(t); tips.push(t); }
    });
    res.tips = tips.slice(0, 6);
    return res;
  }

  function init(data) {
    data = data || {};
    if (data.idna) IDNA = data.idna;
    applyRules(data.rules);
    MSG_RULES = data.message_rules || { redflags: [], sources: {}, category_tips: {} };
    LIB = new Library(data);
    return LIB;
  }

  return {
    version: '2.2.0',
    init: init,
    checkMessage: checkMessage,
    analyzeLink: function (raw, text) { return analyzeLink(raw, text || '', 0); },
    extractLinks: extractLinks,
    parseLink: parseLink,
    LEVELS: LEVELS,
    _debug: function (on) { DEBUG = !!on; },
    _internals: { unquote: unquote, toASCII: toASCII, toUnicode: toUnicode, ipAddress: ipAddress, skeleton: skeleton, scoreDomain: scoreDomain, textRedflags: textRedflags, textCategories: textCategories, rulesSnapshot: rulesSnapshot }
  };
});
