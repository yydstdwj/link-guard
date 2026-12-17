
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
