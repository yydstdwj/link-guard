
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
