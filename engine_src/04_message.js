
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
