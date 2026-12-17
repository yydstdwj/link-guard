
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
