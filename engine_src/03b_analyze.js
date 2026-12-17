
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
