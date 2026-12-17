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
