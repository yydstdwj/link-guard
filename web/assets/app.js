/* 反诈链接体检 · 页面逻辑。所有用户输入只用 textContent 显示，不拼 HTML。 */
(function () {
  'use strict';
  var CFG = window.LG_CONFIG || {};
  var CONTENT = window.LG_CONTENT || { cards: [], quiz: [], sources: {} };
  var $ = function (id) { return document.getElementById(id); };
  var LEVEL_LABEL = { high: '高度可疑', suspicious: '可疑', notice: '注意', safe: '未见异常', unknown: '无法判断' };

  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === 'text') e.textContent = attrs[k];
      else if (k === 'cls') e.className = attrs[k];
      else e.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }
  function safeHref(u) { return /^https?:\/\//i.test(u || '') ? u : null; }
  function srcLink(name, url) {
    var h = safeHref(url);
    return el('div', { cls: 'src' }, ['依据：', h ? el('a', { href: h, target: '_blank', rel: 'noopener noreferrer', text: name }) : name]);
  }

  // ───── 机构配置 ─────
  function applyConfig() {
    var title = CFG.site_title || '反诈链接体检';
    document.title = CFG.org_name ? title + ' · ' + CFG.org_name : title;
    $('site-title').textContent = title;
    $('org-name').textContent = CFG.org_name || '';
    if (CFG.logo) {
      var src = String(CFG.logo);
      if (/^(https:\/\/[^\s"'<>]+|(custom|assets)\/[\w.\-]+\.(png|jpe?g|svg|webp|gif))$/i.test(src)) { $('org-logo').src = src; $('org-logo').hidden = false; }
    }
    $('hotline-text').textContent = CFG.hotline_text || '拿不准就打 96110 反诈专线咨询；已经被骗、转了钱，立即拨打 110 报警。';
    if (CFG.contact_text) { $('contact-text').textContent = CFG.contact_text; $('contact-text').hidden = false; }
    $('footer-text').textContent = CFG.footer_text || '';
    var stats = !!CFG.stats_enabled && CFG.mode === 'server';
    $('privacy-stats-on').hidden = !stats;
    $('privacy-stats-off').hidden = stats;
    if (CFG.mode !== 'server') $('privacy-fallback').hidden = true;
    $('version-line').textContent = '检测引擎版本 ' + ((window.LinkGuard && window.LinkGuard.version) || CFG.version || '?') + (CFG.mode === 'server' ? '（服务器版）' : '（离线版）');
  }

  // ───── 检测引擎（本地优先，旧浏览器回退到服务器） ─────
  var localOK = false;
  try {
    if (window.LinkGuard && window.LG_DATA) {
      window.LinkGuard.init(window.LG_DATA);
      localOK = window.LinkGuard.checkMessage('taobao.com').level === 'safe';
    }
  } catch (e) { localOK = false; }

  function runCheck(text) {
    if (localOK) {
      try {
        var r = window.LinkGuard.checkMessage(text);
        if (CFG.stats_enabled && CFG.mode === 'server' && r.kind !== 'empty' && window.fetch) {
          fetch('api/hit', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ level: r.level, kind: r.kind }) }).catch(function () {});
        }
        return Promise.resolve(r);
      } catch (e) { /* 落到服务器 */ }
    }
    if (CFG.mode === 'server' && window.fetch) {
      return fetch('api/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: text }) })
        .then(function (resp) {
          return resp.json().then(function (j) { if (!resp.ok) throw new Error(j.error || ('服务器返回 ' + resp.status)); return j; });
        });
    }
    return Promise.reject(new Error('你的浏览器版本太旧，无法运行检测程序。请升级系统/浏览器后再试，或使用学校提供的服务器网址。'));
  }

  // ───── 结果渲染 ─────
  function renderLink(l, isTarget) {
    var box = el('div', { cls: 'link' });
    box.appendChild(el('div', { cls: 'res-head' }, [el('span', { cls: 'lv lv-' + l.level, text: l.label || LEVEL_LABEL[l.level] }), el('span', { cls: 'host', text: l.host || l.url })]));
    if (l.type) box.appendChild(el('div', { cls: 'type', text: (isTarget ? '跳转目标 · ' : '') + l.type + (l.tags && l.tags.length ? '（' + l.tags.join('、') + '）' : '') }));
    if (l.url && l.url !== l.host) box.appendChild(el('div', { cls: 'full', text: l.url.length > 160 ? l.url.slice(0, 160) + '…' : l.url }));
    if (l.reasons && l.reasons.length) box.appendChild(el('ul', { cls: 'reasons' }, l.reasons.slice(0, 5).map(function (r) { return el('li', { text: r }); })));
    if (l.advice) box.appendChild(el('div', { cls: 'advice', text: l.advice }));
    if (l.target) { var t = el('div', { cls: 'target' }, [el('div', { text: '⤷ 这个链接会把你带到另一个网址：' })]); t.appendChild(renderLink(l.target, true)); box.appendChild(t); }
    return box;
  }

  function render(r) {
    var out = $('result');
    out.textContent = '';
    if (r.kind === 'empty') { out.appendChild(el('div', { cls: 'warn', text: '请先粘贴要检测的链接或消息。' })); return; }
    var box = el('div', { cls: 'res b-' + r.level });
    box.appendChild(el('div', { cls: 'res-head' }, [el('span', { cls: 'lv big lv-' + r.level, text: r.label || LEVEL_LABEL[r.level] }),
      el('span', { cls: 'note', text: r.kind === 'link' ? '链接检测' : '消息检测' + (r.links.length ? '（含 ' + r.links.length + ' 个链接）' : '') })]));
    box.appendChild(el('div', { cls: 'summary', text: r.summary }));
    if (r.redflags && r.redflags.length) {
      box.appendChild(el('h3', { text: '⚠️ 消息里的危险信号' }));
      r.redflags.forEach(function (f) { box.appendChild(el('div', { cls: 'flag' }, [el('div', { text: f.reason }), f.source ? srcLink(f.source, f.source_url) : null])); });
    }
    if (r.categories && r.categories.length) {
      box.appendChild(el('h3', { text: '像哪类诈骗话术' }));
      box.appendChild(el('div', { text: r.categories.map(function (c) { return c.name + '（' + c.keywords.slice(0, 4).join('、') + '）'; }).join('；') }));
    }
    if (r.links && r.links.length) {
      box.appendChild(el('h3', { text: r.kind === 'link' ? '链接详情' : '消息里的链接' }));
      r.links.forEach(function (l) { box.appendChild(renderLink(l)); });
      if (r.truncated_links) box.appendChild(el('div', { cls: 'note', text: '链接太多，只检测了前 ' + r.links.length + ' 个。' }));
    }
    if (r.tips && r.tips.length) {
      box.appendChild(el('h3', { text: '建议你这样做' }));
      box.appendChild(el('ul', { cls: 'tips' }, r.tips.map(function (t) { return el('li', { text: t }); })));
    }
    box.appendChild(el('div', { cls: 'note', text: '结果只是风险提示，可能漏判或误判；没查出问题不代表一定没有风险。' }));
    out.appendChild(box);
    if (out.scrollIntoView) out.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  var EXAMPLES = [
    'https://taobao.com.shop-vip.top/login',
    '兼职刷单，日结 200+，先垫付后返利，佣金当场结，详情点 http://jianzhi-rw.xyz/task',
    '这里是市公安局，你的银行卡涉嫌洗钱，需要配合调查，把资金转入安全账户，不要告诉家人',
    'https://www.12306.cn/'
  ];

  function doCheck() {
    var text = $('input').value;
    $('result').textContent = '';
    $('result').appendChild(el('div', { cls: 'spin', text: '检测中…' }));
    runCheck(text).then(render, function (e) { $('result').textContent = ''; $('result').appendChild(el('div', { cls: 'warn', text: '检测失败：' + (e && e.message || e) })); });
  }

  function initCheck() {
    $('btn-check').addEventListener('click', doCheck);
    $('input').addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) doCheck(); });
    $('btn-clear').addEventListener('click', function () { $('input').value = ''; $('result').textContent = ''; $('input').focus(); });
    var paste = $('btn-paste');
    if (navigator.clipboard && navigator.clipboard.readText) {
      paste.addEventListener('click', function () {
        navigator.clipboard.readText().then(function (t) { $('input').value = t; }, function () { $('input').focus(); });
      });
    } else paste.hidden = true;
    Array.prototype.forEach.call(document.querySelectorAll('[data-ex]'), function (b) {
      b.addEventListener('click', function () { $('input').value = EXAMPLES[+b.getAttribute('data-ex')]; doCheck(); });
    });
    if (!localOK) {
      var w = $('engine-warn'); w.hidden = false;
      w.textContent = CFG.mode === 'server' ? '提示：你的浏览器较旧，检测将由本站服务器完成（不保存内容）。' : '提示：你的浏览器版本太旧，无法运行离线检测程序，请升级系统或浏览器。';
    }
  }

  // ───── 防骗知识 ─────
  function initCards() {
    var wrap = $('cards');
    (CONTENT.cards || []).forEach(function (c) {
      var body = el('div', { cls: 'body' }, [
        el('div', { text: '常见套路：' }),
        el('ol', null, (c.how || []).map(function (s) { return el('li', { text: s }); })),
        el('div', { cls: 'remember', text: '记住：' + c.remember })
      ]);
      (c.src || []).forEach(function (k) { var s = CONTENT.sources[k]; if (s) body.appendChild(srcLink(s.name, s.url)); });
      var sum = el('summary', null, [el('span', { cls: 'ic', text: c.icon || '•' }),
        el('div', null, [el('div', { cls: 't' }, [c.title, c.tag ? el('span', { cls: 'tag', text: c.tag }) : null]), el('div', { cls: 'lead', text: c.lead })])]);
      wrap.appendChild(el('details', { cls: 'card' }, [sum, body]));
    });
  }

  // ───── 小测验 ─────
  function initQuiz() {
    var qs = CONTENT.quiz || [], i = 0, right = 0, box = $('quiz');
    function show() {
      box.textContent = '';
      if (i >= qs.length) {
        box.appendChild(el('div', { cls: 'q' }, [
          el('div', { cls: 'score', text: '答对 ' + right + ' / ' + qs.length }),
          el('p', { text: right === qs.length ? '全部答对！把这个网页分享给家人和同学吧。' : '回到“防骗知识”看看答错的那几类骗局，再来挑战一次。' }),
          el('p', { cls: 'note', text: '记住三不：不点陌生链接、不说验证码、不给陌生人转账。拿不准就打 96110。' }),
          (function () { var b = el('button', { cls: 'primary', type: 'button', text: '再做一次' }); b.addEventListener('click', function () { i = 0; right = 0; show(); }); return b; })()
        ]));
        return;
      }
      var q = qs[i], answered = false;
      var card = el('div', { cls: 'q' }, [el('div', { cls: 'n', text: '第 ' + (i + 1) + ' / ' + qs.length + ' 题' }), el('div', { cls: 'qt', text: q.q })]);
      var btns = q.options.map(function (o, k) {
        var b = el('button', { cls: 'opt', type: 'button', text: String.fromCharCode(65 + k) + '. ' + o });
        b.addEventListener('click', function () {
          if (answered) return; answered = true;
          if (k === q.answer) right++;
          btns.forEach(function (bb, kk) { if (kk === q.answer) bb.className += ' right'; else if (kk === k) bb.className += ' wrong'; });
          card.appendChild(el('div', { cls: 'explain', text: (k === q.answer ? '✅ 答对了。' : '❌ 正确答案是 ' + String.fromCharCode(65 + q.answer) + '。') + q.explain }));
          var nx = el('button', { cls: 'primary', type: 'button', text: i + 1 < qs.length ? '下一题' : '看成绩' });
          nx.style.marginTop = '10px'; nx.style.width = '100%';
          nx.addEventListener('click', function () { i++; show(); window.scrollTo(0, 0); });
          card.appendChild(nx);
        });
        card.appendChild(b); return b;
      });
      box.appendChild(card);
    }
    show();
  }

  // ───── 页签 ─────
  function route() {
    var tab = (location.hash || '#check').slice(1);
    if (!$('tab-' + tab)) tab = 'check';
    ['check', 'learn', 'quiz', 'privacy'].forEach(function (t) { $('tab-' + t).hidden = t !== tab; });
    Array.prototype.forEach.call(document.querySelectorAll('.tabs a'), function (a) { a.className = a.getAttribute('data-tab') === tab ? 'on' : ''; });
  }

  applyConfig();
  initCheck();
  initCards();
  initQuiz();
  window.addEventListener('hashchange', route);
  route();
})();
