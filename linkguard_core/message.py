# -*- coding: utf-8 -*-
"""整段消息体检（v2.0 新增，供网页版 / API 使用）

输入可以是一条链接，也可以是一整段短信、聊天记录。做三件事：
  1. 提取其中的链接，逐条用 analyzer.analyze_link 研判；
  2. 找出“红线话术”（索要验证码、安全账户、共享屏幕……，见 data/message_rules.json）；
  3. 统计命中的诈骗话术类别（data/fraud.json 的 text 词表）。
最终给出整体档位：高度可疑 / 可疑 / 注意 / 未见异常 / 无法判断。
本模块的逻辑在 web/assets/engine.js 里有一份逐行对应的 JS 移植，两边结果由 tests/parity 对拍。
"""
import json
import os
import re
import unicodedata

from .analyzer import LEVELS, analyze_link, parse_link, _INVIS_RE, extract_links, normalize_for_extract, _CAT_WEIGHTS
from .library import get_library
from .rules import ACTION_WORDS, EDU_WORDS, NEG_WORDS

MAX_INPUT = 5000
MAX_LINKS = 8
_RANK = {'unknown': 0, 'safe': 0, 'notice': 1, 'suspicious': 2, 'high': 3}
_WS_RE = re.compile(r'\s')
_ASCII_KW_CACHE = {}

# 警示教育语境：这句是在“讲防骗知识”，不是在“实施诈骗”。
# 学校/派出所拿宣传口径来演示时，不能被判成可疑——否则工具当场失去可信度。
def _alt(words):
    return re.compile('(' + '|'.join(re.escape(w) for w in words) + ')')


_EDU_RE = _alt(EDU_WORDS)        # 警示词（data/rules.json）
_ACTION_RE = _alt(ACTION_WORDS)  # 要求对方“动手”的祈使动作：有这些就是话术，不是宣传
_NEG_RE = _alt(NEG_WORDS)        # 否定/警示前缀：动作词前面紧挨着这些字样时，是“劝阻”而不是“指使”
_DOWNGRADE = {'high': 'suspicious', 'suspicious': 'notice', 'notice': 'unknown'}


def edu_context(text):
    """True 表示这段文字是在讲防骗知识（警示/教育口径），而不是诈骗话术本身。

    判据：出现警示词，并且每个“动作词”前面都紧挨着否定词
    （例如「不要向陌生人转账」「请勿点击链接」）。"""
    t = text or ''
    if not _EDU_RE.search(t):
        return False
    for m in _ACTION_RE.finditer(t):
        if not _NEG_RE.search(t[max(0, m.start() - 8):m.start()]):
            return False
    return True

SUMMARY = {
    'high': '高度可疑：请不要点击、不要转账、不要提供验证码。',
    'suspicious': '可疑：先停下来，核实清楚之前不要做任何操作。',
    'notice': '需要注意：有值得留意的地方，请按下面的提示核实。',
    'safe': '未见异常：链接属于已收录的官方站点，但这不代表绝对没有风险。',
    'unknown': '未发现已知的风险特征，但这不等于没有风险，陌生来源仍需核实。',
}
GENERAL_TIPS = {
    'high': ['不要点击链接、不要扫码、不要下载对方给的 App。', '不要转账，不要说出或转发验证码。', '如果已经转账或填了银行卡信息，立即拨打 110 报警，并联系银行冻结。'],
    'suspicious': ['先别操作，通过官方 App 或官网自己查证，不用对方给的电话和链接。', '拿不准就问家人、老师，或拨打反诈咨询电话。'],
    'notice': ['留意上面的提示，在陌生页面不要输入密码、银行卡和验证码。'],
    'safe': ['仍请确认地址栏里的域名，不要把验证码告诉任何人。'],
    'unknown': ['陌生人发来的链接，先核实来源再打开。'],
}

_RULES = None


def _load_rules():
    global _RULES
    if _RULES is None:
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'message_rules.json'), encoding='utf-8') as f:
                _RULES = json.load(f)
        except Exception:
            _RULES = {'redflags': [], 'sources': {}, 'category_tips': {}}
    return _RULES


def _kw_in(kw, low):
    k = kw.lower()
    if k.isascii() and k.isalnum():
        rx = _ASCII_KW_CACHE.get(k)
        if rx is None:
            rx = _ASCII_KW_CACHE[k] = re.compile(r'(?<![a-z0-9])' + re.escape(k) + r'(?![a-z0-9])')
        return bool(rx.search(low))
    return k in low


def text_categories(text, lib=None):
    """返回 [{'id','name','keywords':[...]}]，按 fraud.json 顺序"""
    lib = lib or get_library()
    low = (text or '').lower()
    out = []
    if not low:
        return out
    for cat in lib.categories:
        kws = [kw for kw in cat.get('text', []) if _kw_in(kw, low)]
        if kws:
            out.append({'id': cat['id'], 'name': cat['name'], 'keywords': kws})
    return out


def text_redflags(text):
    rules = _load_rules()
    low = (text or '').lower()
    out = []
    if not low:
        return out
    for r in rules.get('redflags', []):
        if any(w.lower() in low for w in r.get('none', [])):
            continue
        matched = []
        ok = True
        for group in r.get('all', []):
            hit = next((w for w in group if w.lower() in low), None)
            if hit is None:
                ok = False
                break
            matched.append(hit)
        if ok:
            src = rules.get('sources', {}).get(r.get('src', ''), {})
            out.append({'id': r['id'], 'level': r['level'], 'cat': r.get('cat', ''), 'reason': r['reason'], 'matched': matched,
                        'source': src.get('title', ''), 'source_url': src.get('url', '')})
    return out


_DOMAINLIKE_RE = re.compile(r'^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:[/?#]\S*)?$', re.I)
_MD_LINK_RE = re.compile(r'\[([^\]\n]{1,200})\]\(\s*<?([^)\s>]{1,2048})>?\s*\)')
_HTML_A_RE = re.compile(r'<a\b[^>]{0,500}?href\s*=\s*["\']?([^"\'\s>]{1,2048})["\']?[^>]{0,500}>([^<]{1,200})</a\s*>', re.I)


_INVIS_LINK_RE = re.compile('[A-Za-z0-9./:-][\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+[A-Za-z0-9./:-]')


def invisible_in_link(text):
    """链接里夹着零宽/方向控制字符（v2.2.0）"""
    if _INVIS_LINK_RE.search(text or ''):
        return [{'id': 'invisible_in_link', 'level': 'suspicious', 'cat': '', 'matched': [],
                 'reason': '链接里夹着看不见的字符（零宽空格/方向控制符），常被用来让假网址看起来像真的、躲过检测',
                 'source': '', 'source_url': ''}]
    return []


def link_text_mismatch(text, lib=None):
    """Markdown [显示网址](真实网址) / HTML <a href=真实网址>显示网址</a>：显示的域名和真实去向不同 → 高危红旗（v2.2.0）"""
    lib = lib or get_library()
    norm = unicodedata.normalize('NFKC', text or '')
    pairs = [(m.group(1), m.group(2)) for m in _MD_LINK_RE.finditer(norm)]
    pairs += [(m.group(2), m.group(1)) for m in _HTML_A_RE.finditer(norm)]
    out = []
    for vis, href in pairs[:10]:
        vis = vis.strip()
        if not _DOMAINLIKE_RE.match(vis):
            continue
        pv, ph = parse_link(vis), parse_link(href)
        if not pv['host'] or '.' not in pv['host'] or not ph['host'] or '.' not in ph['host']:
            continue
        rv = pv['host'] if pv['ip'] else lib.reg_domain(pv['host'])
        rh = ph['host'] if ph['ip'] else lib.reg_domain(ph['host'])
        if rv == rh:
            continue
        out.append({'id': 'link_text_mismatch', 'level': 'high', 'cat': '', 'matched': [vis[:60], href[:60]],
                    'reason': '链接上写的是「%s」，点开实际去的却是「%s」：这是钓鱼常用的“挂羊头卖狗肉”写法' % (pv['host'], ph['host']),
                    'source': '', 'source_url': ''})
    return out


def _text_level(cats, flags):
    lv = 'unknown'
    ts = 0
    for c in sorted(cats, key=lambda c: -_CAT_WEIGHTS.get(c['id'], (0, 0, 5))[2]):
        w = _CAT_WEIGHTS.get(c['id'], (0, 0, 5))[2]
        ts += w if len(c['keywords']) >= 2 else max(3, w // 2)
    ts = min(ts, 30)
    if ts >= 6:
        lv = 'notice'
    for f in flags:
        if _RANK[f['level']] > _RANK[lv]:
            lv = f['level']
    return lv, ts


def public_report(rep):
    keys = ('url', 'host', 'registrable', 'type', 'tags', 'level', 'label', 'score', 'reasons', 'brand', 'official', 'hidden_dest', 'target', 'advice')
    out = {k: rep.get(k) for k in keys}
    out['tips'] = list(rep.get('tips', []))
    return out


def check_message(text, max_links=MAX_LINKS, lib=None):
    """整段消息体检。任何输入都不抛异常，返回可直接 JSON 序列化的 dict。"""
    lib = lib or get_library()
    if not isinstance(text, str):
        text = ''
    text = text[:MAX_INPUT]
    stripped = text.strip()
    res = {'kind': 'empty', 'level': 'unknown', 'label': '', 'summary': '', 'links': [], 'redflags': [], 'categories': [],
           'tips': [], 'text_score': 0, 'truncated_links': False, 'edu_context': False}
    if not stripped:
        res['label'] = '请先输入内容'
        return res
    links = extract_links(text, limit=max_links + 1)
    if len(links) > max_links:
        res['truncated_links'] = True
        links = links[:max_links]
    if not links and not _WS_RE.search(stripped) and ('.' in stripped or ':' in stripped) and len(stripped) <= 2048:
        links = [(stripped, '')]
    single = len(links) == 1 and links[0][0].strip() in (stripped, normalize_for_extract(stripped))
    res['kind'] = 'link' if single else 'message'
    level = 'unknown'
    all_official = bool(links)
    for raw, _h in links:
        try:
            rep = analyze_link(stripped if (single and _INVIS_RE.search(stripped)) else raw, text='' if single else text, lib=lib)
        except Exception:
            continue
        res['links'].append(public_report(rep))
        if _RANK[rep['level']] > _RANK[level]:
            level = rep['level']
        if rep['level'] != 'safe':
            all_official = False
    if not single:
        cats = text_categories(text, lib)
        flags = text_redflags(text) + link_text_mismatch(text, lib) + invisible_in_link(text)
        res['categories'] = cats
        res['redflags'] = flags
        tl, ts = _text_level(cats, flags)
        res['text_score'] = ts
        # 警示/教育语境降一档：讲防骗知识的句子不该被当成诈骗话术（关键词仍照常展示）
        # 命中“高危红线”（安全账户、共享屏幕……）时不降档：诈骗话术里常夹「请勿挂断」「温馨提示」
        if tl != 'unknown' and not any(f['level'] == 'high' for f in flags) and edu_context(text):
            res['edu_context'] = True
            tl = _DOWNGRADE.get(tl, tl)
        if _RANK[tl] > _RANK[level]:
            level = tl
        if tl != 'unknown':
            all_official = False
    if level == 'unknown' and all_official and res['links']:
        level = 'safe'
    res['level'] = level
    res['label'] = LEVELS[level] if (level != 'unknown' or res['links']) else '未发现已知诈骗特征'
    res['summary'] = SUMMARY[level]
    tips = list(GENERAL_TIPS[level])
    ctips = _load_rules().get('category_tips', {})
    seen = set()
    for cid in [f['cat'] for f in res['redflags']] + [c['id'] for c in res['categories']]:
        t = ctips.get(cid)
        if t and t not in seen and level in ('notice', 'suspicious', 'high'):
            seen.add(t)
            tips.append(t)
    res['tips'] = tips[:6]
    return res
