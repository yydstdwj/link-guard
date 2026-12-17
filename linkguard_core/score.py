# -*- coding: utf-8 -*-
"""打分与分档（免费版）

打分逻辑逐行对照 antfraud/lib/score.js 的 buildContext / score 移植。
分档按施工包：>=70 高度可疑，>=40 可疑，其余为「无法判断」。
免费版对外只暴露 top_reason（最强 1 条原因），不输出完整分数明细。
新增 SUBDOMAIN_DEEP。
"""
import re

from .rules import (
    BRANDS,
    HIGH_RISK_TLDS,
    PINYIN_BAIT,
    PLAIN_SUBDOMAIN_PREFIXES,
    RISKY_KEYWORDS,
    SHORT_BRAND_AFFIXES,
    SHORT_BRAND_MAX_LEN,
    RULE_ORDER,
    TWO_LEVEL_TLDS,
    WEIGHTS,
    is_official,
)

_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
_TOKEN_SPLIT_RE = re.compile(r'[-0-9.]+')
_GOV_LIKE_RE = re.compile(r'(zhengwu|zhengfu)')  # v2.1.0：gov 改为按词块匹配（见 _short_brand_hit）


def _affix_ok(rest: str) -> bool:
    """短品牌词贴着的另一半是不是诱导词（拼音诱导词 / 高危词 / 常见钓鱼词缀）。"""
    return rest in PINYIN_BAIT or rest in SHORT_BRAND_AFFIXES or (len(rest) >= 3 and rest in RISKY_KEYWORDS)


def _short_brand_hit(word: str, tokens: list) -> bool:
    """v2.1.0（F17）：<=3 字母的品牌词不再做子串匹配。
    词块（按 - . 数字 切开）等于该词，或以它开头/结尾且另一半是诱导词时才算命中，
    避免 jdsports / unibocconi / ccbill / qqq / govtech 这类正规网站被判仿冒。"""
    for t in tokens:
        if t == word:
            return True
        if len(t) > len(word):
            if t.startswith(word) and _affix_ok(t[len(word):]):
                return True
            if t.endswith(word) and _affix_ok(t[:-len(word)]):
                return True
    return False


def _strip_plain_prefix(label_parts: list) -> list:
    """去掉开头的 www / m / wap（F18）。只去一层，且至少保留一段。"""
    if len(label_parts) > 1 and label_parts[0] in PLAIN_SUBDOMAIN_PREFIXES:
        return label_parts[1:]
    return label_parts

HINTS = {
    'high': '该链接符合已知诈骗或引流站点的多项特征。请不要点击、不要登录、不要转账，不要提供验证码。',
    'suspicious': '该链接存在若干可疑特征。请先停下来：不要注册、不要充值、不要提供任何个人信息。',
    'unknown': '未命中已知风险特征，但这不代表可以放心，陌生链接请自行核实。',
}


def split_tld(domain: str) -> dict:
    """与 intel.js splitTld 一致：返回 label（去掉后缀的全部部分）、tld、sld"""
    parts = domain.split('.')
    if len(parts) < 2:
        return {'label': domain, 'tld': '', 'sld': domain}
    last2 = '.'.join(parts[-2:])
    if last2 in TWO_LEVEL_TLDS:
        label = '.'.join(parts[:-2])
        sld = parts[-3] if len(parts) >= 3 else label
        return {'label': label, 'tld': last2, 'sld': sld}
    return {'label': '.'.join(parts[:-1]), 'tld': parts[-1], 'sld': parts[-2]}


def _normalize(domain) -> str:
    if not isinstance(domain, str):
        return ''
    return domain.strip().lower().rstrip('.')


def build_context(domain: str) -> dict:
    ctx = {
        'domain': domain, 'hit_keywords': [], 'imitation_brand': None,
        'hyphen_count': 0, 'digit_count': 0, 'label_length': 0,
        'tld': '', 'sld': '', 'dot_count': 0, 'sub_count': 0,
    }
    if not domain:
        return ctx
    if _IPV4_RE.match(domain):
        ctx['tld'] = 'ip'
        ctx['sld'] = domain
        return ctx

    ctx['dot_count'] = domain.count('.')
    parts = split_tld(domain)
    ctx['tld'] = parts['tld']
    ctx['sld'] = parts['sld']
    label = parts['label'].lower()
    # v2.1.0（F18）：长度、层级不再把 www. 和二级后缀（.com.cn）算进去；
    # 长度看去掉 www 后最长的一段，层级看去掉 www 后还剩几层子域
    core_parts = _strip_plain_prefix(label.split('.'))
    ctx['sub_count'] = len(core_parts) - 1
    ctx['label_length'] = max(len(x) for x in core_parts)
    ctx['hyphen_count'] = label.count('-')
    ctx['digit_count'] = sum(1 for ch in label if ch.isdigit() and ch.isascii())

    # 关键词：短词（<3）整词匹配，其余子串匹配；再按词块扩一次（>=4）
    tokens = [t for t in _TOKEN_SPLIT_RE.split(label) if t]
    hits = []
    for kw in RISKY_KEYWORDS:
        if len(kw) < 3:
            if kw in tokens and kw not in hits:
                hits.append(kw)
        elif kw in label and kw not in hits:
            hits.append(kw)
    for t in tokens:
        for kw in RISKY_KEYWORDS:
            if len(kw) >= 4 and kw in t and kw not in hits:
                hits.append(kw)
    ctx['hit_keywords'] = hits

    # 仿冒品牌：排除官方域名及其子域
    if not is_official(domain):
        for b in BRANDS:
            w = b['word']
            if w == 'gov':
                if (_short_brand_hit('gov', tokens) or _GOV_LIKE_RE.search(label)) and not domain.endswith('.gov.cn'):
                    ctx['imitation_brand'] = b['name']
                    break
                continue
            if w.isalpha() and len(w) <= SHORT_BRAND_MAX_LEN:
                if _short_brand_hit(w, tokens):
                    ctx['imitation_brand'] = b['name']
                    break
                continue
            if w in label:
                ctx['imitation_brand'] = b['name']
                break
    return ctx


_TESTS = {
    'RISKY_KEYWORD': lambda c: len(c['hit_keywords']) > 0,
    'IMITATION_BRAND': lambda c: bool(c['imitation_brand']),
    'MANY_HYPHENS': lambda c: c['hyphen_count'] >= 2,
    'DIGIT_HEAVY': lambda c: c['digit_count'] >= 4,
    'LONG_DOMAIN': lambda c: c['label_length'] >= 15,
    'RISKY_TLD': lambda c: c['tld'] in HIGH_RISK_TLDS,
    'SUBDOMAIN_DEEP': lambda c: c.get('sub_count', 0) >= 2,
}


def _reason_for(rid: str, ctx: dict) -> str:
    """把规则 ID 转成老百姓看得懂的一句话（免费版 top_reason 用）。"""
    if rid == 'RISKY_KEYWORD':
        kw = (ctx.get('hit_keywords') or ['高危词'])[0]
        return f'域名包含高危词「{kw}」'
    if rid == 'IMITATION_BRAND':
        return f'疑似仿冒「{ctx.get("imitation_brand") or "知名品牌"}」'
    if rid == 'RISKY_TLD':
        tld = ctx.get('tld') or '?'
        return f'使用高风险后缀 .{tld}'
    if rid == 'MANY_HYPHENS':
        return '连字符过多'
    if rid == 'DIGIT_HEAVY':
        return '数字过多'
    if rid == 'LONG_DOMAIN':
        return '域名过长'
    if rid == 'SUBDOMAIN_DEEP':
        return '子域名层级过多'
    return '命中风险特征'


def to_level(score: int) -> tuple:
    """返回 (档位key, 中文标签)。免费版只有三档，第三档是「无法判断」。"""
    if score >= 70:
        return 'high', '高度可疑'
    if score >= 40:
        return 'suspicious', '可疑'
    return 'unknown', '无法判断'


def score_domain(domain) -> dict:
    """对单个域名打分。任何输入都不抛异常。

    返回 {'domain', 'score', 'level', 'label', 'hint', 'hits', 'top_reason'}；
    hits 仅供内部记录与测试；免费版对外只输出 top_reason（最强 1 条）。
    """
    d = _normalize(domain)
    try:
        ctx = build_context(d)
    except Exception:  # 群里不能因为个别输入崩溃
        ctx = build_context('')
    hits = []
    total = 0
    for rid in RULE_ORDER:
        try:
            hit = bool(_TESTS[rid](ctx))
        except Exception:
            hit = False
        if hit:
            hits.append(rid)
            total += WEIGHTS[rid]
    final = min(100, total)  # 与 score.js 一致：封顶 100
    key, label = to_level(final)
    top_reason = None
    if hits:
        top_id = max(hits, key=lambda rid: WEIGHTS.get(rid, 0))
        top_reason = _reason_for(top_id, ctx)
    return {
        'domain': d, 'score': final, 'raw_score': total,
        'level': key, 'label': label, 'hint': HINTS[key], 'hits': hits,
        'top_reason': top_reason,
    }
