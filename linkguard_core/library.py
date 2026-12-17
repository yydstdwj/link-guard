# -*- coding: utf-8 -*-
"""数据库加载（v1.1.0 新增）

所有品牌 / 站点类型 / 诈骗话术都放在 data/*.json 里，想扩充只改 JSON 即可，不用动代码。
加载失败（文件缺失或损坏）时退回空库：插件自动退化成 v1.0.x 的行为，不会崩溃。
"""
import json
import os
import re
import unicodedata

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')

# 多级公共后缀、常见顶级域：v2.1.0 起放在 data/rules.json（与 JS 共用）
from .rules import KNOWN_TLDS, MULTI_SUFFIXES  # noqa: E402,F401

_EMPTY = {'brands': [], 'hosts': [], 'paths': [], 'shorteners': [], 'hosting': [], 'app_dist': [], 'restricted': [],
          'extensions': {}, 'schemes': {}, 'categories': [], 'bait': [], 'bait_weak': [], 'redirect_params': [], 'extra_risky_tlds': [], 'login_path': []}


def _load_json(name):
    try:
        with open(os.path.join(DATA_DIR, name), 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def _nfkc(s):
    return unicodedata.normalize('NFKC', s or '')


class Library:
    def __init__(self, data=None):
        d = dict(_EMPTY)
        if data is None:
            for fn in ('brands.json', 'sites.json', 'fraud.json'):
                d.update({k: v for k, v in _load_json(fn).items() if not k.startswith('_') and k != 'version'})
        else:
            d.update(data)
        self.brands = d['brands']
        self.brand_by_id = {b['id']: b for b in self.brands}
        self.brand_domains = {}   # 官方域名 -> brand
        self.tokens = {}          # 仿冒词 -> brand
        for b in self.brands:
            for dom in b.get('domains', []):
                self.brand_domains.setdefault(dom.lower(), b)
            toks = set(t.lower() for t in b.get('tokens', []))
            # 官方域名里足够长、足够独特的名字（如 microsoftonline）也当作仿冒词；短词/通用词靠 tokens 显式列出
            for dom in b.get('domains', []):
                labels = dom.lower().split('.')
                sld = labels[-3] if len(labels) >= 3 and '.'.join(labels[-2:]) in MULTI_SUFFIXES else (labels[-2] if len(labels) >= 2 else labels[0])
                if len(sld) >= 8 and sld.isalpha():
                    toks.add(sld)
            b['_tokens'] = sorted(toks)
            # 按排序后的顺序登记，保证每次运行结果一致（set 的遍历顺序受 PYTHONHASHSEED 影响）
            for t in b['_tokens']:
                self.tokens.setdefault(t, b)
        self.site_hosts = {h['d'].lower(): h for h in d['hosts']}
        self.site_paths = {}
        for p in d['paths']:
            self.site_paths.setdefault(p['d'].lower(), []).append(p)
        self.shorteners = {s['d'].lower(): s for s in d['shorteners']}
        self.hosting = {h['d'].lower(): h for h in d['hosting']}
        self.app_dist = {h['d'].lower(): h for h in d['app_dist']}
        self.restricted = {r['d'].lower(): r for r in d['restricted']}
        self.extensions = d['extensions']
        self.schemes = d['schemes']
        self.categories = d['categories']
        self.bait = set(x.lower() for x in d['bait'])  # 强诱导词
        self.bait_weak = self.bait | set(x.lower() for x in d.get('bait_weak', []))
        self.redirect_params = set(x.lower() for x in d['redirect_params'])
        self.extra_risky_tlds = set(x.lower() for x in d['extra_risky_tlds'])
        self.login_path = set(x.lower() for x in d['login_path'])
        # 模糊比对用：长度 >= 6 的词
        self.fuzzy_tokens = [(t, b) for t, b in self.tokens.items() if len(t) >= 6]
        self.suffixes = set(MULTI_SUFFIXES) | set(self.hosting.keys())
        self.skeletons = {}
        for t, b in self.tokens.items():
            if len(t) >= 5:
                self.skeletons.setdefault(skeleton(t), (t, b))

    # ── 查找：取最长后缀匹配 ──
    def _suffix_match(self, host, table):
        labels = host.split('.')
        for i in range(len(labels) - 1):
            cand = '.'.join(labels[i:])
            if cand in table:
                return cand, table[cand]
        return None, None

    def match_brand(self, host):
        return self._suffix_match(host, self.brand_domains)

    def match_site(self, host):
        return self._suffix_match(host, self.site_hosts)

    def match_shortener(self, host):
        return self._suffix_match(host, self.shorteners)

    def match_hosting(self, host):
        return self._suffix_match(host, self.hosting)

    def match_app_dist(self, host):
        return self._suffix_match(host, self.app_dist)

    def match_restricted(self, host):
        return self._suffix_match(host, self.restricted)

    def reg_domain(self, host):
        """真正的主域（含常见多级后缀、托管平台后缀）"""
        labels = host.split('.')
        if len(labels) <= 2:
            return host
        # 先找最长的已知后缀
        for i in range(0, len(labels) - 1):
            suf = '.'.join(labels[i:])
            if suf in self.suffixes and i >= 1:
                return '.'.join(labels[i - 1:])
        # 通用的“国家后缀 + com/co/net/org…”二级后缀（co.ke、com.br、com.do 等），不必逐个收录
        if len(labels[-1]) == 2 and labels[-2] in ('com', 'co', 'net', 'org', 'ac', 'or', 'ne', 'edu', 'gov', 'go', 'gob', 'gv', 'nom', 'in'):
            return '.'.join(labels[-3:])
        return '.'.join(labels[-2:])

    def suffix_of(self, host, reg):
        return reg[len(reg.split('.')[0]) + 1:] if '.' in reg else ''

    def counts(self):
        types = set()
        for h in self.site_hosts.values():
            types.add(h['t'])
        for p in sum(self.site_paths.values(), []):
            types.add(p['t'])
        return {
            'brands': len(self.brands), 'brand_domains': len(self.brand_domains), 'tokens': len(self.tokens),
            'site_hosts': len(self.site_hosts), 'shorteners': len(self.shorteners), 'hosting': len(self.hosting),
            'app_dist': len(self.app_dist), 'fraud_categories': len(self.categories),
            'extensions': len(self.extensions), 'schemes': len(self.schemes), 'restricted': len(self.restricted),
        }


# ── 形近字处理 ──
_CONFUSABLE = {
    # 西里尔
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w',
    'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b', 'ь': 'b', 'ɡ': 'g', 'ӏ': 'l', 'ո': 'n', 'ս': 'u', 'ɑ': 'a',
    # 希腊
    'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ε': 'e', 'β': 'b', 'η': 'n', 'μ': 'u',
    # 拉丁扩展
    'ı': 'i', 'ɩ': 'l', 'ǀ': 'l', 'ⅼ': 'l', 'ℓ': 'l', 'ꞵ': 'b', 'ɴ': 'n', 'ʀ': 'r', 'ꜱ': 's', 'ᴀ': 'a', 'ᴏ': 'o', 'ᴘ': 'p', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w',
    'ᴢ': 'z', 'ᴇ': 'e', 'ᴄ': 'c', 'ᴅ': 'd', 'ɢ': 'g', 'ʜ': 'h', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', '０': '0', '１': '1',
}


def strip_marks(s):
    """去掉重音符号，并把常见形近字母换成拉丁字母"""
    s = unicodedata.normalize('NFKD', _nfkc(s).lower())
    s = ''.join(ch for ch in s if not unicodedata.combining(ch))
    return ''.join(_CONFUSABLE.get(ch, ch) for ch in s)


def skeleton(s):
    """形近字骨架：1/i/l/| → l，0 → o，3 → e，5 → s，rn → m，vv → w，cl → d。
    两个词骨架相同但拼写不同，就说明是“长得一样”的仿冒。"""
    s = strip_marks(s)
    s = s.replace('rn', 'm').replace('vv', 'w').replace('cl', 'd')
    out = []
    for ch in s:
        if ch in '1i|!':
            ch = 'l'
        elif ch == '0':
            ch = 'o'
        elif ch == '3':
            ch = 'e'
        elif ch == '5':
            ch = 's'
        elif ch == '$':
            ch = 's'
        out.append(ch)
    return ''.join(out)


def osa_distance(a, b, limit=3):
    """带相邻互换的编辑距离（Damerau-Levenshtein 的 OSA 版本），超过 limit 提前返回 limit+1"""
    la, lb = len(a), len(b)
    if abs(la - lb) > limit:
        return limit + 1
    prev2 = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        best = cur[0]
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1] and prev2 is not None:
                v = min(v, prev2[j - 2] + 1)
            cur[j] = v
            best = min(best, v)
        if best > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[lb]


_LIB = None


def get_library():
    global _LIB
    if _LIB is None:
        try:
            _LIB = Library()
        except Exception:
            _LIB = Library(data={})
    return _LIB


def reload_library():
    global _LIB
    _LIB = None
    return get_library()
