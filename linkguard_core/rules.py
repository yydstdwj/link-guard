# -*- coding: utf-8 -*-
"""规则库 · 域名风险判定常量

设计原则：
  1. 每条规则必须可解释
  2. 每条规则必须有依据——依据公开信息，不是猜测
  3. 只判域名，绝不判人

v2.1.0 起，所有常量（高危词、校园词、高风险后缀、品牌词、官方白名单、权重、话术类别权重、
拼音诱导词、警示语境词表等）都放在 data/rules.json，Python 与 JS 引擎读同一份文件，
不会再出现“只改了一边”的分叉（tests/test_rules_shared.py 会检查）。
"""
import json
import os

RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'rules.json')


def load_rules(path=RULES_PATH):
    """读取共享规则文件。规则是检测的根基，文件缺失/损坏时直接报错，而不是悄悄退化成“什么都不报”。"""
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


RULES = load_rules()

# ── 一、高危关键词（通用 + 校园场景） ──────────────
RISKY_KEYWORDS = list(RULES['risky_keywords']) + list(RULES['school_keywords'])
SCHOOL_KEYWORDS = list(RULES['school_keywords'])

# ── 二、高风险后缀 ──────────────────────────────
HIGH_RISK_TLDS = list(RULES['high_risk_tlds'])
CN_TLDS = list(RULES['cn_tlds'])
TWO_LEVEL_TLDS = list(RULES['two_level_tlds'])

# ── 三、品牌词（顺序有意义，命中第一个即止） ──────
BRANDS = [{'word': w, 'name': n} for w, n in RULES['brands']]

# ── 四、官方域名白名单（含子域） ──────────────────────
OFFICIAL_DOMAINS = set(RULES['official_domains'])

# ── 五、权重 ──
WEIGHTS = dict(RULES['weights'])
RULE_ORDER = list(RULES['rule_order'])

# ── 六、其他共享常量 ──
CAT_WEIGHTS = {k: tuple(v) for k, v in RULES['cat_weights'].items()}
PINYIN_BAIT = set(RULES['pinyin_bait'])
SHORT_BRAND_MAX_LEN = int(RULES['short_brand_max_len'])
SHORT_BRAND_AFFIXES = set(RULES['short_brand_affixes'])
PLAIN_SUBDOMAIN_PREFIXES = list(RULES['plain_subdomain_prefixes'])
MULTI_SUFFIXES = set(RULES['multi_suffixes'])
KNOWN_TLDS = set(RULES['known_tlds'])
EDU_WORDS = list(RULES['edu_words'])
ACTION_WORDS = list(RULES['action_words'])
NEG_WORDS = list(RULES['neg_words'])


def is_official(domain: str) -> bool:
    """命中官方白名单（含子域）"""
    d = (domain or '').lower().strip().rstrip('.')
    if not d:
        return False
    if d in OFFICIAL_DOMAINS:
        return True
    return any(d.endswith('.' + o) for o in OFFICIAL_DOMAINS)
