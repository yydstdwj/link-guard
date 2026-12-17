# -*- coding: utf-8 -*-
"""v2.1.0：Python 与 JS 引擎共用 linkguard_core/data/rules.json。

任何一边私自写死一份词表/权重、或改了 rules.json 忘了重新生成 web/assets/lg-data.js，这里都会失败。
"""
import json
import os
import re
import shutil
import subprocess
import unittest

import _paths  # noqa: F401
from linkguard_core import message, rules

ROOT = _paths.ROOT
RULES_JSON = os.path.join(ROOT, 'linkguard_core', 'data', 'rules.json')
ENGINE_SRC = os.path.join(ROOT, 'engine_src')

JS = r"""
const fs = require('fs'), path = require('path'), vm = require('vm');
const dataFile = process.argv[1];  // node -e 时 argv[1] 起是参数
const ctx = { window: {} }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(dataFile, 'utf8'), ctx);
const data = JSON.parse(JSON.stringify(ctx.window.LG_DATA));
const LG = require(path.join(path.dirname(dataFile), 'engine.js'));
LG.init(data);
process.stdout.write(JSON.stringify({ embedded: data.rules, effective: LG._internals.rulesSnapshot(), version: LG.version }));
"""


def _load_json():
    with open(RULES_JSON, encoding='utf-8') as f:
        return json.load(f)


def _strip_comment(d):
    return {k: v for k, v in d.items() if not k.startswith('_')}


class TestRulesShared(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.R = _load_json()

    def test_python_uses_json(self):
        R = self.R
        self.assertEqual(rules.RISKY_KEYWORDS, R['risky_keywords'] + R['school_keywords'])
        self.assertEqual(rules.SCHOOL_KEYWORDS, R['school_keywords'])
        self.assertEqual(rules.HIGH_RISK_TLDS, R['high_risk_tlds'])
        self.assertEqual(rules.CN_TLDS, R['cn_tlds'])
        self.assertEqual(rules.TWO_LEVEL_TLDS, R['two_level_tlds'])
        self.assertEqual([[b['word'], b['name']] for b in rules.BRANDS], R['brands'])
        self.assertEqual(rules.OFFICIAL_DOMAINS, set(R['official_domains']))
        self.assertEqual(rules.WEIGHTS, R['weights'])
        self.assertEqual(rules.RULE_ORDER, R['rule_order'])
        self.assertEqual(set(rules.RULE_ORDER), set(rules.WEIGHTS))
        self.assertEqual({k: list(v) for k, v in rules.CAT_WEIGHTS.items()}, R['cat_weights'])
        self.assertEqual(rules.PINYIN_BAIT, set(R['pinyin_bait']))
        self.assertEqual(rules.SHORT_BRAND_AFFIXES, set(R['short_brand_affixes']))
        self.assertEqual(rules.MULTI_SUFFIXES, set(R['multi_suffixes']))
        self.assertEqual(rules.KNOWN_TLDS, set(R['known_tlds']))
        for key, rx in (('edu_words', message._EDU_RE), ('action_words', message._ACTION_RE), ('neg_words', message._NEG_RE)):
            for w in R[key]:
                self.assertTrue(rx.search(w), (key, w))
        # 其他模块不应再各自定义这些常量
        from linkguard_core import analyzer, library
        self.assertIs(analyzer.PINYIN_BAIT, rules.PINYIN_BAIT)
        self.assertIs(library.MULTI_SUFFIXES, rules.MULTI_SUFFIXES)
        self.assertIs(library.KNOWN_TLDS, rules.KNOWN_TLDS)
        self.assertIs(analyzer.WEIGHTS, rules.WEIGHTS)

    def test_versions_agree(self):
        from linkguard_core import __version__
        self.assertEqual(self.R['version'], __version__)
        with open(os.path.join(ROOT, 'linkguard_core', 'data', 'message_rules.json'), encoding='utf-8') as f:
            self.assertEqual(json.load(f).get('version'), __version__)

    def test_no_hardcoded_copies(self):
        """规则常量只能在 rules.json 里出现，不能在 .py / engine_src 里再写一份。"""
        sentinels = ['yuepao', 'banzhuren', 'xiaoyuandai', 'weitou', 'zhongjiang', '"com.cn"', "'com.cn'",
                     "'IMITATION_BRAND': 35", 'IMITATION_BRAND: 35']
        files = [os.path.join(ENGINE_SRC, n) for n in os.listdir(ENGINE_SRC) if n.endswith('.js')]
        pkg = os.path.join(ROOT, 'linkguard_core')
        files += [os.path.join(pkg, n) for n in os.listdir(pkg) if n.endswith('.py')]
        for fn in files:
            with open(fn, encoding='utf-8') as f:
                src = f.read()
            for s in sentinels:
                self.assertFalse(s in src, '%s 里写死了 %s，请改为读 rules.json' % (os.path.relpath(fn, ROOT), s))
        # 品牌词 / 官方域名列表不能在源码里以字面量成批出现
        for fn in files:
            with open(fn, encoding='utf-8') as f:
                src = f.read()
            n = sum(1 for d in self.R['official_domains'] if re.search(r"""['"]%s['"]""" % re.escape(d), src))
            self.assertLess(n, 10, '%s 里出现了 %d 个官方域名字面量' % (os.path.relpath(fn, ROOT), n))

    def _js(self, data_file):
        node = shutil.which('node')
        if not node:
            self.skipTest('没有 node')
        r = subprocess.run([node, '-e', JS, data_file], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def _check_js(self, data_file):
        out = self._js(data_file)
        R = self.R
        self.assertEqual(_strip_comment(out['embedded']), _strip_comment(R),
                         '%s 里的 rules 和 rules.json 不一致：请运行 python3 tools/build_web.py' % os.path.relpath(data_file, ROOT))
        eff = out['effective']
        for k in ('risky_keywords', 'school_keywords', 'high_risk_tlds', 'cn_tlds', 'two_level_tlds', 'brands', 'weights',
                  'rule_order', 'cat_weights', 'short_brand_max_len', 'plain_subdomain_prefixes'):
            self.assertEqual(eff[k], R[k], k)
        for k in ('official_domains', 'pinyin_bait', 'short_brand_affixes', 'multi_suffixes', 'known_tlds'):
            self.assertEqual(eff[k], sorted(R[k]), k)
        for k, src in (('edu_words', 'edu_re'), ('action_words', 'action_re'), ('neg_words', 'neg_re')):
            for w in R[k]:
                self.assertTrue(re.search(eff[src], w), (k, w))
        self.assertEqual(out['version'], R['version'])

    def test_js_web_build(self):
        self._check_js(os.path.join(ROOT, 'web', 'assets', 'lg-data.js'))

    def test_js_static_build(self):
        p = os.path.join(ROOT, 'static_site', 'assets', 'lg-data.js')
        if not os.path.exists(p):
            self.skipTest('static_site 未生成（python3 tools/build_static.py）')
        self._check_js(p)


if __name__ == '__main__':
    unittest.main()
