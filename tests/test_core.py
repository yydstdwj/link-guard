# -*- coding: utf-8 -*-
"""检测核心回归：插件的 404 条链接样本 + 盲测集 + 整段消息样本。"""
import unittest

import _paths  # noqa: F401
from link_cases import CASES
from samples import HOLDOUT_OK, HOLDOUT_SUS, MESSAGE_CASES
from linkguard_core.analyzer import analyze_link
from linkguard_core.message import check_message

OK_LEVELS = {'safe', 'unknown', 'notice'}
ALERT = {'suspicious', 'high'}


def link_ok(case):
    group, url, text, expect, type_sub = case
    r = analyze_link(url, text=text)
    lv = r['level']
    ok = {'OK': lv in OK_LEVELS, 'SAFE': lv == 'safe', 'NOTE': lv == 'notice', 'SUS': lv in ALERT, 'HIGH': lv == 'high'}[expect]
    tok = (not type_sub) or type_sub.lower() in (r['type'] + ' ' + ' '.join(r['tags'])).lower()
    return ok, tok, r


class TestCore(unittest.TestCase):
    def test_link_cases(self):
        fails = [c for c in CASES if not link_ok(c)[0]]
        tfails = [c for c in CASES if not link_ok(c)[1]]
        legit_fp = [c[1] for c in CASES if c[0] in ('legit', 'neighbor', 'holdout_legit') and analyze_link(c[1], text=c[2])['level'] in ALERT]
        n = len(CASES)
        print('\n  [链接样本] %d 条；档位通过 %d/%d；类型通过 %d/%d；正规链接误报 %d' % (n, n - len(fails), n, n - len(tfails), n, len(legit_fp)))
        self.assertEqual(fails, [])
        self.assertEqual(tfails, [])
        self.assertEqual(legit_fp, [])

    def test_holdout(self):
        fp = [u for u in HOLDOUT_OK if analyze_link(u)['level'] in ALERT]
        miss = [u for u in HOLDOUT_SUS if analyze_link(u)['level'] not in ALERT]
        print('\n  [盲测集] 正规 %d 条误报 %d；可疑 %d 条检出 %d（漏 %d）' % (len(HOLDOUT_OK), len(fp), len(HOLDOUT_SUS), len(HOLDOUT_SUS) - len(miss), len(miss)))
        for u in fp:
            print('    误报:', u)
        for u in miss:
            print('    漏报:', u)
        # 盲测集是 v1.1.0 定稿后才写的，不拿来调参；这里只防止回退
        self.assertLessEqual(len(fp), 1)
        self.assertLessEqual(len(miss), 6)

    def test_messages(self):
        fp, miss = [], []
        for t, e in MESSAGE_CASES:
            lv = check_message(t)['level']
            if e == 'OK' and lv in ALERT:
                fp.append((t, lv))
            if e == 'SUS' and lv not in ALERT:
                miss.append((t, lv))
        n_ok = sum(1 for _, e in MESSAGE_CASES if e == 'OK')
        n_sus = len(MESSAGE_CASES) - n_ok
        print('\n  [消息样本] 正常 %d 条误报 %d；诈骗 %d 条检出 %d' % (n_ok, len(fp), n_sus, n_sus - len(miss)))
        for t, lv in fp + miss:
            print('    不符:', lv, t[:40])
        self.assertLessEqual(len(fp), 1)
        self.assertEqual(miss, [])

    def test_never_says_safe(self):
        texts = ['https://www.taobao.com/', 'taobao.com', '明天开班会', 'https://www.12306.cn/', '']
        for t in texts:
            r = check_message(t)
            blob = str(r)
            for bad in ('是安全的', '安全链接', '绝对安全', '放心打开', '可以放心'):
                self.assertNotIn(bad, blob)

    def test_robust_inputs(self):
        for t in [None, 123, 'a' * 100000, '\x00\ud800'.encode('utf-8', 'surrogatepass').decode('utf-8', 'replace'), 'http://' + 'a.' * 3000 + 'com',
                  '[' * 500, 'http://[::1', '%' * 2000, 'xn--' * 300, '\u202e' + 'moc.elgoog']:
            r = check_message(t)
            self.assertIn(r['level'], ('safe', 'unknown', 'notice', 'suspicious', 'high'))

    def test_determinism(self):
        import subprocess
        import sys
        import os
        code = ('import sys; sys.path.insert(0, %r); from linkguard_core.analyzer import analyze_link as a; '
                'print([a(u)["score"] for u in ["paypa1-login.top", "steamcommunity.com.trade.top", "taobao-kefu.vip", "аpple.com"]])') % _paths.ROOT
        outs = set()
        for seed in ('1', '2', '3'):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            outs.add(subprocess.check_output([sys.executable, '-c', code], env=env).strip())
        self.assertEqual(len(outs), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
