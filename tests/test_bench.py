# -*- coding: utf-8 -*-
"""100 条网站基准（tests/bench100.py）：正规站不得报警、钓鱼链接必须报警；有 Node 时再核对 JS 引擎逐字段一致。"""
import json
import os
import shutil
import subprocess
import sys
import unittest

import _paths
from bench100 import BENCH
from linkguard_core.message import check_message

ALERT = {'suspicious', 'high'}

JS = r"""
const fs = require('fs'), path = require('path'), vm = require('vm');
const ROOT = process.argv[process.argv.length - 1];
const ctx = { window: {} }; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'web/assets/lg-data.js'), 'utf8'), ctx);
const LG = require(path.join(ROOT, 'web/assets/engine.js'));
LG.init(JSON.parse(JSON.stringify(ctx.window.LG_DATA)));
const texts = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(texts.map(t => LG.checkMessage(t))));
"""


def canon(v):
    return json.loads(json.dumps(v, sort_keys=True, ensure_ascii=False))


class TestBench100(unittest.TestCase):
    def test_bench(self):
        self.assertEqual(len(BENCH), 100)
        self.assertEqual(len({b[2] for b in BENCH}), 100)
        fp, miss = [], []
        for n, group, text, expect in BENCH:
            lv = check_message(text)['level']
            if expect == 'OK' and lv in ALERT:
                fp.append((n, lv, text))
            if expect == 'ALERT' and lv not in ALERT:
                miss.append((n, lv, text))
        n_ok = sum(1 for b in BENCH if b[3] == 'OK')
        n_al = len(BENCH) - n_ok
        print('\n  [100 网站基准] 正规 %d 条误报 %d；钓鱼/隐藏链接 %d 条检出 %d' % (n_ok, len(fp), n_al, n_al - len(miss)))
        for x in fp + miss:
            print('    未通过:', x)
        self.assertEqual(fp, [])
        self.assertEqual(miss, [])

    @unittest.skipUnless(shutil.which('node'), '没有安装 Node.js，跳过 JS 核对')
    def test_bench_js_parity(self):
        subprocess.check_call([sys.executable, os.path.join(_paths.ROOT, 'tools', 'build_web.py')], stdout=subprocess.DEVNULL)
        texts = [b[2] for b in BENCH]
        p = subprocess.run(['node', '-e', JS, _paths.ROOT], input=json.dumps(texts), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, encoding='utf-8')
        self.assertEqual(p.returncode, 0, p.stderr)
        js = json.loads(p.stdout)
        diff = [b[0] for b, j in zip(BENCH, js) if canon(check_message(b[2])) != canon(j)]
        print('\n  [100 网站基准 JS 对拍] 一致 %d/100' % (100 - len(diff)))
        self.assertEqual(diff, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
