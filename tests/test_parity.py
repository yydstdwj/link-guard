# -*- coding: utf-8 -*-
"""Python 核心 与 JS 引擎（离线版/网页里用的）逐字段对拍。需要 Node.js；没有则跳过。
语料规模可用环境变量调：PARITY_TRANCO（默认 20000，需 Tranco CSV）、PARITY_FUZZ（3000）、PARITY_MSG_FUZZ（600）、PARITY_SEED。"""
import os
import shutil
import subprocess
import sys
import unittest

import _paths

HERE = os.path.join(_paths.TESTS, 'parity')


@unittest.skipUnless(shutil.which('node'), '没有安装 Node.js，跳过 JS 对拍')
class TestParity(unittest.TestCase):
    def test_python_js_identical(self):
        subprocess.check_call([sys.executable, os.path.join(_paths.ROOT, 'tools', 'build_web.py')], stdout=subprocess.DEVNULL)
        subprocess.check_call([sys.executable, os.path.join(HERE, 'make_corpus.py')])
        subprocess.check_call([sys.executable, os.path.join(HERE, 'py_dump.py')])
        p = subprocess.run(['node', os.path.join(HERE, 'js_compare.js')], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        print('\n  ' + p.stdout.strip().replace('\n', '\n  '))
        self.assertEqual(p.returncode, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
