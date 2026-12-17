# -*- coding: utf-8 -*-
"""离线静态版：能生成、文件齐全、只用相对路径、不引用外部资源、文案不说“安全”。"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import _paths

def _read(p):
    with open(p, encoding='utf-8') as f:
        return f.read()


WEB_TEXT_FILES = ('index.html', 'assets/app.js', 'assets/content.js')


class TestStatic(unittest.TestCase):
    def test_build(self):
        out = tempfile.mkdtemp()
        try:
            dst = os.path.join(out, 'site')
            subprocess.check_call([sys.executable, os.path.join(_paths.ROOT, 'tools', 'build_static.py'), '--out', dst], stdout=subprocess.DEVNULL)
            for f in ('index.html', 'config.js', 'README.txt', 'assets/engine.js', 'assets/lg-data.js', 'assets/app.js', 'assets/content.js', 'assets/app.css'):
                self.assertTrue(os.path.isfile(os.path.join(dst, f)), f)
            cfg = _read(os.path.join(dst, 'config.js'))
            self.assertIn('"mode": "static"', cfg)
            self.assertIn('"stats_enabled": false', cfg)
            html = _read(os.path.join(dst, 'index.html'))
            for src in re.findall(r'(?:src|href)="([^"]+)"', html):
                self.assertFalse(re.match(r'^(https?:)?//', src), '页面不能加载外部资源：' + src)
                self.assertFalse(src.startswith('/'), '必须用相对路径（file:// 和子目录部署）：' + src)
            total = sum(os.path.getsize(os.path.join(d, x)) for d, _, fs in os.walk(dst) for x in fs)
            self.assertLess(total, 1024 * 1024)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_copy_never_claims_safe(self):
        bad = re.compile(r'(链接|网址|网站|它|这个)(是|很)?安全的?(?!账户|帐户|防线|设置|中心|教育|知识|观念|隐患|措施)|绝对安全|放心(打开|点击|点)|可以放心')
        for f in WEB_TEXT_FILES:
            t = _read(os.path.join(_paths.ROOT, 'web', f))
            self.assertIsNone(bad.search(t), f + ': ' + (bad.search(t).group(0) if bad.search(t) else ''))

    def test_content_sources(self):
        t = _read(os.path.join(_paths.ROOT, 'web', 'assets', 'content.js'))
        urls = re.findall(r"url: '([^']+)'", t)
        self.assertGreaterEqual(len(urls), 5)
        for u in urls:
            self.assertRegex(u, r'^https?://[^/]*\.(gov\.cn|news\.cn|cctv\.com)/')
        for m in re.findall(r"src: \[([^\]]*)\]", t):
            for k in re.findall(r"'(\w+)'", m):
                self.assertIn(k + ':', t)


if __name__ == '__main__':
    unittest.main(verbosity=2)
