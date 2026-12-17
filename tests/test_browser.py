# -*- coding: utf-8 -*-
"""真实浏览器（无头 Chrome）点击测试：离线版 file://、服务器版、服务器版+模拟旧浏览器回退。需要 node 和 google-chrome/chromium，否则跳过。"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

import _paths
from server import app

CHROME = shutil.which('google-chrome') or shutil.which('chromium') or shutil.which('chromium-browser')
UI = os.path.join(_paths.TESTS, 'browser', 'ui_check.js')


@unittest.skipUnless(shutil.which('node') and CHROME, '没有 node 或 Chrome，跳过浏览器测试')
class TestBrowser(unittest.TestCase):
    def run_ui(self, url, env=None):
        shots = tempfile.mkdtemp()
        try:
            p = subprocess.run(['node', UI, url, shots], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                               env=dict(os.environ, **(env or {})), timeout=120)
        finally:
            shutil.rmtree(shots, ignore_errors=True)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:])
        return p.stdout

    def test_static_file_url(self):
        out = tempfile.mkdtemp()
        try:
            dst = os.path.join(out, 'site')
            subprocess.check_call([sys.executable, os.path.join(_paths.ROOT, 'tools', 'build_static.py'), '--out', dst, '--no-rebuild'], stdout=subprocess.DEVNULL)
            o = self.run_ui('file://' + os.path.join(dst, 'index.html'))
            self.assertIn('离线版', o)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_server_and_fallback(self):
        httpd = ThreadingHTTPServer(('127.0.0.1', 0), app.make_handler(app.load_config(os.path.join(_paths.ROOT, 'config', 'site.json'))))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            url = 'http://127.0.0.1:%d/' % httpd.server_address[1]
            self.assertIn('服务器版', self.run_ui(url))
            o = self.run_ui(url, {'BLOCK_ENGINE': '1'})  # 模拟旧浏览器跑不了本地引擎 -> 走 /api/check
            self.assertIn('浏览器较旧', o)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
