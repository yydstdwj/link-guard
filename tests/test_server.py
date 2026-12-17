# -*- coding: utf-8 -*-
"""网页服务：接口、限流、请求体上限、路径穿越、logo、统计开关、不写日志。"""
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer

import _paths  # noqa: F401
from server import app


def start(cfg_over=None, rate=5):
    d = tempfile.mkdtemp()
    with open(os.path.join(_paths.ROOT, 'config', 'site.json'), encoding='utf-8') as f:
        cfg = json.load(f)
    cfg['server']['rate_limit_per_minute'] = rate
    cfg.update(cfg_over or {})
    p = os.path.join(d, 'site.json')
    with open(p, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, ensure_ascii=False)
    with open(os.path.join(d, 'logo.png'), 'wb') as f:
        f.write(b'\x89PNG\r\n\x1a\nfake')
    httpd = ThreadingHTTPServer(('127.0.0.1', 0), app.make_handler(app.load_config(p)))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, 'http://127.0.0.1:%d' % httpd.server_address[1], d


def req(url, data=None, raw=None):
    body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
    r = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json'} if body is not None else {})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.err = io.StringIO()
        cls.httpd, cls.base, cls.dir = start(rate=6)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_pages_and_config(self):
        s, b, h = req(self.base + '/')
        self.assertEqual(s, 200)
        self.assertIn('反诈链接体检'.encode(), b)
        self.assertIn("script-src 'self'", h.get('Content-Security-Policy', ''))
        s, b, _ = req(self.base + '/config.js')
        self.assertIn(b'"mode": "server"', b)
        self.assertNotIn(b'rate_limit', b)  # 服务器参数不外泄
        s, b, _ = req(self.base + '/healthz')
        self.assertEqual(json.loads(b)['ok'], True)
        s, b, _ = req(self.base + '/custom/logo.png')
        self.assertEqual(s, 200)
        for bad in ('/custom/site.json', '/custom/..%2fsite.json', '/../config/site.json', '/assets/../../server/app.py', '/nope.html'):
            self.assertEqual(req(self.base + bad)[0], 404, bad)

    def test_check_and_limits(self):
        s, b, _ = req(self.base + '/api/check', {'text': 'https://paypa1-login.top/verify'})
        self.assertEqual(s, 200)
        j = json.loads(b)
        self.assertEqual(j['level'], 'high')
        self.assertEqual(req(self.base + '/api/check', raw=b'not json')[0], 400)
        self.assertEqual(req(self.base + '/api/check', {'x': 1})[0], 400)
        self.assertEqual(req(self.base + '/api/check', raw=b'{"text":"' + b'a' * 70000 + b'"}')[0], 413)
        self.assertEqual(req(self.base + '/api/check')[0], 405)
        codes = [req(self.base + '/api/check', {'text': 'x.com'})[0] for _ in range(6)]
        self.assertIn(429, codes)
        s, b, h = req(self.base + '/api/check', {'text': 'x.com'})
        self.assertEqual(s, 429)
        self.assertTrue(h.get('Retry-After'))

    def test_stats_off_by_default(self):
        self.assertEqual(req(self.base + '/api/stats')[0], 404)

    def test_stats_on_counts_only(self):
        httpd, base, d = start({'stats_enabled': True}, rate=50)
        try:
            req(base + '/api/check', {'text': '我的秘密手机号 13800000000 https://paypa1-login.top/'})
            req(base + '/api/hit', {'level': 'notice', 'kind': 'link'})
            req(base + '/api/hit', {'level': '<script>', 'kind': 'x'})  # 非法值不计
            s, b, _ = req(base + '/api/stats')
            j = json.loads(b)
            self.assertEqual(j['total'], 2)
            self.assertEqual(j['by_level']['high'], 1)
            self.assertNotIn(b'13800000000', b)
            self.assertNotIn(b'paypa1', b)
        finally:
            httpd.shutdown()
            httpd.server_close()
            shutil.rmtree(d, ignore_errors=True)

    def test_no_access_log(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            req(self.base + '/api/check', {'text': 'secret-marker-12345.com'})
            req(self.base + '/')
        self.assertNotIn('secret-marker', out.getvalue() + err.getvalue())
        self.assertNotIn('GET /', out.getvalue() + err.getvalue())


if __name__ == '__main__':
    unittest.main(verbosity=2)


class TestServerV210(unittest.TestCase):
    """v2.1.0：F19 请求体上限、F20 /custom/ 盘符与流、F21 默认限流。"""

    def test_defaults(self):
        self.assertEqual(app.DEFAULTS['server']['rate_limit_per_minute'], 240)
        self.assertEqual(app.DEFAULTS['server']['max_body_bytes'], 65536)
        cfg = app.load_config(os.path.join(tempfile.gettempdir(), 'lg-does-not-exist', 'site.json'))
        self.assertEqual(cfg['server']['rate_limit_per_minute'], 240)
        with open(os.path.join(_paths.ROOT, 'config', 'site.json'), encoding='utf-8') as f:
            shipped = json.load(f)['server']
        self.assertEqual(shipped['rate_limit_per_minute'], 240)
        self.assertEqual(shipped['max_body_bytes'], 65536)

    def test_body_and_custom(self):
        httpd, base, d = start(rate=50)
        try:
            with open(os.path.join(_paths.ROOT, 'config', 'site.json'), encoding='utf-8') as f:
                cfg = json.load(f)
            # 5000 个汉字按 json.dumps 默认 ensure_ascii 转义（约 30KB）也要放得下
            body = json.dumps({'text': '请' * 5000}).encode()
            self.assertGreater(len(body), 16384)
            self.assertLessEqual(len(body), cfg['server']['max_body_bytes'])
            self.assertEqual(req(base + '/api/check', raw=body)[0], 200)
            emoji = json.dumps({'text': '\U0001F600' * 4500}).encode()
            self.assertEqual(req(base + '/api/check', raw=emoji)[0], 200)
            self.assertEqual(req(base + '/api/check', raw=b'{"text":"' + b'a' * 70000 + b'"}')[0], 413)
            for bad in ('/custom/C:logo.png', '/custom/c:/x.png', '/custom/logo.png:x.png', '/custom/..%5clogo.png',
                        '/custom/%2e%2e%2flogo.png', '/custom/', '/custom/.png'):
                self.assertEqual(req(base + bad)[0], 404, bad)
            self.assertEqual(req(base + '/custom/logo.png')[0], 200)
        finally:
            httpd.shutdown()
            httpd.server_close()
            shutil.rmtree(d, ignore_errors=True)
