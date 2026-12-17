# -*- coding: utf-8 -*-
"""反诈链接体检 · 网页服务（只用 Python 标准库，无需 pip 安装任何东西）

  python3 server/app.py [--config config/site.json] [--port 8080] [--host 0.0.0.0]

提供：
  /                 网页（web/ 目录）
  /config.js        由 config/site.json 生成的前端配置
  POST /api/check   {"text": "链接或整段短信"} -> 检测结果 JSON（有频率限制）
  GET  /api/config  公开配置
  GET  /api/stats   匿名统计（仅当 stats_enabled=true）
  POST /api/hit     前端本地检测后上报档位计数（仅当 stats_enabled=true；只收 level/kind 两个字段）
  GET  /healthz     健康检查

隐私：默认不写任何访问日志，不保存用户输入。
"""
import argparse
import json
import mimetypes
import os
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from linkguard_core import __version__  # noqa: E402
from linkguard_core.message import check_message  # noqa: E402

WEB = os.path.join(ROOT, 'web')
PUBLIC_KEYS = ('site_title', 'org_name', 'logo', 'hotline_text', 'contact_text', 'footer_text', 'promo_url', 'stats_enabled')
DEFAULTS = {
    'site_title': '反诈链接体检', 'org_name': '', 'logo': '', 'hotline_text': '拿不准就打 96110 反诈专线咨询；已经被骗立即拨打 110 报警。',
    'contact_text': '', 'footer_text': '', 'promo_url': '', 'stats_enabled': False,
    'server': {'host': '0.0.0.0', 'port': 8080, 'rate_limit_per_minute': 240, 'trust_proxy': False, 'max_body_bytes': 65536},
}
CUSTOM_TYPES = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.webp': 'image/webp', '.gif': 'image/gif'}
LEVEL_KEYS = ('high', 'suspicious', 'notice', 'safe', 'unknown')
KIND_KEYS = ('link', 'message')


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    cfg['_path'] = path
    if path and os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            user = json.load(f)
        for k, v in user.items():
            if k == 'server' and isinstance(v, dict):
                cfg['server'].update(v)
            elif not k.startswith('_'):
                cfg[k] = v
    # 环境变量覆盖（方便 Docker）
    if os.environ.get('LG_PORT'):
        cfg['server']['port'] = int(os.environ['LG_PORT'])
    if os.environ.get('LG_STATS'):
        cfg['stats_enabled'] = os.environ['LG_STATS'].lower() in ('1', 'true', 'yes', 'on')
    if os.environ.get('LG_TRUST_PROXY'):
        cfg['server']['trust_proxy'] = os.environ['LG_TRUST_PROXY'].lower() in ('1', 'true', 'yes', 'on')
    return cfg


class RateLimiter:
    """每个来源 IP 每分钟最多 N 次（滑动窗口）。只在内存里，重启清零，不落盘。"""

    MAX_KEYS = 50000  # 来源数上限：被扫描/伪造 XFF 时不至于把内存吃光

    def __init__(self, per_minute):
        self.n = max(1, int(per_minute))
        self.hits = {}
        self.lock = threading.Lock()
        self.last_gc = time.monotonic()

    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            full = key not in self.hits and len(self.hits) >= self.MAX_KEYS
            if now - self.last_gc > 120 or (full and now - self.last_gc > 5):  # 满了也最多 5 秒清理一次，防止清理本身被刷成 CPU 打满
                for k in [k for k, q in self.hits.items() if not q or now - q[-1] > 60]:
                    del self.hits[k]
                self.last_gc = now
            if key not in self.hits and len(self.hits) >= self.MAX_KEYS:
                return False, 60
            q = self.hits.setdefault(key, deque())
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.n:
                return False, int(60 - (now - q[0])) + 1
            q.append(now)
            return True, 0


class Stats:
    """匿名计数：只有各档位/类型的次数，没有内容、没有 IP、没有时间明细。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.started = time.strftime('%Y-%m-%d %H:%M')
        self.total = 0
        self.by_level = dict.fromkeys(LEVEL_KEYS, 0)
        self.by_kind = dict.fromkeys(KIND_KEYS, 0)

    def add(self, level, kind):
        if level not in self.by_level or kind not in self.by_kind:
            return
        with self.lock:
            self.total += 1
            self.by_level[level] += 1
            self.by_kind[kind] += 1

    def snapshot(self):
        with self.lock:
            return {'since': self.started, 'total': self.total, 'by_level': dict(self.by_level), 'by_kind': dict(self.by_kind)}


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """标准库默认会在断线等异常时往 stderr 打印「from ('客户端IP', 端口)」+ 堆栈，
    Docker 会把它收进日志——与“不记录 IP”的承诺冲突。这里只记异常类型，不记 IP。"""
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
            return  # 手机网络断线很常见，不必记录
        print('请求处理出错：%s' % type(exc).__name__, file=sys.stderr, flush=True)


def make_handler(cfg):
    srv = cfg['server']
    limiter = RateLimiter(srv.get('rate_limit_per_minute', DEFAULTS['server']['rate_limit_per_minute']))
    stats = Stats() if cfg.get('stats_enabled') else None
    max_body = int(srv.get('max_body_bytes', DEFAULTS['server']['max_body_bytes']))
    public = {k: cfg.get(k) for k in PUBLIC_KEYS}
    public['mode'] = 'server'
    public['version'] = __version__
    config_js = ('window.LG_CONFIG = ' + json.dumps(public, ensure_ascii=False) + ';\n').encode('utf-8')
    web_root = os.path.realpath(WEB)
    cfg_dir = os.path.dirname(os.path.realpath(cfg.get('_path') or os.path.join(ROOT, 'config', 'site.json')))

    class Handler(BaseHTTPRequestHandler):
        server_version = 'LinkGuard/' + __version__
        sys_version = ''
        timeout = 15
        protocol_version = 'HTTP/1.1'

        def log_message(self, *a):  # 隐私：默认不写访问日志
            pass

        def _client(self):
            if srv.get('trust_proxy'):
                xff = self.headers.get('X-Forwarded-For', '')
                if xff:
                    # 取最右一个：那是我们信任的反向代理亲手追加的；最左边是客户端自己可以随便写的
                    return xff.split(',')[-1].strip()
                xr = self.headers.get('X-Real-IP')
                if xr:
                    return xr.strip()
            return self.client_address[0]

        def _send(self, code, body, ctype='application/json; charset=utf-8', extra=None, cache='no-store'):
            if isinstance(body, (dict, list)):
                body = json.dumps(body, ensure_ascii=False).encode('utf-8')
            elif isinstance(body, str):
                body = body.encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', cache)
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Frame-Options', 'SAMEORIGIN')
            self.send_header('Content-Security-Policy', "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; "
                                                        "script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)

        def _err(self, code, msg, extra=None):
            if code >= 400:
                self.close_connection = True  # 请求体可能没读完（429/404/413…），残留数据会被当成下一个请求
            self._send(code, {'error': msg}, extra=extra)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == '/healthz':
                return self._send(200, {'ok': True, 'version': __version__})
            if path == '/config.js':
                return self._send(200, config_js, 'application/javascript; charset=utf-8')
            if path == '/api/config':
                return self._send(200, public)
            if path == '/api/stats':
                if not stats:
                    return self._err(404, '统计未开启（config/site.json 里 stats_enabled=false）')
                return self._send(200, stats.snapshot())
            if path.startswith('/custom/'):  # 管理员放在 config/ 里的图片（如 logo）
                return self._custom(path[len('/custom/'):])
            if path.startswith('/api/'):
                return self._err(405 if path in ('/api/check', '/api/hit') else 404, '请使用 POST' if path in ('/api/check', '/api/hit') else '没有这个接口')
            return self._static(path)

        def _static(self, path):
            if path.endswith('/'):
                path += 'index.html'
            full = os.path.realpath(os.path.join(web_root, path.lstrip('/')))
            if not (full == web_root or full.startswith(web_root + os.sep)) or not os.path.isfile(full):
                return self._err(404, '页面不存在')
            ctype = mimetypes.guess_type(full)[0] or 'application/octet-stream'
            if ctype.startswith('text/') or ctype in ('application/javascript', 'application/json', 'image/svg+xml'):
                ctype += '; charset=utf-8'
            with open(full, 'rb') as f:
                data = f.read()
            cache = 'no-cache' if full.endswith('.html') else 'public, max-age=3600'
            self._send(200, data, ctype, cache=cache)

        def _custom(self, name):
            ext = os.path.splitext(name)[1].lower()
            # v2.1.0（F20）：除了 / 和 \ 和开头的 .，再拒绝 : %（Windows 盘符 C:x.png、NTFS 流 a.png:x）和控制字符，
            # 最后用 realpath 确认文件确实在 config 目录里
            if (not name or '/' in name or '\\' in name or ':' in name or '%' in name or name.startswith('.')
                    or any(ord(ch) < 32 for ch in name) or ext not in CUSTOM_TYPES):
                return self._err(404, '文件不存在')
            full = os.path.realpath(os.path.join(cfg_dir, name))
            if os.path.normcase(os.path.dirname(full)) != os.path.normcase(cfg_dir) or not os.path.isfile(full):
                return self._err(404, '文件不存在')
            with open(full, 'rb') as f:
                return self._send(200, f.read(), CUSTOM_TYPES[ext], cache='public, max-age=600')

        def _read_json(self):
            if self.headers.get('Transfer-Encoding'):
                self._err(411, '请使用 Content-Length 发送请求体')
                return None
            try:
                n = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                n = -1
            if n < 0:
                self._err(400, 'Content-Length 不合法')
                return None
            if n > max_body:
                self._err(413, '内容太长（上限 %d 字节）' % max_body)
                return None
            raw = self.rfile.read(n) if n else b''
            try:
                obj = json.loads(raw.decode('utf-8') or '{}')
            except (UnicodeDecodeError, ValueError):
                self._err(400, '请求体需要是 JSON，例如 {"text": "要检测的内容"}')
                return None
            if not isinstance(obj, dict):
                self._err(400, '请求体需要是 JSON 对象')
                return None
            return obj

        def do_POST(self):
            path = urlsplit(self.path).path
            if path not in ('/api/check', '/api/hit'):
                return self._err(404, '没有这个接口')
            ok, wait = limiter.allow(self._client())
            if not ok:
                return self._err(429, '操作太频繁，请 %d 秒后再试' % wait, {'Retry-After': str(wait)})
            obj = self._read_json()
            if obj is None:
                return
            if path == '/api/hit':
                if stats:
                    stats.add(str(obj.get('level')), str(obj.get('kind')))
                return self._send(204 if stats else 404, b'' if stats else {'error': '统计未开启'})
            text = obj.get('text')
            if not isinstance(text, str):
                return self._err(400, '缺少 text 字段（字符串）')
            res = check_message(text)
            if stats and res['kind'] != 'empty':
                stats.add(res['level'], res['kind'])
            res['version'] = __version__
            return self._send(200, res)

    return Handler


def main(argv=None):
    ap = argparse.ArgumentParser(description='反诈链接体检 网页服务')
    ap.add_argument('--config', default=os.environ.get('LG_CONFIG', os.path.join(ROOT, 'config', 'site.json')))
    ap.add_argument('--host')
    ap.add_argument('--port', type=int)
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    if a.host:
        cfg['server']['host'] = a.host
    if a.port:
        cfg['server']['port'] = a.port
    check_message('预热 example.com')  # 预先加载规则库
    host, port = cfg['server']['host'], int(cfg['server']['port'])
    httpd = QuietThreadingHTTPServer((host, port), make_handler(cfg))
    httpd.daemon_threads = True
    shown = '127.0.0.1' if host in ('0.0.0.0', '::', '') else host
    print('反诈链接体检 v%s 已启动：http://%s:%d/   （按 Ctrl+C 停止）' % (__version__, shown, port), flush=True)
    print('同一局域网的手机可用本机 IP 访问，例如 http://<本机IP>:%d/ ；匿名统计：%s' % (port, '开启' if cfg.get('stats_enabled') else '关闭'), flush=True)
    srv = cfg['server']
    print('限流：每个 IP 每分钟 %s 次；请求体上限 %s 字节；trust_proxy=%s；配置文件：%s' % (
        srv.get('rate_limit_per_minute'), srv.get('max_body_bytes'), bool(srv.get('trust_proxy')), (cfg.get('_path') if cfg.get('_path') and os.path.exists(cfg['_path']) else '%s（不存在，已用内置默认值）' % cfg.get('_path'))), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == '__main__':
    main()
